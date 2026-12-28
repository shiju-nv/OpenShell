// SPDX-License-Identifier: Apache-2.0

//! Managed workspace mode: the driver reuses owned namespaces and hashes
//! new namespace names. It provisions the namespace's ServiceAccount, SSH NetworkPolicy,
//! and per-generation copies of the Secrets sandboxes need, keeps the
//! workspace's `Sandbox` objects there, and deletes the namespace with the
//! workspace. The gateway's ID is its Helm release name.

use std::time::Duration;

use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Secret, ServiceAccount};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube_support::kube::{Api, api::ListParams};
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use testkit::sdk::SandboxPhase;
use testkit::{Context, Error, Poll, ResultExt as _, Workspace};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const IMAGE_PULL_SECRET_ENV: &str = "OPENSHELL_TEST_KUBE_IMAGE_PULL_SECRET";
const MANAGED_BY: &str = "openshell.ai/managed-by";
const MANAGED_BY_VALUE: &str = "openshell";
const WORKSPACE_LABEL: &str = "openshell.ai/sandbox-workspace";
const GATEWAY_ID: &str = "openshell.ai/gateway-id";
const COMPONENT: &str = "openshell.ai/component";
const CLIENT_TLS_SECRET: &str = "openshell-client-tls";
const SSH_NETWORK_POLICY: &str = "openshell-sandbox-ssh";
const SANDBOX_SERVICE_ACCOUNT: &str = "openshell-sandbox";
/// How long Kubernetes may take to remove a namespace. Well under the
/// runner's kill.
const REMOVE_TIMEOUT: Duration = Duration::from_secs(45);
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Find the existing namespace using the same ownership labels as the driver.
async fn managed_namespace(cluster: &Cluster, workspace: &Workspace) -> testkit::Result<String> {
    let selector = format!(
        "{MANAGED_BY}={MANAGED_BY_VALUE},{GATEWAY_ID}={},{WORKSPACE_LABEL}={}",
        cluster.release(),
        workspace.name()
    );
    let namespaces: Api<Namespace> = Api::all(cluster.client().clone());
    let list = namespaces
        .list(&ListParams::default().labels(&selector))
        .await
        .kube_context("list managed namespaces for workspace")?;
    let [namespace] = list.items.as_slice() else {
        return Err(Error::msg(format!(
            "expected one namespace for {}",
            workspace.name()
        )));
    };
    namespace
        .metadata
        .name
        .clone()
        .ok_or_else(|| Error::msg("managed namespace has no name"))
}

/// The configured image-pull Secret, which the installer labels attachable
/// in the release's namespace.
fn image_pull_secret() -> testkit::Result<String> {
    testkit::required_env(
        IMAGE_PULL_SECRET_ENV,
        "the image-pull Secret the gateway is configured with",
    )
}

/// Fail unless the gateway lists `own` and not `other` in `workspace`.
async fn expect_lists_only(workspace: &Workspace, own: &str, other: &str) -> testkit::Result {
    let listed: Vec<String> = workspace
        .sandboxes()
        .await?
        .into_iter()
        .map(|sandbox| sandbox.name)
        .collect();
    testkit::ensure!(
        listed.iter().any(|name| name == own) && !listed.iter().any(|name| name == other),
        "workspace {} should list {own} and not {other}: {listed:?}",
        workspace.name()
    );
    Ok(())
}

/// Fail unless `namespace` exists and is not being deleted.
async fn expect_namespace(cluster: &Cluster, namespace: &str) -> testkit::Result<Namespace> {
    let found = cluster
        .get_namespace(namespace)
        .await?
        .ok_or_else(|| Error::msg(format!("managed namespace {namespace} does not exist")))?;
    testkit::ensure!(
        found.metadata.deletion_timestamp.is_none(),
        "managed namespace {namespace} is being deleted"
    );
    Ok(found)
}

/// Wait until `namespace` is gone.
async fn wait_namespace_gone(cluster: &Cluster, namespace: &str) -> testkit::Result {
    testkit::poll_until(
        &format!("managed namespace {namespace} to be deleted"),
        REMOVE_TIMEOUT,
        POLL_INTERVAL,
        async || {
            Ok(match cluster.get_namespace(namespace).await? {
                None => Poll::Ready(()),
                Some(found) => Poll::Pending(format!(
                    "phase {:?}",
                    found.status.and_then(|status| status.phase)
                )),
            })
        },
    )
    .await
}

/// A workspace's first sandbox creates its namespace, labelled for this
/// gateway, with the sandbox ServiceAccount, a generation copy of the
/// image-pull Secret (never the configured Secret itself), and an SSH
/// NetworkPolicy that admits only gateway pods. The `Sandbox` object lives
/// there, and the gateway gets, lists and deletes the sandbox.
#[testkit::test]
async fn managed_creates_namespace_with_labels(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let regcred = image_pull_secret()?;
    let workspace = cx.workspace("mgd").await?;
    let sandbox = workspace.sandbox("sb").create_ready().await?;
    let namespace = managed_namespace(&cluster, &workspace).await?;
    testkit::ensure!(
        namespace.starts_with("os-ws-v1-"),
        "expected hashed namespace: {namespace}"
    );

    let found = expect_namespace(&cluster, &namespace).await?;
    let labels = found.metadata.labels.unwrap_or_default();
    testkit::ensure!(
        labels.get(MANAGED_BY).map(String::as_str) == Some(MANAGED_BY_VALUE),
        "namespace {namespace} has {MANAGED_BY}={:?}; expected {MANAGED_BY_VALUE}",
        labels.get(MANAGED_BY)
    );
    testkit::ensure!(
        labels.get(GATEWAY_ID).map(String::as_str) == Some(cluster.release()),
        "namespace {namespace} has {GATEWAY_ID}={:?}; expected {}",
        labels.get(GATEWAY_ID),
        cluster.release()
    );

    cluster
        .get_in::<ServiceAccount>(&namespace, SANDBOX_SERVICE_ACCOUNT)
        .await?;

    // Each runtime generation gets its own immutable copy of the configured
    // image-pull Secret; the configured name is never created here.
    let secrets = cluster.api_in::<Secret>(&namespace);
    let staged = secrets
        .list(&ListParams::default().labels(&format!("{COMPONENT}=image-pull")))
        .await
        .kube_context(format!("list image-pull Secrets in {namespace}"))?;
    let staged: Vec<_> = staged
        .items
        .iter()
        .map(|secret| {
            (
                secret.metadata.name.clone().unwrap_or_default(),
                secret.type_.clone().unwrap_or_default(),
                secret.immutable,
            )
        })
        .collect();
    testkit::ensure!(
        staged.iter().any(|(name, kind, immutable)| {
            name.starts_with("os-pull-")
                && kind == "kubernetes.io/dockerconfigjson"
                && *immutable == Some(true)
        }),
        "no immutable generation image-pull Secret os-pull-* in {namespace}: {staged:?}"
    );
    let copied = secrets
        .get_opt(&regcred)
        .await
        .kube_context(format!("get Secret {regcred} in {namespace}"))?;
    testkit::ensure!(
        copied.is_none(),
        "the configured image-pull Secret {regcred} must not exist in {namespace}"
    );

    // NetworkPolicies are allowlists, so admitting only gateway pods on the
    // SSH port denies sandbox-to-sandbox SSH.
    let policy = cluster
        .get_in::<NetworkPolicy>(&namespace, SSH_NETWORK_POLICY)
        .await?;
    let spec = serde_json::to_value(&policy.spec).context("serialize the NetworkPolicy spec")?;
    testkit::ensure!(
        spec["podSelector"]["matchLabels"][MANAGED_BY] == MANAGED_BY_VALUE,
        "SSH NetworkPolicy must select sandbox pods: {spec}"
    );
    let ingress = &spec["ingress"][0];
    testkit::ensure!(
        ingress["ports"][0]["port"] == 2222,
        "SSH NetworkPolicy must admit port 2222: {spec}"
    );
    let peer = &ingress["from"][0];
    testkit::ensure!(
        peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
            == cluster.namespace(),
        "SSH ingress peer must select the gateway's namespace {}: {spec}",
        cluster.namespace()
    );
    testkit::ensure!(
        peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"].is_string(),
        "SSH ingress peer must select gateway pods: {spec}"
    );

    let name = sandbox.name();
    let objects = cluster.sandbox_object_names_in(&namespace).await?;
    testkit::ensure!(
        objects.iter().any(|object| object == name),
        "no Sandbox object {name} in {namespace}: {objects:?}"
    );

    sandbox.expect_listed(SandboxPhase::Ready).await?;
    let got = sandbox.get().await?;
    testkit::ensure!(
        got.name == name,
        "sandbox get returned {}; expected {name}",
        got.name
    );
    sandbox.delete().await?;
    workspace.delete().await?;
    wait_namespace_gone(&cluster, &namespace).await
}

/// Two workspaces get separate namespaces, each holding only its own
/// sandbox's `Sandbox` object, and the gateway lists each sandbox only in its
/// workspace.
#[testkit::test]
async fn managed_isolates_workspaces_into_separate_namespaces(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let ws_a = cx.workspace("isoa").await?;
    let ws_b = cx.workspace("isob").await?;
    let (sb_a, sb_b) = tokio::try_join!(
        ws_a.sandbox("sba").create_ready(),
        ws_b.sandbox("sbb").create_ready(),
    )?;
    let (ns_a, ns_b) = tokio::try_join!(
        managed_namespace(&cluster, &ws_a),
        managed_namespace(&cluster, &ws_b)
    )?;
    let (sb_a, sb_b) = (sb_a.name(), sb_b.name());

    testkit::ensure!(ns_a != ns_b, "both workspaces map to namespace {ns_a}");
    for (workspace, namespace, own, other) in
        [(&ws_a, &ns_a, sb_a, sb_b), (&ws_b, &ns_b, sb_b, sb_a)]
    {
        expect_namespace(&cluster, namespace).await?;
        let objects = cluster.sandbox_object_names_in(namespace).await?;
        testkit::ensure!(
            objects.iter().any(|object| object == own)
                && !objects.iter().any(|object| object == other),
            "{namespace} should hold the Sandbox object for {own} and not {other}: {objects:?}"
        );
        expect_lists_only(workspace, own, other).await?;
    }
    Ok(())
}

/// With client TLS configured, a managed namespace gets no copy of the
/// client TLS Secret; the supervisor bootstrap Secret carries only the
/// gateway CA from it.
#[testkit::test]
async fn managed_supervisor_reads_client_tls_from_its_bootstrap_secret(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let config_name = format!("{}-config", cluster.release());
    let config = cluster
        .api::<ConfigMap>()
        .get(&config_name)
        .await
        .kube_context(format!("get ConfigMap {config_name}"))?;
    let gateway_toml = config
        .data
        .as_ref()
        .and_then(|data| data.get("gateway.toml"))
        .ok_or_else(|| Error::msg(format!("ConfigMap {config_name} has no gateway.toml")))?;
    testkit::ensure!(
        gateway_toml.contains("client_tls_secret_name") && gateway_toml.contains(CLIENT_TLS_SECRET),
        "the gateway must be configured with client_tls_secret_name {CLIENT_TLS_SECRET}; enable gateway mTLS"
    );
    let source = cluster
        .api::<Secret>()
        .get(CLIENT_TLS_SECRET)
        .await
        .kube_context(format!("get Secret {CLIENT_TLS_SECRET}"))?;
    let ca = source
        .data
        .as_ref()
        .and_then(|data| data.get("ca.crt"))
        .ok_or_else(|| Error::msg(format!("Secret {CLIENT_TLS_SECRET} has no ca.crt")))?;

    let workspace = cx.workspace("mtls").await?;
    workspace.sandbox("tlssb").create_ready().await?;
    let namespace = managed_namespace(&cluster, &workspace).await?;

    let secrets = cluster.api_in::<Secret>(&namespace);
    let copied = secrets
        .get_opt(CLIENT_TLS_SECRET)
        .await
        .kube_context(format!("get Secret {CLIENT_TLS_SECRET} in {namespace}"))?;
    testkit::ensure!(
        copied.is_none(),
        "client TLS Secret {CLIENT_TLS_SECRET} must not be copied into {namespace}"
    );
    let bootstrap = secrets
        .list(&ListParams::default().labels(&format!("{COMPONENT}=supervisor-bootstrap")))
        .await
        .kube_context(format!("list supervisor bootstrap Secrets in {namespace}"))?;
    let keys: Vec<Vec<&String>> = bootstrap
        .items
        .iter()
        .map(|secret| secret.data.iter().flatten().map(|(key, _)| key).collect())
        .collect();
    testkit::ensure!(
        bootstrap.items.iter().any(|secret| {
            let data = secret.data.clone().unwrap_or_default();
            data.get("client-ca.crt") == Some(ca)
                && !data.contains_key("client-tls.crt")
                && !data.contains_key("client-tls.key")
        }),
        "a supervisor bootstrap Secret in {namespace} should carry the gateway CA as client-ca.crt and no client key pair; keys: {keys:?}"
    );
    Ok(())
}

/// The gateway's ServiceAccount can't read, list or modify Secrets in a
/// workspace namespace, including the names of Secrets it copies from its own
/// namespace, but still reads Secrets in its own namespace.
#[testkit::test]
async fn managed_gateway_cannot_read_or_modify_workspace_secrets(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let regcred = image_pull_secret()?;
    let namespace = cx.name("rbac");

    for verb in ["get", "patch"] {
        testkit::ensure!(
            !cluster
                .gateway_can(verb, "secrets", None, &namespace)
                .await?,
            "the gateway must not {verb} arbitrary Secrets in workspace namespace {namespace}"
        );
        testkit::ensure!(
            !cluster
                .gateway_can(verb, "secrets", Some("unrelated-secret"), &namespace)
                .await?,
            "the gateway must not {verb} an unrelated Secret in workspace namespace {namespace}"
        );
    }
    testkit::ensure!(
        !cluster
            .gateway_can("list", "secrets", None, &namespace)
            .await?,
        "the gateway must not list Secrets in workspace namespace {namespace}"
    );
    for copied in [CLIENT_TLS_SECRET, regcred.as_str()] {
        testkit::ensure!(
            !cluster
                .gateway_can("get", "secrets", Some(copied), &namespace)
                .await?,
            "the gateway must not read Secret {copied} in workspace namespace {namespace}"
        );
    }
    testkit::ensure!(
        cluster
            .gateway_can("get", "secrets", None, cluster.namespace())
            .await?,
        "the gateway must still read provider credential Secrets in {}",
        cluster.namespace()
    );
    Ok(())
}

/// Another gateway's legacy namespace remains separate from the new workspace.
#[testkit::test]
async fn managed_keeps_foreign_legacy_namespace_separate(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let workspace_name = cx.name("own");
    let foreign = format!("openshell-{}-{workspace_name}", cluster.release());
    cluster
        .create_namespace(
            cx,
            &foreign,
            &[
                (MANAGED_BY, MANAGED_BY_VALUE),
                (GATEWAY_ID, "wrong-gateway"),
                (WORKSPACE_LABEL, &workspace_name),
            ],
        )
        .await?;
    let workspace = cx.workspace("own").await?;
    let sandbox = workspace.sandbox("ownsb").create_ready().await?;
    let namespace = managed_namespace(&cluster, &workspace).await?;
    testkit::ensure!(
        namespace.starts_with("os-ws-v1-"),
        "expected hashed namespace: {namespace}"
    );
    sandbox.delete().await?;
    workspace.delete().await?;
    wait_namespace_gone(&cluster, &namespace).await?;
    expect_namespace(&cluster, &foreign).await?;
    Ok(())
}

/// A managed namespace stays while any of its workspace's sandboxes remain,
/// keeping the remaining `Sandbox` object, and deleting the emptied
/// workspace deletes the namespace.
#[testkit::test]
async fn managed_reuses_legacy_namespace_for_multiple_sandboxes(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let workspace_name = cx.name("lc");
    let namespace = format!("openshell-{}-{workspace_name}", cluster.release());
    cluster
        .create_namespace(
            cx,
            &namespace,
            &[
                (MANAGED_BY, MANAGED_BY_VALUE),
                (GATEWAY_ID, cluster.release()),
                (WORKSPACE_LABEL, &workspace_name),
            ],
        )
        .await?;
    let original_uid = expect_namespace(&cluster, &namespace).await?.metadata.uid;
    let workspace = cx.workspace("lc").await?;
    let (first, second) = tokio::try_join!(
        workspace.sandbox("lca").create_ready(),
        workspace.sandbox("lcb").create_ready(),
    )?;
    let resolved = managed_namespace(&cluster, &workspace).await?;
    let uid = expect_namespace(&cluster, &resolved).await?.metadata.uid;
    testkit::ensure!(
        resolved == namespace && uid.is_some() && uid == original_uid,
        "workspace must preserve the legacy namespace name and UID"
    );
    first.delete().await?;
    let remaining = second.name();
    expect_namespace(&cluster, &namespace)
        .await
        .context(format!("{remaining} remains in the workspace"))?;
    let objects = cluster.sandbox_object_names_in(&namespace).await?;
    testkit::ensure!(
        objects.iter().any(|object| object == remaining),
        "the Sandbox object for {remaining} should remain in {namespace}: {objects:?}"
    );
    expect_lists_only(&workspace, remaining, first.name()).await?;

    second.delete().await?;
    workspace.delete().await?;
    wait_namespace_gone(&cluster, &namespace).await
}
