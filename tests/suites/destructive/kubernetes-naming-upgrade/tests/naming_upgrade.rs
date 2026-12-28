// SPDX-License-Identifier: Apache-2.0

//! Upgrade a Helm release from the readable-name gateway to the candidate.

use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::Namespace;
use kube_support::kube::api::{ListParams, ObjectMeta};
use kube_support::{CHART_ENV, Cluster, KUBECONFIG_ENV, KubeResultExt as _};
use testkit::sdk::types::SandboxPhase;
use testkit::{
    Context, Error, Poll, Result, ResultExt as _, Sandbox, Workspace, poll_until, with_deadline,
};

const MARKER: &str = "/sandbox/naming-upgrade-marker";
const MODE_ENV: &str = "OPENSHELL_TEST_KUBE_NAMING_UPGRADE_MODE";

fn main() -> std::process::ExitCode {
    testkit::main()
}

async fn upgrade(cluster: &Cluster) -> Result {
    let chart = testkit::required_env(CHART_ENV, "the candidate Helm chart")?;
    let kubeconfig = testkit::required_env(KUBECONFIG_ENV, "the disposable cluster kubeconfig")?;
    let output = with_deadline(
        "Helm upgrade to the candidate",
        Duration::from_mins(6),
        async {
            tokio::process::Command::new("helm")
                .args([
                    "upgrade",
                    cluster.release(),
                    &chart,
                    "--kubeconfig",
                    &kubeconfig,
                    "--namespace",
                    cluster.namespace(),
                    "--reuse-values",
                    "--set-string",
                    "gateway.image.tag=tmachine,gateway.image.pullPolicy=Never",
                    "--set-string",
                    "sandboxRuntime.image.tag=tmachine,sandboxRuntime.image.pullPolicy=never",
                    "--set-string",
                    "supervisor.image.tag=tmachine,supervisor.image.pullPolicy=never",
                    "--wait",
                    "--timeout",
                    "5m",
                ])
                .kill_on_drop(true)
                .output()
                .await
                .context("run Helm upgrade to the candidate")
        },
    )
    .await?;
    testkit::ensure!(
        output.status.success(),
        "Helm upgrade failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn identity(meta: ObjectMeta) -> Result<(String, String)> {
    let name = meta
        .name
        .ok_or_else(|| Error::msg("resource has no name"))?;
    let uid = meta.uid.ok_or_else(|| Error::msg("resource has no UID"))?;
    Ok((name, uid))
}

async fn managed_namespace(cluster: &Cluster, workspace: &Workspace) -> Result<(String, String)> {
    let labels = format!(
        "openshell.ai/gateway-id={},openshell.ai/sandbox-workspace={}",
        cluster.release(),
        workspace.name()
    );
    let mut namespaces = cluster
        .cluster_api::<Namespace>()
        .list(&ListParams::default().labels(&labels))
        .await
        .kube_context(format!("list namespaces matching {labels}"))?
        .items;
    testkit::ensure!(
        namespaces.len() == 1,
        "expected exactly one namespace matching {labels}"
    );
    identity(namespaces.remove(0).metadata)
}

async fn expose(workspace: &Workspace, sandbox: &Sandbox, name: &str) -> Result {
    workspace
        .cli(["service", "expose", sandbox.name(), "8081", name])
        .await?
        .success()?;
    Ok(())
}

async fn service_url(workspace: &Workspace, sandbox: &Sandbox) -> Result<String> {
    let output = workspace
        .cli(["service", "list", sandbox.name(), "--output", "json"])
        .await?
        .success()?;
    let response: serde_json::Value = output.json()?;
    let services = response["services"].as_array().map(Vec::as_slice);
    match services {
        Some([service]) => service["gateway_url"]
            .as_str()
            .filter(|url| !url.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| Error::msg("service has no gateway URL")),
        _ => Err(Error::msg("expected exactly one exposed service")),
    }
}

async fn expect_marker(sandbox: &Sandbox) -> Result {
    poll_until(
        "the legacy sandbox to accept exec",
        Duration::from_secs(90),
        Duration::from_secs(3),
        async || {
            match sandbox.get().await {
                Ok(snapshot) if snapshot.phase == SandboxPhase::Ready => {}
                Ok(snapshot) => return Ok(Poll::Pending(format!("phase {:?}", snapshot.phase))),
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            }
            match sandbox.exec(["cat", MARKER]).await {
                Ok(output) => {
                    output.expect_stdout("before-upgrade")?;
                    Ok(Poll::Ready(()))
                }
                Err(error) => Ok(Poll::Pending(error.to_string())),
            }
        },
    )
    .await
}

/// An upgrade preserves legacy sandbox and namespace identities, workspace data,
/// and the readable URL, while new long names use hashed resources and URLs.
#[testkit::test]
async fn legacy_and_hashed_names_survive_helm_upgrade(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    cx.expect_compute_driver("kubernetes").await?;
    let mode = testkit::required_env(MODE_ENV, "the installer's Kubernetes workspace mode")?;
    testkit::ensure!(
        matches!(mode.as_str(), "shared" | "managed"),
        "unexpected workspace mode {mode}"
    );
    let cluster = Cluster::from_env().await?;
    let existing = cx.workspace("old").await?;
    let legacy = existing
        .sandbox("old")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    legacy
        .exec([
            "sh",
            "-c",
            &format!("printf before-upgrade > {MARKER} && sync"),
        ])
        .await?
        .success()?;
    expose(&existing, &legacy, "web").await?;
    let old_url = service_url(&existing, &legacy).await?;
    let readable_label = format!("{}--{}--web.", existing.name(), legacy.name());
    testkit::ensure!(
        old_url
            .split_once("://")
            .is_some_and(|(_, host)| host.starts_with(&readable_label)),
        "invalid legacy URL {old_url}"
    );

    let old_namespace = if mode == "managed" {
        let ns = managed_namespace(&cluster, &existing).await?;
        let expected = format!("openshell-{}-{}", cluster.release(), existing.name());
        testkit::ensure!(
            ns.0 == expected,
            "expected legacy namespace {expected}, found {}",
            ns.0
        );
        Some(ns)
    } else {
        None
    };
    let namespace = old_namespace
        .as_ref()
        .map_or(cluster.namespace(), |ns| ns.0.as_str());
    let old_identity = identity(
        cluster
            .sandbox_object_in(namespace, legacy.name())
            .await?
            .metadata,
    )?;
    if mode == "shared" {
        let expected = format!("{}--{}", existing.name(), legacy.name());
        testkit::ensure!(
            old_identity.0 == expected,
            "expected legacy Sandbox {expected}, found {}",
            old_identity.0
        );
    }

    upgrade(&cluster).await?;
    expect_marker(&legacy).await?;
    testkit::ensure!(
        service_url(&existing, &legacy).await? == old_url,
        "legacy service URL changed"
    );
    legacy.stop().await?;
    legacy.start().await?;
    expect_marker(&legacy).await?;
    let restored = identity(
        cluster
            .sandbox_object_in(namespace, legacy.name())
            .await?
            .metadata,
    )?;
    testkit::ensure!(
        restored == old_identity,
        "legacy Sandbox identity changed: {old_identity:?} -> {restored:?}"
    );

    let new_workspace = cx.workspace(&"w".repeat(63 - cx.name("").len())).await?;
    let new_sandbox = new_workspace
        .sandbox("new")
        .named("s".repeat(63))
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    new_sandbox.exec(["true"]).await?.success()?;
    expose(&new_workspace, &new_sandbox, &"a".repeat(63)).await?;
    let new_url = service_url(&new_workspace, &new_sandbox).await?;
    let label = new_url
        .split_once("://")
        .and_then(|(_, host)| host.split('.').next());
    testkit::ensure!(
        label.is_some_and(|label| label.len() == 16
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))),
        "expected a hashed service URL, found {new_url}"
    );

    if let Some(old_namespace) = old_namespace {
        let hashed_namespace = managed_namespace(&cluster, &new_workspace).await?;
        testkit::ensure!(
            hashed_namespace.0.starts_with("os-ws-v1-"),
            "expected a hashed managed namespace, found {}",
            hashed_namespace.0
        );
        let new_in_existing = existing
            .sandbox("new")
            .command(["sleep", "infinity"])
            .create_ready()
            .await?;
        let reused = managed_namespace(&cluster, &existing).await?;
        testkit::ensure!(
            reused == old_namespace,
            "legacy namespace identity changed: {old_namespace:?} -> {reused:?}"
        );
        cluster
            .sandbox_object_in(&reused.0, new_in_existing.name())
            .await?;
    } else {
        let hashed = cluster.sandbox_object(new_sandbox.name()).await?.metadata;
        let name = identity(hashed)?.0;
        testkit::ensure!(
            name.starts_with("os-sbx-v1-"),
            "expected a hashed shared Sandbox, found {name}"
        );
    }
    Ok(())
}
