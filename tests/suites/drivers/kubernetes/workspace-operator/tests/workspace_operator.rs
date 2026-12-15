// SPDX-License-Identifier: Apache-2.0

//! Operator workspace mode: the gateway runs with `workspace_mode =
//! "operator"` and places a workspace's sandboxes in the namespace of the
//! same name, but only while an operator has labelled it
//! `openshell.ai/e2e-operator-workspace=true`. The gateway discovers those
//! namespaces through the label and never creates or deletes them, and it
//! may touch Secrets in them only through the RBAC the
//! `openshell-workspace` chart installs.

use std::time::Duration;

use k8s_openapi::api::core::v1::ServiceAccount;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube_support::kube::api::PostParams;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use testkit::{Context, Error, GrpcCode, Poll, ResultExt as _, Sandbox, Workspace};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const OPERATOR_LABEL: &str = "openshell.ai/e2e-operator-workspace";
const SANDBOX_SERVICE_ACCOUNT: &str = "openshell-sandbox";
const WORKSPACE_CHART_ENV: &str = "OPENSHELL_TEST_KUBE_WORKSPACE_CHART";
/// How long the gateway's namespace watcher may take to follow a label.
const WATCH_TIMEOUT: Duration = Duration::from_secs(30);
const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Create namespace `name` with the operator label and install the
/// `openshell-workspace` chart in it, as an operator provisions a workspace.
async fn provision_operator_namespace(
    cx: &Context,
    cluster: &Cluster,
    name: &str,
) -> testkit::Result {
    cluster
        .create_namespace(cx, name, &[(OPERATOR_LABEL, "true")])
        .await?;
    install_workspace_chart(cluster, name).await
}

/// Install the `openshell-workspace` chart in `namespace`, bound to the
/// gateway's ServiceAccount. Deleting the namespace removes the release.
async fn install_workspace_chart(cluster: &Cluster, namespace: &str) -> testkit::Result {
    let chart = testkit::required_env(
        WORKSPACE_CHART_ENV,
        "the packaged openshell-workspace Helm chart",
    )?;
    let kubeconfig = testkit::required_env(
        kube_support::KUBECONFIG_ENV,
        "a kubeconfig for the gateway's cluster",
    )?;
    let output = tokio::process::Command::new("helm")
        .args(["install", "openshell-workspace", &chart])
        .args(["--kubeconfig", &kubeconfig, "--namespace", namespace])
        .args(["--wait", "--timeout", "60s"])
        .arg("--set")
        .arg(format!("gateway.serviceAccount.name={}", cluster.release()))
        .arg("--set")
        .arg(format!(
            "gateway.serviceAccount.namespace={}",
            cluster.namespace()
        ))
        .kill_on_drop(true)
        .output()
        .await
        .context("run helm install")?;
    testkit::ensure!(
        output.status.success(),
        "helm install of {chart} in namespace {namespace} failed with {}:\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Create sandbox `suffix` in `workspace`, retrying until the gateway's
/// namespace watcher admits the workspace's namespace.
async fn create_when_admitted(workspace: &Workspace, suffix: &str) -> testkit::Result<Sandbox> {
    testkit::poll_until(
        &format!("workspace {} to admit a sandbox", workspace.name()),
        WATCH_TIMEOUT,
        WATCH_INTERVAL,
        async || {
            Ok(match workspace.sandbox(suffix).create().await {
                Ok(sandbox) => Poll::Ready(sandbox),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await
}

/// Fail unless the gateway refuses a sandbox in `workspace`.
async fn expect_create_rejected(workspace: &Workspace, why: &str) -> testkit::Result {
    match workspace.sandbox("sb").create().await {
        Ok(sandbox) => Err(Error::msg(format!(
            "sandbox create should fail for {why}, but created {} in workspace {}",
            sandbox.name(),
            workspace.name()
        ))),
        Err(error) => expect_not_admitted(&error),
    }
}

/// Fail unless `error` is the gateway refusing a sandbox because the
/// workspace's namespace is not admitted.
fn expect_not_admitted(error: &Error) -> testkit::Result {
    testkit::ensure!(
        error.grpc_code() == Some(GrpcCode::FailedPrecondition),
        "sandbox create should fail with FailedPrecondition: {error}"
    );
    Ok(())
}

/// Without the workspace chart, the gateway's ServiceAccount has no access
/// to Secrets in a namespace, including the client TLS Secret.
#[testkit::test]
async fn gateway_has_no_secret_access_without_workspace_chart(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let namespace = cx.name("rbac");
    for verb in ["get", "list", "create", "patch", "delete"] {
        testkit::ensure!(
            !cluster
                .gateway_can(verb, "secrets", None, &namespace)
                .await?,
            "the gateway must not {verb} Secrets in namespace {namespace} without the workspace chart"
        );
    }
    testkit::ensure!(
        !cluster
            .gateway_can("patch", "secrets", Some("openshell-client-tls"), &namespace)
            .await?,
        "the gateway must not patch the client TLS Secret in namespace {namespace} without the workspace chart"
    );
    Ok(())
}

/// A sandbox in a workspace whose labelled namespace an operator
/// provisioned runs there under its bare name, and the gateway lists, gets
/// and deletes it.
#[testkit::test]
async fn sandbox_runs_in_labelled_namespace(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let namespace = cx.name("op");
    provision_operator_namespace(cx, &cluster, &namespace).await?;
    let workspace = cx.workspace("op").await?;

    let sandbox = create_when_admitted(&workspace, "sb").await?;
    sandbox.wait_ready().await?;
    sandbox
        .exec(["echo", "operator-ok"])
        .await?
        .success()?
        .expect_stdout("operator-ok\n")?;

    let name = sandbox.name();
    let objects = cluster.sandbox_object_names_in(&namespace).await?;
    testkit::ensure!(
        objects.iter().any(|object| object == name),
        "namespace {namespace} should hold a Sandbox object named {name}; found {objects:?}"
    );
    let listed = workspace.sandboxes().await?;
    testkit::ensure!(
        listed.iter().any(|listed| listed.name == name),
        "workspace {namespace} does not list sandbox {name}"
    );
    let found = sandbox.get().await?;
    testkit::ensure!(
        found.id == sandbox.id(),
        "get sandbox {name} returned ID {}; created {}",
        found.id,
        sandbox.id()
    );

    sandbox.delete().await
}

/// The gateway refuses a sandbox in a workspace whose namespace exists, with
/// the sandbox ServiceAccount, but lacks the operator label.
#[testkit::test]
async fn rejects_unlabelled_namespace(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let namespace = cx.name("opun");
    cluster.create_namespace(cx, &namespace, &[]).await?;
    let account = ServiceAccount {
        metadata: ObjectMeta {
            name: Some(SANDBOX_SERVICE_ACCOUNT.to_string()),
            ..ObjectMeta::default()
        },
        ..ServiceAccount::default()
    };
    cluster
        .api_in::<ServiceAccount>(&namespace)
        .create(&PostParams::default(), &account)
        .await
        .kube_context(format!(
            "create ServiceAccount {SANDBOX_SERVICE_ACCOUNT} in {namespace}"
        ))?;
    let workspace = cx.workspace("opun").await?;

    expect_create_rejected(&workspace, "an unlabelled namespace").await
}

/// The gateway refuses a sandbox in a workspace that has no namespace.
#[testkit::test]
async fn rejects_missing_namespace(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let workspace = cx.workspace("opne").await?;

    expect_create_rejected(&workspace, "a missing namespace").await
}

/// Deleting a workspace leaves its operator-provisioned namespace and the
/// namespace's operator label in place.
#[testkit::test]
async fn workspace_delete_preserves_namespace(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let namespace = cx.name("opdel");
    provision_operator_namespace(cx, &cluster, &namespace).await?;
    let workspace = cx.workspace("opdel").await?;

    create_when_admitted(&workspace, "sb")
        .await?
        .delete()
        .await?;
    workspace.delete().await?;

    let found = cluster.get_namespace(&namespace).await?.ok_or_else(|| {
        Error::msg(format!(
            "operator namespace {namespace} should still exist after workspace delete"
        ))
    })?;
    let labels = found.metadata.labels.unwrap_or_default();
    testkit::ensure!(
        labels.get(OPERATOR_LABEL).map(String::as_str) == Some("true"),
        "the operator label should be intact after workspace delete; labels are {labels:?}"
    );
    Ok(())
}

/// Removing the operator label from a namespace stops the gateway from
/// creating sandboxes in its workspace.
#[testkit::test]
async fn label_removal_blocks_sandbox_creation(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let namespace = cx.name("oplbl");
    provision_operator_namespace(cx, &cluster, &namespace).await?;
    let workspace = cx.workspace("oplbl").await?;

    create_when_admitted(&workspace, "sb1")
        .await?
        .delete()
        .await?;

    cluster
        .update_namespace_labels(&namespace, |labels| {
            labels.remove(OPERATOR_LABEL);
        })
        .await?;

    // Each attempt the watcher still admits leaves a sandbox for cleanup, so
    // the next attempt takes a new name.
    let mut attempt = 0;
    testkit::poll_until(
        &format!("the gateway to stop admitting namespace {namespace}"),
        WATCH_TIMEOUT,
        WATCH_INTERVAL,
        async || {
            attempt += 1;
            match workspace.sandbox(&format!("rej{attempt}")).create().await {
                Err(error) => expect_not_admitted(&error).map(Poll::Ready),
                Ok(sandbox) => Ok(Poll::Pending(format!(
                    "sandbox {} was created after the label was removed",
                    sandbox.name()
                ))),
            }
        },
    )
    .await
}
