// SPDX-License-Identifier: Apache-2.0

//! A sandbox template's warm pool (`values-warm-pool.yaml`), with shared or
//! dedicated supervisors.
//!
//! The pool prepares a physical Pod before anyone asks for it, without the
//! gateway reading workspace Secrets. The spare survives a gateway restart
//! and is claimed in place: the sandbox runs in the prepared Pod under its
//! prepared generation, and the pool refills. A claimed sandbox survives
//! another gateway restart; stopping and starting it gives it a new identity;
//! deleting the template drains the unclaimed capacity.
//!
//! The test restarts the gateway, so it runs only against a disposable
//! gateway.

use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::{Pod, Secret};
use kube_support::kube::api::{DynamicObject, ListParams};
use kube_support::{Cluster, KubeResultExt as _, Steps, wait_until_serving};
use testkit::{Context, Error, ExecOutput, Poll, Result, Sandbox, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const WARM_POOL_LABEL: &str = "openshell.ai/warm-pool";
const WARM_RUNTIME: &str = "openshell.ai/warm-runtime";
const DEDICATED_SUPERVISOR_UID: &str = "openshell.ai/sandbox-runtime-supervisor-uid";
const SPARE_TIMEOUT: Duration = Duration::from_mins(6);

/// Identity of a sandbox's running generation as Kubernetes records it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Generation {
    /// The shared supervisor session, or the dedicated supervisor Pod's UID.
    route: String,
    runtime: String,
    workload_pod_uid: String,
}

fn annotation<'a>(object: &'a DynamicObject, key: &str) -> Option<&'a str> {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(key))
        .map(String::as_str)
}

fn required<'a>(object: &'a DynamicObject, key: &str) -> Result<&'a str> {
    annotation(object, key).ok_or_else(|| {
        Error::msg(format!(
            "Sandbox object {:?} has no {key} annotation: {:?}",
            object.metadata.name, object.metadata.annotations
        ))
    })
}

async fn generation(cluster: &Cluster, name: &str) -> Result<Generation> {
    let resource = cluster.sandbox_object(name).await?;
    Ok(Generation {
        route: annotation(&resource, "openshell.ai/sandbox-runtime-supervisor-session")
            .map_or_else(|| required(&resource, DEDICATED_SUPERVISOR_UID), Ok)?
            .to_string(),
        runtime: required(&resource, "openshell.ai/sandbox-runtime-generation")?.to_string(),
        workload_pod_uid: required(&resource, "openshell.ai/sandbox-runtime-workload-uid")?
            .to_string(),
    })
}

/// The session of a warm Sandbox object's prepared runtime.
fn session(object: &DynamicObject) -> Result<String> {
    let record: serde_json::Value = serde_json::from_str(required(object, WARM_RUNTIME)?)
        .map_err(|error| Error::msg(format!("parse {WARM_RUNTIME}: {error}")))?;
    record["session_id"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::msg(format!("{WARM_RUNTIME} has no session_id: {record}")))
}

async fn warm_objects(cluster: &Cluster) -> Result<Vec<DynamicObject>> {
    Ok(cluster
        .sandbox_api_all()
        .list(&ListParams::default().labels(WARM_POOL_LABEL))
        .await
        .kube_context("list warm Sandbox objects")?
        .items)
}

/// An unclaimed, released spare the gateway reported ready for claim, other
/// than the one of session `excluding`.
async fn ready_spare(cluster: &Cluster, excluding: Option<&str>) -> Result<DynamicObject> {
    poll_until(
        "the pool to produce an authenticated ready spare",
        SPARE_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let resources = warm_objects(cluster).await?;
            let logs = cluster.gateway_logs().await?;
            for resource in &resources {
                let claimed = resource
                    .metadata
                    .labels
                    .as_ref()
                    .is_some_and(|labels| labels.contains_key(kube_support::SANDBOX_ID_LABEL));
                if claimed
                    || resource.metadata.deletion_timestamp.is_some()
                    || annotation(resource, "openshell.ai/warm-runtime-released") != Some("true")
                {
                    continue;
                }
                let session = session(resource)?;
                if Some(session.as_str()) != excluding
                    && logs.iter().any(|line| {
                        line.contains("warm runtime ready for claim") && line.contains(&session)
                    })
                {
                    return Ok(Poll::Ready(resource.clone()));
                }
            }
            Ok(Poll::Pending(format!("{} warm objects", resources.len())))
        },
    )
    .await
}

/// The gateway may not get, list, or watch Secrets in the workspace
/// namespace.
async fn assert_no_workspace_secret_reads(cluster: &Cluster, namespace: &str) -> Result {
    for verb in ["get", "list", "watch"] {
        testkit::ensure!(
            !cluster
                .gateway_can(verb, "secrets", None, namespace)
                .await?,
            "warm pooling must not require {verb} on workspace Secrets in {namespace}"
        );
    }
    Ok(())
}

async fn pod_with_uid(cluster: &Cluster, namespace: &str, uid: &str) -> Result<Option<Pod>> {
    Ok(cluster
        .api_in::<Pod>(namespace)
        .list(&ListParams::default())
        .await
        .kube_context(format!("list Pods in {namespace}"))?
        .items
        .into_iter()
        .find(|pod| pod.metadata.uid.as_deref() == Some(uid)))
}

async fn pod_logs(cluster: &Cluster, namespace: &str, pod: &Pod) -> Result<String> {
    let name = pod.metadata.name.as_deref().unwrap_or_default();
    cluster.pod_logs(namespace, name, None).await
}

fn first_container_status(
    pod: &Pod,
) -> Option<&kube_support::k8s_openapi::api::core::v1::ContainerStatus> {
    pod.status
        .as_ref()
        .and_then(|status| status.container_statuses.as_ref())
        .and_then(|statuses| statuses.first())
}

/// The ready spares a gateway's last pool pass counted, from its metrics.
fn ready_spares(metrics: &str) -> f64 {
    metrics
        .lines()
        .filter(|line| {
            line.starts_with("openshell_warm_pool_spares{") && line.contains("state=\"ready\"")
        })
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// Wait until every gateway replica's pool pass counts a ready spare: its
/// supervisor has reconnected, so a one-shot create claims it instead of
/// falling back to a cold start.
async fn wait_until_claimable(cluster: &Cluster) -> Result {
    poll_until(
        "every gateway replica to count a ready spare",
        Duration::from_mins(2),
        Duration::from_secs(1),
        async || {
            let ready = cluster
                .gateway_metrics()
                .await?
                .into_iter()
                .map(|(pod, metrics)| (pod, ready_spares(&metrics)))
                .collect::<Vec<_>>();
            Ok(
                if !ready.is_empty() && ready.iter().all(|(_, count)| *count >= 1.0) {
                    Poll::Ready(())
                } else {
                    Poll::Pending(format!("ready spares per gateway Pod: {ready:?}"))
                },
            )
        },
    )
    .await
}

/// A warm spare survives a gateway restart and is claimed in place, the pool
/// refills, the claim survives another restart, stop and start give the
/// sandbox a new identity, and deleting the template drains the pool.
#[testkit::test]
async fn claims_existing_pod_refills_pool_and_restarts_with_fresh_identity(
    cx: &mut Context,
) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let mut steps = Steps::start();
    let template = cx.name("warm");
    let cli = cx.cli_handle();
    let cleanup_template = template.clone();
    cx.on_cleanup(format!("delete template {template}"), async move || {
        // The test deletes it itself when it passes.
        let _ = cli
            .run(["sandbox", "template", "delete", &cleanup_template])
            .await;
        Ok(())
    });
    cx.cli([
        "sandbox",
        "template",
        "create",
        &template,
        "--image",
        &testkit::base_image(),
        "--ready-within",
        "5s",
        "--max-burst",
        "1",
    ])
    .await?
    .success()?;

    let spare = ready_spare(&cluster, None).await?;
    steps.done("template created and its first spare ready");
    let workspace_namespace = spare
        .metadata
        .namespace
        .clone()
        .ok_or_else(|| Error::msg("the spare has no namespace"))?;
    assert_no_workspace_secret_reads(&cluster, &workspace_namespace).await?;
    let session = session(&spare)?;
    let physical_name = spare
        .metadata
        .name
        .clone()
        .ok_or_else(|| Error::msg("the spare has no name"))?;
    let pod_uid = cluster
        .get_in::<Pod>(&workspace_namespace, &physical_name)
        .await?
        .metadata
        .uid
        .ok_or_else(|| Error::msg(format!("Pod {physical_name} has no UID")))?;
    let dedicated_uid = annotation(&spare, DEDICATED_SUPERVISOR_UID).map(str::to_string);

    let prepared_secret = if let Some(uid) = &dedicated_uid {
        let supervisor = pod_with_uid(&cluster, &workspace_namespace, uid)
            .await?
            .ok_or_else(|| Error::msg(format!("no dedicated supervisor Pod with UID {uid}")))?;
        testkit::ensure!(
            first_container_status(&supervisor).is_some_and(|status| status.ready),
            "the prepared supervisor is not ready: {:?}",
            supervisor.status
        );
        let logs = pod_logs(&cluster, &workspace_namespace, &supervisor).await?;
        testkit::ensure!(
            logs.contains("Waiting for warm supervisor claim"),
            "unclaimed supervisor must emit bootstrap diagnostics: {logs}"
        );
        testkit::ensure!(
            !logs.contains("Starting sandbox supervision"),
            "the unclaimed supervisor started supervising: {logs}"
        );
        let name = supervisor
            .spec
            .as_ref()
            .and_then(|spec| spec.volumes.as_ref())
            .into_iter()
            .flatten()
            .find(|volume| volume.name == "bootstrap")
            .and_then(|volume| volume.secret.as_ref())
            .and_then(|secret| secret.secret_name.clone())
            .ok_or_else(|| Error::msg("the supervisor has no bootstrap Secret volume"))?;
        let secret = cluster
            .get_in::<Secret>(&workspace_namespace, &name)
            .await?;
        testkit::ensure!(
            secret
                .data
                .as_ref()
                .is_none_or(|data| !data.contains_key("instance.json")),
            "the unclaimed bootstrap Secret {name} already carries instance.json"
        );
        // Remain on the same registration stream while the runtime is idle.
        poll_until(
            "the dedicated supervisor's registration to be pending",
            Duration::from_secs(30),
            Duration::from_millis(200),
            async || {
                Ok(
                    if cluster.gateway_logs().await?.iter().any(|line| {
                        line.contains(&session)
                            && line.contains("dedicated supervisor registration pending")
                    }) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending(String::new())
                    },
                )
            },
        )
        .await?;
        steps.done("the dedicated supervisor's registration is pending");
        tokio::time::sleep(Duration::from_secs(35)).await;
        Some((name, secret.metadata.resource_version))
    } else {
        None
    };

    cluster.restart_gateway().await?;
    wait_until_serving(cx).await?;
    steps.done("gateway restart with an unclaimed spare");
    // Diagnose any lost spare before a cold fallback hides the recovery
    // failure.
    let recovered = cluster
        .sandbox_api_in(&workspace_namespace)
        .get(&physical_name)
        .await
        .kube_context(format!("get Sandbox object {physical_name}"))?;
    if let Some(uid) = &dedicated_uid {
        let supervisor = pod_with_uid(&cluster, &workspace_namespace, uid)
            .await?
            .ok_or_else(|| {
                Error::msg("the original supervisor must survive the gateway restart")
            })?;
        let running = first_container_status(&supervisor)
            .and_then(|status| status.state.as_ref())
            .is_some_and(|state| state.running.is_some());
        if !running {
            let logs = pod_logs(&cluster, &workspace_namespace, &supervisor).await?;
            let gateway = cluster
                .gateway_logs()
                .await?
                .into_iter()
                .filter(|line| {
                    line.contains(&session)
                        || line.contains(uid.as_str())
                        || line.contains("WARN")
                        || line.contains("ERROR")
                })
                .collect::<Vec<_>>();
            return Err(Error::msg(format!(
                "prepared supervisor ended during gateway restart: {logs}\ngateway logs about it:\n{}",
                gateway.join("\n")
            )));
        }
    }
    testkit::ensure!(
        annotation(&recovered, "openshell.ai/warm-runtime-retiring").is_none(),
        "healthy spare retired after gateway restart: {recovered:?}"
    );
    wait_until_claimable(&cluster).await?;

    let sandbox: Sandbox = cx
        .cli_sandbox("claim")
        .args(["--template", template.as_str()])
        .create_ready()
        .await?;
    steps.done("sandbox claimed the spare");
    let claimed = generation(&cluster, sandbox.name()).await?;
    testkit::ensure!(
        claimed.runtime == session,
        "create must claim the ready physical generation {session}: {claimed:?}"
    );
    testkit::ensure!(
        claimed.workload_pod_uid == pod_uid,
        "the claim must reuse the prepared Pod {pod_uid}: {claimed:?}"
    );
    let expected_route = dedicated_uid
        .clone()
        .unwrap_or_else(|| format!("rt-{session}"));
    testkit::ensure!(
        claimed.route == expected_route,
        "the claim must keep the prepared route {expected_route}: {claimed:?}"
    );
    if let Some(uid) = &dedicated_uid {
        // Gateway session readiness can precede the kubelet's next probe and
        // Pod status update. Require readiness on the same unrestarted Pod.
        poll_until(
            "the claimed supervisor to become ready",
            Duration::from_secs(30),
            Duration::from_millis(200),
            async || {
                let supervisor = pod_with_uid(&cluster, &workspace_namespace, uid)
                    .await?
                    .ok_or_else(|| {
                        Error::msg("claim must preserve the original dedicated supervisor Pod")
                    })?;
                let status = first_container_status(&supervisor)
                    .ok_or_else(|| Error::msg("the supervisor has no container status"))?;
                testkit::ensure!(
                    status.restart_count == 0,
                    "the claimed supervisor restarted: {status:?}"
                );
                if !status.ready {
                    return Ok(Poll::Pending(format!("{status:?}")));
                }
                let logs = pod_logs(&cluster, &workspace_namespace, &supervisor).await?;
                testkit::ensure!(
                    logs.contains("Warm supervisor registration interrupted; retrying"),
                    "gateway restart must produce a visible registration retry: {logs}"
                );
                let started = logs.matches("Starting sandbox supervision").count();
                testkit::ensure!(
                    started == 1,
                    "the supervisor started supervising {started} times: {logs}"
                );
                Ok(Poll::Ready(()))
            },
        )
        .await?;
    }
    if let Some((name, version)) = prepared_secret {
        let secret = cluster
            .get_in::<Secret>(&workspace_namespace, &name)
            .await?;
        testkit::ensure!(
            secret.metadata.resource_version == version,
            "claim must not update the mounted Secret {name}: {version:?} became {:?}",
            secret.metadata.resource_version
        );
        let logs = cluster.gateway_logs().await?;
        let pending = logs
            .iter()
            .filter(|line| {
                line.contains(&session)
                    && line.contains("dedicated supervisor registration pending")
            })
            .count();
        testkit::ensure!(
            pending == 1,
            "unclaimed registration must stay open: {pending} pending registrations"
        );
        testkit::ensure!(
            logs.iter().any(|line| line.contains(&session)
                && line.contains("dedicated supervisor claim delivered")),
            "the gateway did not deliver the claim to {session}'s supervisor"
        );
    }
    let output = sandbox
        .exec(["sh", "-c", "printf warm-claim-ok"])
        .await?
        .success()?;
    testkit::ensure!(
        output.stdout.contains("warm-claim-ok"),
        "exec into the claimed sandbox: {output:?}"
    );

    steps.done("claim checked");
    let replacement = ready_spare(&cluster, Some(&session)).await?;
    steps.done("pool refilled");
    testkit::ensure!(
        replacement.metadata.uid != spare.metadata.uid,
        "the pool must refill with a new spare, not {:?}",
        spare.metadata.uid
    );
    cluster.restart_gateway().await?;
    wait_until_serving(cx).await?;
    let now = generation(&cluster, sandbox.name()).await?;
    testkit::ensure!(
        now == claimed,
        "the gateway restart changed the claimed generation: {claimed:?} became {now:?}"
    );
    poll_until(
        "the committed warm claim to recover after the gateway restart",
        Duration::from_mins(1),
        Duration::from_secs(1),
        async || {
            Ok(
                match sandbox.exec(["true"]).await.and_then(ExecOutput::success) {
                    Ok(_) => Poll::Ready(()),
                    Err(error) => Poll::Pending(error.to_string()),
                },
            )
        },
    )
    .await?;
    steps.done("gateway restart with a claimed sandbox");

    cx.cli(["sandbox", "stop", sandbox.name()])
        .await?
        .success()?;
    if let Some(uid) = &dedicated_uid {
        let gone = pod_with_uid(&cluster, &workspace_namespace, uid)
            .await?
            .is_none_or(|pod| pod.metadata.deletion_timestamp.is_some());
        testkit::ensure!(gone, "stop must remove the claimed physical supervisor");
    }
    cx.cli(["sandbox", "start", sandbox.name()])
        .await?
        .success()?;
    sandbox.wait_ready().await?;
    steps.done("sandbox stopped and started");
    let restarted = generation(&cluster, sandbox.name()).await?;
    testkit::ensure!(
        restarted.runtime != claimed.runtime
            && restarted.route != claimed.route
            && restarted.workload_pod_uid != claimed.workload_pod_uid,
        "start must give the sandbox a fresh identity: {claimed:?} became {restarted:?}"
    );
    let output = sandbox
        .exec(["sh", "-c", "printf warm-restart-ok"])
        .await?
        .success()?;
    testkit::ensure!(
        output.stdout.contains("warm-restart-ok"),
        "exec into the restarted sandbox: {output:?}"
    );

    sandbox.delete().await?;
    cx.cli(["sandbox", "template", "delete", &template])
        .await?
        .success()?;
    poll_until(
        "deleting the template to drain unclaimed capacity",
        Duration::from_mins(3),
        Duration::from_secs(2),
        async || {
            let left = warm_objects(&cluster).await?;
            Ok(if left.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending(format!(
                    "{:?}",
                    left.iter()
                        .map(|object| object.metadata.name.clone())
                        .collect::<Vec<_>>()
                ))
            })
        },
    )
    .await?;
    steps.done("template deleted and the pool drained");
    Ok(())
}
