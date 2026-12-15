// SPDX-License-Identifier: Apache-2.0

//! An application listener that is explicitly disabled, with its port, base
//! URL and TLS Secret still configured, leaves nothing of the listener on the
//! supervisors: no app port, TLS mount or listener setting, no app Service,
//! and nothing listening on its port. Exposed services stay reachable through
//! the gateway.
//!
//! The tmachine `k3s-app-listener-disabled` (dedicated supervisors) and
//! `k3s-app-listener-disabled-shared` (a shared supervisor pool) installers
//! configure the listener as the `app-listener` suite's installers do, then
//! disable it and enable gateway service routing. [`app_listener::fixture`]
//! lists what they publish.

use std::time::Duration;

use app_listener::fixture::{
    self, ExposedApp, POLL_INTERVAL, SUPERVISOR_CONTAINER, Topology, pod_ip, pod_name,
};
use k8s_openapi::api::core::v1::{Container, Pod};
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use serde_json::Value;
use testkit::{Context, Error, Poll, Result, ResultExt as _, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Bound on the gateway serving the application, and on the supervisor Pods
/// running. With sandbox startup, both fit the suite's 300-second
/// `test_timeout` in tests/suites/ci-matrix.yaml with time to report.
const TIMEOUT: Duration = Duration::from_secs(90);

/// With the listener disabled, the gateway serves a sandbox's exposed service
/// from the running application, and the supervisors render no listener and
/// refuse connections on its port.
#[testkit::test]
async fn disabled_listener_leaves_gateway_routing_only(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let topology = Topology::from_env()?;
    let port = fixture::port()?;
    let cluster = Cluster::from_env().await?;
    let app = ExposedApp::start(cx, "off").await?;
    let url = &app.service_url;

    let answer = poll_until(
        &format!("the gateway to serve {url}"),
        TIMEOUT,
        POLL_INTERVAL,
        async || {
            let response = match cx.service_get(url, &[]).await {
                Ok(response) => response,
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            };
            if response.status != 200 {
                return Ok(Poll::Pending(format!(
                    "status {} with body {:?}",
                    response.status, response.body
                )));
            }
            let answer: Value = serde_json::from_str(&response.body)
                .context(format!("parse the application's answer {}", response.body))?;
            Ok(Poll::Ready(answer))
        },
    )
    .await?;
    testkit::ensure!(
        answer["boot"].as_str().is_some_and(|boot| !boot.is_empty()),
        "the gateway answered for {url}, but not from the application: {answer}"
    );

    let labels = topology.supervisor_labels(&cluster, app.name()).await?;
    for pod in &running_pods(&cluster, &fixture::selector(&labels)).await? {
        expect_no_listener(pod, port).await?;
    }
    fixture::expect_no_app_services(&cluster)
        .await
        .context("the disabled listener left app Services")
}

/// The Pods matching `selector` once at least one runs and every match has
/// an IP.
async fn running_pods(cluster: &Cluster, selector: &str) -> Result<Vec<Pod>> {
    poll_until(
        &format!("supervisor Pods {selector} to run"),
        TIMEOUT,
        POLL_INTERVAL,
        async || {
            let pods: Vec<Pod> = cluster
                .api::<Pod>()
                .list(&ListParams::default().labels(selector))
                .await
                .kube_context(format!("list Pods {selector}"))?
                .items
                .into_iter()
                .filter(|pod| pod.metadata.deletion_timestamp.is_none())
                .collect();
            let ready = !pods.is_empty() && pods.iter().all(|pod| pod_ip(pod).is_ok());
            Ok(if ready {
                Poll::Ready(pods)
            } else {
                Poll::Pending(format!("{} Pods, not all with an IP", pods.len()))
            })
        },
    )
    .await
}

/// Fail if supervisor Pod `pod` renders any part of the listener or accepts a
/// connection on its port.
async fn expect_no_listener(pod: &Pod, port: u16) -> Result {
    let name = pod_name(pod);
    let spec = pod
        .spec
        .as_ref()
        .ok_or_else(|| Error::msg(format!("Pod {name} has no spec")))?;
    let supervisor: &Container = spec
        .containers
        .iter()
        .find(|container| container.name == SUPERVISOR_CONTAINER)
        .ok_or_else(|| Error::msg(format!("Pod {name} has no supervisor container")))?;
    let ports: Vec<_> = supervisor.ports.iter().flatten().collect();
    testkit::ensure!(
        !ports
            .iter()
            .any(|candidate| candidate.name.as_deref() == Some("app")
                || candidate.container_port == i32::from(port)),
        "the supervisor of {name} has an app port: {ports:?}"
    );
    let mounts: Vec<_> = supervisor.volume_mounts.iter().flatten().collect();
    testkit::ensure!(
        !mounts.iter().any(|mount| mount.name == "app-tls"),
        "the supervisor of {name} mounts app TLS: {mounts:?}"
    );
    testkit::ensure!(
        !spec
            .volumes
            .iter()
            .flatten()
            .any(|volume| volume.name == "app-tls"),
        "Pod {name} has an app TLS volume"
    );
    let enabled = supervisor.env.iter().flatten().find(|var| {
        var.name == "OPENSHELL_APP_LISTENER_ENABLED" && var.value.as_deref() == Some("true")
    });
    testkit::ensure!(
        enabled.is_none(),
        "the supervisor of {name} enables the app listener"
    );
    app_listener::expect_refused(pod_ip(pod)?, port)
        .await
        .context(format!("the supervisor of {name}"))
}
