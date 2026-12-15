// SPDX-License-Identifier: Apache-2.0

//! The supervisor's application listener: a sandbox's exposed services are
//! served over TLS straight from the supervisor Pod that owns the sandbox,
//! without the gateway in the path and without a per-sandbox Service.
//!
//! Each test starts an HTTP/WebSocket application ([`APP`]) in a sandbox,
//! exposes it unnamed and as `web`, and finds the one supervisor Pod whose IP
//! serves it. Requests go from the test host, which is the cluster's node, to
//! that Pod IP with the service's host name in SNI and Host. The NetworkPolicy
//! check needs clients inside the cluster, since k3s admits traffic from a
//! Pod's own node whatever the policies say, so it runs them as Pods.
//!
//! The tmachine `k3s-app-listener` and `k3s-app-listener-push` installers
//! run dedicated supervisors with poll and push configuration delivery, and
//! `k3s-app-listener-shared` a shared supervisor pool with push delivery and
//! metrics on port [`METRICS_PORT`]. [`app_listener::fixture`] lists what they
//! publish. The shared supervisor's metrics count every sandbox's services,
//! so the suite runs one test at a time.
//!
//! Supervisor takeover and gateway outage restart the release's Pods, so
//! their checks belong to the destructive suite, not here.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use app_listener::fixture::{
    self, APP_TARGET, ExposedApp, POLL_INTERVAL, SUPERVISOR_CONTAINER, Topology, delete_on_cleanup,
    pod_ip, pod_name,
};
use app_listener::{APPLICATION_TOKEN, Listener, PRINCIPAL_HEADER, Response, WebSocket};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube_support::kube::api::{ListParams, LogParams, PostParams};
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use serde_json::{Value, json};
use testkit::{Context, Error, Poll, Result, ResultExt as _, poll_until};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The shared supervisor's metrics port, which the installer configures.
const METRICS_PORT: u16 = 9090;
/// How long a new or changed route may take to be served. The withdrawal
/// test waits for routes up to four times besides its quiet and close
/// periods, which together fit the suite's 420-second `test_timeout` in
/// tests/suites/ci-matrix.yaml.
const ROUTE_TIMEOUT: Duration = Duration::from_secs(60);
/// Longer than the 30 seconds a quiet stream could be mistaken for idle.
const QUIET: Duration = Duration::from_secs(35);
/// How long a withdrawn route's stream may stay open.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(40);
/// How long a client Pod may take to start and finish.
const CLIENT_POD_TIMEOUT: Duration = Duration::from_mins(2);
/// The label that tells the NetworkPolicy check's client Pods apart.
const CLIENT_LABEL: &str = "openshell-test/app-listener-client";
/// Client scripts for the NetworkPolicy check, which read `TARGET_IP` and
/// `TARGET_PORT`.
const REACH: &str = include_str!("../fixtures/reach.py");
const REFUSE: &str = include_str!("../fixtures/refuse.py");
/// Metric names the shared supervisor reports its services under.
const REGISTERED_METRIC: &str = "openshell_supervisor_app_listener_services_registered";
const ADVERTISED_METRIC: &str = "openshell_supervisor_app_listener_services_advertised";

/// An exposed application, served by one supervisor Pod.
struct App {
    exposed: ExposedApp,
    /// The host label of the unnamed service, such as `default--<sandbox>`.
    label: String,
    domain: String,
    owner: Pod,
    listener: Listener,
    /// The application's first answer through the listener.
    first: Value,
}

impl App {
    /// Start the application in sandbox `suffix`, expose it unnamed and as
    /// `web`, and find the supervisor Pod that serves it.
    async fn start(cx: &Context, cluster: &Cluster, suffix: &str) -> Result<Self> {
        let exposed = ExposedApp::start(cx, suffix).await?;
        let label = exposed.label()?;
        let domain = fixture::domain()?;
        cx.cli(["service", "expose", exposed.name(), APP_TARGET, "web"])
            .await?
            .success()?;
        // A client without a Pod yet; `owner` points it at each supervisor.
        let client = Listener::new(
            Ipv4Addr::UNSPECIFIED.into(),
            fixture::port()?,
            &fixture::ca()?,
        )?;
        let (owner, first) = owner(cluster, &client, &format!("{label}--web.{domain}")).await?;
        let listener = client.with_ip(pod_ip(&owner)?);
        Ok(Self {
            exposed,
            label,
            domain,
            owner,
            listener,
            first,
        })
    }

    fn name(&self) -> &str {
        self.exposed.name()
    }

    fn host(&self, service: &str) -> String {
        format!("{}--{service}.{}", self.label, self.domain)
    }

    fn unnamed_host(&self) -> String {
        format!("{}.{}", self.label, self.domain)
    }

    /// Wait until the service at `host` answers 200, and return the answer.
    async fn wait_served(&self, host: &str) -> Result<Value> {
        poll_until(
            &format!("{host} to be served by {}", pod_name(&self.owner)),
            ROUTE_TIMEOUT,
            POLL_INTERVAL,
            async || match self.listener.get(host).await {
                Ok(response) if response.status == 200 => Ok(Poll::Ready(response.json()?)),
                Ok(response) => Ok(Poll::Pending(format!("{response:?}"))),
                Err(error) => Ok(Poll::Pending(error.to_string())),
            },
        )
        .await
    }

    /// Wait until the listener refuses the service at `host`.
    async fn wait_refused(&self, host: &str) -> Result {
        poll_until(
            &format!("{host} to be refused"),
            ROUTE_TIMEOUT,
            POLL_INTERVAL,
            async || match self.listener.get(host).await {
                Ok(response) if response.status == 200 => {
                    Ok(Poll::Pending(format!("still served: {}", response.body)))
                }
                Ok(_) | Err(_) => Ok(Poll::Ready(())),
            },
        )
        .await
    }

    /// Fail unless `answer` came from the process that first answered.
    fn expect_same_process(&self, answer: &Value) -> Result {
        testkit::ensure!(
            answer["boot"] == self.first["boot"] && answer["pid"] == self.first["pid"],
            "a different application process answered: {answer} after {}",
            self.first
        );
        Ok(())
    }
}

/// The running Pods with a supervisor container, dedicated or shared.
async fn supervisor_pods(cluster: &Cluster) -> Result<Vec<Pod>> {
    Ok(cluster
        .api::<Pod>()
        .list(&ListParams::default())
        .await
        .kube_context("list Pods")?
        .items
        .into_iter()
        .filter(|pod| {
            pod.metadata.deletion_timestamp.is_none()
                && pod.status.as_ref().is_some_and(|s| s.pod_ip.is_some())
                && pod.spec.as_ref().is_some_and(|spec| {
                    spec.containers
                        .iter()
                        .any(|container| container.name == SUPERVISOR_CONTAINER)
                })
        })
        .collect())
}

/// The one supervisor Pod whose listener serves `host`, and its answer. Two
/// serving Pods fail at once: only the owner may serve a sandbox.
async fn owner(cluster: &Cluster, client: &Listener, host: &str) -> Result<(Pod, Value)> {
    poll_until(
        &format!("one supervisor to serve {host}"),
        ROUTE_TIMEOUT,
        POLL_INTERVAL,
        async || {
            let mut serving = Vec::new();
            let mut seen = Vec::new();
            for pod in supervisor_pods(cluster).await? {
                match client.with_ip(pod_ip(&pod)?).get(host).await {
                    Ok(response) if response.status == 200 => {
                        let answer = response.json()?;
                        serving.push((pod, answer));
                    }
                    Ok(response) => seen.push(format!("{}: {}", pod_name(&pod), response.status)),
                    Err(error) => seen.push(format!("{}: {error}", pod_name(&pod))),
                }
            }
            match serving.len() {
                0 => Ok(Poll::Pending(format!("no supervisor serves it: {seen:?}"))),
                1 => Ok(Poll::Ready(serving.remove(0))),
                _ => Err(Error::msg(format!(
                    "more than one supervisor serves {host}: {:?}",
                    serving
                        .iter()
                        .map(|(pod, _)| pod_name(pod))
                        .collect::<Vec<_>>()
                ))),
            }
        },
    )
    .await
}

/// The application's request headers in `answer`, by lowercase name.
fn headers(answer: &Value) -> BTreeMap<String, String> {
    answer["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, value)| {
            (
                name.to_ascii_lowercase(),
                value.as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Both of a sandbox's services are served by the one supervisor Pod that
/// owns it, on that Pod's IP, and the driver creates no Service for them. A
/// shared supervisor exposes its metrics port and reports both services as
/// registered and advertised.
#[testkit::test]
async fn exposed_services_are_served_from_the_owning_supervisor(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let topology = Topology::from_env()?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "own").await?;

    let unnamed = app.wait_served(&app.unnamed_host()).await?;
    app.expect_same_process(&unnamed)?;

    fixture::expect_no_app_services(&cluster)
        .await
        .context("the listener is reached by Pod IP, so the driver must create no app Service")?;

    if topology == Topology::Shared {
        let port = metrics_port(&app.owner);
        testkit::ensure!(
            port == Some(METRICS_PORT),
            "the shared supervisor {} should expose metrics on port {METRICS_PORT}, found {port:?}",
            pod_name(&app.owner)
        );
        expect_metrics(app.listener.ip(), METRICS_PORT, 2).await?;
    }
    Ok(())
}

/// The supervisor container's `metrics` port.
fn metrics_port(pod: &Pod) -> Option<u16> {
    pod.spec
        .as_ref()?
        .containers
        .iter()
        .find(|container| container.name == SUPERVISOR_CONTAINER)?
        .ports
        .iter()
        .flatten()
        .find(|port| port.name.as_deref() == Some("metrics"))
        .and_then(|port| u16::try_from(port.container_port).ok())
}

/// Wait until the supervisor's metrics at `ip:port` count `services` as
/// both registered and advertised.
async fn expect_metrics(ip: IpAddr, port: u16, services: u32) -> Result {
    let expected = [
        format!("{REGISTERED_METRIC} {services}"),
        format!("{ADVERTISED_METRIC} {services}"),
    ];
    poll_until(
        &format!("supervisor metrics at {ip}:{port} to count {services} services"),
        Duration::from_mins(1),
        POLL_INTERVAL,
        async || {
            let metrics = match scrape(ip, port).await {
                Ok(metrics) => metrics,
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            };
            let lines: Vec<&str> = metrics.lines().collect();
            if expected.iter().all(|line| lines.contains(&line.as_str())) {
                return Ok(Poll::Ready(()));
            }
            Ok(Poll::Pending(
                lines
                    .into_iter()
                    .filter(|line| line.starts_with("openshell_supervisor_app_listener_"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ))
        },
    )
    .await
}

/// `GET /metrics` over plain HTTP.
async fn scrape(ip: IpAddr, port: u16) -> Result<String> {
    testkit::with_deadline("scrape metrics", app_listener::REQUEST_TIMEOUT, async {
        let mut stream = app_listener::dial(ip, port).await?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n")
            .await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        testkit::ensure!(text.starts_with("HTTP/1.1 200"), "metrics answered {text}");
        Ok(text)
    })
    .await
}

/// The listener forwards the public Host, Origin and cookies unchanged,
/// strips the client's credentials and any OpenShell principal header,
/// rejects a Host that differs from the SNI, and refuses a service the
/// sandbox didn't declare. A service exposed with bearer passthrough receives
/// the client's `Authorization` header.
#[testkit::test]
async fn listener_keeps_public_authority_and_strips_credentials(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "hdr").await?;
    let host = app.host("web");

    let seen = headers(&app.listener.get(&host).await?.json()?);
    let origin = format!("https://{host}");
    for (name, expected) in [
        ("host", host.as_str()),
        ("origin", origin.as_str()),
        ("cookie", "app_session=fixture"),
    ] {
        testkit::ensure!(
            seen.get(name).map(String::as_str) == Some(expected),
            "the application should receive {name}: {expected}, got {seen:?}"
        );
    }
    for stripped in ["authorization", &PRINCIPAL_HEADER.to_ascii_lowercase()] {
        testkit::ensure!(
            !seen.contains_key(stripped),
            "the listener forwarded {stripped}: {seen:?}"
        );
    }

    let mismatched = app
        .listener
        .get_as(&host, &format!("different.{}", app.domain))
        .await?;
    testkit::ensure!(
        matches!(mismatched.status, 400 | 421),
        "a Host that differs from the SNI should be rejected, got {mismatched:?}"
    );

    let undeclared = app.host("missing");
    if let Ok(Response { status: 200, body }) = app.listener.get(&undeclared).await {
        return Err(Error::msg(format!(
            "the undeclared service {undeclared} was served: {body}"
        )));
    }

    cx.cli([
        "service",
        "expose",
        app.name(),
        APP_TARGET,
        "token",
        "--authorization-mode",
        "bearer-passthrough",
    ])
    .await?
    .success()?;
    let token = app.host("token");
    let passed = app.wait_served(&token).await?;
    let seen = headers(&passed);
    testkit::ensure!(
        seen.get("authorization").map(String::as_str) == Some(APPLICATION_TOKEN),
        "a bearer-passthrough service should receive the client's Authorization, got {seen:?}"
    );
    Ok(())
}

/// A NetworkPolicy that admits one client Pod to the listener port keeps out
/// another Pod: the listener is reached through ordinary cluster networking,
/// so cluster policy applies to it.
#[testkit::test]
async fn network_policy_admits_only_permitted_clients(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "np").await?;
    let ip = app.listener.ip();
    let port = fixture::port()?;
    let owner: BTreeMap<_, _> = Topology::from_env()?
        .supervisor_labels(&cluster, app.name())
        .await?
        .into_iter()
        .collect();
    let run = cx.name("np");

    let policy: NetworkPolicy = serde_json::from_value(json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": { "name": run },
        "spec": {
            "podSelector": { "matchLabels": owner },
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{ "podSelector": { "matchLabels": { CLIENT_LABEL: format!("{run}-allowed") } } }],
                "ports": [{ "protocol": "TCP", "port": port }],
            }],
        },
    }))?;
    let policies = cluster.api::<NetworkPolicy>();
    delete_on_cleanup(cx, policies.clone(), &run);
    policies
        .create(&PostParams::default(), &policy)
        .await
        .kube_context(format!("create NetworkPolicy {run}"))?;

    // The admitted client retries until the policy takes effect, so the
    // refused client runs against an enforced policy.
    run_client(cx, &cluster, &format!("{run}-allowed"), REACH, ip, port)
        .await
        .context("an admitted client Pod should reach the listener")?;
    run_client(cx, &cluster, &format!("{run}-denied"), REFUSE, ip, port)
        .await
        .context("a client Pod the policy doesn't admit should not reach the listener")
}

/// Run `script` with Python, targeting `ip:port`, in a Pod labelled
/// [`CLIENT_LABEL`]`=name`, and fail unless it exits 0. The Pod is deleted
/// when the test ends.
async fn run_client(
    cx: &Context,
    cluster: &Cluster,
    name: &str,
    script: &str,
    ip: IpAddr,
    port: u16,
) -> Result {
    let pod: Pod = serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": name, "labels": { CLIENT_LABEL: name } },
        "spec": {
            "restartPolicy": "Never",
            "containers": [{
                "name": "client",
                "image": testkit::python_image(),
                "imagePullPolicy": "Never",
                "command": ["python3", "-c", script],
                "env": [
                    { "name": "TARGET_IP", "value": ip.to_string() },
                    { "name": "TARGET_PORT", "value": port.to_string() },
                ],
            }],
        },
    }))?;
    let pods = cluster.api::<Pod>();
    delete_on_cleanup(cx, pods.clone(), name);
    pods.create(&PostParams::default(), &pod)
        .await
        .kube_context(format!("create client Pod {name}"))?;
    let phase = poll_until(
        &format!("client Pod {name} to finish"),
        CLIENT_POD_TIMEOUT,
        POLL_INTERVAL,
        async || {
            let pod = pods
                .get(name)
                .await
                .kube_context(format!("get Pod {name}"))?;
            let phase = pod
                .status
                .and_then(|status| status.phase)
                .unwrap_or_default();
            Ok(match phase.as_str() {
                "Succeeded" | "Failed" => Poll::Ready(phase),
                _ => Poll::Pending(phase),
            })
        },
    )
    .await?;
    let logs = pods
        .logs(name, &LogParams::default())
        .await
        .kube_context(format!("read the logs of Pod {name}"))?;
    testkit::ensure!(phase == "Succeeded", "client Pod {name} {phase}:\n{logs}");
    Ok(())
}

/// Withdrawing a service closes its open streams, even quiet ones, while a
/// stream to the sandbox's other service carries on. Exposing the service
/// again serves it from the same application process.
#[testkit::test]
async fn withdrawing_a_service_closes_only_its_streams(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let app = App::start(cx, &cluster, "wd").await?;
    let host = app.host("web");
    app.wait_served(&app.unnamed_host()).await?;

    let mut affected = app.listener.websocket(&host).await?;
    let mut unaffected = app.listener.websocket(&app.unnamed_host()).await?;
    echo_both(&mut affected, &mut unaffected).await?;
    tokio::time::sleep(QUIET).await;
    echo_both(&mut affected, &mut unaffected)
        .await
        .context(format!("quiet streams should stay open for {QUIET:?}"))?;

    cx.cli(["service", "delete", app.name(), "web"])
        .await?
        .success()?;
    affected
        .expect_closed(CLOSE_TIMEOUT)
        .await
        .context("withdrawing web should close its stream")?;
    unaffected
        .echo()
        .await
        .context("the unnamed service's stream should survive withdrawing web")?;
    app.wait_refused(&host).await?;

    cx.cli(["service", "expose", app.name(), APP_TARGET, "web"])
        .await?
        .success()?;
    let again = app.wait_served(&host).await?;
    app.expect_same_process(&again)
}

async fn echo_both(first: &mut WebSocket, second: &mut WebSocket) -> Result {
    first.echo().await?;
    second.echo().await
}
