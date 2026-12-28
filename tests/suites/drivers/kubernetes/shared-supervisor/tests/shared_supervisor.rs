// SPDX-License-Identifier: Apache-2.0

//! Sandboxes supervised by one shared supervisor process
//! (`supervisor_topology = "gateway"` with one pool member).
//!
//! Each sandbox instance injects only its own provider credential and
//! enforces only its own policy. The shared runtime listener demands the
//! pinned TLS identity of a live instance route and refuses a stale or
//! unknown one, and stopping or restarting one sandbox leaves the others,
//! and the supervisor, running.
//!
//! Ported from `e2e/rust/tests/kubernetes_shared_supervisor.rs`, which ran
//! both checks in one test.

use std::time::Duration;

use host_server_support::{HttpRecorder, Request as Received, TEST_HOST};
use kube_support::k8s_openapi::api::core::v1::Pod;
use kube_support::kube::Api;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _};
use sandbox_clients_support::{Request, http};
use shared_supervisor_support::{
    expect_challenged, expect_host_reachable, expect_refused, generation, members, only, policy,
    start_host,
};
use testkit::policy::{self as sandbox_policy, Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{Context, Credential, PYTHON_BINARIES, Poll, Profile, Result, Sandbox, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const TOKEN_ENV: &str = "E2E_SHARED_SUPERVISOR_TOKEN";
/// How long a restarted sandbox may take to be supervised again.
const RESUPERVISE_TIMEOUT: Duration = Duration::from_mins(2);
/// A well-formed instance route the gateway never issues.
const UNKNOWN_ROUTE: &str = "rt-00000000000000000000000000000000";
/// Pods of dedicated supervisors, which the gateway topology never creates.
const DEDICATED_SUPERVISOR: &str = "openshell.ai/boundary-role=supervisor";

/// Two sandboxes on the one shared supervisor, each with a provider whose
/// credential binds only to its own endpoint, inject only their own
/// credential and enforce only their own policy, including the endpoint
/// their provider contributes. Stopping one leaves the other supervised.
#[testkit::test]
async fn concurrent_instances_keep_their_own_credentials_and_policy(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let alpha_endpoint = HttpRecorder::start("alpha").await?;
    let beta_endpoint = HttpRecorder::start("beta").await?;
    let plain_endpoint = HttpRecorder::start("plain").await?;
    let alpha_secret = format!("alpha-{}", cx.run_id());
    let beta_secret = format!("beta-{}", cx.run_id());
    let (alpha_provider, beta_provider) = (cx.name("pa"), cx.name("pb"));
    install_provider(cx, &alpha_provider, alpha_endpoint.port, &alpha_secret).await?;
    install_provider(cx, &beta_provider, beta_endpoint.port, &beta_secret).await?;
    let supervisor = Supervisor::current(&cluster).await?;

    // Only alpha's own policy allows the plain endpoint.
    let mut alpha_policy = sandbox_policy::base();
    host_server_support::allow_host(&mut alpha_policy, "plain", plain_endpoint.port)
        .rest(Access::Full);
    let (alpha, beta) = tokio::join!(
        keep_running(cx, "a", alpha_policy, Some(&alpha_provider)),
        keep_running(cx, "b", sandbox_policy::base(), Some(&beta_provider)),
    );
    let (alpha, beta) = (alpha?, beta?);

    let alpha_route = generation(&cluster, alpha.name()).await?.route;
    let beta_route = generation(&cluster, beta.name()).await?.route;
    testkit::ensure!(
        alpha_route != beta_route,
        "both sandboxes share the instance route {alpha_route}"
    );
    expect_no_dedicated_supervisors(&cluster).await?;
    supervisor.expect_unchanged(&cluster).await?;

    let alpha_token = alpha.env_var(TOKEN_ENV).await?;
    let beta_token = beta.env_var(TOKEN_ENV).await?;
    expect_reached(&alpha, alpha_endpoint.port, Some(&alpha_token)).await?;
    expect_reached(&beta, beta_endpoint.port, Some(&beta_token)).await?;
    expect_denied(&alpha, beta_endpoint.port, Some(&alpha_token)).await?;
    expect_denied(&beta, alpha_endpoint.port, Some(&beta_token)).await?;
    expect_reached(&alpha, plain_endpoint.port, None).await?;
    expect_denied(&beta, plain_endpoint.port, None).await?;
    expect_authorizations(&alpha_endpoint, &[Some(format!("Bearer {alpha_secret}"))])?;
    expect_authorizations(&beta_endpoint, &[Some(format!("Bearer {beta_secret}"))])?;
    expect_authorizations(&plain_endpoint, &[None])?;

    alpha.stop().await?;
    expect_reached(&beta, beta_endpoint.port, Some(&beta_token)).await?;
    expect_authorizations(
        &beta_endpoint,
        &[
            Some(format!("Bearer {beta_secret}")),
            Some(format!("Bearer {beta_secret}")),
        ],
    )?;
    supervisor.expect_unchanged(&cluster).await
}

/// A peer naming a live instance route must present that instance's pinned
/// TLS identity, and failing to does not displace the instance. Once a
/// sandbox stops, its route is refused before any handshake, as is a route
/// that never existed. Starting the sandbox again registers a fresh route on
/// the same supervisor process and leaves the replaced one refused.
#[testkit::test]
async fn instance_routes_are_refused_once_their_sandbox_stops(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let host = start_host().await?;
    let supervisor = Supervisor::current(&cluster).await?;
    let (stopped, live) = tokio::join!(
        keep_running(cx, "s", policy(host.port), None),
        keep_running(cx, "l", policy(host.port), None),
    );
    let (stopped, live) = (stopped?, live?);
    let stale_route = generation(&cluster, stopped.name()).await?.route;
    let live_route = generation(&cluster, live.name()).await?.route;

    stopped.stop().await?;
    expect_host_reachable(&live, host.port).await?;
    for _ in 0..3 {
        expect_challenged(&cluster, &live_route).await?;
    }
    expect_refused(&cluster, &stale_route, "a stopped sandbox's route").await?;
    expect_refused(&cluster, UNKNOWN_ROUTE, "an unknown route").await?;
    expect_challenged(&cluster, &live_route).await?;
    expect_host_reachable(&live, host.port).await?;

    stopped.start().await?;
    let restarted_route = generation(&cluster, stopped.name()).await?.route;
    testkit::ensure!(
        restarted_route != stale_route,
        "the restarted sandbox kept its instance route {stale_route}"
    );
    poll_until(
        &format!("{} to be supervised again", stopped.name()),
        RESUPERVISE_TIMEOUT,
        Duration::from_secs(2),
        async || {
            Ok(match expect_host_reachable(&stopped, host.port).await {
                Ok(()) => Poll::Ready(()),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await?;
    expect_host_reachable(&live, host.port).await?;
    expect_refused(&cluster, &stale_route, "the replaced route").await?;
    expect_challenged(&cluster, &restarted_route).await?;

    supervisor.expect_unchanged(&cluster).await?;
    expect_no_dedicated_supervisors(&cluster).await
}

/// Import a profile named `name` whose bearer credential binds only to
/// `port` on the test host, and create a provider `name` of it holding
/// `secret`. An attached provider also contributes that endpoint to the
/// sandbox's policy.
async fn install_provider(cx: &Context, name: &str, port: u16, secret: &str) -> Result {
    let profile = Profile::new(name)
        .display_name("E2E Shared Supervisor")
        .credential(
            Credential::new("token")
                .env_var(TOKEN_ENV)
                .required()
                .auth_style("bearer")
                .header_name("authorization"),
        )
        .endpoint(TEST_HOST, port, |endpoint| {
            endpoint.rest(Access::Full).allow_plaintext_credentials();
        })
        .binaries(PYTHON_BINARIES.iter().copied())
        .to_yaml()?;
    cx.install_provider(name, &profile, &[(TOKEN_ENV, secret)])
        .await
}

/// A sandbox whose main process keeps running, under `policy`, with
/// `provider` attached.
async fn keep_running(
    cx: &Context,
    suffix: &str,
    policy: proto::SandboxPolicy,
    provider: Option<&str>,
) -> Result<Sandbox> {
    let mut builder = cx
        .python_sandbox(suffix, policy)
        .command(["sleep", "infinity"]);
    if let Some(provider) = provider {
        builder = builder.providers([provider]);
    }
    builder.create_ready().await
}

/// A GET from `sandbox` to the endpoint on `port`, carrying `token` as a
/// bearer credential when given.
async fn call(
    sandbox: &Sandbox,
    port: u16,
    token: Option<&str>,
) -> Result<sandbox_clients_support::Http> {
    let mut request = Request::get("/credential");
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    http(sandbox, TEST_HOST, port, &request).await
}

async fn expect_reached(sandbox: &Sandbox, port: u16, token: Option<&str>) -> Result {
    let reply = call(sandbox, port, token).await?;
    testkit::ensure!(
        reply.status() == Some(200),
        "{} could not reach the endpoint on port {port}: {reply:?}",
        sandbox.name()
    );
    Ok(())
}

/// The sandbox's policy refused the call. The endpoints' own request
/// records show it never arrived.
async fn expect_denied(sandbox: &Sandbox, port: u16, token: Option<&str>) -> Result {
    let reply = call(sandbox, port, token).await?;
    testkit::ensure!(
        reply.status() != Some(200),
        "{} reached the endpoint on port {port}, which its policy does not allow: {reply:?}",
        sandbox.name()
    );
    Ok(())
}

/// `endpoint` received exactly these `Authorization` headers, in order.
fn expect_authorizations(endpoint: &HttpRecorder, expected: &[Option<String>]) -> Result {
    let received: Vec<Option<String>> = endpoint
        .requests()
        .iter()
        .map(|request: &Received| request.header("authorization"))
        .collect();
    testkit::ensure!(
        received == expected,
        "the endpoint on port {} received Authorization headers {received:?}; expected {expected:?}",
        endpoint.port
    );
    Ok(())
}

async fn expect_no_dedicated_supervisors(cluster: &Cluster) -> Result {
    let pods = Api::<Pod>::all(cluster.client().clone())
        .list(&ListParams::default().labels(DEDICATED_SUPERVISOR))
        .await
        .kube_context("list dedicated supervisor Pods")?;
    let names: Vec<_> = pods
        .items
        .iter()
        .filter_map(|pod| pod.metadata.name.clone())
        .collect();
    testkit::ensure!(
        names.is_empty(),
        "dedicated supervisor Pods exist under the gateway topology: {names:?}"
    );
    Ok(())
}

/// The one shared supervisor Pod, by UID, and its containers' restarts.
#[derive(Debug, PartialEq, Eq)]
struct Supervisor {
    name: String,
    uid: String,
    restarts: i32,
}

impl Supervisor {
    async fn current(cluster: &Cluster) -> Result<Self> {
        let running = members(cluster).await?.running;
        let (name, uid) = only(
            running.into_iter().collect(),
            "running shared supervisor Pod",
        )?;
        let pod = cluster.get_in::<Pod>(cluster.namespace(), &name).await?;
        let restarts = pod
            .status
            .and_then(|status| status.container_statuses)
            .into_iter()
            .flatten()
            .map(|status| status.restart_count)
            .sum();
        Ok(Self {
            name,
            uid,
            restarts,
        })
    }

    async fn expect_unchanged(&self, cluster: &Cluster) -> Result {
        let now = Self::current(cluster).await?;
        testkit::ensure!(
            &now == self,
            "the shared supervisor must keep running throughout: it was {self:?} and is {now:?}"
        );
        Ok(())
    }
}
