// SPDX-License-Identifier: Apache-2.0

//! Scaling the shared supervisor pool (`supervisor_topology = "gateway"`, which
//! always runs as a high-availability pool) from one member to two and back to
//! one, with `helm upgrade --set supervisor.replicas=N` of the installed
//! release.
//!
//! The release starts as a one-member pool (ci/values-supervisor-ha-scaling.yaml).
//! Scaling up adds a member and moves nothing: a live owner keeps its
//! sandboxes. Scaling down removes a member that owns a sandbox; it leaves
//! the pool, and the remaining member adopts its sandboxes. Throughout, every
//! sandbox keeps its workload Pod, runtime generation, main process, and the
//! counter that lives only in that process's memory; exec and
//! policy-mediated networking answer, with failures bounded to the hand-off;
//! and neither the gateway nor the remaining supervisor Pod is replaced,
//! since scaling the pool changes only the supervisor Deployment's replica
//! count.
//!
//! The test upgrades the release it runs against, so it runs only against a
//! disposable gateway. It scales the pool back to one member when it
//! finishes, even on failure.

use std::collections::BTreeMap;
use std::time::Duration;

use futures::future::join_all;
use kube_support::{CHART_ENV, Cluster, KUBECONFIG_ENV};
use shared_supervisor_support::{
    COUNTING_TIMEOUT, Generation, MainProcess, Placed, TAKEOVER, Takeover, call_host, counts_past,
    create, create_on_member_other_than, expect_host_reachable, gateway_log_lines, generation,
    main_process, members, owner_of, policy, reached_host, start_host, supervisor_deployment,
    wait_for_owner, wait_until_attached, wait_until_counting,
};
use testkit::sdk::raw::proto;
use testkit::{Context, Error, Poll, Result, ResultExt as _, Sandbox, poll_until, with_deadline};
use tokio::time::Instant;

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Bound on one `helm upgrade --wait`.
const HELM_TIMEOUT: Duration = Duration::from_mins(6);
/// Bound on the pool reaching its new size once Helm returns: a removed
/// member leaves within its 60-second grace period.
const CONVERGENCE_TIMEOUT: Duration = Duration::from_mins(3);
/// Interval between probes of each sandbox.
const PROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Probing continues this long after the pool reached its new size.
const SETTLE: Duration = Duration::from_secs(15);
/// Longest a sandbox whose supervisor stays may go without a successful
/// probe: brief reconnects only.
const STAYING_OUTAGE: Duration = Duration::from_secs(30);
/// Longest a sandbox handed to another member may go without a successful
/// probe; within the pool's 60-second recovery timeout.
const MOVING_OUTAGE: Duration = Duration::from_mins(1);
const POOL_MEMBER_ENV: &str = "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID";

/// What scaling the pool must leave alone: the gateway workload (its
/// generation and config checksum), the gateway Pods (UID and restarts), and
/// the supervisor Pod template.
#[derive(Debug, PartialEq)]
struct Untouched {
    gateway_workload: (String, i64, String),
    gateway_pods: Vec<(String, String, i32)>,
    supervisor_template: serde_json::Value,
}

async fn untouched(cluster: &Cluster) -> Result<Untouched> {
    let workload = cluster.gateway_workload().await?;
    let gateway_pods = cluster
        .gateway_pods()
        .await?
        .into_iter()
        .map(|pod| {
            (
                pod.metadata.name.unwrap_or_default(),
                pod.metadata.uid.unwrap_or_default(),
                pod.status
                    .and_then(|status| status.container_statuses)
                    .into_iter()
                    .flatten()
                    .map(|status| status.restart_count)
                    .sum(),
            )
        })
        .collect::<Vec<_>>();
    testkit::ensure!(
        !gateway_pods.is_empty(),
        "no gateway Pods match {}",
        cluster.gateway_selector()
    );
    let template = supervisor_deployment(cluster)
        .await?
        .spec
        .map(|spec| spec.template)
        .unwrap_or_default();
    Ok(Untouched {
        gateway_workload: (
            format!("{:?}/{}", workload.kind, workload.name),
            workload.generation,
            workload
                .template_annotations
                .get("checksum/gateway-config")
                .cloned()
                .unwrap_or_default(),
        ),
        gateway_pods,
        supervisor_template: serde_json::to_value(template)
            .map_err(|error| Error::msg(format!("serialize the supervisor template: {error}")))?,
    })
}

/// `helm upgrade` the release to `replicas` pool members with its own
/// values and the exact chart it was installed from, and wait for Helm.
async fn helm_scale(namespace: &str, release: &str, replicas: usize) -> Result {
    let chart = testkit::required_env(CHART_ENV, "the Helm chart the release was installed from")?;
    let kubeconfig =
        testkit::required_env(KUBECONFIG_ENV, "a kubeconfig for the gateway's cluster")?;
    let replicas_value = format!("supervisor.replicas={replicas}");
    let args = [
        "upgrade",
        release,
        chart.as_str(),
        "--kubeconfig",
        kubeconfig.as_str(),
        "--namespace",
        namespace,
        "--reuse-values",
        "--set",
        replicas_value.as_str(),
        "--wait",
        "--timeout",
        "5m",
    ];
    let output = with_deadline(&format!("helm {args:?}"), HELM_TIMEOUT, async {
        tokio::process::Command::new("helm")
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .context(format!("run helm {args:?}"))
    })
    .await?;
    testkit::ensure!(
        output.status.success(),
        "helm {args:?} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Upgrade the release to `replicas` pool members, then wait until exactly
/// that many members run and no removed member is still leaving.
async fn scale_pool(cluster: &Cluster, replicas: usize) -> Result<BTreeMap<String, String>> {
    helm_scale(cluster.namespace(), cluster.release(), replicas).await?;
    poll_until(
        &format!("the supervisor pool to settle at {replicas} members"),
        CONVERGENCE_TIMEOUT,
        Duration::from_secs(1),
        async || {
            let members = members(cluster).await?;
            Ok(
                if members.running.len() == replicas && members.pods == replicas {
                    Poll::Ready(members.running)
                } else {
                    Poll::Pending(format!("{members:?}"))
                },
            )
        },
    )
    .await
}

/// What the probes of one sandbox saw during a transition.
#[derive(Debug, Default)]
struct Samples {
    exec_ok: usize,
    exec_failures: Vec<String>,
    network_ok: usize,
    network_failures: Vec<String>,
    /// Longest time without a successful exec probe.
    exec_outage: Duration,
    /// Longest time without a successful network probe.
    network_outage: Duration,
    /// A probe that saw the main process replaced or its counter go back.
    broken: Option<String>,
}

/// Probe `sandbox` every [`PROBE_INTERVAL`] until `stop`: its main process
/// must stay `baseline`'s and its counter must never go back; record how
/// long exec and the policy-mediated call to the host endpoint fail.
async fn sample(
    sandbox: &Sandbox,
    baseline: &MainProcess,
    port: u16,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Samples {
    let mut samples = Samples::default();
    let mut last_exec = Instant::now();
    let mut last_network = Instant::now();
    let mut counter = baseline.counter;
    loop {
        match main_process(sandbox).await {
            Ok(current) => {
                if (current.pid, current.start_ticks) != (baseline.pid, baseline.start_ticks) {
                    samples.broken.get_or_insert(format!(
                        "{}'s main process was replaced: {baseline:?} then {current:?}",
                        sandbox.name()
                    ));
                }
                if current.counter < counter {
                    samples.broken.get_or_insert(format!(
                        "{}'s in-memory counter went back from {counter} to {}",
                        sandbox.name(),
                        current.counter
                    ));
                }
                counter = current.counter;
                samples.exec_outage = samples.exec_outage.max(last_exec.elapsed());
                last_exec = Instant::now();
                samples.exec_ok += 1;
            }
            Err(error) => samples.exec_failures.push(error.to_string()),
        }
        match call_host(sandbox, port).await {
            Ok(reply) if reached_host(&reply) => {
                samples.network_outage = samples.network_outage.max(last_network.elapsed());
                last_network = Instant::now();
                samples.network_ok += 1;
            }
            Ok(reply) => samples.network_failures.push(format!("{reply:?}")),
            Err(error) => samples.network_failures.push(error.to_string()),
        }
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(PROBE_INTERVAL) => {}
            _ = stop.changed() => {}
        }
    }
    samples.exec_outage = samples.exec_outage.max(last_exec.elapsed());
    samples.network_outage = samples.network_outage.max(last_network.elapsed());
    samples
}

/// Run `transition` while probing every sandbox, and keep probing for
/// [`SETTLE`] after it finished.
async fn while_probing<T>(
    sandboxes: &[(&Sandbox, MainProcess)],
    port: u16,
    transition: impl Future<Output = T>,
) -> (T, Vec<Samples>) {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let samplers = join_all(
        sandboxes
            .iter()
            .map(|(sandbox, baseline)| sample(sandbox, baseline, port, stopped.clone())),
    );
    let driver = async {
        let outcome = transition.await;
        tokio::time::sleep(SETTLE).await;
        stop.send_replace(true);
        outcome
    };
    tokio::join!(driver, samplers)
}

/// Check what the probes of `sandbox` saw against `bound`.
fn check_samples(phase: &str, sandbox: &Sandbox, samples: &Samples, bound: Duration) -> Result {
    eprintln!(
        "{phase}: {} exec {} ok / {} failed (longest outage {:?}), network {} ok / {} failed (longest outage {:?})",
        sandbox.name(),
        samples.exec_ok,
        samples.exec_failures.len(),
        samples.exec_outage,
        samples.network_ok,
        samples.network_failures.len(),
        samples.network_outage
    );
    if let Some(broken) = &samples.broken {
        return Err(Error::msg(format!("{phase}: {broken}")));
    }
    testkit::ensure!(
        samples.exec_ok > 0 && samples.network_ok > 0,
        "{phase}: {} never answered: {samples:?}",
        sandbox.name()
    );
    testkit::ensure!(
        samples.exec_outage <= bound,
        "{phase}: exec on {} failed for {:?}, longer than {bound:?}: {:?}",
        sandbox.name(),
        samples.exec_outage,
        samples.exec_failures
    );
    testkit::ensure!(
        samples.network_outage <= bound,
        "{phase}: networking from {} failed for {:?}, longer than {bound:?}: {:?}",
        sandbox.name(),
        samples.network_outage,
        samples.network_failures
    );
    Ok(())
}

/// A sandbox under test and what it must keep.
struct Tracked {
    sandbox: Sandbox,
    generation: Generation,
    baseline: MainProcess,
}

impl Tracked {
    async fn create(
        cx: &Context,
        cluster: &Cluster,
        suffix: &str,
        policy: proto::SandboxPolicy,
    ) -> Result<Self> {
        let sandbox = create(cx, suffix, policy).await?;
        let generation = generation(cluster, sandbox.name()).await?;
        Self::new(sandbox, generation).await
    }

    async fn new(sandbox: Sandbox, generation: Generation) -> Result<Self> {
        let baseline = wait_until_counting(&sandbox, COUNTING_TIMEOUT).await?;
        Ok(Self {
            sandbox,
            generation,
            baseline,
        })
    }

    /// Same workload Pod, generation, and main process, which counted past
    /// its baseline; networking answers. Moves the baseline forward.
    async fn check_continuity(&mut self, cluster: &Cluster, phase: &str, port: u16) -> Result {
        let name = self.sandbox.name();
        let now = generation(cluster, name).await?;
        testkit::ensure!(
            now == self.generation,
            "{phase}: {name}'s workload Pod or runtime generation changed: {:?} became {now:?}",
            self.generation
        );
        self.baseline = counts_past(&self.sandbox, &self.baseline).await?;
        expect_host_reachable(&self.sandbox, port)
            .await
            .context(phase)
    }
}

/// Scaling a one-member pool to two members moves nothing, and scaling it
/// back to one hands the leaving member's sandboxes to the remaining member;
/// no sandbox restarts and neither the gateway nor the remaining member is
/// replaced.
#[testkit::test]
async fn scaling_a_supervisor_pool_up_and_down_keeps_its_sandboxes_running(
    cx: &mut Context,
) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    // A one-member pool: pool mode is chosen explicitly, not by the count.
    let initial = members(&cluster).await?.running;
    testkit::ensure!(
        initial.len() == 1,
        "the release must start with one supervisor pool member: {initial:?}"
    );
    let first_member = initial
        .keys()
        .next()
        .cloned()
        .ok_or_else(|| Error::msg("one member"))?;
    wait_until_attached(&cluster, std::slice::from_ref(&first_member)).await?;
    let before = untouched(&cluster).await?;
    testkit::ensure!(
        before.supervisor_template["spec"]["containers"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|container| container["env"].as_array().into_iter().flatten())
            .any(|env| env["name"] == POOL_MEMBER_ENV),
        "the shared supervisor Pod template carries no pool member identity; install the chart from this branch"
    );
    let (namespace, release) = (
        cluster.namespace().to_string(),
        cluster.release().to_string(),
    );
    cx.on_cleanup(
        "scale the supervisor pool back to one member",
        async move || helm_scale(&namespace, &release, 1).await,
    );
    let endpoint = start_host().await?;
    let policy = policy(endpoint.port);

    // Phase 1: one member supervises a sandbox.
    let mut a = Tracked::create(cx, &cluster, "a", policy.clone()).await?;
    let owner = wait_for_owner(&cluster, &a.generation.route).await?;
    testkit::ensure!(
        owner == first_member,
        "{} landed on {owner}, not the only member {first_member}",
        a.sandbox.name()
    );
    a.check_continuity(&cluster, "one member", endpoint.port)
        .await?;

    // Phase 2: scale to two members. The new member joins; nothing moves.
    let (two_members, samples) = while_probing(
        &[(&a.sandbox, a.baseline.clone())],
        endpoint.port,
        scale_pool(&cluster, 2),
    )
    .await;
    let two_members = two_members?;
    check_samples("scale up", &a.sandbox, &samples[0], STAYING_OUTAGE)?;
    testkit::ensure!(
        two_members.get(&first_member) == initial.get(&first_member),
        "scaling up replaced the first member: {two_members:?}"
    );
    let second_member = two_members
        .keys()
        .find(|member| **member != first_member)
        .cloned()
        .ok_or_else(|| Error::msg(format!("no second member: {two_members:?}")))?;
    wait_until_attached(&cluster, &[first_member.clone(), second_member.clone()]).await?;
    let now = untouched(&cluster).await?;
    testkit::ensure!(
        now == before,
        "scaling up changed the gateway or the supervisor template: {before:#?} became {now:#?}"
    );
    let owner = wait_for_owner(&cluster, &a.generation.route).await?;
    testkit::ensure!(
        owner == first_member,
        "a live owner keeps its sandbox when the pool grows: {first_member} became {owner}"
    );
    testkit::ensure!(
        gateway_log_lines(&cluster, &a.generation.route)
            .await?
            .iter()
            .all(|line| !line.contains(TAKEOVER)),
        "scaling up moved {}",
        a.sandbox.name()
    );
    a.check_continuity(&cluster, "two members", endpoint.port)
        .await?;

    // A new sandbox lands on the new member; others the ring places on the
    // first member are removed again.
    let Placed {
        sandbox,
        generation,
        owner,
    } = create_on_member_other_than(cx, &cluster, "b", &policy, &first_member).await?;
    testkit::ensure!(
        owner == second_member,
        "{} landed on {owner}, not the new member {second_member}",
        sandbox.name()
    );
    let mut b = Tracked::new(sandbox, generation).await?;
    b.check_continuity(&cluster, "two members", endpoint.port)
        .await?;
    eprintln!(
        "{} on {first_member}, {} on {second_member}",
        a.sandbox.name(),
        b.sandbox.name()
    );

    // Phase 3: scale back to one member. Each member owns a sandbox, so the
    // member that leaves hands at least one live sandbox to the other.
    let owners_before = BTreeMap::from([
        (a.generation.route.clone(), first_member.clone()),
        (b.generation.route.clone(), second_member.clone()),
    ]);
    let (members, samples) = while_probing(
        &[
            (&a.sandbox, a.baseline.clone()),
            (&b.sandbox, b.baseline.clone()),
        ],
        endpoint.port,
        scale_pool(&cluster, 1),
    )
    .await;
    let (survivor, survivor_uid) = members?
        .into_iter()
        .next()
        .ok_or_else(|| Error::msg("one member"))?;
    let leaver = if survivor == first_member {
        second_member.clone()
    } else {
        first_member.clone()
    };
    testkit::ensure!(
        two_members.get(&survivor) == Some(&survivor_uid),
        "scaling down replaced the remaining member {survivor}"
    );
    eprintln!("{leaver} left the pool; {survivor} remains");
    wait_until_attached(&cluster, std::slice::from_ref(&survivor)).await?;
    let now = untouched(&cluster).await?;
    testkit::ensure!(
        now == before,
        "scaling down changed the gateway or the supervisor template: {before:#?} became {now:#?}"
    );
    let handed_off = owners_before
        .iter()
        .filter(|(_, owner)| **owner == leaver)
        .map(|(route, _)| route.clone())
        .collect::<Vec<_>>();
    testkit::ensure!(
        !handed_off.is_empty(),
        "{leaver} owned no sandbox to hand off"
    );
    for (tracked, samples) in [&a, &b].into_iter().zip(&samples) {
        let moved = handed_off.contains(&tracked.generation.route);
        check_samples(
            if moved {
                "scale down (handed off)"
            } else {
                "scale down (stayed)"
            },
            &tracked.sandbox,
            samples,
            if moved { MOVING_OUTAGE } else { STAYING_OUTAGE },
        )?;
    }
    for route in &handed_off {
        let owner = wait_for_owner(&cluster, route).await?;
        testkit::ensure!(
            owner == survivor,
            "the remaining member {survivor} must adopt {route}, not {owner}"
        );
        let takeover = gateway_log_lines(&cluster, route).await?;
        testkit::ensure!(
            takeover
                .iter()
                .filter_map(|line| Takeover::parse(line))
                .any(|takeover| takeover.is(route, &leaver, "leaving")),
            "no gateway handed {route} over from {leaver} as a leaving member: {takeover:?}"
        );
    }
    for (route, owner) in &owners_before {
        if *owner == survivor {
            let now = owner_of(&cluster, route).await?;
            testkit::ensure!(
                now.as_deref() == Some(survivor.as_str()),
                "the remaining member's own sandbox {route} must stay with it: {now:?}"
            );
        }
    }
    a.check_continuity(&cluster, "back to one member", endpoint.port)
        .await?;
    b.check_continuity(&cluster, "back to one member", endpoint.port)
        .await?;

    // A sandbox created after scaling down runs on the remaining member.
    let mut c = Tracked::create(cx, &cluster, "c", policy.clone()).await?;
    let owner = wait_for_owner(&cluster, &c.generation.route).await?;
    testkit::ensure!(
        owner == survivor,
        "{} landed on {owner}, not the remaining member {survivor}",
        c.sandbox.name()
    );
    c.check_continuity(&cluster, "back to one member", endpoint.port)
        .await?;
    for tracked in [&mut a, &mut b] {
        tracked
            .check_continuity(&cluster, "final", endpoint.port)
            .await?;
    }
    let now = untouched(&cluster).await?;
    testkit::ensure!(
        now == before,
        "the gateway or the supervisor template changed: {before:#?} became {now:#?}"
    );
    Ok(())
}
