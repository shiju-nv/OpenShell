// SPDX-License-Identifier: Apache-2.0

//! The shared supervisor pool (`supervisor_topology = "gateway"` or
//! `"node"`): the
//! release's supervisor and gateway Pods, which pool member supervises a
//! sandbox, and a sandbox workload whose main process counts in memory.
//!
//! [`kill_abruptly`] SIGKILLs a supervisor container through the executable
//! the environment publishes in `OPENSHELL_TEST_KILL_CONTAINER`, which takes
//! a container ID. A graceful stop would let the supervisor announce that it
//! is leaving, so a missing variable fails the test.

use std::collections::BTreeMap;
use std::fmt;
use std::process::Stdio;
use std::time::Duration;

use tokio::time::Instant;

use host_server_support::{HttpRecorder, TEST_HOST, allow_host};
use kube_support::k8s_openapi::api::apps::v1::Deployment;
use kube_support::k8s_openapi::api::core::v1::Pod;
use kube_support::kube::api::{DeleteParams, ListParams};
use kube_support::{Cluster, KubeResultExt as _, is_running, strip_ansi};
use sandbox_clients_support::{Http, Request, http};
use testkit::policy::{Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{Context, Error, Poll, Result, Sandbox, poll_until, with_deadline};

mod route;

pub use route::{RUNTIME_PORT, RouteAnswer, expect_challenged, expect_refused, probe};

pub const KILL_CONTAINER_ENV: &str = "OPENSHELL_TEST_KILL_CONTAINER";
pub const SUPERVISOR_COMPONENT: &str = "app.kubernetes.io/component=supervisor";
const INSTANCE_ROUTE_ANNOTATION: &str = "openshell.ai/sandbox-runtime-supervisor-session";
const GENERATION_ANNOTATION: &str = "openshell.ai/sandbox-runtime-generation";
const TOPOLOGY_ANNOTATION: &str = "openshell.ai/sandbox-runtime-supervisor-topology";
const NODE_ANNOTATION: &str = "openshell.ai/sandbox-runtime-node";
const WORKLOAD_SELECTOR: &str = "openshell.ai/boundary-role=workload";
/// The workload's main process: it records its PID once and a counter that
/// lives only in its memory every second. A restarted process would start
/// counting from one again.
pub const COUNTER_MAIN: &str = "echo $$ > /tmp/ha-main.pid; i=0; while true; do i=$((i+1)); echo $i > /tmp/ha-counter; sleep 1; done";
pub const SUPERVISOR_CONTAINER: &str = "supervisor";
/// What the gateway logs when it moves an instance to another member.
pub const TAKEOVER: &str = "taking over a shared sandbox instance from a failed supervisor";
/// Supervisor lines that change which member supervises a route; each names
/// the route in its text after the phrase. They must match the messages in
/// `crates/openshell-supervisor/src/shared_host.rs`.
const ADMITTED: &str = "admitted assigned sandbox instance";
const RELEASES: [&str; 3] = [
    "removing withdrawn sandbox instance",
    "relinquishing a sandbox instance owned by another pool member",
    "relinquishing a sandbox instance for its later ownership term",
];
/// What a supervisor logs when the gateway accepts its stream, and when any
/// stream ends; the later of the two says whether it is attached now.
pub const ATTACHED: &str = "gateway accepted the supervisor host";
const DETACHED: &str = "gateway assignment stream lost";
/// Bound on a supervisor attaching to the gateway. A Pod is TCP-ready before
/// it can authenticate: on a fresh install the gateway writes the supervisor
/// token into the chart's initially empty Secret, and the kubelet projects
/// the update into the Pod only after its sync period (about 90 s observed).
pub const ATTACH_TIMEOUT: Duration = Duration::from_mins(3);
/// After a member attaches, the gateway writes its membership record within
/// two bounded refresh rounds (2 x 500 ms); placement reads that record.
const MEMBERSHIP_RECORD_BOUND: Duration = Duration::from_secs(2);
/// Bound on one exec probe of a sandbox, so a hung CLI cannot stall a test.
pub const EXEC_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// Bound on one policy-mediated network probe from a sandbox.
pub const NETWORK_PROBE_TIMEOUT: Duration = Duration::from_secs(40);
/// Bound on a new sandbox's main process starting to count.
pub const COUNTING_TIMEOUT: Duration = Duration::from_mins(2);
/// Bound on the environment's kill executable.
const KILL_TIMEOUT: Duration = Duration::from_mins(1);
/// Bound on a takeover after a kill: membership expiry, a reconciliation
/// pass, the replacement's startup, and the CLI's own retries.
pub const RECOVERY_DEADLINE: Duration = Duration::from_mins(3);
/// A member that announces it is leaving is drained within a reconciliation
/// pass (2 s); an abruptly lost member is taken over only once its record
/// expires (15 s TTL, refreshed every 2 s). A move this late cannot come from
/// a leave.
const EXPIRY_EVIDENCE: Duration = Duration::from_secs(10);

/// How [`kill_abruptly`] killed a supervisor container.
#[derive(Debug)]
pub struct Killed {
    pub pod: String,
    pub container: String,
    pub hook: String,
    /// When the kill command finished.
    pub at: Instant,
}

impl fmt::Display for Killed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SIGKILL of container {} by {}",
            self.container, self.hook
        )
    }
}

impl Killed {
    /// Wait until another member supervises `route`, which the killed one
    /// owned, and check that the move was a takeover from an expired member:
    /// a gateway logged it with cause `expired`, and it came no sooner than
    /// the member's record could expire.
    pub async fn failover(&self, cluster: &Cluster, route: &str) -> Result<Failover> {
        let (replacement, after) = poll_until(
            &format!("another member to admit {route}"),
            RECOVERY_DEADLINE,
            Duration::from_millis(500),
            async || {
                Ok(match owner_of(cluster, route).await? {
                    Some(owner) if owner != self.pod => Poll::Ready((owner, self.at.elapsed())),
                    owner => Poll::Pending(format!("owner {owner:?}")),
                })
            },
        )
        .await?;
        let lines = gateway_log_lines(cluster, route).await?;
        let takeover = lines
            .iter()
            .filter_map(|line| Takeover::parse(line))
            .find(|takeover| takeover.is(route, &self.pod, "expired"))
            .ok_or_else(|| {
                Error::msg(format!(
                    "no gateway took {route} over from {} because its record expired: {lines:#?}",
                    self.pod
                ))
            })?;
        testkit::ensure!(
            after >= EXPIRY_EVIDENCE,
            "{route} moved to {replacement} {after:?} after the kill, sooner than its member's record could expire"
        );
        Ok(Failover {
            replacement,
            after,
            takeover,
        })
    }
}

/// A route that moved to another member after its owner was killed.
#[derive(Debug)]
pub struct Failover {
    /// The member that supervises the route now.
    pub replacement: String,
    /// How long after the kill it did.
    pub after: Duration,
    pub takeover: Takeover,
}

/// What a gateway logged when it moved a route to another member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Takeover {
    pub route: String,
    pub from: String,
    pub to: String,
    pub term: u64,
    pub cause: String,
}

impl Takeover {
    /// Parse a gateway takeover line, with the gateway's styling removed.
    pub fn parse(line: &str) -> Option<Self> {
        let line = strip_ansi(line);
        let (_, fields) = line.split_once(TAKEOVER)?;
        let fields = fields
            .split_whitespace()
            .filter_map(|field| field.split_once('='))
            .collect::<BTreeMap<_, _>>();
        let field = |key: &str| fields.get(key).map(|value| (*value).to_string());
        Some(Self {
            route: field("route")?,
            from: field("from")?,
            to: field("to")?,
            term: field("term")?.parse().ok()?,
            cause: field("cause")?,
        })
    }

    /// Whether this moved `route` from member `from` for `cause`.
    pub fn is(&self, route: &str, from: &str, cause: &str) -> bool {
        self.route == route && self.from == from && self.cause == cause
    }
}

/// SIGKILL the supervisor container of `pod`, so it cannot announce that it
/// is leaving, then force-delete the Pod so its member does not come back in
/// place.
pub async fn kill_abruptly(cluster: &Cluster, pod: &str) -> Result<Killed> {
    let hook = testkit::required_env(
        KILL_CONTAINER_ENV,
        "an executable that SIGKILLs a container by ID through the node's runtime",
    )?;
    let described = cluster.get_in::<Pod>(cluster.namespace(), pod).await?;
    let container = described
        .status
        .as_ref()
        .and_then(|status| status.container_statuses.as_ref())
        .into_iter()
        .flatten()
        .find(|status| status.name == SUPERVISOR_CONTAINER)
        .and_then(|status| status.container_id.as_deref())
        .and_then(|id| id.split_once("://").map(|(_, id)| id.to_string()))
        .ok_or_else(|| {
            Error::msg(format!(
                "{pod} has no running {SUPERVISOR_CONTAINER} container"
            ))
        })?;
    let what = format!("{hook} {container} for supervisor {pod}");
    let output = with_deadline(&what, KILL_TIMEOUT, async {
        tokio::process::Command::new(&hook)
            .arg(&container)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| Error::msg(format!("run {what}: {error}")))
    })
    .await?;
    testkit::ensure!(
        output.status.success(),
        "could not hard-kill supervisor {pod}; a graceful stop proves nothing: {what} exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let at = Instant::now();
    cluster
        .api::<Pod>()
        .delete(pod, &DeleteParams::default().grace_period(0))
        .await
        .kube_context(format!("force-delete supervisor Pod {pod}"))?;
    Ok(Killed {
        pod: pod.to_string(),
        container,
        hook,
        at,
    })
}

/// Identity of a sandbox's running generation as Kubernetes records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    pub route: String,
    pub runtime: String,
    pub workload_pod_uid: String,
    /// Node the workload Pod is scheduled to.
    pub workload_node: Option<String>,
    /// Pool member the generation is pinned to (node topology only).
    pub member: Option<String>,
}

pub async fn generation(cluster: &Cluster, name: &str) -> Result<Generation> {
    let resource = cluster.sandbox_object(name).await?;
    let annotations = resource.metadata.annotations.clone().unwrap_or_default();
    let namespace = resource
        .metadata
        .namespace
        .as_deref()
        .ok_or_else(|| Error::msg(format!("Sandbox object for {name} has no namespace")))?;
    let resource_name = resource.metadata.name.as_deref();
    let resource_uid = resource.metadata.uid.as_deref();
    let pods = cluster
        .api_in::<Pod>(namespace)
        .list(&ListParams::default().labels(WORKLOAD_SELECTOR))
        .await
        .kube_context(format!("list workload Pods in {namespace}"))?;
    let workload = pods
        .items
        .iter()
        .find(|pod| {
            pod.metadata.name.as_deref() == resource_name
                || pod
                    .metadata
                    .owner_references
                    .iter()
                    .flatten()
                    .any(|owner| Some(owner.uid.as_str()) == resource_uid)
        })
        .ok_or_else(|| Error::msg(format!("no workload Pod for {name} in {namespace}")))?;
    let annotation = |key: &str, missing: &str| {
        annotations
            .get(key)
            .cloned()
            .ok_or_else(|| Error::msg(format!("{name} {missing}: {annotations:?}")))
    };
    Ok(Generation {
        route: annotation(INSTANCE_ROUTE_ANNOTATION, "is not on the shared supervisor")?,
        runtime: annotation(GENERATION_ANNOTATION, "has no runtime generation")?,
        workload_pod_uid: workload
            .metadata
            .uid
            .clone()
            .ok_or_else(|| Error::msg(format!("workload Pod for {name} has no UID")))?,
        workload_node: workload
            .spec
            .as_ref()
            .and_then(|spec| spec.node_name.clone()),
        member: (annotations.get(TOPOLOGY_ANNOTATION).map(String::as_str) == Some("node"))
            .then(|| annotations.get(NODE_ANNOTATION).cloned())
            .flatten(),
    })
}

/// The release's shared supervisor Deployment.
pub async fn supervisor_deployment(cluster: &Cluster) -> Result<Deployment> {
    let list = cluster
        .api::<Deployment>()
        .list(&ListParams::default().labels(SUPERVISOR_COMPONENT))
        .await
        .kube_context("list shared supervisor Deployments")?;
    let names = list
        .items
        .iter()
        .map(|deployment| deployment.metadata.name.clone())
        .collect::<Vec<_>>();
    <[Deployment; 1]>::try_from(list.items)
        .map(|[deployment]| deployment)
        .map_err(|_| {
            Error::msg(format!(
                "expected one shared supervisor Deployment: {names:?}"
            ))
        })
}

/// The release's shared supervisor Pods.
#[derive(Debug)]
pub struct Members {
    /// Every supervisor Pod, including any being deleted.
    pub pods: usize,
    /// UIDs of the running ones, by name.
    pub running: BTreeMap<String, String>,
}

pub async fn members(cluster: &Cluster) -> Result<Members> {
    let pods = cluster
        .api::<Pod>()
        .list(&ListParams::default().labels(SUPERVISOR_COMPONENT))
        .await
        .kube_context("list shared supervisor Pods")?
        .items;
    Ok(Members {
        pods: pods.len(),
        running: pods
            .into_iter()
            .filter(|pod| pod.metadata.deletion_timestamp.is_none() && is_running(pod))
            .filter_map(|pod| Some((pod.metadata.name?, pod.metadata.uid.unwrap_or_default())))
            .collect(),
    })
}

/// The one item in `items`, or an error naming `what` and the items found.
pub fn only<T: fmt::Debug>(items: Vec<T>, what: &str) -> Result<T> {
    <[T; 1]>::try_from(items)
        .map(|[item]| item)
        .map_err(|items| Error::msg(format!("expected exactly one {what}: {items:?}")))
}

/// Names of the running shared supervisor Pods.
pub async fn supervisor_pods(cluster: &Cluster) -> Result<Vec<String>> {
    Ok(members(cluster).await?.running.into_keys().collect())
}

/// Whether `text` holds `phrase` followed by exactly `value` as a whole
/// token: a route or member name that merely starts with `value` does not
/// count.
fn names(text: &str, phrase: &str, value: &str) -> bool {
    let needle = format!("{phrase}{value}");
    text.match_indices(&needle).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + needle.len()..].chars().next();
        let token = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
        (phrase.ends_with(' ') || before.is_none_or(|c| !token(c)))
            && after.is_none_or(|c| !token(c))
    })
}

/// What one supervisor log line says about who supervises `route`:
/// `Some(true)` for an admission, `Some(false)` for a removal or release,
/// and `None` for anything else, including lines that only mention the route
/// (such as an SSH relay's socket path).
pub fn ownership_event(line: &str, route: &str) -> Option<bool> {
    let line = strip_ansi(line);
    if names(&line, &format!("{ADMITTED} "), route) {
        Some(true)
    } else if RELEASES
        .iter()
        .any(|phrase| names(&line, &format!("{phrase} "), route))
    {
        Some(false)
    } else {
        None
    }
}

/// Whether a supervisor's log says it supervises `route` now: its latest
/// ownership event for the route is an admission.
pub fn supervises(logs: &str, route: &str) -> bool {
    logs.lines()
        .rev()
        .find_map(|line| ownership_event(line, route))
        .unwrap_or(false)
}

/// The supervisor logs of `pod`, or `None` when they can't be read, such as
/// from a Pod that is going away.
pub async fn supervisor_logs(cluster: &Cluster, pod: &str) -> Option<String> {
    cluster
        .pod_logs(cluster.namespace(), pod, Some(SUPERVISOR_CONTAINER))
        .await
        .ok()
}

/// The supervisor Pod that currently supervises `route`, judged from what
/// each running member logged about it last.
pub async fn owner_of(cluster: &Cluster, route: &str) -> Result<Option<String>> {
    for pod in supervisor_pods(cluster).await? {
        let Some(logs) = supervisor_logs(cluster, &pod).await else {
            continue;
        };
        if supervises(&logs, route) {
            return Ok(Some(pod));
        }
    }
    Ok(None)
}

/// The latest attach or detach line `pod`'s supervisor logged, if any.
async fn attachment(cluster: &Cluster, pod: &str) -> Option<String> {
    supervisor_logs(cluster, pod)
        .await?
        .lines()
        .rev()
        .find(|line| line.contains(ATTACHED) || line.contains(DETACHED))
        .map(str::to_string)
}

/// Wait until every one of `members` is attached to the gateway now (its
/// latest stream event is an acceptance, not a loss), and its membership
/// record has had time to be written. Pod readiness only means the process
/// listens; it says nothing about authenticating to the gateway.
pub async fn wait_until_attached(cluster: &Cluster, members: &[String]) -> Result {
    poll_until(
        "supervisor pool members to attach to the gateway",
        ATTACH_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let mut last = BTreeMap::new();
            for member in members {
                last.insert(member.clone(), attachment(cluster, member).await);
            }
            Ok(
                if last
                    .values()
                    .all(|event| event.as_deref().is_some_and(|line| line.contains(ATTACHED)))
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending(format!("latest stream event per member: {last:#?}"))
                },
            )
        },
    )
    .await?;
    tokio::time::sleep(MEMBERSHIP_RECORD_BOUND).await;
    Ok(())
}

pub async fn wait_for_owner(cluster: &Cluster, route: &str) -> Result<String> {
    poll_until(
        &format!("a shared supervisor to admit route {route}"),
        Duration::from_mins(1),
        Duration::from_secs(1),
        async || {
            Ok(match owner_of(cluster, route).await? {
                Some(owner) => Poll::Ready(owner),
                None => Poll::Pending("no running member supervises it".into()),
            })
        },
    )
    .await
}

/// PID, start time, and counter of a sandbox's main process.
#[derive(Debug, Clone)]
pub struct MainProcess {
    pub pid: u32,
    pub start_ticks: u64,
    pub counter: u64,
}

/// One bounded exec probe of the main process.
pub async fn main_process(sandbox: &Sandbox) -> Result<MainProcess> {
    let output = with_deadline(
        &format!("main process probe of {}", sandbox.name()),
        EXEC_PROBE_TIMEOUT,
        async {
            sandbox
                .exec([
                    "sh",
                    "-c",
                    "pid=$(cat /tmp/ha-main.pid) && echo pid=$pid && \
                     echo start=$(cut -d')' -f2 /proc/$pid/stat | awk '{print $20}') && \
                     echo counter=$(cat /tmp/ha-counter)",
                ])
                .await?
                .success()
        },
    )
    .await?
    .stdout;
    let field = |key: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .ok_or_else(|| Error::msg(format!("no {key} in main process report:\n{output}")))
    };
    Ok(MainProcess {
        pid: u32::try_from(field("pid=")?).map_err(|error| Error::msg(error.to_string()))?,
        start_ticks: field("start=")?,
        counter: field("counter=")?,
    })
}

/// Wait until the same main process as `previous` has counted past it. A
/// successful read alone does not prove a tick happened since the last one.
pub async fn counts_past(sandbox: &Sandbox, previous: &MainProcess) -> Result<MainProcess> {
    poll_until(
        &format!("{} to count past {previous:?}", sandbox.name()),
        Duration::from_mins(1),
        Duration::from_millis(500),
        async || {
            let current = match main_process(sandbox).await {
                Ok(current) => current,
                Err(error) => return Ok(Poll::Pending(error.to_string())),
            };
            testkit::ensure!(
                current.pid == previous.pid,
                "the main process of {} was restarted: {previous:?} became {current:?}",
                sandbox.name()
            );
            testkit::ensure!(
                current.start_ticks == previous.start_ticks,
                "a new process reused the main process's PID in {}: {previous:?} became {current:?}",
                sandbox.name()
            );
            Ok(if current.counter > previous.counter {
                Poll::Ready(current)
            } else {
                Poll::Pending(format!("{current:?}"))
            })
        },
    )
    .await
}

/// Wait until `sandbox`'s main process answers a probe, for at most
/// `timeout`.
pub async fn wait_until_counting(sandbox: &Sandbox, timeout: Duration) -> Result<MainProcess> {
    poll_until(
        &format!("{}'s main process to answer", sandbox.name()),
        timeout,
        Duration::from_secs(2),
        async || {
            Ok(match main_process(sandbox).await {
                Ok(process) => Poll::Ready(process),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await
}

/// What the host endpoint answers every request with.
pub const HOST_REPLY: &str = "HA_OK";

/// Start a host endpoint that answers every request with [`HOST_REPLY`].
pub async fn start_host() -> Result<HttpRecorder> {
    HttpRecorder::start(HOST_REPLY).await
}

/// A policy that lets the sandbox's Python reach the host endpoint on
/// `port`.
pub fn policy(port: u16) -> proto::SandboxPolicy {
    let mut policy = testkit::policy::base();
    allow_host(&mut policy, "ha", port).rest(Access::Full);
    policy
}

/// One bounded call from `sandbox` to the host endpoint on `port`, through
/// its policy.
pub async fn call_host(sandbox: &Sandbox, port: u16) -> Result<Http> {
    with_deadline(
        &format!("network probe from {}", sandbox.name()),
        NETWORK_PROBE_TIMEOUT,
        http(sandbox, TEST_HOST, port, &Request::get("/")),
    )
    .await
}

/// Whether a call reached the host endpoint and read its answer.
pub fn reached_host(reply: &Http) -> bool {
    reply.status() == Some(200)
        && reply
            .response
            .as_ref()
            .is_some_and(|response| response.body_text() == HOST_REPLY)
}

/// `sandbox` reaches the host endpoint on `port` through its policy.
pub async fn expect_host_reachable(sandbox: &Sandbox, port: u16) -> Result {
    let reply = call_host(sandbox, port).await?;
    testkit::ensure!(
        reached_host(&reply),
        "{} cannot reach the host endpoint through its policy: {reply:?}",
        sandbox.name()
    );
    Ok(())
}

/// Gateway log lines that mention `route`.
pub async fn gateway_log_lines(cluster: &Cluster, route: &str) -> Result<Vec<String>> {
    Ok(cluster
        .gateway_logs()
        .await?
        .into_iter()
        .filter(|line| line.contains(route))
        .collect())
}

/// Create a sandbox named `cx.name(suffix)` whose main process counts in
/// memory, under `policy`, and wait until it counts.
pub async fn create(cx: &Context, suffix: &str, policy: proto::SandboxPolicy) -> Result<Sandbox> {
    let sandbox = cx
        .python_sandbox(suffix, policy)
        .command(["sh", "-c", COUNTER_MAIN])
        .create_ready()
        .await?;
    wait_until_counting(&sandbox, COUNTING_TIMEOUT).await?;
    Ok(sandbox)
}

/// Sandboxes created, at most, until one lands on another member. The ring
/// places each sandbox by its random server-assigned ID, so placements can
/// cluster on one member for many sandboxes in a row; the bound must not
/// assume they alternate (eight in a row on one member was seen live).
const PLACEMENT_ATTEMPTS: usize = 32;

/// A sandbox from [`create`] and where the pool placed it.
pub struct Placed {
    pub sandbox: Sandbox,
    pub generation: Generation,
    pub owner: String,
}

/// Create sandboxes from [`create`], named `prefix` and a number, until the
/// pool places one on a member other than `member`, deleting the others.
pub async fn create_on_member_other_than(
    cx: &Context,
    cluster: &Cluster,
    prefix: &str,
    policy: &proto::SandboxPolicy,
    member: &str,
) -> Result<Placed> {
    for attempt in 0..PLACEMENT_ATTEMPTS {
        let sandbox = create(cx, &format!("{prefix}{attempt}"), policy.clone()).await?;
        let generation = generation(cluster, sandbox.name()).await?;
        let owner = wait_for_owner(cluster, &generation.route).await?;
        if owner != member {
            return Ok(Placed {
                sandbox,
                generation,
                owner,
            });
        }
        sandbox.delete().await?;
    }
    Err(Error::msg(format!(
        "the pool placed {PLACEMENT_ATTEMPTS} new sandboxes on {member} alone; members: {:?}",
        supervisor_pods(cluster).await?
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "rt-17999333d7754f3e957b9cf2fca0ee29";

    fn supervisor_line(message: &str) -> String {
        format!("2026-10-23T06:07:20.104Z INFO openshell_supervisor::shared_host: {message}")
    }

    #[test]
    fn an_admission_in_shorthand_output_names_its_owner() {
        let logs = [
            supervisor_line("gateway accepted the supervisor host"),
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
        ]
        .join("\n");
        assert!(supervises(&logs, ROUTE));
    }

    #[test]
    fn lines_that_only_mention_the_route_change_nothing() {
        // SSH relay activity after the admission names the route only in a
        // socket path.
        let logs = [
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
            supervisor_line(&format!(
                "SSH relay opened socket=/run/openshell/sessions/{ROUTE}/ssh.sock"
            )),
            supervisor_line(&format!(
                "SSH relay closed /run/openshell/sessions/{ROUTE}/ssh.sock"
            )),
        ]
        .join("\n");
        assert!(supervises(&logs, ROUTE));
        assert_eq!(ownership_event(logs.lines().last().unwrap(), ROUTE), None);
    }

    #[test]
    fn a_removal_or_release_ends_supervision() {
        for release in RELEASES.iter().take(2) {
            let logs = [
                supervisor_line(&format!("{ADMITTED} {ROUTE}")),
                supervisor_line(&format!("{release} {ROUTE}")),
                supervisor_line(&format!(
                    "SSH relay closed /run/openshell/sessions/{ROUTE}/ssh.sock"
                )),
            ]
            .join("\n");
            assert!(!supervises(&logs, ROUTE), "{release}");
        }
    }

    #[test]
    fn adopting_a_later_term_keeps_supervising() {
        let logs = [
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
            supervisor_line(&format!("{} {ROUTE}", RELEASES[2])),
            supervisor_line(&format!("{ADMITTED} {ROUTE}")),
        ]
        .join("\n");
        assert!(supervises(&logs, ROUTE));
    }

    #[test]
    fn another_route_sharing_a_prefix_is_not_this_route() {
        let logs = supervisor_line(&format!("{ADMITTED} {ROUTE}0"));
        assert!(!supervises(&logs, ROUTE));
        assert!(!supervises("", ROUTE));
    }

    /// A takeover line as the gateway's styled console prints it: italic
    /// field names, a dimmed `=`, plain values.
    fn styled_takeover(route: &str, from: &str, to: &str, cause: &str) -> String {
        let field = |key: &str, value: &str| format!("\x1b[3m{key}\x1b[0m\x1b[2m=\x1b[0m{value}");
        format!(
            "\x1b[2m2026-10-23T06:09:01.512Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mopenshell_server::supervisor_pool\x1b[0m\x1b[2m:\x1b[0m {TAKEOVER} {} {} {} {} {} {}",
            field("sandbox_id", "sandbox-1"),
            field("route", route),
            field("from", from),
            field("to", to),
            field("term", "2"),
            field("cause", cause),
        )
    }

    #[test]
    fn a_styled_takeover_line_parses_to_its_fields() {
        let line = styled_takeover(
            ROUTE,
            "openshell-supervisor-abc-1",
            "openshell-supervisor-abc-2",
            "leaving",
        );
        assert!(!line.contains("cause=leaving"), "the fixture is styled");
        let takeover = Takeover::parse(&line).unwrap();
        assert_eq!(
            takeover,
            Takeover {
                route: ROUTE.to_string(),
                from: "openshell-supervisor-abc-1".to_string(),
                to: "openshell-supervisor-abc-2".to_string(),
                term: 2,
                cause: "leaving".to_string(),
            }
        );
        assert!(takeover.is(ROUTE, "openshell-supervisor-abc-1", "leaving"));
        assert!(!takeover.is(ROUTE, "openshell-supervisor-abc-1", "expired"));
        assert!(!takeover.is(ROUTE, "openshell-supervisor-abc-2", "leaving"));
        assert!(!takeover.is(ROUTE, "openshell-supervisor-abc", "leaving"));
        assert!(!takeover.is("rt-other", "openshell-supervisor-abc-1", "leaving"));
    }

    #[test]
    fn other_lines_are_not_takeovers() {
        assert_eq!(
            Takeover::parse(&supervisor_line(&format!("{ADMITTED} {ROUTE}"))),
            None
        );
    }
}
