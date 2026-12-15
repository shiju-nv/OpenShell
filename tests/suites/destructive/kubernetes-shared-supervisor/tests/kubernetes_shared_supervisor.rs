// SPDX-License-Identifier: Apache-2.0

//! A high-availability pool of shared supervisors (`supervisor_topology =
//! "gateway"` with two or more replicas).
//!
//! Killing the supervisor Pod that owns a sandbox instance, abruptly so it
//! cannot announce that it is leaving, moves the instance to another pool
//! member once its membership expires, and that member adopts the running
//! workload. The workload Pod, runtime generation, main process, and the
//! process's in-memory state survive; exec and policy-mediated networking work
//! again; and a sandbox on another member keeps running and answering
//! throughout, under the same owner.
//!
//! The pool sits behind two or more gateway replicas sharing a database. Every pool sandbox's session runs on the replica
//! serving its supervisor at start and after a gateway crash, a gateway
//! rolling restart, and a supervisor crash; exec reaches every sandbox after
//! each step. Supervisors that restart, and those of a gateway that stops,
//! spread across the gateways to within one of an even share.
//!
//! The tests kill and restart the release's Pods, so they run only against a
//! disposable gateway, one at a time.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{AsyncBufReadExt as _, StreamExt as _};
use kube_support::k8s_openapi::api::core::v1::{Pod, Secret, Service};
use kube_support::kube::api::{DeleteParams, LogParams};
use kube_support::{Cluster, KubeResultExt as _, Steps, WorkloadKind};
use shared_supervisor_support::{
    EXEC_PROBE_TIMEOUT, Placed, RECOVERY_DEADLINE, SUPERVISOR_CONTAINER, counts_past, create,
    create_on_member_other_than, expect_host_reachable, generation, kill_abruptly, main_process,
    policy, start_host, supervisor_deployment, supervisor_pods, wait_for_owner,
    wait_until_attached, wait_until_counting,
};
use sqlx::Row as _;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use testkit::{Context, Error, Poll, Result, ResultExt as _, Sandbox, poll_until, with_deadline};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// What a supervisor logs as it begins to leave the pool.
const LEAVING: &str = "pool member is leaving";

/// Lines a supervisor Pod logs from its start until its container ends.
struct FollowedLogs {
    lines: Arc<Mutex<Vec<String>>>,
    ended: tokio::sync::oneshot::Receiver<()>,
    task: tokio::task::JoinHandle<()>,
}

impl FollowedLogs {
    /// Follow `pod`'s supervisor log, once it shows the admission of `route`.
    async fn start(cluster: &Cluster, pod: &str, route: &str) -> Result<Self> {
        let stream = cluster
            .api::<Pod>()
            .log_stream(
                pod,
                &LogParams {
                    container: Some(SUPERVISOR_CONTAINER.to_string()),
                    follow: true,
                    ..LogParams::default()
                },
            )
            .await
            .kube_context(format!("follow the supervisor log of {pod}"))?;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (end, ended) = tokio::sync::oneshot::channel();
        let collected = lines.clone();
        let task = tokio::spawn(async move {
            let mut reader = Box::pin(stream).lines();
            while let Some(Ok(line)) = reader.next().await {
                collected.lock().unwrap().push(line);
            }
            let _ = end.send(());
        });
        let logs = Self { lines, ended, task };
        poll_until(
            &format!("{pod}'s followed log to show {route}"),
            Duration::from_secs(30),
            Duration::from_millis(200),
            async || {
                Ok(if logs.any(|line| line.contains(route)) {
                    Poll::Ready(())
                } else {
                    Poll::Pending(String::new())
                })
            },
        )
        .await?;
        Ok(logs)
    }

    fn any(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.lines.lock().unwrap().iter().any(|line| matches(line))
    }

    /// Everything logged, once the container ended.
    async fn ended(mut self, pod: &str) -> Result<Vec<String>> {
        with_deadline(
            &format!("{pod}'s log to end after the kill"),
            Duration::from_secs(30),
            async {
                let _ = (&mut self.ended).await;
                Ok(())
            },
        )
        .await?;
        Ok(self.lines.lock().unwrap().clone())
    }
}

impl Drop for FollowedLogs {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Abruptly killing the supervisor Pod that owns a sandbox moves the sandbox
/// to another member once its record expires, which adopts the running
/// workload; a sandbox on the surviving member is untouched.
#[testkit::test]
async fn losing_a_supervisor_pod_moves_its_sandboxes_without_restarting_them(
    cx: &mut Context,
) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let members = supervisor_pods(&cluster).await?;
    testkit::ensure!(
        members.len() >= 2,
        "the supervisor pool needs at least two running members: {members:?}"
    );
    let mut steps = Steps::start();
    wait_until_attached(&cluster, &members).await?;
    steps.done("supervisors attach");
    let endpoint = start_host().await?;
    let policy = policy(endpoint.port);

    // Two sandboxes on different members.
    let first = create(cx, "first", policy.clone()).await?;
    let first_generation = generation(&cluster, first.name()).await?;
    let first_owner = wait_for_owner(&cluster, &first_generation.route).await?;
    let Placed {
        sandbox: second,
        generation: second_generation,
        owner: second_owner,
    } = create_on_member_other_than(cx, &cluster, "c", &policy, &first_owner).await?;
    steps.done(&format!(
        "{} on {first_owner}, {} on {second_owner}",
        first.name(),
        second.name()
    ));
    expect_host_reachable(&first, endpoint.port).await?;
    let before = main_process(&first).await.context("main process before")?;
    let second_before = main_process(&second)
        .await
        .context("second main process before")?;

    // The owner is lost abruptly: its supervisor is killed without a chance
    // to announce that it is leaving or to hand anything over.
    let victim_logs = FollowedLogs::start(&cluster, &first_owner, &first_generation.route).await?;
    let killed = kill_abruptly(&cluster, &first_owner).await?;
    steps.done(&format!("supervisor {first_owner} killed: {killed}"));

    // The sandbox on the surviving member keeps answering, and counting,
    // while the other is recovered.
    let during = main_process(&second)
        .await
        .context("a sandbox of the surviving member answers during the failover")?;
    counts_past(&second, &during)
        .await
        .context("the surviving member's workload keeps running")?;

    // The route moves only once the lost member's record expires, which a
    // leaving member would not wait for, and a gateway names that cause.
    let failover = killed.failover(&cluster, &first_generation.route).await?;
    steps.done(&format!(
        "{} admits {} {:?} after the kill",
        failover.replacement,
        first.name(),
        failover.after
    ));
    // Nor did the lost supervisor log anything about leaving before it died.
    let victim_lines = victim_logs.ended(&first_owner).await?;
    let left = victim_lines
        .iter()
        .filter(|line| line.contains(LEAVING))
        .collect::<Vec<_>>();
    testkit::ensure!(
        left.is_empty(),
        "{first_owner} announced that it was leaving, so the kill ({killed}) was not abrupt: {left:?}"
    );

    // The lost owner's sandbox comes back through its new owner.
    let after = wait_until_counting(&first, RECOVERY_DEADLINE).await?;
    steps.done(&format!("{} recovered", first.name()));

    // Same Pod, same generation, same process: the workload was adopted, not
    // restarted, and keeps counting on from the state that lives only in its
    // memory.
    let first_now = generation(&cluster, first.name()).await?;
    testkit::ensure!(
        first_now == first_generation,
        "{} changed generation: {first_generation:?} became {first_now:?}",
        first.name()
    );
    testkit::ensure!(
        after.pid == before.pid,
        "the main process was restarted: {before:?} became {after:?}"
    );
    testkit::ensure!(
        after.start_ticks == before.start_ticks,
        "a new process reused the main process's PID: {before:?} became {after:?}"
    );
    let after = counts_past(&first, &before).await?;
    let new_owner = wait_for_owner(&cluster, &first_generation.route).await?;
    testkit::ensure!(
        new_owner != first_owner,
        "the lost Pod {first_owner} cannot own the route"
    );

    // Mediated networking works again through the replacement's policy, and
    // the workload is running again.
    expect_host_reachable(&first, endpoint.port).await?;
    counts_past(&first, &after).await?;

    // The other sandbox is still its original process, under its original
    // owner.
    let second_now = generation(&cluster, second.name()).await?;
    testkit::ensure!(
        second_now == second_generation,
        "{} changed generation: {second_generation:?} became {second_now:?}",
        second.name()
    );
    let still = wait_for_owner(&cluster, &second_generation.route).await?;
    testkit::ensure!(
        still == second_owner,
        "the surviving member's sandbox must not move: {second_owner} became {still}"
    );
    expect_host_reachable(&second, endpoint.port).await?;
    let second_after = counts_past(&second, &second_before).await?;
    testkit::ensure!(
        second_after.start_ticks == second_before.start_ticks,
        "a new process reused the surviving main process's PID: {second_before:?} became {second_after:?}"
    );
    Ok(())
}

const SANDBOXES: usize = 4;
const SETTLE_DEADLINE: Duration = Duration::from_mins(3);
/// The PostgreSQL fixture the gateway replicas share
/// (`tests/support/kube/fixtures/postgres.yaml`).
const POSTGRES: &str = "openshell-e2e-postgres";
const POSTGRES_CREDENTIALS: &str = "openshell-e2e-postgres-credentials";
/// Each granted pool sandbox's route with its owning member, the replica
/// serving that member's stream, and the replica owning the sandbox's session.
const TREE: &str = "\
WITH io AS (SELECT convert_from(payload, 'UTF8')::json AS p FROM objects
            WHERE object_type = 'supervisor_instance_owner'),
     pm AS (SELECT convert_from(payload, 'UTF8')::json AS p FROM objects
            WHERE object_type = 'supervisor_pool_member'),
     so AS (SELECT substring(id FROM 'supervisor-owner:(.*)') AS sandbox_id,
                   convert_from(payload, 'UTF8')::json AS p FROM objects
            WHERE object_type = 'supervisor_session_owner')
SELECT io.p->>'route', io.p->>'member_id', coalesce(pm.p->>'gateway_replica', ''),
       coalesce(so.p->>'owner_replica_id', '')
FROM io LEFT JOIN pm ON pm.p->>'member_id' = io.p->>'member_id'
LEFT JOIN so ON so.sandbox_id = io.p->>'sandbox_id'
WHERE io.p->>'phase' = 'granted'";
const HOMES: &str = "\
SELECT p->>'member_id', p->>'gateway_replica'
FROM (SELECT convert_from(payload, 'UTF8')::json AS p FROM objects
      WHERE object_type = 'supervisor_pool_member') pm";

#[derive(Debug)]
struct Branch {
    member: String,
    supervisor_gateway: String,
    session_gateway: String,
}

/// The gateway's database, reached through its Service's cluster IP from
/// the test host, which runs on the cluster's node.
/// One connection to the gateway's database, reused across polls.
async fn database(cluster: &Cluster) -> Result<PgPool> {
    let service = cluster
        .get_in::<Service>(cluster.namespace(), POSTGRES)
        .await?;
    let ip = service
        .spec
        .and_then(|spec| spec.cluster_ip)
        .filter(|ip| ip != "None")
        .ok_or_else(|| Error::msg(format!("Service {POSTGRES} has no cluster IP")))?;
    let secret = cluster
        .get_in::<Secret>(cluster.namespace(), POSTGRES_CREDENTIALS)
        .await?;
    let password = secret
        .data
        .as_ref()
        .and_then(|data| data.get("password"))
        .map(|password| String::from_utf8_lossy(&password.0).into_owned())
        .ok_or_else(|| Error::msg(format!("Secret {POSTGRES_CREDENTIALS} has no password")))?;
    let options = PgConnectOptions::new()
        .host(&ip)
        .port(5432)
        .username("openshell")
        .password(&password)
        .database("openshell");
    with_deadline(
        &format!("connect to PostgreSQL at {ip}"),
        Duration::from_secs(30),
        async {
            PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await
                .map_err(|error| Error::msg(format!("connect to PostgreSQL at {ip}: {error}")))
        },
    )
    .await
}

/// Run `query`, whose columns are all text, and return its rows.
async fn rows(database: &PgPool, query: &'static str) -> Result<Vec<Vec<String>>> {
    let rows = sqlx::query(query)
        .fetch_all(database)
        .await
        .map_err(|error| Error::msg(format!("query the gateway's database: {error}")))?;
    rows.iter()
        .map(|row| {
            (0..row.len())
                .map(|index| {
                    row.try_get::<Option<String>, _>(index)
                        .map(Option::unwrap_or_default)
                        .map_err(|error| Error::msg(format!("read column {index}: {error}")))
                })
                .collect()
        })
        .collect()
}

async fn tree(database: &PgPool, routes: &[String]) -> Result<Vec<Branch>> {
    Ok(rows(database, TREE)
        .await?
        .into_iter()
        .filter_map(|row| {
            let [route, member, supervisor_gateway, session_gateway] =
                <[String; 4]>::try_from(row).ok()?;
            routes.contains(&route).then_some(Branch {
                member,
                supervisor_gateway,
                session_gateway,
            })
        })
        .collect())
}

/// Wait until the session of every sandbox on `routes` runs on its
/// supervisor's replica and no record names a `gone` gateway or supervisor Pod.
async fn assert_tree(
    database: &PgPool,
    step: &str,
    routes: &[String],
    gone: &[String],
) -> Result<Vec<Branch>> {
    poll_until(
        &format!("{step}: sessions to settle on their supervisor's gateway"),
        SETTLE_DEADLINE,
        Duration::from_secs(2),
        async || {
            let last = tree(database, routes).await?;
            let settled = last.len() == routes.len()
                && last.iter().all(|branch| {
                    !branch.session_gateway.is_empty()
                        && branch.session_gateway == branch.supervisor_gateway
                        && !gone.contains(&branch.member)
                        && !gone.contains(&branch.session_gateway)
                });
            Ok(if settled {
                Poll::Ready(last)
            } else if last.is_empty() {
                Poll::Pending(format!(
                    "no pool records for {routes:?}; TREE may not match the gateway's `objects` schema"
                ))
            } else {
                Poll::Pending(format!("{last:#?}"))
            })
        },
    )
    .await
}

/// Exec reaches every one of `sandboxes`, retrying while the gateways and
/// supervisors settle.
async fn assert_exec(step: &str, sandboxes: &[Sandbox]) -> Result {
    for sandbox in sandboxes {
        poll_until(
            &format!("{step}: exec into {}", sandbox.name()),
            SETTLE_DEADLINE,
            Duration::from_secs(2),
            async || {
                let probe = with_deadline(
                    &format!("exec into {}", sandbox.name()),
                    EXEC_PROBE_TIMEOUT,
                    async { sandbox.exec(["true"]).await?.success() },
                )
                .await;
                Ok(match probe {
                    Ok(_) => Poll::Ready(()),
                    Err(error) => Poll::Pending(error.to_string()),
                })
            },
        )
        .await?;
    }
    Ok(())
}

/// Names of the live gateway Pods.
async fn gateway_pods(cluster: &Cluster) -> Result<Vec<String>> {
    Ok(cluster
        .gateway_pods()
        .await?
        .into_iter()
        .filter_map(|pod| pod.metadata.name)
        .collect())
}

/// The gateway runs two or more replicas, all of them up.
async fn require_gateway_replicas(cluster: &Cluster) -> Result {
    let replicas = cluster.ha_gateway_replicas().await?;
    let pods = gateway_pods(cluster).await?;
    testkit::ensure!(
        usize::try_from(replicas).is_ok_and(|replicas| pods.len() == replicas),
        "the gateway asks for {replicas} replicas, but runs {pods:?}"
    );
    Ok(())
}

async fn wait_for_supervisor_rollout(cluster: &Cluster) -> Result {
    let deployment = supervisor_deployment(cluster).await?;
    let name = deployment.metadata.name.unwrap_or_default();
    cluster
        .wait_for_rollout(WorkloadKind::Deployment, &name)
        .await
}

/// Wait until every live supervisor streams to a live gateway and no gateway
/// serves more than one over its even share. Gateways place supervisors
/// without coordinating, so the spread is best effort and may leave one
/// gateway a supervisor over (`supervisor_spread.rs`).
async fn assert_spread(cluster: &Cluster, database: &PgPool, step: &str) -> Result {
    poll_until(
        &format!("{step}: supervisors to spread across gateways"),
        SETTLE_DEADLINE,
        Duration::from_secs(2),
        async || {
            let members = supervisor_pods(cluster).await?;
            let gateways = gateway_pods(cluster).await?;
            let last = rows(database, HOMES)
                .await?
                .into_iter()
                .filter_map(|row| <[String; 2]>::try_from(row).ok())
                .filter(|[member, _]| members.contains(member))
                .map(|[member, gateway]| (member, gateway))
                .collect::<BTreeMap<_, _>>();
            let cap = members.len().div_ceil(gateways.len().max(1)) + 1;
            Ok(
                if last.len() == members.len()
                    && gateways
                        .iter()
                        .all(|gateway| last.values().filter(|home| *home == gateway).count() <= cap)
                    && last.values().all(|home| gateways.contains(home))
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending(format!("{last:#?}"))
                },
            )
        },
    )
    .await
}

/// Restarted supervisors, and those of a gateway that restarts, spread
/// across the gateway replicas to within one of an even share.
#[testkit::test]
async fn supervisors_spread_evenly_across_gateways(_cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    require_gateway_replicas(&cluster).await?;
    let database = database(&cluster).await?;
    let mut steps = Steps::start();
    // A supervisor that restarts picks the first gateway along the ring
    // below its even share, so restarting each in turn spreads them.
    let members = supervisor_pods(&cluster).await?;
    let gateways = gateway_pods(&cluster).await?;
    testkit::ensure!(
        members.len() >= 2 * gateways.len(),
        "the spread check allows one supervisor over each gateway's share, so it needs at least two supervisors per gateway to catch a pile-up: {} supervisors, {} gateways",
        members.len(),
        gateways.len()
    );
    for pod in &members {
        cluster
            .api::<Pod>()
            .delete(pod, &DeleteParams::default())
            .await
            .kube_context(format!("delete supervisor Pod {pod}"))?;
        let replaced = poll_until(
            &format!("{pod} to be replaced"),
            SETTLE_DEADLINE,
            Duration::from_secs(2),
            async || {
                let live = supervisor_pods(&cluster).await?;
                Ok(if live.len() == members.len() && !live.contains(pod) {
                    Poll::Ready(live)
                } else {
                    Poll::Pending(format!("{live:?}"))
                })
            },
        )
        .await?;
        steps.done(&format!(
            "delete supervisor {pod} and wait for its replacement"
        ));
        wait_until_attached(&cluster, &replaced).await?;
        steps.done("replacement supervisors attach");
    }
    wait_for_supervisor_rollout(&cluster).await?;
    assert_spread(&cluster, &database, "supervisor restarts").await?;
    steps.done("supervisors spread after their restarts");

    // A stopping gateway hands its supervisors to the others the same way.
    cluster.restart_gateway().await?;
    steps.done("gateway rolling restart");
    assert_spread(&cluster, &database, "gateway rolling restart").await?;
    steps.done("supervisors spread after the gateway restart");
    Ok(())
}

/// Each pool sandbox's session runs on the gateway replica serving its
/// supervisor, and exec reaches it, after a gateway crash, a gateway rolling
/// restart, and a supervisor crash.
#[testkit::test]
async fn pool_sessions_follow_their_supervisors_gateway(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    require_gateway_replicas(&cluster).await?;
    let database = database(&cluster).await?;
    let mut steps = Steps::start();
    wait_until_attached(&cluster, &supervisor_pods(&cluster).await?).await?;
    steps.done("supervisors attach");

    let mut sandboxes = Vec::new();
    for index in 0..SANDBOXES {
        sandboxes.push(
            cx.sandbox(&format!("s{index}"))
                .command(["sleep", "infinity"])
                .create_ready()
                .await?,
        );
    }
    let mut routes = Vec::new();
    for sandbox in &sandboxes {
        routes.push(generation(&cluster, sandbox.name()).await?.route);
    }
    steps.done("sandboxes ready");
    let branches = assert_tree(&database, "start", &routes, &[]).await?;
    assert_exec("start", &sandboxes).await?;
    steps.done("sessions checked at start");

    let force = DeleteParams::default().grace_period(0);
    let crashed = vec![branches[0].supervisor_gateway.clone()];
    cluster
        .api::<Pod>()
        .delete(&crashed[0], &force)
        .await
        .kube_context(format!("force-delete gateway Pod {}", crashed[0]))?;
    cluster.wait_for_gateway_rollout().await?;
    steps.done("gateway crash and rollout");
    assert_tree(&database, "gateway crash", &routes, &crashed).await?;
    assert_exec("gateway crash", &sandboxes).await?;
    steps.done("sessions checked after the gateway crash");

    let restarted = gateway_pods(&cluster).await?;
    cluster.restart_gateway().await?;
    steps.done("gateway rolling restart");
    let branches = assert_tree(&database, "gateway rolling restart", &routes, &restarted).await?;
    assert_exec("gateway rolling restart", &sandboxes).await?;
    steps.done("sessions checked after the gateway rolling restart");

    let crashed = vec![branches[0].member.clone()];
    cluster
        .api::<Pod>()
        .delete(&crashed[0], &force)
        .await
        .kube_context(format!("force-delete supervisor Pod {}", crashed[0]))?;
    wait_for_supervisor_rollout(&cluster).await?;
    steps.done("supervisor crash and rollout");
    assert_tree(&database, "supervisor crash", &routes, &crashed).await?;
    assert_exec("supervisor crash", &sandboxes).await?;
    steps.done("sessions checked after the supervisor crash");
    Ok(())
}
