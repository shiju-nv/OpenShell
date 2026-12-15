// SPDX-License-Identifier: Apache-2.0

//! One shared supervisor per node (`supervisor_topology = "node"`,
//! `ci/values-supervisor-node.yaml`) on a cluster of at least two nodes.
//!
//! Each sandbox is pinned to, and served by, the supervisor on its
//! workload's node. A replaced node supervisor re-adopts its node's running
//! workload, and the gateway refuses a supervisor that claims another node's
//! member ID.
//!
//! The tests need two nodes or more. The tmachine k3s environments run one
//! node, so `tests/suites/unsupported.yaml` skips them in CI (#6249).
//!
//! They cordon nodes, delete supervisor Pods, and start a forged supervisor,
//! so they run only against a disposable gateway.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::{EnvVar, Node, Pod};
use kube_support::k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube_support::kube::api::{DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube_support::{Cluster, KubeResultExt as _, delete_ignoring_missing, is_running};
use shared_supervisor_support::{
    ATTACH_TIMEOUT, ATTACHED, SUPERVISOR_COMPONENT, SUPERVISOR_CONTAINER, counts_past, create,
    expect_host_reachable, generation, main_process, owner_of, policy, start_host, supervisor_logs,
    wait_for_owner, wait_until_attached,
};
use testkit::{Context, Error, Poll, Result, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Bound on a deleted node supervisor's replacement starting, attaching, and
/// re-adopting its node's instances.
const READOPT_DEADLINE: Duration = Duration::from_mins(3);
/// What the gateway answers a supervisor whose member ID is not its node.
const MEMBER_MISMATCH: &str = "is not the node its identity token proves";
const MEMBER_ID_ENV: &str = "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID";
const FORGED_POD: &str = "openshell-e2e-forged-supervisor";

/// Running supervisor Pods by name, with the node each runs on.
async fn supervisor_nodes(cluster: &Cluster) -> Result<BTreeMap<String, String>> {
    Ok(cluster
        .api::<Pod>()
        .list(&ListParams::default().labels(SUPERVISOR_COMPONENT))
        .await
        .kube_context("list shared supervisor Pods")?
        .items
        .into_iter()
        .filter(|pod| pod.metadata.deletion_timestamp.is_none() && is_running(pod))
        .filter_map(|pod| Some((pod.metadata.name?, pod.spec?.node_name?)))
        .collect())
}

/// Cordon or uncordon `node`.
async fn set_unschedulable(cluster: &Cluster, node: &str, unschedulable: bool) -> Result {
    cluster
        .cluster_api::<Node>()
        .patch(
            node,
            &PatchParams::default(),
            &Patch::Merge(serde_json::json!({"spec": {"unschedulable": unschedulable}})),
        )
        .await
        .kube_context(format!("set {node} unschedulable={unschedulable}"))?;
    Ok(())
}

/// Each sandbox runs under its own node's supervisor, and restarting one
/// node's supervisor re-adopts that node's running workload while the other
/// node's sandbox keeps its owner.
#[testkit::test]
async fn each_workload_is_served_by_its_own_nodes_supervisor(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let nodes = supervisor_nodes(&cluster).await?;
    let distinct: BTreeSet<&String> = nodes.values().collect();
    testkit::ensure!(
        distinct.len() >= 2,
        "the node topology needs supervisors on at least two nodes: {nodes:?}"
    );
    wait_until_attached(&cluster, &nodes.keys().cloned().collect::<Vec<_>>()).await?;
    let endpoint = start_host().await?;
    let policy = policy(endpoint.port);

    // The first sandbox lands wherever the scheduler puts it; the second is
    // kept off that node so the two run on different nodes.
    let first = create(cx, "first", policy.clone()).await?;
    let first_generation = generation(&cluster, first.name()).await?;
    let first_node = first_generation
        .workload_node
        .clone()
        .ok_or_else(|| Error::msg(format!("{} is not scheduled", first.name())))?;
    set_unschedulable(&cluster, &first_node, true).await?;
    let uncordon = cluster.clone();
    let cordoned = first_node.clone();
    cx.on_cleanup(format!("uncordon {first_node}"), async move || {
        set_unschedulable(&uncordon, &cordoned, false).await
    });
    let second = create(cx, "second", policy).await;
    set_unschedulable(&cluster, &first_node, false).await?;
    let second = second?;
    let second_generation = generation(&cluster, second.name()).await?;
    let second_node = second_generation
        .workload_node
        .clone()
        .ok_or_else(|| Error::msg(format!("{} is not scheduled", second.name())))?;
    testkit::ensure!(
        first_node != second_node,
        "both sandboxes run on {first_node}"
    );

    let mut owners = Vec::new();
    for (sandbox, sandbox_generation, node) in [
        (&first, &first_generation, &first_node),
        (&second, &second_generation, &second_node),
    ] {
        testkit::ensure!(
            sandbox_generation.member.as_ref() == Some(node),
            "{} records {:?} as its member, not its workload's node {node}",
            sandbox.name(),
            sandbox_generation.member
        );
        let owner = wait_for_owner(&cluster, &sandbox_generation.route).await?;
        testkit::ensure!(
            nodes.get(&owner) == Some(node),
            "{} is served by {owner}, not by the supervisor on {node}",
            sandbox.name()
        );
        expect_host_reachable(sandbox, endpoint.port).await?;
        owners.push(owner);
    }
    let [first_owner, second_owner]: [String; 2] = owners
        .try_into()
        .map_err(|owners| Error::msg(format!("expected two owners: {owners:?}")))?;

    // Restarting the first node's supervisor re-adopts its running workload
    // on the same node; the other node's sandbox keeps its owner.
    let before = main_process(&first).await?;
    cluster
        .api::<Pod>()
        .delete(&first_owner, &DeleteParams::default())
        .await
        .kube_context(format!("delete supervisor Pod {first_owner}"))?;
    let replacement = poll_until(
        &format!("a supervisor to replace {first_owner} on {first_node}"),
        READOPT_DEADLINE,
        Duration::from_secs(1),
        async || {
            Ok(
                match supervisor_nodes(&cluster)
                    .await?
                    .into_iter()
                    .find(|(pod, node)| *pod != first_owner && *node == first_node)
                {
                    Some((pod, _)) => Poll::Ready(pod),
                    None => Poll::Pending(String::new()),
                },
            )
        },
    )
    .await?;
    wait_until_attached(&cluster, std::slice::from_ref(&replacement)).await?;
    poll_until(
        &format!("{replacement} to re-adopt {}", first_generation.route),
        READOPT_DEADLINE,
        Duration::from_secs(1),
        async || {
            Ok(match owner_of(&cluster, &first_generation.route).await? {
                Some(owner) if owner == replacement => Poll::Ready(()),
                owner => Poll::Pending(format!("owner: {owner:?}")),
            })
        },
    )
    .await?;
    counts_past(&first, &before).await?;
    let after = generation(&cluster, first.name()).await?;
    testkit::ensure!(
        after == first_generation,
        "{} changed generation: {first_generation:?} became {after:?}",
        first.name()
    );
    expect_host_reachable(&first, endpoint.port).await?;
    let second_now = owner_of(&cluster, &second_generation.route).await?;
    testkit::ensure!(
        second_now.as_ref() == Some(&second_owner),
        "{} moved from {second_owner} to {second_now:?}",
        second.name()
    );
    Ok(())
}

/// A copy of a genuine supervisor Pod that claims another node's member ID
/// is refused, and the claimed node's own supervisor stays attached.
#[testkit::test]
async fn a_supervisor_claiming_another_nodes_member_id_is_refused(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let nodes = supervisor_nodes(&cluster).await?;
    let mut by_node: BTreeMap<&String, &String> = BTreeMap::new();
    for (pod, node) in &nodes {
        by_node.entry(node).or_insert(pod);
    }
    let mut pairs = by_node.into_iter();
    let (Some((node, pod)), Some((other_node, other_pod))) = (pairs.next(), pairs.next()) else {
        return Err(Error::msg(format!(
            "the node topology needs supervisors on at least two nodes: {nodes:?}"
        )));
    };
    wait_until_attached(&cluster, &[pod.clone(), other_pod.clone()]).await?;

    // A copy of the genuine supervisor Pod on `node`: the same ServiceAccount,
    // shared supervisor token, and identity token, but the other node's
    // member ID and labels no Service or DaemonSet selects.
    let genuine = cluster.get_in::<Pod>(cluster.namespace(), pod).await?;
    let mut spec = genuine
        .spec
        .ok_or_else(|| Error::msg(format!("{pod} has no spec")))?;
    let member = spec
        .containers
        .iter_mut()
        .find(|container| container.name == SUPERVISOR_CONTAINER)
        .and_then(|container| container.env.as_mut())
        .into_iter()
        .flatten()
        .find(|env| env.name == MEMBER_ID_ENV)
        .ok_or_else(|| Error::msg(format!("{pod} sets no {MEMBER_ID_ENV}")))?;
    *member = EnvVar {
        name: MEMBER_ID_ENV.to_string(),
        value: Some(other_node.clone()),
        ..EnvVar::default()
    };
    let forged = Pod {
        metadata: ObjectMeta {
            name: Some(FORGED_POD.to_string()),
            labels: Some(BTreeMap::from([(
                "app.kubernetes.io/name".to_string(),
                FORGED_POD.to_string(),
            )])),
            ..ObjectMeta::default()
        },
        spec: Some(spec),
        ..Pod::default()
    };
    let cleanup = cluster.clone();
    cx.on_cleanup(format!("delete Pod {FORGED_POD}"), async move || {
        delete_ignoring_missing(&cleanup.api::<Pod>(), FORGED_POD).await
    });
    cluster
        .api::<Pod>()
        .create(&PostParams::default(), &forged)
        .await
        .kube_context(format!("create Pod {FORGED_POD}"))?;

    poll_until(
        &format!("the gateway to refuse {FORGED_POD}, on {node} claiming {other_node}"),
        ATTACH_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let logs = supervisor_logs(&cluster, FORGED_POD)
                .await
                .unwrap_or_default();
            testkit::ensure!(
                !logs.contains(ATTACHED),
                "the gateway accepted a supervisor on {node} claiming {other_node}:\n{logs}"
            );
            Ok(if logs.contains(MEMBER_MISMATCH) {
                Poll::Ready(())
            } else {
                Poll::Pending(logs)
            })
        },
    )
    .await?;
    // The genuine member of the claimed node stays attached.
    wait_until_attached(&cluster, std::slice::from_ref(other_pod)).await
}
