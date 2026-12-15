// SPDX-License-Identifier: Apache-2.0

//! Node-local Broker access (`ci/values-supervisor-spiffe-node-local.yaml`,
//! with the `k3s-spire-node-local` fixture): the gateway reaches the SPIRE
//! agent on its own node, with no Broker Service in front of the agents.
//!
//! As the gateway moves to each node, a registered sandbox acquires its
//! identity on a fresh acquisition with TCP 8443 restricted to the gateway's
//! current node, and again after the local agent is replaced.
//!
//! Relocation needs two nodes or more. The tmachine k3s environments run one
//! node, so `tests/suites/unsupported.yaml` skips it in CI (#6249).
//!
//! The test moves the gateway between nodes and replaces SPIRE agents, so
//! it runs only against a disposable gateway.

use std::collections::BTreeSet;

use kube_support::k8s_openapi::api::core::v1::{Pod, Service};
use kube_support::k8s_openapi::api::networking::v1::NetworkPolicy;
use kube_support::kube::Api;
use kube_support::kube::api::{Patch, PatchParams};
use kube_support::{
    Cluster, KubeResultExt as _, WorkloadKind, delete_ignoring_missing, is_running,
    wait_until_serving,
};
use shared_supervisor_support::{supervisor_pods, wait_until_attached};
use spire_support::{Setup, Spire, node_of};
use testkit::{Context, Error, Result, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const BROKER_SERVICE: &str = "spire-broker";
const BROKER_PORT: i32 = 8443;
const POLICY: &str = "e2e-node-local-broker";
const FIELD_MANAGER: &str = "openshell-e2e";

/// The one running gateway Pod.
async fn gateway_pod(cluster: &Cluster) -> Result<Pod> {
    let pods: Vec<Pod> = cluster
        .gateway_pods()
        .await?
        .into_iter()
        .filter(is_running)
        .collect();
    let [pod] = <[Pod; 1]>::try_from(pods).map_err(|pods| {
        Error::msg(format!(
            "expected one active gateway Pod, found {}",
            pods.len()
        ))
    })?;
    Ok(pod)
}

/// Allow the gateway TCP 8443 only to `ip`, leaving every other port open.
async fn restrict_broker_to_node(cluster: &Cluster, ip: &str) -> Result {
    let ip: std::net::IpAddr = ip
        .parse()
        .map_err(|error| Error::msg(format!("gateway node IP {ip}: {error}")))?;
    let cidr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
    let policy = serde_json::json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": POLICY},
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "openshell"}},
            "policyTypes": ["Egress"],
            "egress": [
                {"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": BROKER_PORT}]},
                {"ports": [
                    {"protocol": "TCP", "port": 1, "endPort": BROKER_PORT - 1},
                    {"protocol": "TCP", "port": BROKER_PORT + 1, "endPort": 65535},
                ]},
                {"ports": [{"protocol": "UDP"}]},
            ],
        },
    });
    cluster
        .api::<NetworkPolicy>()
        .patch(
            POLICY,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(policy),
        )
        .await
        .kube_context(format!("apply NetworkPolicy {POLICY}"))?;
    Ok(())
}

/// Pin the gateway to `node`, wait until it runs there, the CLI reaches it,
/// and every supervisor is attached to it again.
async fn relocate_gateway(cx: &Context, cluster: &Cluster, node: &str) -> Result {
    if node_of(&gateway_pod(cluster).await?) == node {
        return Ok(());
    }
    let patch = serde_json::json!({"spec": {"template": {"spec": {
        "nodeSelector": {"kubernetes.io/hostname": node},
    }}}});
    cluster
        .patch_gateway(patch)
        .await
        .context(format!("pin the gateway to {node}"))?;
    wait_until_serving(cx).await?;
    wait_until_attached(cluster, &supervisor_pods(cluster).await?).await
}

/// Put the gateway back on any node and lift the Broker restriction.
async fn restore(cluster: &Cluster) -> Result {
    delete_ignoring_missing(&cluster.api::<NetworkPolicy>(), POLICY).await?;
    let patch = serde_json::json!({"spec": {"template": {"spec": {
        "nodeSelector": {"kubernetes.io/hostname": null},
    }}}});
    cluster
        .patch_gateway(patch)
        .await
        .context("unpin the gateway")
}

/// With no Broker Service, a registered sandbox acquires its identity
/// through the agent on the gateway's node, wherever the gateway runs, and
/// after that agent is replaced.
#[testkit::test]
async fn node_local_broker_follows_the_gateway_across_nodes(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let spire = Spire::from_env()?;
    let broker = Api::<Service>::namespaced(cluster.client().clone(), spire.namespace())
        .get_opt(BROKER_SERVICE)
        .await
        .kube_context(format!("get Service {BROKER_SERVICE}"))?;
    testkit::ensure!(
        broker.is_none(),
        "node-local mode must not create a Broker Service"
    );
    let agents = spire.agents(&cluster).await?;
    let nodes: BTreeSet<String> = agents.iter().map(|pod| node_of(pod).to_string()).collect();
    testkit::ensure!(
        nodes.len() >= spire.min_agents().max(2),
        "node-local relocation needs {} Broker nodes, found {nodes:?}",
        spire.min_agents().max(2)
    );
    let workload = cluster.gateway_workload().await?;
    testkit::ensure!(
        workload.kind == WorkloadKind::Deployment,
        "node-local relocation requires an external-database gateway Deployment, not {workload:?}"
    );

    let setup = Setup::start(cx).await?;
    let sandbox = setup.registered_sandbox(cx, "spn").await?;
    let cleanup = cluster.clone();
    cx.on_cleanup("restore the gateway's placement", async move || {
        restore(&cleanup).await
    });

    for node in &nodes {
        relocate_gateway(cx, &cluster, node).await?;
        let gateway = gateway_pod(&cluster).await?;
        testkit::ensure!(
            node_of(&gateway) == node,
            "the gateway runs on {}, not {node}",
            node_of(&gateway)
        );
        let reads_node_ip = gateway
            .spec
            .as_ref()
            .and_then(|spec| spec.containers.first())
            .and_then(|container| container.env.as_ref())
            .into_iter()
            .flatten()
            .any(|env| {
                env.name == "OPENSHELL_NODE_IP"
                    && env
                        .value_from
                        .as_ref()
                        .and_then(|source| source.field_ref.as_ref())
                        .is_some_and(|field| field.field_path == "status.hostIP")
            });
        testkit::ensure!(
            reads_node_ip,
            "the gateway must read OPENSHELL_NODE_IP from status.hostIP"
        );
        let host_ip = gateway
            .status
            .as_ref()
            .and_then(|status| status.host_ip.clone())
            .ok_or_else(|| Error::msg("the gateway Pod has no host IP"))?;
        restrict_broker_to_node(&cluster, &host_ip).await?;
        setup.fresh_acquisition(&sandbox).await?;
        eprintln!("Node-local Broker acquisition succeeded with gateway on {node}");
    }

    let gateway_node = node_of(&gateway_pod(&cluster).await?).to_string();
    let local = spire
        .agents(&cluster)
        .await?
        .into_iter()
        .find(|pod| node_of(pod) == gateway_node)
        .ok_or_else(|| Error::msg(format!("no SPIRE agent on {gateway_node}")))?;
    spire.replace_agent(&cluster, &local).await?;
    setup.fresh_acquisition(&sandbox).await?;
    eprintln!("Node-local Broker acquisition succeeded after local agent replacement");
    Ok(())
}
