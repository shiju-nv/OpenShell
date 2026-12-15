// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned SPIFFE identities for shared supervisors against real SPIRE
//! (`ci/values-supervisor-spiffe.yaml`, with the `k3s-spire` fixture), as the
//! SPIRE agents serving the Broker API and the supervisors owning a sandbox
//! change.
//!
//! Each SPIRE agent behind the Broker Service issues a registered sandbox its
//! identity on a fresh acquisition, and so does an agent that replaced one
//! after the registration existed. When the supervisor owning a sandbox is
//! lost, its replacement adopts the same workload and identity, obtains a
//! new provider token though the old one is still cached, and the gateway
//! rejects the lost owner's unexpired bearer before contacting the token
//! service.
//!
//! The tests reroute the Broker Service, replace SPIRE agents, and kill
//! supervisor Pods, so they run only against a disposable gateway, one at a
//! time.

use std::collections::BTreeSet;
use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::{Pod, Service};
use kube_support::k8s_openapi::api::discovery::v1::EndpointSlice;
use kube_support::kube::api::{ListParams, Patch, PatchParams};
use kube_support::{Cluster, KubeResultExt as _, Steps};
use shared_supervisor_support::{
    counts_past, generation, kill_abruptly, main_process, supervisor_pods, wait_for_owner,
};
use spire_support::{
    BrokerProbe, Setup, Spire, assert_no_spiffe_access, assert_sandbox_holds_no_spiffe_material,
    call_until, claims, node_of,
};
use testkit::{Context, Error, Poll, Result, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The Service in front of the agents' Broker API.
const BROKER_SERVICE: &str = "spire-broker";
/// The label that narrows the Broker Service to one agent.
const TARGET_LABEL: &str = "openshell.ai/broker-target";

/// Narrow the Broker Service to agent `pod` and wait until it is the
/// Service's only endpoint.
async fn select_broker_agent(cluster: &Cluster, spire: &Spire, pod: &Pod) -> Result {
    let name = pod.metadata.name.clone().unwrap_or_default();
    let address = pod
        .status
        .as_ref()
        .and_then(|status| status.pod_ip.clone())
        .ok_or_else(|| Error::msg(format!("SPIRE agent {name} has no IP")))?;
    let label = serde_json::json!({"metadata": {"labels": {TARGET_LABEL: name}}});
    cluster
        .api_in::<Pod>(spire.namespace())
        .patch(&name, &PatchParams::default(), &Patch::Merge(label))
        .await
        .kube_context(format!("label SPIRE agent {name}"))?;
    let selector = serde_json::json!({"spec": {"selector": {TARGET_LABEL: name}}});
    cluster
        .api_in::<Service>(spire.namespace())
        .patch(
            BROKER_SERVICE,
            &PatchParams::default(),
            &Patch::Merge(selector),
        )
        .await
        .kube_context(format!("select {name} behind {BROKER_SERVICE}"))?;
    let slices = cluster.api_in::<EndpointSlice>(spire.namespace());
    let service_label = format!("kubernetes.io/service-name={BROKER_SERVICE}");
    poll_until(
        &format!("{BROKER_SERVICE} to select only {name}"),
        Duration::from_mins(1),
        Duration::from_secs(1),
        async || {
            let addresses: Vec<String> = slices
                .list(&ListParams::default().labels(&service_label))
                .await
                .kube_context(format!("list the EndpointSlices of {BROKER_SERVICE}"))?
                .items
                .into_iter()
                .flat_map(|slice| slice.endpoints)
                .filter(|endpoint| {
                    endpoint
                        .conditions
                        .as_ref()
                        .and_then(|conditions| conditions.ready)
                        != Some(false)
                })
                .flat_map(|endpoint| endpoint.addresses)
                .collect();
            Ok(if addresses == [address.clone()] {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("endpoints {addresses:?}"))
            })
        },
    )
    .await
}

/// Put the Broker Service back in front of every agent.
async fn restore_broker_service(services: &kube_support::kube::Api<Service>) -> Result {
    let selector = serde_json::json!({"spec": {"selector": {TARGET_LABEL: null}}});
    services
        .patch(
            BROKER_SERVICE,
            &PatchParams::default(),
            &Patch::Merge(selector),
        )
        .await
        .kube_context(format!("restore the selector of {BROKER_SERVICE}"))?;
    Ok(())
}

/// Each agent behind the Broker Service issues a registered sandbox its
/// identity on a fresh acquisition, including an agent that replaced one
/// after the sandbox's entry existed: it recovers the registration through
/// the shared parent without operator re-registration. A random Service
/// connection is insufficient evidence that every backend can authenticate
/// and issue the same registered identity.
#[testkit::test]
async fn every_broker_agent_issues_a_registered_sandbox_its_identity(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let setup = Setup::start(cx).await?;
    let (cluster, spire) = (&setup.cluster, &setup.spire);
    let sandbox = setup.registered_sandbox(cx, "spa").await?;

    let mut agents = spire.agents(cluster).await?;
    let nodes: BTreeSet<_> = agents.iter().map(node_of).collect();
    testkit::ensure!(
        nodes.len() >= spire.min_agents(),
        "expected {} Broker nodes, found {nodes:?}",
        spire.min_agents()
    );
    let services = cluster.api_in::<Service>(spire.namespace());
    let restore = services.clone();
    cx.on_cleanup(format!("restore {BROKER_SERVICE}"), async move || {
        restore_broker_service(&restore).await
    });
    let initial_agents = agents.len();
    for index in 0..=initial_agents {
        if index == initial_agents {
            let last = agents
                .last()
                .ok_or_else(|| Error::msg("no SPIRE agents"))?
                .clone();
            agents.push(spire.replace_agent(cluster, &last).await?);
        }
        let pod = &agents[index];
        select_broker_agent(cluster, spire, pod).await?;
        setup.fresh_acquisition(&sandbox).await?;
        eprintln!(
            "Broker acquisition succeeded through {} on {}",
            pod.metadata.name.as_deref().unwrap_or_default(),
            node_of(pod)
        );
    }
    restore_broker_service(&services).await
}

/// A warmed broker cache cannot bypass an ownership epoch change. The
/// replacement of a lost supervisor adopts the same workload and identity,
/// obtains a new provider token, and the gateway rejects the previous
/// owner's still-unexpired bearer.
#[testkit::test]
async fn supervisor_failover_fences_the_lost_owners_broker_bearer(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let setup = Setup::start(cx).await?;
    let cluster = &setup.cluster;
    let members = supervisor_pods(cluster).await?;
    testkit::ensure!(
        members.len() >= 2,
        "failover needs two supervisor members, found {members:?}"
    );
    let sandbox = setup.registered_sandbox(cx, "spf").await?;
    let id = sandbox.id().to_string();
    let saw = Setup::saw(&sandbox);

    let before = generation(cluster, sandbox.name()).await?;
    let owner = wait_for_owner(cluster, &before.route).await?;
    let process = main_process(&sandbox).await?;
    let probe = BrokerProbe::capture(cluster, &id).await?;
    let (old_token, lifetime) = probe
        .access_token()
        .await
        .map_err(|code| Error::msg(format!("warm the broker's credential cache: {code:?}")))?;
    let cache_expires = tokio::time::Instant::now() + lifetime;
    let exchange_count = setup.tokens.exchanges().len();
    let mut steps = Steps::start();
    let killed = kill_abruptly(cluster, &owner).await?;
    steps.done(&format!("supervisor {owner} killed: {killed}"));

    let failover = killed.failover(cluster, &before.route).await?;
    let (replacement, term) = (failover.replacement, failover.takeover.term);
    steps.done(&format!(
        "{replacement} admits {} {:?} after the kill, term {term}",
        sandbox.name(),
        failover.after
    ));
    testkit::ensure!(
        term > probe.epoch,
        "takeover must advance the credential epoch past {}, got {term}",
        probe.epoch
    );
    counts_past(&sandbox, &process).await?;
    let after = generation(cluster, sandbox.name()).await?;
    testkit::ensure!(
        after == before,
        "the takeover must keep the generation: {before:?} became {after:?}"
    );

    call_until(&sandbox, setup.target.port(), &saw).await?;
    testkit::ensure!(
        tokio::time::Instant::now() < cache_expires,
        "the old cache entry must still be live, so TTL expiry cannot explain the fresh exchange"
    );
    let identity = setup.spiffe_id(&sandbox);
    testkit::ensure!(
        setup.tokens.exchanges()[exchange_count..]
            .iter()
            .any(|exchange| !exchange.intermediate && exchange.assertion_subject == identity),
        "the new owner must acquire a provider token for the unchanged sandbox identity"
    );
    testkit::ensure!(
        setup
            .target
            .seen_token(&saw)
            .is_some_and(|token| token != format!("Bearer {old_token}")),
        "the provider request must not reuse the previous epoch's cached token"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| Error::msg(error.to_string()))?
        .as_secs();
    testkit::ensure!(
        claims(probe.bearer())["exp"]
            .as_u64()
            .is_some_and(|expiry| expiry > now),
        "the stale bearer must still be unexpired, so expiry cannot explain its rejection"
    );
    let exchanges_before_rejection = setup.tokens.exchanges().len();
    let code = match probe.access_token().await {
        Ok(_) => return Err(Error::msg("the broker accepted the old owner's bearer")),
        Err(code) => code,
    };
    testkit::ensure!(
        code == testkit::GrpcCode::Unauthenticated,
        "the old owner's bearer must be unauthenticated, got {code:?}"
    );
    testkit::ensure!(
        setup.tokens.exchanges().len() == exchanges_before_rejection,
        "reject the old owner before contacting the token service"
    );
    let pod = cluster
        .get_in::<Pod>(cluster.namespace(), &replacement)
        .await?;
    assert_no_spiffe_access(&pod)?;
    assert_sandbox_holds_no_spiffe_material(&sandbox).await?;
    steps.done(&format!(
        "takeover preserved {id}: owner {owner} -> {replacement}, epoch {} -> {term}",
        probe.epoch
    ));
    Ok(())
}
