// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned SPIFFE identities for shared supervisors against real SPIRE
//! (`ci/values-supervisor-spiffe.yaml`, with the `k3s-spire` fixture).
//!
//! What changes the gateway or SPIRE for every sandbox, such as replacing
//! agents or killing supervisors, is in the `destructive` family.

use std::collections::BTreeSet;
use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::{Pod, ServiceAccount};
use kube_support::k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube_support::kube::api::{ListParams, PostParams};
use kube_support::{Cluster, KubeResultExt as _};
use shared_supervisor_support::{SUPERVISOR_COMPONENT, generation};
use spire_support::{
    DENIED, Exchange, ID_PREFIX, Setup, assert_no_spiffe_access,
    assert_sandbox_holds_no_spiffe_material, call, call_until,
};
use testkit::{Context, Error, Result};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The label of sandbox workload Pods.
const WORKLOAD_SELECTOR: &str = "openshell.ai/boundary-role=workload";
/// The fixture's workload X.509-SVID TTL is 30 seconds.
const SVID_EXPIRY: Duration = Duration::from_secs(35);

/// Subjects of the final exchanges, which issue a sandbox its provider token.
fn finals(exchanges: &[Exchange]) -> Vec<String> {
    exchanges
        .iter()
        .filter(|exchange| !exchange.intermediate)
        .map(|exchange| exchange.assertion_subject.clone())
        .collect()
}

/// The gateway mounts no host path and needs no supplemental groups, so the
/// API server admits its Pod into a namespace that enforces the `restricted`
/// Pod Security Standard.
async fn expect_gateway_admitted_as_restricted(cx: &Context, cluster: &Cluster) -> Result {
    let namespace = cx.name("admit");
    cluster
        .create_namespace(
            cx,
            &namespace,
            &[("pod-security.kubernetes.io/enforce", "restricted")],
        )
        .await?;
    let pods = cluster.gateway_pods().await?;
    testkit::ensure!(!pods.is_empty(), "no gateway Pods");
    let mut accounts = BTreeSet::new();
    for pod in pods {
        let name = pod.metadata.name.clone().unwrap_or_default();
        let spec = pod
            .spec
            .ok_or_else(|| Error::msg(format!("gateway Pod {name} has no spec")))?;
        testkit::ensure!(
            spec.volumes
                .iter()
                .flatten()
                .all(|volume| volume.host_path.is_none()),
            "gateway Pod {name} must not mount a host path"
        );
        testkit::ensure!(
            spec.security_context
                .as_ref()
                .and_then(|context| context.supplemental_groups.as_ref())
                .is_none(),
            "gateway Pod {name} must not require supplemental groups"
        );
        let account = spec
            .service_account_name
            .clone()
            .unwrap_or_else(|| "default".into());
        if account != "default" && accounts.insert(account.clone()) {
            let service_account = ServiceAccount {
                metadata: ObjectMeta {
                    name: Some(account.clone()),
                    ..ObjectMeta::default()
                },
                ..ServiceAccount::default()
            };
            cluster
                .api_in::<ServiceAccount>(&namespace)
                .create(&PostParams::default(), &service_account)
                .await
                .kube_context(format!("create ServiceAccount {account} in {namespace}"))?;
        }
        let probe = Pod {
            metadata: ObjectMeta {
                name: Some("gateway-admission".into()),
                ..ObjectMeta::default()
            },
            spec: Some(spec),
            ..Pod::default()
        };
        let dry_run = PostParams {
            dry_run: true,
            ..PostParams::default()
        };
        cluster
            .api_in::<Pod>(&namespace)
            .create(&dry_run, &probe)
            .await
            .kube_context(format!(
                "admit the spec of gateway Pod {name} into restricted namespace {namespace}"
            ))?;
    }
    Ok(())
}

/// No shared supervisor or sandbox workload Pod has a SPIFFE socket, SPIRE
/// mount, or SPIFFE environment.
async fn expect_no_spiffe_access(cluster: &Cluster) -> Result {
    let supervisors = cluster
        .api::<Pod>()
        .list(&ListParams::default().labels(SUPERVISOR_COMPONENT))
        .await
        .kube_context("list shared supervisor Pods")?
        .items;
    testkit::ensure!(!supervisors.is_empty(), "no shared supervisor Pods");
    let workloads = kube_support::kube::Api::<Pod>::all(cluster.client().clone())
        .list(&ListParams::default().labels(WORKLOAD_SELECTOR))
        .await
        .kube_context("list sandbox workload Pods")?
        .items;
    testkit::ensure!(!workloads.is_empty(), "no sandbox workload Pods");
    for pod in supervisors.iter().chain(&workloads) {
        assert_no_spiffe_access(pod)?;
    }
    Ok(())
}

/// A shared supervisor acts as each sandbox's registered identity, and only
/// that identity, to obtain its provider token. Neither the gateway, the
/// supervisors, nor the sandboxes hold SPIFFE material. A restarted sandbox
/// acquires under the same identity; one recreated under the same name is a
/// new sandbox, which the old registration does not cover.
#[testkit::test]
#[allow(clippy::too_many_lines)]
async fn shared_supervisor_acts_as_each_sandboxs_stable_spiffe_identity(
    cx: &mut Context,
) -> Result {
    cx.expect_compute_driver("kubernetes").await?;
    let setup = Setup::start(cx).await?;
    let (cluster, tokens, port) = (&setup.cluster, &setup.tokens, setup.target.port());

    let (alpha, beta) = futures::try_join!(setup.sandbox(cx, "spa"), setup.sandbox(cx, "spb"))?;

    // Without a registration entry the shared supervisor has no identity to
    // act as, and never falls back to its own.
    let seen = call(&alpha, port).await?;
    testkit::ensure!(seen == DENIED, "an unregistered sandbox saw {seen}");
    testkit::ensure!(
        tokens.exchanges().is_empty(),
        "an unregistered sandbox reached the token service: {:?}",
        tokens.exchanges()
    );

    expect_gateway_admitted_as_restricted(cx, cluster).await?;

    setup.register(cx, &alpha).await?;
    setup.register(cx, &beta).await?;
    call_until(&alpha, port, &Setup::saw(&alpha)).await?;
    call_until(&beta, port, &Setup::saw(&beta)).await?;
    let identities = [setup.spiffe_id(&alpha), setup.spiffe_id(&beta)];
    // A retried exchange may repeat an identity, but only these two appear.
    let exchanges = tokens.exchanges();
    let subjects = finals(&exchanges);
    testkit::ensure!(
        subjects.iter().cloned().collect::<BTreeSet<_>>() == BTreeSet::from(identities.clone()),
        "final exchange subjects: {subjects:?}"
    );
    // The gateway asked for intermediate tokens for exactly those identities,
    // with its own identity rather than a sandbox's.
    for exchange in exchanges.iter().filter(|exchange| exchange.intermediate) {
        testkit::ensure!(
            identities.contains(&exchange.audience),
            "unexpected intermediate audience {exchange:?}"
        );
        testkit::ensure!(
            !exchange.assertion_subject.starts_with(ID_PREFIX),
            "the gateway presented a sandbox identity: {exchange:?}"
        );
    }
    expect_no_spiffe_access(cluster).await?;
    assert_sandbox_holds_no_spiffe_material(&alpha).await?;
    assert_sandbox_holds_no_spiffe_material(&beta).await?;

    // Let the credential used for the first acquisition expire before
    // forcing a new one, so success needs rotated Workload API material.
    tokio::time::sleep(SVID_EXPIRY).await;

    // A restart is a new generation with a new sandbox instance and an empty
    // cache, and it acquires under the same SPIFFE ID.
    let route = generation(cluster, alpha.name()).await?.route;
    alpha.stop().await?;
    alpha.start().await?;
    let restarted = generation(cluster, alpha.name()).await?.route;
    testkit::ensure!(
        restarted != route,
        "the restart kept instance route {route}"
    );
    let before_restart = finals(&tokens.exchanges()).len();
    call_until(&alpha, port, &Setup::saw(&alpha)).await?;
    let after_restart = finals(&tokens.exchanges());
    testkit::ensure!(
        after_restart.len() > before_restart,
        "the restarted generation reused an earlier generation's token"
    );
    testkit::ensure!(
        after_restart[before_restart..]
            .iter()
            .all(|subject| *subject == identities[0]),
        "final exchange subjects after the restart: {:?}",
        &after_restart[before_restart..]
    );
    let seen = call(&beta, port).await?;
    testkit::ensure!(
        seen == Setup::saw(&beta),
        "{} saw {seen} after {} restarted",
        beta.name(),
        alpha.name()
    );

    // A sandbox recreated under the same name is a new sandbox with a new
    // identity; the old registration does not apply to it.
    let alpha_id = alpha.id().to_string();
    alpha.delete().await?;
    let recreated = setup.sandbox(cx, "spa").await?;
    testkit::ensure!(
        recreated.id() != alpha_id,
        "the recreated sandbox kept ID {alpha_id}"
    );
    let before_recreate = tokens.exchanges().len();
    let seen = call(&recreated, port).await?;
    testkit::ensure!(
        seen == DENIED,
        "the old registration applied to the recreated sandbox: saw {seen}"
    );
    testkit::ensure!(
        tokens.exchanges().len() == before_recreate,
        "the unregistered recreated sandbox reached the token service"
    );
    setup.register(cx, &recreated).await?;
    call_until(&recreated, port, &Setup::saw(&recreated)).await?;
    let after_recreate = finals(&tokens.exchanges()[before_recreate..]);
    let identity = setup.spiffe_id(&recreated);
    testkit::ensure!(
        !after_recreate.is_empty() && after_recreate.iter().all(|subject| *subject == identity),
        "final exchange subjects after the recreate: {after_recreate:?}"
    );
    assert_sandbox_holds_no_spiffe_material(&recreated).await?;

    // Identifiers only: the exchanges' tokens are never printed.
    for exchange in tokens.exchanges() {
        eprintln!(
            "token exchange: intermediate={} assertion_subject={} audience={}",
            exchange.intermediate, exchange.assertion_subject, exchange.audience
        );
    }
    Ok(())
}
