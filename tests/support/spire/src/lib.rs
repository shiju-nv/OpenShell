// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned SPIFFE identities against real SPIRE: the SPIRE fixture the
//! `k3s-spire` installers stage (`tests/tmachine/ansible/playbooks/k3s-spire.yaml`),
//! an RFC 8693 token service and protected target on the test host, a
//! provider whose bearer credential comes from that exchange, and the
//! registration entries that give a sandbox its identity.
//!
//! The fixture publishes:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_SPIRE_NAMESPACE` | The namespace of the `spire` Helm release, whose agents serve the Broker API |
//! | `OPENSHELL_TEST_SPIRE_MIN_AGENTS` | How many nodes, at least, run a Broker agent |
//!
//! The gateway reaches the token service through a selectorless Service in
//! front of the node's address, since it accepts plain HTTP only for
//! in-cluster Service names. The environment has one node, which runs the
//! tests and their host servers.

use std::time::Duration;

use base64::Engine as _;
use kube_support::k8s_openapi::api::core::v1::Pod;
use kube_support::kube::api::{DeleteParams, ListParams};
use kube_support::{Cluster, KubeResultExt as _, is_ready};
use testkit::{Error, Poll, Result, poll_until};

mod broker_probe;
mod expose;
mod registration;
mod sandbox;
mod setup;
mod token_service;

pub use broker_probe::BrokerProbe;
pub use expose::expose_token_service;
pub use registration::{assert_no_spiffe_access, gateway_id, register};
pub use sandbox::{DENIED, assert_sandbox_holds_no_spiffe_material, call, call_until};
pub use setup::Setup;
pub use token_service::{Exchange, Target, TokenService, profile};

pub const SPIRE_NAMESPACE_ENV: &str = "OPENSHELL_TEST_SPIRE_NAMESPACE";
pub const SPIRE_MIN_AGENTS_ENV: &str = "OPENSHELL_TEST_SPIRE_MIN_AGENTS";
/// Matches `ci/values-spire-broker-stack.yaml`.
pub const TRUST_DOMAIN: &str = "openshell.local";
/// Matches `ci/values-supervisor-spiffe.yaml`.
pub const ID_PREFIX: &str = "spiffe://openshell.local/openshell";
/// The SPIRE agent Pods.
pub const AGENT_SELECTOR: &str = "app.kubernetes.io/name=agent,app.kubernetes.io/instance=spire";
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The provider credential holding the stored user token.
pub const SUBJECT_TOKEN: &str = "subject_token";
/// Label on the registration entries a test creates, with the test's run ID.
pub(crate) const ENTRY_LABEL: &str = "openshell.ai/e2e-spire-run";
pub(crate) const LAUNCH_SECRET_COMPONENT: &str = "openshell.ai/component=supervisor-bootstrap";
/// Bound on SPIRE propagating a new entry to its agents, and on a restarted
/// sandbox instance becoming ready.
pub const CALL_TIMEOUT: Duration = Duration::from_mins(2);

/// The SPIFFE ID the gateway acts as for `sandbox_id`.
pub fn spiffe_id(gateway_id: &str, sandbox_id: &str) -> String {
    format!("{ID_PREFIX}/gateway/{gateway_id}/sandbox/{sandbox_id}")
}

/// Stable registration parent shared by every eligible Broker agent.
pub fn broker_agent_parent_id() -> String {
    format!("spiffe://{TRUST_DOMAIN}/openshell/broker-agents")
}

/// Claims of a JWT, decoded for observation only.
pub fn claims(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// The SPIRE release the environment runs.
#[derive(Clone)]
pub struct Spire {
    namespace: String,
    min_agents: usize,
}

impl Spire {
    pub fn from_env() -> Result<Self> {
        let namespace = testkit::required_env(
            SPIRE_NAMESPACE_ENV,
            "the namespace of the SPIRE release serving the Broker API",
        )?;
        let min_agents = testkit::required_env(
            SPIRE_MIN_AGENTS_ENV,
            "how many nodes, at least, run a Broker agent",
        )?;
        let min_agents = min_agents
            .parse()
            .map_err(|error| Error::msg(format!("{SPIRE_MIN_AGENTS_ENV} {min_agents}: {error}")))?;
        Ok(Self {
            namespace,
            min_agents,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn min_agents(&self) -> usize {
        self.min_agents
    }

    /// The SPIRE Controller Manager's class: `<namespace>-<release>`.
    pub fn class_name(&self) -> String {
        format!("{}-spire", self.namespace)
    }

    /// The agent Pods that are running and not going away.
    pub async fn agents(&self, cluster: &Cluster) -> Result<Vec<Pod>> {
        Ok(cluster
            .api_in::<Pod>(&self.namespace)
            .list(&ListParams::default().labels(AGENT_SELECTOR))
            .await
            .kube_context("list SPIRE agent Pods")?
            .items
            .into_iter()
            .filter(|pod| pod.metadata.deletion_timestamp.is_none() && is_ready(pod))
            .collect())
    }

    /// Delete agent `previous` and wait for the DaemonSet's replacement on
    /// the same node to become ready.
    pub async fn replace_agent(&self, cluster: &Cluster, previous: &Pod) -> Result<Pod> {
        let name = previous.metadata.name.clone().unwrap_or_default();
        let node = previous
            .spec
            .as_ref()
            .and_then(|spec| spec.node_name.clone())
            .ok_or_else(|| Error::msg(format!("SPIRE agent {name} has no node")))?;
        cluster
            .api_in::<Pod>(&self.namespace)
            .delete(&name, &DeleteParams::default())
            .await
            .kube_context(format!("delete SPIRE agent {name}"))?;
        poll_until(
            &format!("a SPIRE agent to replace {name} on {node}"),
            Duration::from_mins(3),
            Duration::from_secs(2),
            async || {
                let replacement = self.agents(cluster).await?.into_iter().find(|pod| {
                    pod.metadata.name.as_deref() != Some(name.as_str())
                        && pod.spec.as_ref().and_then(|spec| spec.node_name.as_deref())
                            == Some(node.as_str())
                });
                Ok(match replacement {
                    Some(pod) => Poll::Ready(pod),
                    None => Poll::Pending("no ready replacement yet".into()),
                })
            },
        )
        .await
    }
}

/// The node `pod` runs on.
pub fn node_of(pod: &Pod) -> &str {
    pod.spec
        .as_ref()
        .and_then(|spec| spec.node_name.as_deref())
        .unwrap_or_default()
}
