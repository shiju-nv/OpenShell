// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::Secret;
use kube_support::kube::Api;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL};
use serde::Deserialize;
use testkit::sdk::raw::proto;
use testkit::{Error, Result, ResultExt as _};

use crate::LAUNCH_SECRET_COMPONENT;

/// Operator-side probe of one generation's launch bearer. It never refreshes
/// that bearer, and uses server-authenticated TLS without a user certificate.
/// Tokens stay in memory and are never included in failure messages.
pub struct BrokerProbe {
    client: testkit::sdk::OpenShellClient,
    bearer: String,
    credential_key: String,
    pub epoch: u64,
}

#[derive(Deserialize)]
struct LaunchMaterial {
    auth: LaunchAuth,
}

#[derive(Deserialize)]
struct LaunchAuth {
    gateway_token: String,
    auth_epoch: u64,
}

impl BrokerProbe {
    /// Read the bearer from the shared launch Secret of `sandbox_id` and
    /// check the gateway authorizes it now.
    pub async fn capture(cluster: &Cluster, sandbox_id: &str) -> Result<Self> {
        let secrets = Api::<Secret>::all(cluster.client().clone())
            .list(&ListParams::default().labels(&format!(
                "{}={sandbox_id},{LAUNCH_SECRET_COMPONENT}",
                SANDBOX_ID_LABEL
            )))
            .await
            .kube_context(format!("list the launch Secrets of {sandbox_id}"))?
            .items;
        let materials = secrets
            .iter()
            .filter_map(|secret| secret.data.as_ref()?.get("instance.json"))
            .collect::<Vec<_>>();
        let [material] = materials.as_slice() else {
            return Err(Error::msg(format!(
                "expected one shared launch Secret for {sandbox_id}, found {}",
                materials.len()
            )));
        };
        let launch: LaunchMaterial =
            serde_json::from_slice(&material.0).context("parse launch material")?;
        let gateway = testkit::Gateway::from_env()?;
        testkit::ensure!(
            gateway.endpoint.starts_with("https://"),
            "the SPIFFE fixture requires TLS"
        );
        let client = gateway
            .connect_with_token(Some(&launch.auth.gateway_token))
            .await?;
        let environment = client
            .raw_grpc()
            .get_sandbox_provider_environment(proto::GetSandboxProviderEnvironmentRequest {
                sandbox_id: sandbox_id.to_string(),
                supports_static_credential_bindings: true,
                supports_stable_placeholder_environment_keys: true,
            })
            .await
            .map_err(|status| {
                Error::msg(format!(
                    "the launch bearer is not authorized now: {}",
                    status.code()
                ))
            })?
            .into_inner();
        let mut keys = environment.dynamic_credentials.into_keys();
        let credential_key = keys
            .next()
            .ok_or_else(|| Error::msg("no configured token grant key"))?;
        testkit::ensure!(
            keys.next().is_none(),
            "the fixture must have exactly one configured grant"
        );
        Ok(Self {
            client,
            bearer: launch.auth.gateway_token,
            credential_key,
            epoch: launch.auth.auth_epoch,
        })
    }

    /// The bearer, for inspection. Never print it.
    pub fn bearer(&self) -> &str {
        &self.bearer
    }

    /// A provider access token and its lifetime, or the code the gateway
    /// refused it with.
    pub async fn access_token(&self) -> std::result::Result<(String, Duration), testkit::GrpcCode> {
        let response = self
            .client
            .raw_grpc()
            .get_sandbox_provider_access_token(proto::GetSandboxProviderAccessTokenRequest {
                credential_key: self.credential_key.clone(),
            })
            .await
            .map_err(|status| status.code())?
            .into_inner();
        let lifetime = response.expires_after.map_or(Duration::ZERO, |after| {
            Duration::new(
                u64::try_from(after.seconds).unwrap_or_default(),
                u32::try_from(after.nanos).unwrap_or_default(),
            )
        });
        Ok((response.access_token, lifetime))
    }
}
