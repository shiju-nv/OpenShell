// SPDX-License-Identifier: Apache-2.0

use kube_support::Cluster;
use shared_supervisor_support::{
    COUNTER_MAIN, COUNTING_TIMEOUT, supervisor_pods, wait_until_attached, wait_until_counting,
};
use testkit::{Context, Result, Sandbox};

use crate::{
    SUBJECT_TOKEN, Spire, Target, TokenService, broker_agent_parent_id, call, call_until,
    expose_token_service, gateway_id, profile, register, spiffe_id,
};

/// What tests of gateway-owned SPIFFE identities share: a token service and
/// protected target on the test host, a provider whose bearer credential
/// comes from their exchange, and the gateway's identity.
pub struct Setup {
    pub cluster: Cluster,
    pub spire: Spire,
    pub tokens: TokenService,
    pub target: Target,
    pub provider: String,
    pub gateway_id: String,
}

impl Setup {
    /// Wait until the shared supervisor pool, two members or more, is
    /// attached, then start the token service and target and install the
    /// provider.
    pub async fn start(cx: &Context) -> Result<Self> {
        let cluster = Cluster::from_env().await?;
        let spire = Spire::from_env()?;
        let members = supervisor_pods(&cluster).await?;
        wait_until_attached(&cluster, &members).await?;
        let stored_token = format!("stored-{}", cx.run_id());
        let tokens = TokenService::start(stored_token.clone()).await?;
        let target = Target::start().await?;
        let token_endpoint = expose_token_service(cx, &cluster, tokens.port()).await?;
        let provider = cx.name("spiffe");
        let profile = profile(&provider, &token_endpoint, target.port());
        cx.install_provider(&provider, &profile, &[(SUBJECT_TOKEN, &stored_token)])
            .await?;
        let gateway_id = gateway_id(&cluster).await?;
        Ok(Self {
            cluster,
            spire,
            tokens,
            target,
            provider,
            gateway_id,
        })
    }

    /// Create a sandbox named `cx.name(suffix)` with the provider, whose
    /// main process counts in memory, and wait until it counts.
    pub async fn sandbox(&self, cx: &Context, suffix: &str) -> Result<Sandbox> {
        let sandbox = cx
            .sandbox(suffix)
            .image(testkit::python_image())
            .providers([self.provider.as_str()])
            .command(["sh", "-c", COUNTER_MAIN])
            .create_ready()
            .await?;
        wait_until_counting(&sandbox, COUNTING_TIMEOUT).await?;
        Ok(sandbox)
    }

    /// A sandbox from [`Setup::sandbox`] whose registered identity the
    /// target sees. Before the registration, the shared supervisor has no
    /// identity to act as, and never falls back to its own.
    pub async fn registered_sandbox(&self, cx: &Context, suffix: &str) -> Result<Sandbox> {
        let sandbox = self.sandbox(cx, suffix).await?;
        let port = self.target.port();
        let seen = call(&sandbox, port).await?;
        testkit::ensure!(
            seen == "DENIED",
            "an unregistered sandbox must be denied, saw {seen}"
        );
        testkit::ensure!(
            self.tokens.exchanges().is_empty(),
            "an unregistered sandbox must not reach the token service: {:?}",
            self.tokens.exchanges()
        );
        self.register(cx, &sandbox).await?;
        call_until(&sandbox, port, &Self::saw(&sandbox)).await?;
        Ok(sandbox)
    }

    /// Stop and start `sandbox`, a new generation with an empty cache, and
    /// wait until it acquires its identity again.
    pub async fn fresh_acquisition(&self, sandbox: &Sandbox) -> Result {
        sandbox.stop().await?;
        sandbox.start().await?;
        call_until(sandbox, self.target.port(), &Self::saw(sandbox)).await
    }

    /// Register `sandbox`'s identity under the Broker agents' parent.
    pub async fn register(&self, cx: &Context, sandbox: &Sandbox) -> Result {
        register(
            cx,
            &self.cluster,
            &self.spire,
            &self.gateway_id,
            sandbox,
            &broker_agent_parent_id(),
        )
        .await
    }

    /// The SPIFFE ID the gateway acts as for `sandbox`.
    pub fn spiffe_id(&self, sandbox: &Sandbox) -> String {
        spiffe_id(&self.gateway_id, sandbox.id())
    }

    /// What the target answers a call from `sandbox` with its own token.
    pub fn saw(sandbox: &Sandbox) -> String {
        format!("SAW:{}", sandbox.id())
    }
}
