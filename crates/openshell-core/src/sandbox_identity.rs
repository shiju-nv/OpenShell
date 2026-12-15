// SPDX-License-Identifier: Apache-2.0

//! The gateway's source of sandbox identities for brokered provider tokens.
//!
//! The provider broker asks a [`SandboxIdentityProvider`] for a signed
//! assertion of a sandbox's identity and presents it to the token service.
//! The implementation decides the assertion's format and how it is verified.
//! `openshell-spire` implements the interface.

use std::fmt;

use crate::token_grant_failure::TokenGrantFailure;

/// A signed assertion of a sandbox's stable identity, verified for one
/// audience.
#[derive(Clone)]
pub struct SandboxIdentityAssertion {
    /// The stable identity the assertion was issued and verified for.
    pub identity: String,
    /// The signed assertion. It is a credential and never printed.
    pub token: String,
    /// The verified expiry, in Unix seconds.
    pub expires_at: i64,
}

impl fmt::Debug for SandboxIdentityAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxIdentityAssertion")
            .field("identity", &self.identity)
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Source of verified sandbox identity assertions for the gateway's provider
/// broker.
///
/// The gateway authorizes the sandbox session and the provider credential
/// before each request; implementations own issuance and verification only.
#[async_trait::async_trait]
pub trait SandboxIdentityProvider: fmt::Debug + Send + Sync {
    /// Issue an assertion for `audience` whose identity is exactly the stable
    /// identity of `sandbox_id` under `gateway_id`.
    /// `runtime_identity` is the compute driver's immutable runtime reference
    /// persisted by the gateway. It must never come from a workload request;
    /// adapters use it to bind issuance to the attested backing object.
    ///
    /// # Errors
    ///
    /// Fails when issuance or verification fails, or when the IDs cannot
    /// form a stable identity. The failure must not carry credentials or
    /// upstream diagnostics.
    async fn issue_assertion(
        &self,
        gateway_id: &str,
        sandbox_id: &str,
        audience: &str,
        runtime_identity: &str,
    ) -> Result<SandboxIdentityAssertion, TokenGrantFailure>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_identity_assertion_debug_redacts_the_token() {
        let assertion = SandboxIdentityAssertion {
            identity: "openshell/gateway/gw/sandbox/sb".into(),
            token: "secret-token".into(),
            expires_at: 1,
        };
        let printed = format!("{assertion:?}");
        assert!(!printed.contains("secret-token"));
        assert!(printed.contains("sandbox/sb"));
    }
}
