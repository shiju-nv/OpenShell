// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The supervisor token: the credential of the gateway's shared supervisor
//! for the private assignment stream.
//!
//! The token is minted and verified by the launch-signing
//! [`super::sandbox_jwt::SandboxSessionJwtAuthority`] with the same Ed25519
//! key, key ID, and gateway identity as the sandbox session tokens, under a
//! distinct profile (`typ`, subject, claims), so no sandbox, extension, user,
//! or peer credential is accepted on the stream and the supervisor token is
//! accepted nowhere else. A pod-bound token for the supervisor's
//! `ServiceAccount` that accompanies it must verify, and may be required.
//! [`SupervisorTokenAuthenticator`] slots the verifier into the gateway's
//! authenticator chain.

use std::sync::Arc;

use async_trait::async_trait;
use jsonwebtoken::decode_header;
use openshell_core::jwt::SUPERVISOR_JWT_TYPE;
use openshell_supervisor_control::{HOST_IDENTITY_TOKEN_HEADER, HostIdentity};

use super::authenticator::{
    AuthFailureReason, AuthMechanism, AuthRejection, Authentication, Authenticator,
    bearer_credential,
};
use super::peer::GatewayPeerIdentityResolver;
use super::principal::{Principal, SupervisorPrincipal};
use super::sandbox_jwt::SandboxSessionJwtAuthority;

/// Authenticates bearers typed as supervisor tokens. Any other bearer is not
/// this authenticator's business; a supervisor-typed bearer that fails
/// verification ends the chain.
pub struct SupervisorTokenAuthenticator {
    authority: Arc<SandboxSessionJwtAuthority>,
    supervisor_identity: Option<Arc<dyn GatewayPeerIdentityResolver>>,
    identity_required: bool,
}

impl SupervisorTokenAuthenticator {
    /// Accept supervisor tokens alone, with no node, and refuse an identity
    /// token, which nothing can verify.
    pub fn new(authority: Arc<SandboxSessionJwtAuthority>) -> Self {
        Self {
            authority,
            supervisor_identity: None,
            identity_required: false,
        }
    }

    /// Accept supervisor tokens only when the identity token in
    /// [`HOST_IDENTITY_TOKEN_HEADER`] resolves through `resolver`, or, unless
    /// `required`, is absent.
    #[must_use]
    pub fn with_identity_resolver(
        mut self,
        resolver: Arc<dyn GatewayPeerIdentityResolver>,
        required: bool,
    ) -> Self {
        self.supervisor_identity = Some(resolver);
        self.identity_required = required;
        self
    }

    /// The node the supervisor's Pod runs on and when its identity token
    /// expires, or `None` for a supervisor that sent no identity token where
    /// none is required. Resolved only after the supervisor token verified,
    /// so callers without it can't trigger a `TokenReview`.
    async fn resolve_identity(
        &self,
        headers: &http::HeaderMap,
    ) -> Result<Option<(String, Option<i64>)>, AuthRejection> {
        let refuse = |reason, message: &str| {
            AuthRejection::new(
                AuthMechanism::SupervisorToken,
                reason,
                tonic::Status::unauthenticated(message),
            )
        };
        let token = headers
            .get(HOST_IDENTITY_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty());
        let Some(resolver) = &self.supervisor_identity else {
            if token.is_some() {
                return Err(refuse(
                    AuthFailureReason::InvalidCredential,
                    "this gateway has no supervisor ServiceAccount to verify the identity token",
                ));
            }
            return Ok(None);
        };
        let Some(token) = token else {
            if self.identity_required {
                return Err(refuse(
                    AuthFailureReason::MissingCredential,
                    "supervisor identity token is required",
                ));
            }
            return Ok(None);
        };
        let identity = resolver
            .resolve(token)
            .await
            .map_err(|rejection| {
                AuthRejection::new(
                    AuthMechanism::SupervisorToken,
                    rejection.reason,
                    tonic::Status::new(
                        rejection.status.code(),
                        format!("supervisor identity: {}", rejection.status.message()),
                    ),
                )
            })?
            .ok_or_else(|| {
                refuse(
                    AuthFailureReason::InvalidCredential,
                    "supervisor identity token is invalid",
                )
            })?;
        let node = identity.node_name.ok_or_else(|| {
            refuse(
                AuthFailureReason::InvalidCredential,
                "supervisor identity token names an unscheduled pod",
            )
        })?;
        // The resolver verified this token, so its `exp` is the API server's.
        Ok(Some((node, openshell_core::jwt::parse_exp_secs(token))))
    }
}

impl std::fmt::Debug for SupervisorTokenAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupervisorTokenAuthenticator")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Authenticator for SupervisorTokenAuthenticator {
    async fn authenticate(
        &self,
        headers: &http::HeaderMap,
        _path: &str,
    ) -> Result<Authentication, AuthRejection> {
        let Some(token) = bearer_credential(headers) else {
            return Ok(Authentication::NotApplicable);
        };
        let Ok(header) = decode_header(token) else {
            return Ok(Authentication::NotApplicable);
        };
        if header.typ.as_deref() != Some(SUPERVISOR_JWT_TYPE) {
            return Ok(Authentication::NotApplicable);
        }
        let authenticated = self.authority.verify_supervisor_token(token)?;
        let identity = self.resolve_identity(headers).await?;
        // The stream ends when either token expires, so it never outlives
        // the Pod that proved the node.
        let expires_at = identity
            .as_ref()
            .and_then(|(_, identity_expires_at)| *identity_expires_at)
            .map_or(authenticated.expires_at, |identity_expires_at| {
                authenticated.expires_at.min(identity_expires_at)
            });
        Ok(Authentication::Accepted(Principal::Supervisor(
            SupervisorPrincipal {
                identity: HostIdentity {
                    subject: authenticated.subject,
                    token_id: authenticated.token_id.to_string(),
                    expires_at,
                    node: identity.map(|(node, _)| node),
                },
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::auth::authenticator::{AuthFailureReason, AuthMechanism};
    use crate::auth::peer::test_support::FakeGatewayPeerResolver;
    use openshell_bootstrap::jwt::generate_jwt_key;

    fn authority(gateway_id: &str) -> Arc<SandboxSessionJwtAuthority> {
        let material = generate_jwt_key().expect("jwt key");
        Arc::new(
            SandboxSessionJwtAuthority::from_pem(
                material.signing_key_pem.as_bytes(),
                material.public_key_pem.as_bytes(),
                material.kid,
                gateway_id,
                None,
            )
            .expect("authority"),
        )
    }

    fn headers(token: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    const ATTACH: &str = "/openshell.supervisor.host.v1.SupervisorHost/Attach";

    fn with_identity(token: &str) -> http::HeaderMap {
        let mut headers = headers(token);
        headers.insert(HOST_IDENTITY_TOKEN_HEADER, "pod-token".parse().unwrap());
        headers
    }

    fn resolving(node_name: Option<&str>) -> Arc<FakeGatewayPeerResolver> {
        Arc::new(FakeGatewayPeerResolver::returning(Ok(Some(
            crate::auth::peer::ResolvedGatewayPeerIdentity {
                pod_name: "openshell-supervisor-abc".to_string(),
                pod_uid: "uid".to_string(),
                node_name: node_name.map(ToString::to_string),
            },
        ))))
    }

    #[tokio::test]
    async fn supervisor_tokens_authenticate_only_as_the_supervisor() {
        let attach = "/openshell.supervisor.host.v1.SupervisorHost/Attach";
        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .expect("mint");
        let authenticator = SupervisorTokenAuthenticator::new(gateway.clone());

        let accepted = authenticator
            .authenticate(&headers(minted.token.expose_secret()), attach)
            .await
            .expect("valid token");
        match accepted {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(
                    supervisor.identity.subject,
                    "openshell-supervisor:test-gateway"
                );
                assert_eq!(supervisor.identity.token_id, minted.token_id.to_string());
                assert_eq!(supervisor.identity.expires_at, minted.expires_at);
                assert_eq!(supervisor.identity.node, None);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // Without a resolver, nothing can verify an identity token.
        let unverifiable = authenticator
            .authenticate(&with_identity(minted.token.expose_secret()), attach)
            .await
            .expect_err("an identity token nothing can verify must be refused");
        assert_eq!(unverifiable.reason, AuthFailureReason::InvalidCredential);

        // Session tokens of the same authority, opaque bearers, and non-JWT
        // bearers fall through to the other authenticators.
        let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::new().unwrap();
        let launch = gateway
            .mint_persisted_launch("sandbox-a", &identity)
            .unwrap();
        for bearer in [
            launch.supervisor.gateway_token.expose_secret(),
            "opaque-user-token",
            "a.b.c",
        ] {
            assert!(matches!(
                authenticator
                    .authenticate(&headers(bearer), attach)
                    .await
                    .unwrap(),
                Authentication::NotApplicable
            ));
        }
        // And the session verifier refuses the supervisor token.
        assert!(
            gateway
                .verify_gateway_token(minted.token.expose_secret())
                .is_err()
        );

        // A supervisor-typed token signed by another gateway's key fails
        // closed, as does one for another gateway identity.
        let other_key = authority("test-gateway");
        let foreign = other_key
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let rejection = authenticator
            .authenticate(&headers(foreign.token.expose_secret()), attach)
            .await
            .expect_err("foreign key must be rejected");
        assert_eq!(rejection.mechanism, AuthMechanism::SupervisorToken);
        assert_eq!(rejection.reason, AuthFailureReason::InvalidCredential);
        assert_eq!(rejection.status.code(), tonic::Code::Unauthenticated);
        let other_gateway = authority("other-gateway");
        let rejection = SupervisorTokenAuthenticator::new(other_gateway.clone())
            .authenticate(
                &headers(
                    other_gateway
                        .mint_supervisor_token(Duration::from_mins(15))
                        .unwrap()
                        .token
                        .expose_secret(),
                ),
                attach,
            )
            .await
            .expect("own token verifies");
        assert!(matches!(rejection, Authentication::Accepted(_)));
    }

    #[tokio::test]
    async fn supervisor_tokens_require_a_pod_identity_after_they_verify() {
        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let resolver = resolving(Some("node-a"));
        let authenticator = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolver.clone(), true);

        match authenticator
            .authenticate(&with_identity(minted.token.expose_secret()), ATTACH)
            .await
            .unwrap()
        {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(supervisor.identity.node.as_deref(), Some("node-a"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert_eq!(*resolver.seen_tokens.lock().unwrap(), ["pod-token"]);

        let missing = authenticator
            .authenticate(&headers(minted.token.expose_secret()), ATTACH)
            .await
            .expect_err("a supervisor token alone must be refused");
        assert_eq!(missing.reason, AuthFailureReason::MissingCredential);
        assert_eq!(missing.status.code(), tonic::Code::Unauthenticated);

        // Unless required, a supervisor without an identity token attaches
        // with no node, but one it sends is still verified.
        let optional = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolver.clone(), false);
        match optional
            .authenticate(&headers(minted.token.expose_secret()), ATTACH)
            .await
            .unwrap()
        {
            Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                assert_eq!(supervisor.identity.node, None);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert_eq!(resolver.seen_tokens.lock().unwrap().len(), 1);
        assert!(
            SupervisorTokenAuthenticator::new(gateway.clone())
                .with_identity_resolver(
                    Arc::new(FakeGatewayPeerResolver::returning(Ok(None))),
                    false
                )
                .authenticate(&with_identity(minted.token.expose_secret()), ATTACH)
                .await
                .is_err()
        );
        let unscheduled = SupervisorTokenAuthenticator::new(gateway.clone())
            .with_identity_resolver(resolving(None), true)
            .authenticate(&with_identity(minted.token.expose_secret()), ATTACH)
            .await
            .expect_err("an unscheduled pod proves no node");
        assert_eq!(unscheduled.mechanism, AuthMechanism::SupervisorToken);

        // A forged supervisor token never reaches the resolver.
        let forged = authority("test-gateway")
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        assert!(
            authenticator
                .authenticate(&with_identity(forged.token.expose_secret()), ATTACH)
                .await
                .is_err()
        );
        assert_eq!(resolver.seen_tokens.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn supervisor_streams_end_when_the_pod_identity_expires() {
        use base64::Engine as _;

        let gateway = authority("test-gateway");
        let minted = gateway
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        let identity_token = |exp: i64| {
            let encode = |value: serde_json::Value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
            };
            format!(
                "{}.{}.signature",
                encode(serde_json::json!({"alg": "RS256"})),
                encode(serde_json::json!({"exp": exp}))
            )
        };
        let expires_at = |exp: i64| {
            let mut headers = headers(minted.token.expose_secret());
            headers.insert(
                HOST_IDENTITY_TOKEN_HEADER,
                identity_token(exp).parse().unwrap(),
            );
            let authenticator = SupervisorTokenAuthenticator::new(gateway.clone())
                .with_identity_resolver(resolving(Some("node-a")), true);
            async move {
                match authenticator.authenticate(&headers, ATTACH).await.unwrap() {
                    Authentication::Accepted(Principal::Supervisor(supervisor)) => {
                        supervisor.identity.expires_at
                    }
                    other => panic!("unexpected outcome {other:?}"),
                }
            }
        };
        let earlier = minted.expires_at - 300;
        assert_eq!(expires_at(earlier).await, earlier);
        assert_eq!(expires_at(minted.expires_at + 300).await, minted.expires_at);
    }
}
