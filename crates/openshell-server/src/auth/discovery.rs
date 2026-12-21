// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Opt-in discovery-only mTLS authentication.

use super::{
    identity::{Identity, IdentityProvider},
    principal::DiscoveryPrincipal,
};
use tonic::Status;

/// The reserved OU stays restricted even when discovery authentication is disabled.
pub fn is_certificate(identity: &Identity) -> bool {
    identity.provider == IdentityProvider::Mtls
        && identity.roles.iter().any(|role| role == "discovery")
}

pub fn is_method(path: &str) -> bool {
    matches!(
        path,
        "/openshell.v1.ServiceDiscovery/GetServiceRouteSnapshot"
            | "/openshell.v1.ServiceDiscovery/WatchServiceRoutes"
    ) && super::method_authz::lookup(path).is_some_and(|entry| {
        entry.auth_mode == super::method_authz::AuthMode::Bearer
            && entry.scope.as_deref() == Some("sandbox:read")
            && entry.workspace_role.as_deref() == Some("user")
            && entry.global_role.is_none()
    })
}

/// Trust the verified certificate's role only when explicitly enabled.
/// Recheck expiry on requests and active discovery watches.
pub fn authorize(enabled: bool, principal: &DiscoveryPrincipal) -> Result<(), Status> {
    if !enabled {
        return Err(Status::permission_denied(
            "discovery mTLS authentication is disabled",
        ));
    }
    if principal.expires_at_ms <= crate::persistence::current_time_ms() {
        return Err(Status::unauthenticated("discovery certificate expired"));
    }
    Ok(())
}

/// Return the original status while recording the appropriate denial category.
pub fn audit_failure(principal: &super::principal::Principal, status: Status) -> Status {
    use super::{
        audit,
        authenticator::{AuthFailureReason, AuthMechanism, AuthRejection},
    };
    match status.code() {
        tonic::Code::Unauthenticated => audit::reject_credential(
            None,
            AuthRejection::new(
                AuthMechanism::Mtls,
                AuthFailureReason::ExpiredCredential,
                status,
            ),
        ),
        tonic::Code::PermissionDenied => audit::deny(
            principal,
            audit::AuthzDenial::DiscoveryAuthenticationDisabled,
            status.message(),
        ),
        _ => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_requires_explicit_enablement_and_a_valid_certificate() {
        let reader = DiscoveryPrincipal {
            certificate_sha256: "a".repeat(64),
            expires_at_ms: crate::persistence::current_time_ms() + 60_000,
        };
        assert_eq!(
            authorize(false, &reader).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        assert!(authorize(true, &reader).is_ok());
        assert_eq!(
            authorize(
                true,
                &DiscoveryPrincipal {
                    expires_at_ms: 0,
                    ..reader
                }
            )
            .unwrap_err()
            .code(),
            tonic::Code::Unauthenticated
        );
    }

    #[test]
    fn reserved_discovery_ou_is_restricted_independently_of_other_roles() {
        let identity = Identity {
            subject: "reader".into(),
            display_name: None,
            roles: vec!["discovery".into(), "operator".into()],
            scopes: vec![],
            provider: IdentityProvider::Mtls,
        };
        assert!(is_certificate(&identity));
        assert!(!is_certificate(&Identity {
            provider: IdentityProvider::Oidc,
            ..identity
        }));
    }
    #[test]
    fn every_other_rpc_is_denied_including_unclassified_methods() {
        for path in super::super::method_authz::all_paths() {
            assert_eq!(
                is_method(path),
                matches!(
                    path,
                    "/openshell.v1.ServiceDiscovery/GetServiceRouteSnapshot"
                        | "/openshell.v1.ServiceDiscovery/WatchServiceRoutes"
                ),
                "{path}"
            );
        }
        assert!(!is_method("/openshell.v1.OpenShell/FutureReadMethod"));
    }
}
