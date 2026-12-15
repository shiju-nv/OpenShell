// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Administrator-managed grants for verified discovery certificates.

use super::{
    identity::{Identity, IdentityProvider},
    principal::DiscoveryPrincipal,
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::{AtomicI64, Ordering},
};
use tokio::io::AsyncReadExt as _;
use tonic::Status;

pub const MAX_WORKSPACES: usize = 64;
const MAX_FILE_BYTES: usize = 256 * 1024;
static NEXT_WARNING_MS: AtomicI64 = AtomicI64::new(0);

/// The reserved OU is always restricted, even if its grant configuration is absent.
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grants {
    readers: Vec<Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub certificate_sha256: String,
    #[serde(default)]
    pub workspaces: Vec<String>,
    #[serde(default)]
    pub all_workspaces: bool,
}

struct ConfigError {
    client: Status,
    diagnostic: String,
}
fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError {
        client: Status::unavailable("discovery grants unavailable or invalid"),
        diagnostic: message.into(),
    }
}

async fn read_file(path: &Path) -> Result<Grants, ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(invalid("discovery grants path is empty"));
    }
    let metadata = tokio::fs::metadata(path)
        .await
        .map_err(|error| invalid(format!("cannot inspect grants file: {:?}", error.kind())))?;
    if !metadata.is_file() {
        return Err(invalid("discovery grants must be a regular file"));
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|error| invalid(format!("cannot open grants file: {:?}", error.kind())))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(MAX_FILE_BYTES + 1).map_err(|_| invalid("invalid file bound"))?)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| invalid(format!("cannot read grants file: {:?}", error.kind())))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(invalid("discovery grants exceed the 256 KiB limit"));
    }
    let grants: Grants = serde_json::from_slice(&bytes).map_err(|error| {
        invalid(format!(
            "invalid grants JSON/schema at line {}, column {} ({:?})",
            error.line(),
            error.column(),
            error.classify()
        ))
    })?;
    if grants.readers.len() > 1024 {
        return Err(invalid("discovery grants exceed the 1024-reader limit"));
    }
    let mut fingerprints = BTreeSet::new();
    for reader in &grants.readers {
        if reader.certificate_sha256.len() != 64
            || !reader
                .certificate_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid(
                "certificate_sha256 must contain 64 lowercase hexadecimal digits",
            ));
        }
        if !fingerprints.insert(&reader.certificate_sha256) {
            return Err(invalid("duplicate discovery certificate fingerprint"));
        }
        if reader.workspaces.len() > MAX_WORKSPACES {
            return Err(invalid(
                "finite discovery grants accept at most 64 workspaces",
            ));
        }
        if reader.all_workspaces != reader.workspaces.is_empty() {
            return Err(invalid(
                "select either all_workspaces or a nonempty workspaces list",
            ));
        }
        let mut names = BTreeSet::new();
        for workspace in &reader.workspaces {
            crate::grpc::workspace::validate_workspace_name(workspace)
                .map_err(|_| invalid("invalid workspace name in discovery grant"))?;
            if !names.insert(workspace) {
                return Err(invalid("duplicate workspace in discovery grant"));
            }
        }
    }
    Ok(grants)
}

async fn read_config(path: &Path) -> Result<Grants, ConfigError> {
    tokio::time::timeout(std::time::Duration::from_secs(2), read_file(path))
        .await
        .map_err(|_| invalid("reading discovery grants exceeded two seconds"))?
}

/// Validate initial configuration before the gateway starts serving requests.
pub async fn validate_configured(path: Option<&Path>) -> Result<(), String> {
    if let Some(path) = path {
        read_config(path).await.map_err(|error| {
            format!("discovery grants {}: {}", path.display(), error.diagnostic)
        })?;
    }
    Ok(())
}

pub async fn grant(path: Option<&Path>, principal: &DiscoveryPrincipal) -> Result<Grant, Status> {
    if principal.expires_at_ms <= crate::persistence::current_time_ms() {
        return Err(Status::unauthenticated("discovery certificate expired"));
    }
    let path = path.ok_or_else(|| Status::permission_denied("discovery grant required"))?;
    let grants = read_config(path).await.map_err(|error| {
        let now = crate::persistence::current_time_ms();
        let next = NEXT_WARNING_MS.load(Ordering::Relaxed);
        if now >= next && NEXT_WARNING_MS.compare_exchange(next, now.saturating_add(30_000), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            tracing::warn!(path = %path.display(), error = %error.diagnostic, "discovery grants reload failed; access denied");
        }
        error.client
    })?;
    grants
        .readers
        .into_iter()
        .find(|reader| reader.certificate_sha256 == principal.certificate_sha256)
        .ok_or_else(|| Status::permission_denied("discovery grant revoked or missing"))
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
            audit::AuthzDenial::DiscoveryGrantRequired,
            status.message(),
        ),
        _ => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn initial_configuration_requires_a_regular_valid_mapping_but_allows_no_readers() {
        assert!(validate_configured(None).await.is_ok());
        assert!(
            validate_configured(Some(Path::new("")))
                .await
                .unwrap_err()
                .contains("empty")
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        assert!(
            validate_configured(Some(&path))
                .await
                .unwrap_err()
                .contains("NotFound")
        );
        std::fs::write(&path, r#"{"readers":[{"all_workspace":true}]}"#).unwrap();
        assert!(
            validate_configured(Some(&path))
                .await
                .unwrap_err()
                .contains("JSON/schema")
        );
        std::fs::write(&path, r#"{"readers":[]}"#).unwrap();
        validate_configured(Some(&path)).await.unwrap();
        assert!(
            validate_configured(Some(dir.path()))
                .await
                .unwrap_err()
                .contains("regular file")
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
    #[tokio::test]
    async fn fingerprint_grants_reload_and_never_derive_authority_from_subject_roles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grants.json");
        let reader = DiscoveryPrincipal {
            certificate_sha256: "a".repeat(64),
            expires_at_ms: crate::persistence::current_time_ms() + 60_000,
        };
        let write = |readers: serde_json::Value| {
            std::fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({"readers":readers})).unwrap(),
            )
            .unwrap();
        };
        write(
            serde_json::json!([{"certificate_sha256":reader.certificate_sha256,"workspaces":["default"]}]),
        );
        assert_eq!(
            grant(Some(&path), &reader).await.unwrap().workspaces,
            vec!["default"]
        );
        let unrelated = DiscoveryPrincipal {
            certificate_sha256: "b".repeat(64),
            ..reader.clone()
        };
        assert_eq!(
            grant(Some(&path), &unrelated).await.err().unwrap().code(),
            tonic::Code::PermissionDenied
        );
        write(serde_json::json!([]));
        assert_eq!(
            grant(Some(&path), &reader).await.err().unwrap().code(),
            tonic::Code::PermissionDenied
        );
        write(
            serde_json::json!([{"certificate_sha256":reader.certificate_sha256,"all_workspaces":true,"workspaces":["default"]}]),
        );
        assert_eq!(
            grant(Some(&path), &reader).await.err().unwrap().code(),
            tonic::Code::Unavailable
        );
        assert_eq!(
            grant(
                Some(&path),
                &DiscoveryPrincipal {
                    expires_at_ms: 0,
                    ..reader
                }
            )
            .await
            .err()
            .unwrap()
            .code(),
            tonic::Code::Unauthenticated
        );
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
