// SPDX-License-Identifier: Apache-2.0

//! Dedicated listener registration piggybacks on driver-authenticated bootstrap.
//! Discovery reads the generation-bound registration without compute-driver calls.

use openshell_core::proto::{Sandbox, compute::v1::SupervisorApplicationEndpoint};
use openshell_core::{GetResourceVersion as _, ObjectId as _, ObjectWorkspace as _};
use serde::{Deserialize, Serialize};
use tonic::Status;

use crate::ServerState;
use crate::auth::sandbox_session::PersistedSandboxIdentity;
use crate::supervisor_pool::app_registration::ApplicationAttachment;

const ANNOTATION: &str = "internal.openshell.ai/supervisor-app-endpoint";

#[derive(Serialize, Deserialize)]
struct Registration {
    runtime_identity: String,
    generation: String,
    auth_epoch: u64,
    host: String,
    port: u32,
}

pub async fn register(
    state: &std::sync::Arc<ServerState>,
    sandbox: &Sandbox,
    endpoint: &SupervisorApplicationEndpoint,
) -> Result<(), Status> {
    if endpoint.port != u32::from(state.config.supervisor_app_listener.port)
        || !endpoint
            .host
            .parse()
            .is_ok_and(crate::supervisor_pool::app_registration::application_ip_allowed)
    {
        return Err(Status::failed_precondition(
            "invalid dedicated supervisor application endpoint",
        ));
    }
    let metadata = sandbox
        .metadata
        .as_ref()
        .ok_or_else(|| Status::failed_precondition("sandbox metadata unavailable"))?;
    let identity = PersistedSandboxIdentity::read(&metadata.annotations)
        .map_err(|_| Status::failed_precondition("sandbox attachment identity unavailable"))?;
    let registration = Registration {
        runtime_identity: super::runtime_identity(sandbox)?.into(),
        generation: identity.runtime_generation.to_string(),
        auth_epoch: identity.auth_epoch.get(),
        host: endpoint.host.clone(),
        port: endpoint.port,
    };
    let encoded = serde_json::to_string(&registration)
        .map_err(|_| Status::internal("encode dedicated application endpoint"))?;
    if metadata.annotations.get(ANNOTATION) == Some(&encoded) {
        return Ok(());
    }
    // A concurrent stop/restart, replacement, or epoch change invalidates this
    // bootstrap observation. Let the supervisor retry with fresh authentication.
    state
        .store
        .update_message_cas::<Sandbox, _>(
            sandbox.object_id(),
            sandbox.get_resource_version(),
            |current| {
                current
                    .metadata
                    .as_mut()
                    .expect("validated sandbox metadata")
                    .annotations
                    .insert(ANNOTATION.into(), encoded.clone());
            },
        )
        .await
        .map_err(|_| Status::unavailable("dedicated application endpoint registration changed"))?;
    crate::config_delivery::discovery_changed(state, Some(sandbox.object_workspace()));
    Ok(())
}

pub fn endpoint(
    sandbox: &Sandbox,
    listener_port: u16,
) -> Result<Option<ApplicationAttachment>, Status> {
    let Some(metadata) = &sandbox.metadata else {
        return Ok(None);
    };
    let Some(encoded) = metadata.annotations.get(ANNOTATION) else {
        return Ok(None);
    };
    let registration: Registration = serde_json::from_str(encoded)
        .map_err(|_| Status::internal("invalid dedicated application endpoint"))?;
    let identity = PersistedSandboxIdentity::read(&metadata.annotations)
        .map_err(|_| Status::failed_precondition("sandbox attachment identity unavailable"))?;
    if registration.port != u32::from(listener_port)
        || registration.runtime_identity != super::runtime_identity(sandbox)?
        || registration.generation != identity.runtime_generation.as_str()
        || registration.auth_epoch != identity.auth_epoch.get()
    {
        return Ok(None);
    }
    Ok(Some(ApplicationAttachment {
        host: registration.host,
        port: registration.port,
        pool_route: String::new(),
        ownership_epoch: registration.auth_epoch,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::service_advertisement::{self, Installation};
    use std::sync::Arc;

    #[tokio::test]
    async fn dedicated_installation_is_withdrawn_until_registration_matches_the_new_port() {
        let (mut state, owner, mut report, sandbox) = fixture().await;
        let endpoint = SupervisorApplicationEndpoint {
            host: "10.0.0.11".into(),
            port: 9443,
        };
        register(&state, &sandbox, &endpoint).await.unwrap();
        service_advertisement::accept(&state, &owner, &report)
            .await
            .unwrap();
        let stored = state
            .store
            .get(
                service_advertisement::OBJECT_TYPE,
                "service-installation:sandbox",
            )
            .await
            .unwrap()
            .unwrap();
        let installation: Installation = serde_json::from_slice(&stored.payload).unwrap();
        assert!(
            service_advertisement::is_current(&state, &installation)
                .await
                .unwrap()
        );
        Arc::get_mut(&mut state)
            .expect("exclusive test state")
            .config
            .supervisor_app_listener
            .port = 10443;
        assert!(
            !service_advertisement::is_current(&state, &installation)
                .await
                .unwrap()
        );
        let current = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        assert!(register(&state, &current, &endpoint).await.is_err());
        report.lease_sequence += 1;
        assert!(
            service_advertisement::accept(&state, &owner, &report)
                .await
                .is_err()
        );
        register(
            &state,
            &current,
            &SupervisorApplicationEndpoint {
                port: 10443,
                ..endpoint
            },
        )
        .await
        .unwrap();
        service_advertisement::accept(&state, &owner, &report)
            .await
            .unwrap();
        let stored = state
            .store
            .get(
                service_advertisement::OBJECT_TYPE,
                "service-installation:sandbox",
            )
            .await
            .unwrap()
            .unwrap();
        let replacement: Installation = serde_json::from_slice(&stored.payload).unwrap();
        assert_eq!(replacement.port, 10443);
        assert!(
            service_advertisement::is_current(&state, &replacement)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn registration_conflict_can_retry_without_replacing_the_runtime() {
        let (state, _, _, sandbox) = fixture().await;
        state
            .store
            .update_message_cas::<Sandbox, _>("sandbox", 0, |current| {
                current
                    .metadata
                    .as_mut()
                    .unwrap()
                    .annotations
                    .insert("unrelated".into(), "update".into());
            })
            .await
            .unwrap();
        let endpoint = SupervisorApplicationEndpoint {
            host: "10.0.0.11".into(),
            port: 9443,
        };
        assert_eq!(
            register(&state, &sandbox, &endpoint)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        let current = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        assert!(super::endpoint(&current, 9443).unwrap().is_none());
        register(&state, &current, &endpoint).await.unwrap();
        let registered = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            super::endpoint(&registered, 9443).unwrap().unwrap().port,
            9443
        );
    }

    async fn fixture() -> (
        Arc<ServerState>,
        crate::supervisor_owner::OwnerGuard,
        openshell_core::proto::SupervisorServiceAdvertisement,
        Sandbox,
    ) {
        let (state, owner, report) = service_advertisement::test_support::installed_fixture().await;
        state
            .store
            .delete("supervisor_pool_member", "supervisor-pool-member:host")
            .await
            .unwrap();
        let sandbox = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        (state, owner, report, sandbox)
    }

    #[tokio::test]
    async fn dedicated_installation_needs_no_pool_member_and_is_fenced_on_replacement() {
        let (state, owner, report, sandbox) = fixture().await;
        register(
            &state,
            &sandbox,
            &SupervisorApplicationEndpoint {
                host: "10.0.0.11".into(),
                port: 9443,
            },
        )
        .await
        .unwrap();
        service_advertisement::accept(&state, &owner, &report)
            .await
            .unwrap();
        let record = state
            .store
            .get(
                service_advertisement::OBJECT_TYPE,
                "service-installation:sandbox",
            )
            .await
            .unwrap()
            .unwrap();
        let installation: Installation = serde_json::from_slice(&record.payload).unwrap();
        assert_eq!(installation.host, "10.0.0.11");
        assert!(installation.pool_route.is_empty());
        assert!(
            service_advertisement::is_current(&state, &installation)
                .await
                .unwrap()
        );
        let replacement = PersistedSandboxIdentity::new().unwrap();
        state
            .store
            .update_message_cas::<Sandbox, _>("sandbox", 0, |current| {
                replacement.write(&mut current.metadata.as_mut().unwrap().annotations);
            })
            .await
            .unwrap();
        assert!(
            !service_advertisement::is_current(&state, &installation)
                .await
                .unwrap()
        );
        assert!(
            register(
                &state,
                &sandbox,
                &SupervisorApplicationEndpoint {
                    host: "10.0.0.12".into(),
                    port: 9443
                }
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn registration_rejects_non_listener_and_unroutable_addresses() {
        let (state, _, _, sandbox) = fixture().await;
        for (host, port) in [
            ("10.0.0.11", 8080),
            ("127.0.0.1", 9443),
            ("::ffff:127.0.0.1", 9443),
            ("169.254.1.1", 9443),
            ("service.invalid", 9443),
        ] {
            assert!(
                register(
                    &state,
                    &sandbox,
                    &SupervisorApplicationEndpoint {
                        host: host.into(),
                        port
                    }
                )
                .await
                .is_err()
            );
        }
        assert!(endpoint(&sandbox, 9443).unwrap().is_none());
    }
}
