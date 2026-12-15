// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::service_advertisement::{
    accept,
    test_support::{installed_fixture, shared_assignment},
};
use crate::supervisor_owner::{OWNER_TTL, OwnerGuard, SupervisorOwnerIndex};
use openshell_core::proto::SupervisorServiceAdvertisement;
use openshell_supervisor_control::proto::{HostHello, PoolMember};
async fn fixture() -> (Arc<ServerState>, OwnerGuard, SupervisorServiceAdvertisement) {
    let (state, owner, report) = installed_fixture().await;
    state
        .store
        .delete("supervisor_pool_member", "supervisor-pool-member:host")
        .await
        .unwrap();
    (state, owner, report)
}

fn hello() -> HostHello {
    HostHello {
        instance_id: "host-process".into(),
        app_listener_port: 9443,
        connection_epoch: 1,
        member: Some(PoolMember {
            member_id: "host".into(),
            runtime_address: "10.0.0.7:5500".into(),
        }),
        ..Default::default()
    }
}

async fn register_host(state: &ServerState) {
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    shared_assignment(state, &sandbox).await;
}

#[tokio::test]
async fn host_registration_uses_advertised_ip_and_configured_listener_port() {
    let (state, owner, report) = fixture().await;
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    let endpoint = crate::supervisor_pool::app_registration::register(&state, &hello())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(endpoint.host, "10.0.0.7");
    assert_eq!(endpoint.port, 9443);
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(snapshot(&state, "default").await.unwrap().routes.len(), 1);
}

#[tokio::test]
async fn host_registration_requires_a_usable_runtime_address() {
    let (state, _, _) = fixture().await;
    for address in [
        "not-an-address",
        "0.0.0.0:5500",
        "[::]:5500",
        "224.0.0.1:5500",
        "[ff02::1]:5500",
        "127.0.0.1:5500",
        "127.42.0.1:5500",
        "[::1]:5500",
        "169.254.169.254:5500",
        "[fe80::1]:5500",
        "[febf::1]:5500",
        "[::ffff:127.0.0.1]:5500",
        "[::ffff:169.254.1.1]:5500",
        "10.0.0.7:0",
    ] {
        let mut greeting = hello();
        greeting.member.as_mut().unwrap().runtime_address = address.into();
        assert_eq!(
            crate::supervisor_pool::app_registration::register(&state, &greeting)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition,
            "{address}"
        );
    }
    for (address, ip) in [("[fd00::7]:5500", "fd00::7"), ("10.0.0.8:5500", "10.0.0.8")] {
        let mut greeting = hello();
        greeting.member.as_mut().unwrap().runtime_address = address.into();
        let endpoint = crate::supervisor_pool::app_registration::register(&state, &greeting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(endpoint.host, ip);
        assert_eq!(endpoint.port, 9443);
    }
}

#[tokio::test]
async fn registered_host_publishes_and_changes_routes_without_a_driver_extension() {
    let (state, owner, mut report) = fixture().await;
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    let initial = index::Index::default()
        .refresh(&state, "default")
        .await
        .unwrap();
    assert_eq!(initial.routes.len(), 1);
    let mut service = state
        .store
        .get_message::<openshell_core::proto::ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    service.target_port = 9090;
    state.store.put_message(&service).await.unwrap();
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let config = crate::grpc::policy::build_sandbox_config_snapshot(&state, &sandbox)
        .await
        .unwrap();
    report.configuration_instance_id = config.configuration_instance_id;
    report.config_revision = config.config_revision;
    report.routes = config.service_routes;
    report.lease_sequence += 1;
    accept(&state, &owner, &report).await.unwrap();
    let rebuilt = index::Index::default()
        .refresh(&state, "default")
        .await
        .unwrap();
    assert_eq!(rebuilt.routes.len(), 1);
    assert_eq!(report.routes[0].target_port, 9090);
    assert_ne!(
        initial.routes[0].installation_version,
        rebuilt.routes[0].installation_version
    );
}

#[tokio::test]
async fn same_host_process_reconnect_preserves_address_and_replacement_registers_again() {
    let (state, owner, report) = fixture().await;
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    let mut greeting = hello();
    greeting.connection_epoch = 2;
    crate::supervisor_pool::app_registration::register(&state, &greeting)
        .await
        .unwrap();
    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    owners.release_if_current(&owner).await.unwrap();
    let reconnect = owners
        .publish_term(
            "sandbox",
            "reconnected",
            "instance",
            2,
            owner.auth_epoch,
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    accept(&state, &reconnect, &report).await.unwrap();
    assert_eq!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    greeting.member.as_mut().unwrap().runtime_address = "10.0.9.10:5500".into();
    assert_eq!(
        crate::supervisor_pool::app_registration::register(&state, &greeting)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    greeting.instance_id = "replacement-process".into();
    let replacement = crate::supervisor_pool::app_registration::register(&state, &greeting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replacement.host, "10.0.9.10");
    // Deriving a replacement endpoint does not overwrite the old process's record.
    let original = crate::supervisor_pool::app_registration::cached(&state, &hello())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.host, "10.0.0.7");
}

#[tokio::test]
async fn shared_reports_require_a_registered_assignment() {
    let (state, owner, report) = fixture().await;
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    register_host(&state).await;
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::read(
        &sandbox.metadata.as_ref().unwrap().annotations,
    )
    .unwrap();
    let binding_id = crate::supervisor_pool::app_assignment::object_id(
        "sandbox",
        identity.runtime_generation.as_str(),
    );
    state
        .store
        .delete(
            crate::supervisor_pool::app_assignment::OBJECT_TYPE,
            &binding_id,
        )
        .await
        .unwrap();
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    let row = state
        .store
        .get(OBJECT_TYPE, "service-installation:sandbox")
        .await
        .unwrap()
        .unwrap();
    let mut installation: Installation = serde_json::from_slice(&row.payload).unwrap();
    installation.pool_route.clear();
    state
        .store
        .put(
            &row.object_type,
            &row.id,
            &row.name,
            &row.workspace,
            &serde_json::to_vec(&installation).unwrap(),
            None,
        )
        .await
        .unwrap();
    assert!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

#[tokio::test]
async fn a_disabled_app_listener_does_not_register_host_endpoints() {
    let (mut state, _, _) = fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .supervisor_app_listener
        .enabled = false;
    assert!(
        crate::supervisor_pool::app_registration::register(&state, &hello())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn removing_an_assignment_withdraws_its_registered_route() {
    let (state, owner, report) = fixture().await;
    register_host(&state).await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    state
        .store
        .delete("supervisor_instance_assignment", "assignment:sandbox")
        .await
        .unwrap();
    assert!(
        index::Index::default()
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
}
