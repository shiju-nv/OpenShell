// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::auth::principal::{Principal, SupervisorPrincipal};
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::grpc::service_discovery::get_snapshot;
use crate::grpc::supervisor_host::SupervisorHostService;
use crate::grpc::test_support::authed_request;
use openshell_core::proto::GetServiceRouteSnapshotRequest;
use openshell_supervisor_control::proto::{
    HostGatewayMessage, HostHeartbeat, HostHello, HostMessage, PoolMember, host_gateway_message,
    host_message, supervisor_host_client::SupervisorHostClient,
    supervisor_host_server::SupervisorHostServer,
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status};

async fn snapshot(state: &Arc<crate::ServerState>) -> openshell_core::proto::ServiceRouteSnapshot {
    get_snapshot(
        state,
        authed_request(GetServiceRouteSnapshotRequest {
            workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
        }),
    )
    .await
    .unwrap()
    .into_inner()
    .snapshot
    .unwrap()
}

async fn connect_host(
    client: &mut SupervisorHostClient<tonic::transport::Channel>,
    epoch: u64,
    address: &str,
) -> (
    tokio::sync::mpsc::Sender<HostMessage>,
    Result<tonic::Streaming<HostGatewayMessage>, Status>,
) {
    connect_host_with_port(client, epoch, address, 9443).await
}

async fn connect_host_with_port(
    client: &mut SupervisorHostClient<tonic::transport::Channel>,
    epoch: u64,
    address: &str,
    port: u32,
) -> (
    tokio::sync::mpsc::Sender<HostMessage>,
    Result<tonic::Streaming<HostGatewayMessage>, Status>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(HostMessage {
        payload: Some(host_message::Payload::Hello(HostHello {
            instance_id: "host-process".into(),
            app_listener_port: port,
            connection_epoch: epoch,
            member: Some(PoolMember {
                member_id: "host".into(),
                runtime_address: address.into(),
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    (
        tx,
        client
            .attach(ReceiverStream::new(rx))
            .await
            .map(Response::into_inner),
    )
}

#[tokio::test]
async fn gateway_requires_host_port_confirmation_without_a_compute_driver_extension() {
    let (mut state, owner, report) = installed_fixture().await;
    let controller = SupervisorHostController::new();
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.compute = inner
        .compute
        .clone()
        .with_supervisor_host(Some(controller.clone()));
    state
        .store
        .delete(MEMBER_OBJECT_TYPE, &member_object_id("host"))
        .await
        .unwrap();
    let pool = SupervisorPool::new(
        state.store.clone(),
        controller.clone(),
        Fixture::new().await.authority,
        state.credentials.clone(),
        state.replica_id.clone(),
        Arc::default(),
        Some(9443),
    );
    let route = "pool-route:sandbox";
    controller.update_pool(
        PoolView {
            owners: BTreeMap::from([(
                route.into(),
                InstanceOwner {
                    member_id: "host".into(),
                    process_id: "host-process".into(),
                    auth_epoch: owner.auth_epoch.unwrap().get(),
                    supervisor_instance_id: None,
                    takeover: None,
                    pinned_node: None,
                },
            )]),
            desired: BTreeSet::from([route.into()]),
            assignments: BTreeMap::from([(
                route.into(),
                SandboxInstanceAssignment {
                    route: route.into(),
                    sandbox_id: "sandbox".into(),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
        tokio::time::Instant::now(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // Authentication is injected at the transport boundary; the production
    // gateway handler, controller and membership writer run unchanged.
    let service = SupervisorHostServer::with_interceptor(
        SupervisorHostService::new(state.clone()),
        |mut request: Request<()>| {
            request
                .extensions_mut()
                .insert(Principal::Supervisor(SupervisorPrincipal {
                    identity: openshell_supervisor_control::HostIdentity {
                        subject: "test-host".into(),
                        token_id: "test-token".into(),
                        expires_at: i64::MAX,
                        node: None,
                    },
                }));
            Ok(request)
        },
    );
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let mut client = SupervisorHostClient::connect(format!("http://{address}"))
        .await
        .unwrap();
    let (_unconfirmed_tx, unconfirmed_stream) =
        connect_host_with_port(&mut client, 1, "10.0.0.7:5500", 0).await;
    let mut unconfirmed_stream = unconfirmed_stream.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(host_gateway_message::Payload::Assignments(assignments)) =
                unconfirmed_stream.message().await.unwrap().unwrap().payload
            {
                assert_eq!(assignments.instances[0].route, route);
                break;
            }
        }
    })
    .await
    .expect("missing app confirmation must not block assignments");
    // A new process has no registered listener until it confirms its bound port.
    assert!(
        state
            .store
            .get(MEMBER_OBJECT_TYPE, &member_object_id("host"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    assert!(snapshot(&state).await.routes.is_empty());
    let (tx, stream) = connect_host(&mut client, 2, "10.0.0.7:5500").await;
    let mut stream = stream.unwrap();
    let Some(host_gateway_message::Payload::Accepted(accepted)) =
        stream.message().await.unwrap().unwrap().payload
    else {
        panic!("host must attach without a driver extension");
    };
    let heartbeat_tx = tx.clone();
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            if heartbeat_tx
                .send(HostMessage {
                    payload: Some(host_message::Payload::Heartbeat(HostHeartbeat::default())),
                })
                .await
                .is_err()
            {
                return;
            }
        }
    });
    let revision = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(host_gateway_message::Payload::Assignments(assignments)) =
                stream.message().await.unwrap().unwrap().payload
            {
                assert_eq!(assignments.instances.len(), 1);
                assert_eq!(assignments.instances[0].route, route);
                break assignments.revision;
            }
        }
    })
    .await
    .expect("listener registration must not prevent assignment delivery");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            pool.refresh_members().await;
            let record = state
                .store
                .get(MEMBER_OBJECT_TYPE, &member_object_id("host"))
                .await
                .unwrap();
            if let Some(record) = record {
                let member: MemberPayload = serde_json::from_slice(&record.payload).unwrap();
                if member.app_endpoint.is_some() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("host membership must persist its advertised listener");
    tx.send(HostMessage {
        payload: Some(host_message::Payload::Status(
            openshell_supervisor_control::proto::HostStatus {
                applied_revision: revision,
                instances: vec![SandboxInstanceStatus {
                    route: route.into(),
                    sandbox_id: "sandbox".into(),
                    phase: SandboxInstancePhase::Supervising as i32,
                    ready: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        )),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while controller.member_reports().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the original host stream must still process status reports");
    pool.record_reports(
        &pool.owners().await.unwrap(),
        &pool.report_rows().await.unwrap(),
    )
    .await;
    accept(&state, &owner, &report).await.unwrap();
    let published = snapshot(&state).await;
    assert_eq!(published.routes.len(), 1);
    let endpoint = published.routes[0].endpoint.as_ref().unwrap();
    assert_eq!(endpoint.host, "10.0.0.7");
    assert_eq!(endpoint.port, 9443);
    let before = controller.connected_members();
    let (_, conflict) = connect_host(&mut client, 3, "10.0.9.10:5500").await;
    assert_eq!(
        conflict.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(controller.connected_members(), before);
    pool.refresh_members().await;
    let stored = state
        .store
        .get(MEMBER_OBJECT_TYPE, &member_object_id("host"))
        .await
        .unwrap()
        .unwrap();
    let stored: MemberPayload = serde_json::from_slice(&stored.payload).unwrap();
    assert_eq!(stored.runtime_address, "10.0.0.7:5500");
    assert_eq!(stored.app_endpoint.unwrap().host, "10.0.0.7");
    assert_eq!(snapshot(&state).await.routes.len(), 1);
    let members = controller.connected_members();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].process_id, "host-process");
    // The same inbound stream remains usable; no second hello/attach is sent.
    assert!(!accepted.session_id.is_empty());
    // A consistent reconnect reuses the process binding without a driver extension.
    let (_reconnect_tx, reconnect) =
        connect_host_with_port(&mut client, 3, "10.0.0.7:5500", 0).await;
    let mut reconnect = reconnect.unwrap();
    let Some(host_gateway_message::Payload::Accepted(reconnected)) =
        reconnect.message().await.unwrap().unwrap().payload
    else {
        panic!("consistent reconnect must succeed");
    };
    assert_ne!(accepted.session_id, reconnected.session_id);
    // Both durable writers still describe the earlier connection. This is
    // intentionally sufficient for the same process and confirmed listener.
    let mut renewed_report = report.clone();
    renewed_report.lease_sequence += 1;
    accept(&state, &owner, &renewed_report).await.unwrap();
    pool.refresh_members().await;
    assert_eq!(
        member_record_for_state(&state)
            .await
            .app_endpoint
            .unwrap()
            .port,
        9443
    );
    assert_eq!(snapshot(&state).await.routes.len(), 1);
    heartbeat.abort();
    server.abort();
}

#[tokio::test]
async fn port_change_reconciles_discovery_after_supervisor_rollout() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut initial = snapshot(&state).await;
    assert_eq!(initial.routes[0].endpoint.as_ref().unwrap().port, 9443);
    let (mut rolled_gateway, _, _) = installed_fixture().await;
    let inner = Arc::get_mut(&mut rolled_gateway).unwrap();
    inner.store = state.store.clone();
    inner.config.supervisor_app_listener.port = 9444;
    let state = rolled_gateway;
    let mut hello = HostHello {
        instance_id: "host-process".into(),
        connection_epoch: 2,
        app_listener_port: 9443,
        member: Some(PoolMember {
            member_id: "host".into(),
            runtime_address: "10.0.0.7:5500".into(),
        }),
        ..Default::default()
    };
    assert!(
        app_registration::cached(&state, &hello)
            .await
            .unwrap()
            .is_none()
    );
    let endpoint = app_registration::register(&state, &hello).await.unwrap();
    assert!(endpoint.is_none());
    let pool = SupervisorPool::new(
        state.store.clone(),
        SupervisorHostController::new(),
        Fixture::new().await.authority,
        state.credentials.clone(),
        state.replica_id.clone(),
        Arc::default(),
        Some(9444),
    );
    let mut member = ConnectedMember {
        member_id: "host".into(),
        process_id: hello.instance_id.clone(),
        runtime_address: "10.0.0.7:5500".into(),
        app_endpoint: endpoint,
        app_listener_port: hello.app_listener_port,
        leaving: false,
        connected_at_ms: 1,
        node: None,
    };
    pool.write_member(&member).await.unwrap();
    report.lease_sequence += 1;
    assert_eq!(
        accept(&state, &owner, &report).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    let mut retained = snapshot(&state).await;
    // Freshness deadlines can advance independently of the installation.
    for route in initial.routes.iter_mut().chain(&mut retained.routes) {
        route.expires_at = None;
    }
    assert_eq!(
        retained.routes, initial.routes,
        "the acknowledged installation survives the control-stream interruption"
    );

    // The replacement binds the new port and registers through the same contract.
    hello.instance_id = "replacement-process".into();
    hello.app_listener_port = 9444;
    member.process_id.clone_from(&hello.instance_id);
    member.app_listener_port = hello.app_listener_port;
    member.app_endpoint = app_registration::register(&state, &hello).await.unwrap();
    member.connected_at_ms = 2;
    pool.write_member(&member).await.unwrap();
    let route = "pool-route:sandbox";
    let owner_row = state
        .store
        .get(OWNER_OBJECT_TYPE, &owner_object_id(route))
        .await
        .unwrap()
        .unwrap();
    let mut pool_owner: OwnerPayload = serde_json::from_slice(&owner_row.payload).unwrap();
    pool_owner.process_id.clone_from(&hello.instance_id);
    state
        .store
        .put(
            OWNER_OBJECT_TYPE,
            &owner_row.id,
            &owner_row.name,
            "",
            &serde_json::to_vec(&pool_owner).unwrap(),
            None,
        )
        .await
        .unwrap();
    let owners = crate::supervisor_owner::SupervisorOwnerIndex::new(
        state.store.clone(),
        crate::supervisor_owner::OWNER_TTL,
    );
    owners.release_if_current(&owner).await.unwrap();
    let replacement = owners
        .publish_term(
            "sandbox",
            "replacement-session",
            "replacement-instance",
            1,
            owner.auth_epoch,
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    crate::config_delivery::discovery_changed(&state, Some("default"));
    assert!(
        snapshot(&state).await.routes.is_empty(),
        "a replacement instance fences the earlier installation"
    );
    // Ready authority from the old process cannot authorize a new installation.
    assert!(accept(&state, &replacement, &report).await.is_err());
    let report_id = report_object_id(route, owner.auth_epoch.unwrap().get());
    let row = state
        .store
        .get(REPORT_OBJECT_TYPE, &report_id)
        .await
        .unwrap()
        .unwrap();
    let mut ready: ReportPayload = serde_json::from_slice(&row.payload).unwrap();
    ready.process_id.clone_from(&hello.instance_id);
    ready.connected_at_ms = member.connected_at_ms;
    state
        .store
        .put(
            REPORT_OBJECT_TYPE,
            &row.id,
            &row.name,
            "",
            &serde_json::to_vec(&ready).unwrap(),
            None,
        )
        .await
        .unwrap();
    accept(&state, &replacement, &report).await.unwrap();
    let recovered = snapshot(&state).await;
    assert_eq!(recovered.routes.len(), 1);
    assert_eq!(recovered.routes[0].endpoint.as_ref().unwrap().port, 9444);
    assert_ne!(
        recovered.routes[0].installation_version,
        initial.routes[0].installation_version
    );
}

#[tokio::test]
async fn unconfirmed_process_cannot_register_an_application_endpoint() {
    let (state, _owner, _report) = installed_fixture().await;
    state
        .store
        .delete(MEMBER_OBJECT_TYPE, &member_object_id("host"))
        .await
        .unwrap();
    for port in [0, 9444] {
        let hello = HostHello {
            instance_id: "host-process".into(),
            connection_epoch: 2,
            app_listener_port: port,
            member: Some(PoolMember {
                member_id: "host".into(),
                runtime_address: "10.0.0.7:5500".into(),
            }),
            ..Default::default()
        };
        assert!(
            app_registration::cached(&state, &hello)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            app_registration::register(&state, &hello)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn unsafe_cached_application_addresses_are_not_reused() {
    let (state, _owner, _report) = installed_fixture().await;
    let id = member_object_id("host");
    let row = state
        .store
        .get(MEMBER_OBJECT_TYPE, &id)
        .await
        .unwrap()
        .unwrap();
    let original: serde_json::Value = serde_json::from_slice(&row.payload).unwrap();
    for address in [
        "127.0.0.1:5500",
        "[::1]:5500",
        "169.254.169.254:5500",
        "[fe80::1]:5500",
        "[::ffff:127.0.0.1]:5500",
    ] {
        let mut member = original.clone();
        member["runtime_address"] = address.into();
        member["app_endpoint"]["host"] = address
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .ip()
            .to_string()
            .into();
        crate::grpc::service_advertisement::test_support::put_authority(
            &state,
            MEMBER_OBJECT_TYPE,
            &id,
            "host",
            member,
        )
        .await;
        let hello = HostHello {
            instance_id: "host-process".into(),
            connection_epoch: 2,
            app_listener_port: 9443,
            member: Some(PoolMember {
                member_id: "host".into(),
                runtime_address: address.into(),
            }),
            ..Default::default()
        };
        assert!(
            app_registration::cached(&state, &hello)
                .await
                .unwrap()
                .is_none(),
            "{address}"
        );
        assert_eq!(
            app_registration::register(&state, &hello)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition,
            "{address}"
        );
    }
}

async fn member_record_for_state(state: &crate::ServerState) -> MemberPayload {
    let row = state
        .store
        .get(MEMBER_OBJECT_TYPE, &member_object_id("host"))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&row.payload).unwrap()
}

#[tokio::test]
async fn confirmed_process_admits_installations_after_reconnect_to_a_slower_clock() {
    let (state, owner, report) = installed_fixture().await;
    let mut pool = SupervisorPool::new(
        state.store.clone(),
        SupervisorHostController::new(),
        Fixture::new().await.authority,
        state.credentials.clone(),
        state.replica_id.clone(),
        Arc::default(),
        Some(9443),
    );
    // An expired prior membership can be replaced after failover, regardless
    // of the next gateway's clock. The ready report still belongs to this process.
    Arc::get_mut(&mut pool).unwrap().member_ttl = Duration::ZERO;
    let mut member = ConnectedMember {
        member_id: "host".into(),
        process_id: "host-process".into(),
        runtime_address: "10.0.0.7:5500".into(),
        app_endpoint: Some(openshell_supervisor_control::AppListenerEndpoint {
            host: "10.0.0.7".into(),
            port: 9443,
        }),
        app_listener_port: 9443,
        leaving: false,
        connected_at_ms: 200,
        node: None,
    };
    pool.write_member(&member).await.unwrap();
    let report_id = report_object_id("pool-route:sandbox", owner.auth_epoch.unwrap().get());
    let row = state
        .store
        .get(REPORT_OBJECT_TYPE, &report_id)
        .await
        .unwrap()
        .unwrap();
    let mut ready: ReportPayload = serde_json::from_slice(&row.payload).unwrap();
    ready.connected_at_ms = 200;
    state
        .store
        .put(
            REPORT_OBJECT_TYPE,
            &row.id,
            &row.name,
            "",
            &serde_json::to_vec(&ready).unwrap(),
            None,
        )
        .await
        .unwrap();
    member.connected_at_ms = 100;
    member.app_listener_port = 0;
    member.app_endpoint = None;
    pool.write_member(&member).await.unwrap();
    let stored = member_record_for_state(&state).await;
    assert_eq!(stored.connected_at_ms, 100);
    assert_eq!(stored.app_endpoint.unwrap().port, 9443);
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        snapshot(&state).await.routes[0]
            .endpoint
            .as_ref()
            .unwrap()
            .port,
        9443
    );
    // A different process cannot inherit the bound-port confirmation.
    member.process_id = "replacement-process".into();
    pool.write_member(&member).await.unwrap();
    assert!(member_record_for_state(&state).await.app_endpoint.is_none());
    assert!(accept(&state, &owner, &report).await.is_err());
}
