// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[derive(Clone)]
struct TestHostService(SupervisorHostController);

#[tonic::async_trait]
impl openshell_core::proto::supervisor_host::v1::supervisor_host_server::SupervisorHost
    for TestHostService
{
    type RegisterSupervisorStream = tokio_stream::Empty<
        Result<
            openshell_core::proto::supervisor_host::v1::RegisterSupervisorResponse,
            tonic::Status,
        >,
    >;

    async fn register_supervisor(
        &self,
        _request: tonic::Request<
            openshell_core::proto::supervisor_host::v1::RegisterSupervisorRequest,
        >,
    ) -> Result<tonic::Response<Self::RegisterSupervisorStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "registration is not used by the reconnect fixture",
        ))
    }

    type AttachStream = tokio_stream::wrappers::ReceiverStream<
        Result<openshell_core::proto::supervisor_host::v1::HostGatewayMessage, tonic::Status>,
    >;
    async fn attach(
        &self,
        request: tonic::Request<tonic::Streaming<HostMessage>>,
    ) -> Result<tonic::Response<Self::AttachStream>, tonic::Status> {
        let identity = openshell_supervisor_control::controller::HostIdentity {
            subject: "repro".into(),
            token_id: "repro".into(),
            expires_at: i64::MAX,
            node: None,
        };
        let (_, stream) = self
            .0
            .attach_with_app_endpoint(
                identity,
                request.into_inner(),
                |_, _| None,
                |_| async { Ok(None) },
                |_| async { Ok(None) },
            )
            .await?;
        Ok(tonic::Response::new(stream))
    }
}

use openshell_core::proto::supervisor_host::v1::{
    HostHello, HostMessage, HostStatus, PoolMember, SandboxInstancePhase, SandboxInstanceStatus,
    host_gateway_message, host_message,
};
use openshell_supervisor_control::ObservedInstance;

async fn connect_host(
    url: String,
    epoch: u64,
) -> (
    tokio::sync::mpsc::Sender<HostMessage>,
    tonic::Streaming<openshell_core::proto::supervisor_host::v1::HostGatewayMessage>,
) {
    let mut client = openshell_core::proto::supervisor_host::v1::supervisor_host_client::SupervisorHostClient::connect(url).await.unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tx.send(HostMessage {
        payload: Some(host_message::Payload::Hello(HostHello {
            instance_id: "p1".into(),
            connection_epoch: epoch,
            member: Some(PoolMember {
                member_id: "m1".into(),
                runtime_address: "10.0.0.1:5500".into(),
            }),
            accepts_redirect: false,
            app_listener_port: 0,
        })),
    })
    .await
    .unwrap();
    let mut inbound = client
        .attach(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        inbound.message().await.unwrap().unwrap().payload,
        Some(host_gateway_message::Payload::Accepted(_))
    ));
    (tx, inbound)
}

async fn ack_snapshot(
    controller: &SupervisorHostController,
    tx: &tokio::sync::mpsc::Sender<HostMessage>,
    inbound: &mut tonic::Streaming<openshell_core::proto::supervisor_host::v1::HostGatewayMessage>,
    routes: &[String],
) -> (usize, usize) {
    let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(host_gateway_message::Payload::Assignments(snapshot)) =
                inbound.message().await.unwrap().unwrap().payload
            {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    tx.send(HostMessage {
        payload: Some(host_message::Payload::Status(HostStatus {
            applied_revision: snapshot.revision,
            instances: routes
                .iter()
                .enumerate()
                .map(|(i, route)| SandboxInstanceStatus {
                    route: route.clone(),
                    sandbox_id: format!("sandbox-repro-{i}"),
                    phase: SandboxInstancePhase::Supervising as i32,
                    ready: true,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while controller.member_reports().len() != snapshot.instances.len() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the host's snapshot acknowledgement must arrive");
    (snapshot.instances.len(), snapshot.keep_routes.len())
}

#[tokio::test]
async fn same_process_reconnect_replays_all_cached_assignments() {
    let fixture = Fixture::new().await;
    fixture.member("m1", "p1", false).await;
    let pool = fixture.replica("gw-a");
    let mut routes = Vec::new();
    for i in 0..=LOAD_PER_PASS {
        let route = format!("rt-repro-{i:05}");
        let sandbox = format!("sandbox-repro-{i}");
        fixture
            .sandbox(&sandbox, "generation-1", SandboxPhase::Ready)
            .await;
        let a = assignment(&route, &sandbox, "generation-1");
        pool.record_assignment(&a).await.unwrap();
        fixture.own(&route, &sandbox, "m1", "p1").await;
        lock(&pool.materials).insert(route.clone(), a);
        routes.push(route);
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service=openshell_core::proto::supervisor_host::v1::supervisor_host_server::SupervisorHostServer::new(TestHostService(pool.controller.clone()));
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    let url = format!("http://{address}");
    let (tx, mut inbound) = connect_host(url.clone(), 1).await;
    pool.reconcile_once().await.unwrap();
    assert_eq!(
        ack_snapshot(&pool.controller, &tx, &mut inbound, &routes).await,
        (LOAD_PER_PASS + 1, 0)
    );
    assert!(matches!(
        pool.controller.observed(routes.last().unwrap()),
        ObservedInstance::Reported(_)
    ));
    drop(tx);
    drop(inbound);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !pool.controller.connected_members().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    pool.reconcile_once().await.unwrap();
    assert_eq!(lock(&pool.materials).len(), LOAD_PER_PASS + 1);
    let (tx, mut inbound) = connect_host(url, 2).await;
    assert!(routes.iter().all(|route| !matches!(
        pool.controller.observed(route),
        ObservedInstance::Reported(_)
    )));
    assert_eq!(
        ack_snapshot(&pool.controller, &tx, &mut inbound, &routes).await,
        (LOAD_PER_PASS + 1, 0)
    );
    assert!(
        routes
            .iter()
            .all(|r| matches!(pool.controller.observed(r), ObservedInstance::Reported(_)))
    );
    assert!(
        routes
            .iter()
            .all(|r| pool.controller.pool_view().unwrap().owners[r].auth_epoch == 1)
    );
    server.abort();
}

#[tokio::test]
async fn cached_material_is_removed_for_withdrawn_or_replaced_generations() {
    let fixture = Fixture::new().await;
    fixture.member("m1", "p1", false).await;
    fixture
        .sandbox("sandbox-repro", "generation-1", SandboxPhase::Ready)
        .await;
    let route = "rt-repro-01234567";
    fixture
        .publish(route, "sandbox-repro", "generation-1")
        .await;
    fixture.own(route, "sandbox-repro", "m1", "p1").await;
    let pool = fixture.replica("gw-a");
    let owners = pool.owners().await.unwrap();
    let mut desired = pool.all_assignments().await.unwrap();
    let original = assignment(route, "sandbox-repro", "generation-1");
    lock(&pool.materials).insert(route.into(), original.clone());
    desired.get_mut(route).unwrap().payload.generation = "generation-2".into();
    assert!(pool.load_materials(&owners, &desired).await.is_empty());
    assert!(lock(&pool.materials).is_empty());
    lock(&pool.materials).insert(route.into(), original);
    assert!(
        pool.load_materials(&owners, &BTreeMap::new())
            .await
            .is_empty()
    );
    assert!(lock(&pool.materials).is_empty());
}
