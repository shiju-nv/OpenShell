// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex as StdMutex;

use crate::auth::sandbox_session::PersistedSandboxIdentity;
use openshell_core::proto::SandboxPhase;
use openshell_core::proto::compute::v1::shared_supervision_bridge_server::{
    SharedSupervisionBridge, SharedSupervisionBridgeServer,
};
use openshell_core::proto::compute::v1::{
    SharedInstanceSupervisionQuery, SharedInstanceWithdraw, SharedRecoveryBegin,
    SharedSupervisionDriverMessage,
};
use openshell_isolation_interface::contract::{ProvisioningEvidence, ResolvedWorkloadIdentity};
use openshell_sandbox_backend::boundary_protocol::{
    SandboxRuntimeDescriptor, SandboxTlsClientConfig, SandboxTransport,
    generate_sandbox_tls_material,
};
use openshell_supervisor_control::{
    InstancePlacement, PlacementFuture, PlacementRequest, ProxyCaMaterial, SecretPem,
    SupervisorCredential,
};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status, Streaming};

use super::*;

/// Generation authority backed by a map the test edits.
#[derive(Default)]
struct FakeAuthority {
    generations: StdMutex<HashMap<String, String>>,
    unavailable: StdMutex<bool>,
}

impl FakeAuthority {
    fn set(&self, sandbox_id: &str, generation: &str) {
        self.generations
            .lock()
            .unwrap()
            .insert(sandbox_id.to_string(), generation.to_string());
    }
}

#[tonic::async_trait]
impl GenerationAuthority for FakeAuthority {
    async fn runnable_generation(&self, sandbox_id: &str) -> Result<Option<String>, String> {
        if *self.unavailable.lock().unwrap() {
            return Err("store unavailable".to_string());
        }
        Ok(self.generations.lock().unwrap().get(sandbox_id).cloned())
    }
}

fn session_authority() -> crate::auth::sandbox_jwt::SandboxSessionJwtAuthority {
    let material = openshell_bootstrap::jwt::generate_jwt_key().expect("test jwt key");
    crate::auth::sandbox_jwt::SandboxSessionJwtAuthority::from_pem(
        material.signing_key_pem.as_bytes(),
        material.public_key_pem.as_bytes(),
        material.kid,
        "test-gateway",
        Some(Duration::from_mins(15)),
    )
    .expect("test session authority")
}

/// A launch whose registration passes the coordinator's validation, as an
/// external driver would build it.
struct TestLaunch {
    route: String,
    sandbox_id: String,
    generation: String,
    launch_material: Vec<u8>,
}

impl TestLaunch {
    fn new(sandbox_id: &str) -> Self {
        Self::for_identity(sandbox_id, &PersistedSandboxIdentity::new().unwrap())
    }

    fn for_identity(sandbox_id: &str, identity: &PersistedSandboxIdentity) -> Self {
        let authority = session_authority();
        let launch = authority
            .mint_persisted_launch(sandbox_id, identity)
            .unwrap();
        let generation = launch.supervisor.runtime_generation.to_string();
        let route = openshell_sandbox_backend::runtime_routed::new_route_handle();
        let tls = generate_sandbox_tls_material(launch.supervisor.session_id).unwrap();
        let registration = SandboxInstanceRegistration {
            route: route.clone(),
            sandbox_id: sandbox_id.to_string(),
            sandbox_name: format!("name-{sandbox_id}"),
            runtime_descriptor: SandboxRuntimeDescriptor {
                boundary_id: sandbox_id.to_string(),
                generation: generation.clone(),
                session_id: launch.supervisor.session_id,
                workload_identity: ResolvedWorkloadIdentity::new(
                    1000,
                    1000,
                    Vec::new(),
                    "test".to_string(),
                    "sha256:image".to_string(),
                )
                .unwrap(),
                transport: SandboxTransport::RuntimeInitiatedRouted {
                    authority: "supervisor.test".to_string(),
                    route: route.clone(),
                },
                tls: SandboxTlsClientConfig {
                    server_name: tls.server_name,
                    trust_anchor_pem: tls.trust_anchor_pem,
                },
                host_gateway_ip: None,
                resource_claims: BTreeMap::from([(
                    "test.generation".to_string(),
                    generation.clone(),
                )]),
                provisioning_evidence: ProvisioningEvidence::from_enforcement_evidence(
                    generation.clone(),
                    b"{\"fence\":true}",
                )
                .unwrap(),
            },
            auth: launch.supervisor,
            main_process_spec: openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(
                None,
            )
            .unwrap(),
            workdir: None,
            container_image: "example/image".to_string(),
            proxy_ca: ProxyCaMaterial {
                certificate_pem: "certificate".to_string(),
                private_key_pem: SecretPem::new("key".to_string()),
            },
            trace_context: None,
        };
        registration.validate().expect("test registration is valid");
        Self {
            route,
            sandbox_id: sandbox_id.to_string(),
            generation,
            launch_material: registration.to_assignment().unwrap().launch_material,
        }
    }

    fn request(&self) -> SharedInstanceLaunch {
        SharedInstanceLaunch {
            route: self.route.clone(),
            sandbox_id: self.sandbox_id.clone(),
            generation: self.generation.clone(),
            launch_material: self.launch_material.clone(),
        }
    }

    fn candidate(&self, recovery_id: u64) -> SharedRecoveryCandidate {
        SharedRecoveryCandidate {
            recovery_id,
            route: self.route.clone(),
            sandbox_id: self.sandbox_id.clone(),
            generation: self.generation.clone(),
            launch_material: self.launch_material.clone(),
        }
    }
}

/// The gateway's durable pool records, kept in memory.
#[derive(Debug, Default)]
struct InMemoryPlacement {
    created_at_ms: StdMutex<BTreeMap<String, i64>>,
}

impl InstancePlacement for InMemoryPlacement {
    fn place_launch(&self, request: PlacementRequest) -> PlacementFuture {
        self.record(request.assignment.route);
        Box::pin(async { Ok(()) })
    }

    fn recorded(&self) -> PlacementFuture<BTreeMap<String, i64>> {
        let recorded = self.created_at_ms.lock().unwrap().clone();
        Box::pin(async move { Ok(recorded) })
    }

    fn record_recovered(
        &self,
        assignment: openshell_supervisor_control::proto::SandboxInstanceAssignment,
    ) -> PlacementFuture {
        self.record(assignment.route);
        Box::pin(async { Ok(()) })
    }
}

impl InMemoryPlacement {
    fn record(&self, route: String) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        self.created_at_ms
            .lock()
            .unwrap()
            .insert(route, i64::try_from(now.as_millis()).unwrap());
    }
}

/// Shared supervision whose pool records are installed, as the gateway does
/// before any instance launches.
fn pooled_supervision() -> SharedSupervision {
    let supervision = SharedSupervision::new();
    supervision
        .controller()
        .install_placement(Arc::new(InMemoryPlacement::default()));
    supervision
}

fn bridge() -> (Bridge, SharedSupervision, Arc<FakeAuthority>) {
    let supervision = pooled_supervision();
    let authority = Arc::new(FakeAuthority::default());
    (
        Bridge::new(
            SupervisionFence::new(supervision.clone()),
            authority.clone(),
        ),
        supervision,
        authority,
    )
}

fn error_code(error: &SharedSupervisionError) -> SharedSupervisionErrorCode {
    SharedSupervisionErrorCode::try_from(error.code).unwrap()
}

async fn recover(
    bridge: &Bridge,
    state: &Mutex<StreamState>,
    candidates: &[SharedRecoveryCandidate],
) -> SharedRecoveryResult {
    let recovery_id = bridge.begin_recovery(state).unwrap();
    for candidate in candidates {
        let mut candidate = candidate.clone();
        candidate.recovery_id = recovery_id;
        bridge.add_candidate(state, candidate).unwrap();
    }
    bridge
        .complete_recovery(
            state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: u32::try_from(candidates.len()).unwrap(),
            },
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn launch_assigns_only_the_generation_the_gateway_runs() {
    let (bridge, supervision, authority) = bridge();
    let state = Mutex::new(StreamState::default());
    // Initialize the desired set the way a starting driver does.
    let result = recover(&bridge, &state, &[]).await;
    assert_eq!(result.outcome, i32::from(SharedRecoveryOutcome::Published));

    let launch = TestLaunch::new("sandbox-a");

    // The gateway has no record of the sandbox: nothing is assigned.
    let error = bridge.launch(launch.request()).await.unwrap_err();
    assert_eq!(
        error_code(&error),
        SharedSupervisionErrorCode::StaleGeneration
    );
    assert!(supervision.controller().assignment(&launch.route).is_none());

    // The gateway runs a newer generation: nothing is assigned.
    authority.set("sandbox-a", "a-newer-generation");
    let error = bridge.launch(launch.request()).await.unwrap_err();
    assert_eq!(
        error_code(&error),
        SharedSupervisionErrorCode::StaleGeneration
    );
    assert!(supervision.controller().assignment(&launch.route).is_none());

    // The durable state cannot be read: retryable, nothing is assigned.
    authority.set("sandbox-a", &launch.generation);
    *authority.unavailable.lock().unwrap() = true;
    let error = bridge.launch(launch.request()).await.unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Unavailable);
    *authority.unavailable.lock().unwrap() = false;

    // Identifiers that disagree with the material are refused.
    let mut mismatched = launch.request();
    mismatched.route = openshell_sandbox_backend::runtime_routed::new_route_handle();
    let error = bridge.launch(mismatched).await.unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Invalid);

    // Material that is not a registration is refused without quoting it.
    let mut garbage = launch.request();
    garbage.launch_material = b"{\"secret-value\":1}".to_vec();
    let error = bridge.launch(garbage).await.unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Invalid);
    assert!(!error.message.contains("secret-value"));

    // The current generation is assigned and a repeat changes nothing.
    let revision = bridge.launch(launch.request()).await.unwrap();
    assert!(revision > 0);
    let assigned = supervision.controller().assignment(&launch.route).unwrap();
    assert_eq!(assigned.sandbox_id, "sandbox-a");
    assert_eq!(assigned.generation, launch.generation);
    assert_eq!(bridge.launch(launch.request()).await.unwrap(), revision);

    // Withdraw through the bridge's handler.
    let reply = bridge
        .handle(
            &state,
            SharedSupervisionRequest {
                request_id: 7,
                operation: Some(shared_supervision_request::Operation::Withdraw(
                    SharedInstanceWithdraw {
                        route: launch.route.clone(),
                    },
                )),
            },
        )
        .await;
    assert_eq!(reply.request_id, 7);
    assert!(matches!(
        reply.result,
        Some(shared_supervision_reply::Result::Withdrawn(_))
    ));
    assert!(supervision.controller().assignment(&launch.route).is_none());
}

#[tokio::test]
async fn capacity_is_refused_before_anything_is_assigned() {
    let (bridge, supervision, authority) = bridge();
    let state = Mutex::new(StreamState::default());
    supervision.set_pool_limits(openshell_supervisor_control::PoolLimits::new(4, 1).unwrap());
    recover(&bridge, &state, &[]).await;
    for index in 0..supervision.controller().max_pool_instances() {
        supervision
            .controller()
            .assign(
                openshell_supervisor_control::proto::SandboxInstanceAssignment {
                    route: format!("rt-filler-{index:016}"),
                    sandbox_id: format!("filler-{index}"),
                    generation: "generation".to_string(),
                    launch_material: b"opaque".to_vec(),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let launch = TestLaunch::new("sandbox-over");
    authority.set("sandbox-over", &launch.generation);
    let error = bridge.launch(launch.request()).await.unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Capacity);
    assert!(supervision.controller().assignment(&launch.route).is_none());
}

#[tokio::test]
async fn recovery_runs_only_current_generations_and_never_publishes_an_incomplete_set() {
    let placement = Arc::new(InMemoryPlacement::default());
    let supervision = SharedSupervision::new();
    supervision
        .controller()
        .install_placement(placement.clone());
    let authority = Arc::new(FakeAuthority::default());
    let bridge = Bridge::new(
        SupervisionFence::new(supervision.clone()),
        authority.clone(),
    );
    let state = Mutex::new(StreamState::default());
    let current = TestLaunch::new("sandbox-current");
    let superseded = TestLaunch::new("sandbox-stale");
    authority.set("sandbox-current", &current.generation);
    authority.set("sandbox-stale", "a-newer-generation");

    // Before any recovery, nothing is published to the host.
    assert!(supervision.controller().assignments().is_empty());

    // Material bound to another generation assigns nothing.
    let mut wrong = current.candidate(0);
    wrong.launch_material = superseded.launch_material.clone();
    wrong.route = superseded.route.clone();
    wrong.sandbox_id = superseded.sandbox_id.clone();
    authority.set("sandbox-stale", &current.generation);
    let result = recover(&bridge, &state, &[wrong]).await;
    assert_eq!(result.outcome, i32::from(SharedRecoveryOutcome::Kept));
    assert!(supervision.controller().assignments().is_empty());
    authority.set("sandbox-stale", "a-newer-generation");

    // A store failure answers unavailable and assigns nothing.
    *authority.unavailable.lock().unwrap() = true;
    let recovery_id = bridge.begin_recovery(&state).unwrap();
    bridge
        .add_candidate(&state, current.candidate(recovery_id))
        .unwrap();
    let error = bridge
        .complete_recovery(
            &state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: 1,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Unavailable);
    assert!(supervision.controller().assignments().is_empty());
    *authority.unavailable.lock().unwrap() = false;

    // A wrong candidate count fails the pass.
    let recovery_id = bridge.begin_recovery(&state).unwrap();
    let error = bridge
        .complete_recovery(
            &state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: 3,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Invalid);

    // A usable pass publishes the current generation and reports the stale
    // one for the driver to retire.
    let result = recover(
        &bridge,
        &state,
        &[current.candidate(0), superseded.candidate(0)],
    )
    .await;
    assert_eq!(result.outcome, i32::from(SharedRecoveryOutcome::Published));
    assert_eq!(
        result.stale,
        vec![SharedInstanceRef {
            route: superseded.route.clone(),
            sandbox_id: superseded.sandbox_id.clone(),
        }]
    );
    let recorded = placement.created_at_ms.lock().unwrap().clone();
    assert!(recorded.contains_key(&current.route));
    assert!(!recorded.contains_key(&superseded.route));
}

#[test]
fn queries_report_unknown_without_a_connected_host() {
    let (bridge, _supervision, _authority) = bridge();
    let result = bridge.query(&[SharedInstanceRef {
        route: "rt-0123456789abcdef".to_string(),
        sandbox_id: "sandbox-a".to_string(),
    }]);
    assert_eq!(
        result.states,
        vec![i32::from(SharedInstanceSupervisionState::Unknown)]
    );
}

/// Driver side of the bridge for the stream test: hands the gateway's
/// messages to the test and sends whatever the test queues.
type AcceptedBridge = (
    Streaming<SharedSupervisionGatewayMessage>,
    mpsc::Sender<Result<SharedSupervisionDriverMessage, Status>>,
);

struct TestDriver {
    connections: mpsc::Sender<AcceptedBridge>,
}

#[tonic::async_trait]
impl SharedSupervisionBridge for TestDriver {
    type OpenStream = ReceiverStream<Result<SharedSupervisionDriverMessage, Status>>;

    async fn open(
        &self,
        request: Request<Streaming<SharedSupervisionGatewayMessage>>,
    ) -> Result<Response<Self::OpenStream>, Status> {
        let (outbound, outbound_rx) = mpsc::channel(16);
        self.connections
            .send((request.into_inner(), outbound))
            .await
            .map_err(|_| Status::internal("test closed"))?;
        Ok(Response::new(ReceiverStream::new(outbound_rx)))
    }
}

fn request(
    request_id: u64,
    operation: shared_supervision_request::Operation,
) -> SharedSupervisionDriverMessage {
    SharedSupervisionDriverMessage {
        payload: Some(shared_supervision_driver_message::Payload::Request(
            SharedSupervisionRequest {
                request_id,
                operation: Some(operation),
            },
        )),
    }
}

async fn next_payload(
    inbound: &mut Streaming<SharedSupervisionGatewayMessage>,
) -> shared_supervision_gateway_message::Payload {
    tokio::time::timeout(Duration::from_secs(5), inbound.message())
        .await
        .expect("gateway message")
        .expect("stream")
        .expect("open stream")
        .payload
        .expect("payload")
}

#[tokio::test]
async fn stream_carries_hello_credentials_and_replies_over_the_driver_socket() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("driver.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (connections, mut accepted) = mpsc::channel(1);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(SharedSupervisionBridgeServer::new(TestDriver {
                connections,
            }))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    let socket_path = socket.clone();
    let channel = tonic::transport::Endpoint::from_static("http://[::]:50051")
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            let socket_path = socket_path.clone();
            async move {
                tokio::net::UnixStream::connect(socket_path)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        }))
        .await
        .unwrap();

    let (bridge, supervision, _authority) = bridge();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let stream = tokio::spawn({
        let bridge = bridge.clone();
        async move { bridge.run_stream(channel, shutdown_rx).await }
    });
    let (mut inbound, outbound) = accepted.recv().await.unwrap();

    let shared_supervision_gateway_message::Payload::Hello(hello) =
        next_payload(&mut inbound).await
    else {
        panic!("first gateway message must be the hello");
    };
    assert_eq!(
        hello.max_instances as usize,
        supervision.controller().max_pool_instances()
    );
    assert!(!hello.initialized);

    // A token the gateway publishes reaches the driver.
    let (token, expires_at) = {
        let material = openshell_bootstrap::jwt::generate_jwt_key().unwrap();
        let authority = crate::auth::sandbox_jwt::SandboxSessionJwtAuthority::from_pem(
            material.signing_key_pem.as_bytes(),
            material.public_key_pem.as_bytes(),
            material.kid,
            "test-gateway",
            Some(Duration::from_mins(15)),
        )
        .unwrap();
        let minted = authority
            .mint_supervisor_token(Duration::from_mins(15))
            .unwrap();
        (minted.token, minted.expires_at)
    };
    let expected_token = token.expose_secret().to_string();
    supervision
        .controller()
        .publish_credential(SupervisorCredential { token, expires_at });
    let shared_supervision_gateway_message::Payload::Credential(credential) =
        next_payload(&mut inbound).await
    else {
        panic!("expected the supervisor token");
    };
    assert_eq!(credential.token, expected_token);
    assert_eq!(credential.expires_at, expires_at);

    // Requests are answered with their own IDs.
    outbound
        .send(Ok(request(
            11,
            shared_supervision_request::Operation::BeginRecovery(SharedRecoveryBegin {}),
        )))
        .await
        .unwrap();
    let shared_supervision_gateway_message::Payload::Reply(reply) =
        next_payload(&mut inbound).await
    else {
        panic!("expected a reply");
    };
    assert_eq!(reply.request_id, 11);
    let Some(shared_supervision_reply::Result::RecoveryStarted(started)) = reply.result else {
        panic!("expected a recovery start");
    };
    outbound
        .send(Ok(request(
            12,
            shared_supervision_request::Operation::CompleteRecovery(SharedRecoveryComplete {
                recovery_id: started.recovery_id,
                candidate_count: 0,
            }),
        )))
        .await
        .unwrap();
    let shared_supervision_gateway_message::Payload::Reply(reply) =
        next_payload(&mut inbound).await
    else {
        panic!("expected a reply");
    };
    assert_eq!(reply.request_id, 12);
    assert!(matches!(
        reply.result,
        Some(shared_supervision_reply::Result::RecoveryResult(SharedRecoveryResult { outcome, .. }))
            if outcome == i32::from(SharedRecoveryOutcome::Published)
    ));

    outbound
        .send(Ok(request(
            13,
            shared_supervision_request::Operation::Query(SharedInstanceSupervisionQuery {
                instances: vec![SharedInstanceRef {
                    route: "rt-0123456789abcdef".to_string(),
                    sandbox_id: "sandbox-a".to_string(),
                }],
            }),
        )))
        .await
        .unwrap();
    let shared_supervision_gateway_message::Payload::Reply(reply) =
        next_payload(&mut inbound).await
    else {
        panic!("expected a reply");
    };
    assert_eq!(reply.request_id, 13);

    // A driver that closes its side ends the stream with an error so the
    // gateway reconnects; shutdown ends it cleanly.
    drop(outbound);
    let ended = tokio::time::timeout(Duration::from_secs(5), stream)
        .await
        .unwrap()
        .unwrap();
    assert!(ended.is_err());
    drop(shutdown);
}

// ---- Gateway lifecycle fencing over the real store and runtime ------------

fn stored_sandbox(
    id: &str,
    name: &str,
    identity: &PersistedSandboxIdentity,
    phase: SandboxPhase,
) -> Sandbox {
    let mut annotations = HashMap::new();
    identity.write(&mut annotations);
    let mut sandbox = Sandbox {
        metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
            id: id.to_string(),
            name: name.to_string(),
            created_time: openshell_core::time::timestamp_from_millis(1_000_000).ok(),
            labels: HashMap::new(),
            resource_version: 0,
            annotations,
            workspace: "default".to_string(),
            deletion_time: None,
        }),
        ..Default::default()
    };
    sandbox.set_phase(phase as i32);
    sandbox
}

#[tokio::test]
async fn only_records_that_intend_to_run_authorize_their_generation() {
    let store = Arc::new(Store::connect("sqlite::memory:").await.unwrap());
    let authority = StoreGenerationAuthority {
        store: store.clone(),
    };
    let identity = PersistedSandboxIdentity::new().unwrap();
    let generation = identity.runtime_generation.to_string();
    for (phase, runnable) in [
        (SandboxPhase::Provisioning, true),
        (SandboxPhase::Starting, true),
        (SandboxPhase::Ready, true),
        (SandboxPhase::Stopping, false),
        (SandboxPhase::Stopped, false),
        (SandboxPhase::Completed, false),
        (SandboxPhase::Error, false),
        (SandboxPhase::Deleting, false),
    ] {
        store
            .put_message(&stored_sandbox("sandbox-a", "a", &identity, phase))
            .await
            .unwrap();
        let authorized = authority.runnable_generation("sandbox-a").await.unwrap();
        assert_eq!(
            authorized.as_deref(),
            runnable.then_some(generation.as_str()),
            "{phase:?}"
        );
    }
    let mut marked = stored_sandbox("sandbox-a", "a", &identity, SandboxPhase::Ready);
    marked.metadata.as_mut().unwrap().deletion_time =
        openshell_core::time::timestamp_from_millis(2_000_000).ok();
    store.put_message(&marked).await.unwrap();
    assert_eq!(
        authority.runnable_generation("sandbox-a").await.unwrap(),
        None
    );
    assert_eq!(
        authority
            .runnable_generation("sandbox-missing")
            .await
            .unwrap(),
        None
    );
}

/// A runtime whose store holds one Ready sandbox, a bridge on a current
/// stream backed by that store, and an initialized desired set.
async fn lifecycle_fixture() -> (
    crate::compute::ComputeRuntime,
    Bridge,
    SharedSupervision,
    Arc<Store>,
    TestLaunch,
    Mutex<StreamState>,
) {
    let store = Arc::new(Store::connect("sqlite::memory:").await.unwrap());
    let mut runtime = crate::compute::new_test_runtime(store.clone()).await;
    let supervision = pooled_supervision();
    let fence = SupervisionFence::new(supervision.clone());
    runtime.shared_supervision_fence = Some(fence.clone());
    let bridge = Bridge::new(
        fence,
        Arc::new(StoreGenerationAuthority {
            store: store.clone(),
        }),
    )
    .begin_stream()
    .await;
    let state = Mutex::new(StreamState::default());
    recover(&bridge, &state, &[]).await;
    let identity = PersistedSandboxIdentity::new().unwrap();
    let launch = TestLaunch::for_identity("sandbox-a", &identity);
    store
        .put_message(&stored_sandbox(
            "sandbox-a",
            "a",
            &identity,
            SandboxPhase::Ready,
        ))
        .await
        .unwrap();
    (runtime, bridge, supervision, store, launch, state)
}

#[tokio::test]
async fn a_committed_stop_withdraws_the_instance_and_refuses_later_launches() {
    let (runtime, bridge, supervision, _store, launch, state) = lifecycle_fixture().await;
    bridge.launch(launch.request()).await.unwrap();
    assert!(supervision.controller().assignment(&launch.route).is_some());

    // The gateway's own stop withdraws the instance even though the test
    // driver never talks to the bridge.
    runtime.stop_sandbox("default", "a").await.unwrap();
    assert!(supervision.controller().assignment(&launch.route).is_none());

    // The stopped record keeps its generation annotation but no longer
    // authorizes it: a delayed launch and a recovery both refuse it.
    let error = bridge.launch(launch.request()).await.unwrap_err();
    assert_eq!(
        error_code(&error),
        SharedSupervisionErrorCode::StaleGeneration
    );
    let result = recover(&bridge, &state, &[launch.candidate(0)]).await;
    assert_eq!(result.outcome, i32::from(SharedRecoveryOutcome::Published));
    assert_eq!(result.stale.len(), 1);
    assert!(supervision.controller().assignment(&launch.route).is_none());
}

#[tokio::test]
async fn a_committed_delete_withdraws_the_instance() {
    let (runtime, bridge, supervision, _store, launch, _state) = lifecycle_fixture().await;
    bridge.launch(launch.request()).await.unwrap();
    runtime.delete_sandbox("default", "a").await.unwrap();
    assert!(supervision.controller().assignment(&launch.route).is_none());
    let error = bridge.launch(launch.request()).await.unwrap_err();
    assert_eq!(
        error_code(&error),
        SharedSupervisionErrorCode::StaleGeneration
    );
}

/// Authorizes one generation, but only after the test releases a permit,
/// so a launch can be held between its intent check and its assignment.
struct GatedAuthority {
    generation: String,
    entered: tokio::sync::Notify,
    release: Semaphore,
}

#[tonic::async_trait]
impl GenerationAuthority for GatedAuthority {
    async fn runnable_generation(&self, _sandbox_id: &str) -> Result<Option<String>, String> {
        self.entered.notify_one();
        self.release
            .acquire()
            .await
            .map_err(|_| "closed".to_string())?
            .forget();
        Ok(Some(self.generation.clone()))
    }
}

fn gated(launch: &TestLaunch) -> Arc<GatedAuthority> {
    Arc::new(GatedAuthority {
        generation: launch.generation.clone(),
        entered: tokio::sync::Notify::new(),
        release: Semaphore::new(0),
    })
}

#[tokio::test]
async fn a_delayed_launch_from_a_superseded_stream_is_refused() {
    let launch = TestLaunch::new("sandbox-a");
    let authority = gated(&launch);
    let supervision = pooled_supervision();
    let base = Bridge::new(
        SupervisionFence::new(supervision.clone()),
        authority.clone(),
    );
    let old = base.begin_stream().await;
    let state = Mutex::new(StreamState::default());
    recover(&old, &state, &[]).await;

    let pending = tokio::spawn({
        let old = old.clone();
        let request = launch.request();
        async move { old.launch(request).await }
    });
    authority.entered.notified().await;
    // The gateway reconnects while the old stream's launch is in flight.
    let current = base.begin_stream().await;
    authority.release.add_permits(1);
    let error = pending.await.unwrap().unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Unavailable);
    assert!(error.message.contains("superseded"));
    assert!(supervision.controller().assignment(&launch.route).is_none());

    // The same launch on the current stream is assigned.
    authority.release.add_permits(1);
    current.launch(launch.request()).await.unwrap();
    assert!(supervision.controller().assignment(&launch.route).is_some());

    // A recovery completed on the superseded stream is refused as well.
    let recovery_id = old.begin_recovery(&state).unwrap();
    let error = old
        .complete_recovery(
            &state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: 0,
            },
        )
        .await
        .unwrap_err();
    assert!(error.message.contains("superseded"));
    assert!(supervision.controller().assignment(&launch.route).is_some());
}

#[tokio::test]
async fn a_stop_racing_an_in_flight_launch_leaves_nothing_assigned() {
    let launch = TestLaunch::new("sandbox-a");
    let authority = gated(&launch);
    let supervision = pooled_supervision();
    let fence = SupervisionFence::new(supervision.clone());
    let bridge = Bridge::new(fence.clone(), authority.clone())
        .begin_stream()
        .await;
    let state = Mutex::new(StreamState::default());
    recover(&bridge, &state, &[]).await;

    // The launch passes its intent check (the record still said Ready)...
    let pending = tokio::spawn({
        let bridge = bridge.clone();
        let request = launch.request();
        async move { bridge.launch(request).await }
    });
    authority.entered.notified().await;
    // ...then the gateway commits a stop and fences the sandbox. The fence
    // waits for the in-flight launch instead of running before it.
    let retire = tokio::spawn({
        let fence = fence.clone();
        async move { fence.retire_sandbox("sandbox-a").await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!retire.is_finished(), "the fence must wait for the launch");
    authority.release.add_permits(1);
    pending.await.unwrap().unwrap();
    assert_eq!(retire.await.unwrap(), 1);
    assert!(supervision.controller().assignment(&launch.route).is_none());
}
