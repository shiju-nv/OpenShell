// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex as StdMutex;

use crate::auth::sandbox_session::PersistedSandboxIdentity;
use openshell_core::proto::SandboxPhase;
use openshell_core::proto::compute::v1::shared_supervision_bridge_server::{
    SharedSupervisionBridge, SharedSupervisionBridgeServer,
};
use openshell_core::proto::compute::v1::{
    SharedInstanceSupervisionQuery, SharedRecoveryBegin, SharedSupervisionDriverMessage,
};
use openshell_isolation_interface::contract::{ProvisioningEvidence, ResolvedWorkloadIdentity};
use openshell_sandbox_backend::boundary_protocol::{
    SandboxRuntimeDescriptor, SandboxTlsClientConfig, SandboxTransport,
    generate_sandbox_tls_material,
};
use openshell_supervisor_control::{
    InstancePlacement, PlacementFuture, PlacementRequest, ProxyCaMaterial, RecordedInstance,
    RecordedWithdrawal, SecretPem, SupervisorCredential,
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
    records: StdMutex<BTreeMap<String, RecordedInstance>>,
}

impl InstancePlacement for InMemoryPlacement {
    fn retire_generation(
        &self,
        sandbox_id: String,
        generation: String,
    ) -> PlacementFuture<Vec<(String, String)>> {
        let mut retired = Vec::new();
        self.records.lock().unwrap().retain(|route, record| {
            if record.sandbox_id == sandbox_id && record.generation == generation {
                retired.push((route.clone(), generation.clone()));
                false
            } else {
                true
            }
        });
        Box::pin(async move { Ok(retired) })
    }
    fn prepare_runtime(
        &self,
        _: openshell_supervisor_control::PreparationRequest,
    ) -> PlacementFuture {
        Box::pin(async { Err("preparation is not supported by this fixture".into()) })
    }

    fn prepared_runtimes(
        &self,
        _: String,
        _: Vec<String>,
    ) -> PlacementFuture<Vec<openshell_supervisor_control::PreparedRuntime>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn release_preparation(
        &self,
        _: openshell_supervisor_control::PreparationRevision,
    ) -> PlacementFuture<openshell_supervisor_control::PreparationRelease> {
        Box::pin(async { Err("preparation is not supported by this fixture".into()) })
    }

    fn retire_preparation(
        &self,
        _: openshell_supervisor_control::PreparationRetirement,
    ) -> PlacementFuture<openshell_supervisor_control::PreparationRelease> {
        Box::pin(async { Err("preparation is not supported by this fixture".into()) })
    }

    fn activate_runtime(
        &self,
        _: openshell_supervisor_control::ActivationRequest,
    ) -> PlacementFuture<openshell_supervisor_control::proto::SandboxInstanceAssignment> {
        Box::pin(async { Err("activation is not supported by this fixture".into()) })
    }

    fn place_launch(&self, request: PlacementRequest) -> PlacementFuture {
        self.record(request.assignment);
        Box::pin(async { Ok(()) })
    }

    fn recorded(&self) -> PlacementFuture<BTreeMap<String, RecordedInstance>> {
        let recorded = self.records.lock().unwrap().clone();
        Box::pin(async move { Ok(recorded) })
    }

    fn withdraw_recorded(
        &self,
        route: String,
        condition: RecordedWithdrawal,
    ) -> PlacementFuture<bool> {
        let mut records = self.records.lock().unwrap();
        let matches = records.get(&route).is_none_or(|record| match &condition {
            RecordedWithdrawal::Generation {
                sandbox_id,
                generation,
            } => record.sandbox_id == *sandbox_id && record.generation == *generation,
            RecordedWithdrawal::Recovery(observed) => record == observed,
        });
        if matches {
            records.remove(&route);
        }
        Box::pin(async move { Ok(matches) })
    }

    fn record_recovered(
        &self,
        assignment: openshell_supervisor_control::proto::SandboxInstanceAssignment,
    ) -> PlacementFuture {
        self.record(assignment);
        Box::pin(async { Ok(()) })
    }
}

impl InMemoryPlacement {
    fn record(&self, assignment: openshell_supervisor_control::proto::SandboxInstanceAssignment) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        self.records.lock().unwrap().insert(
            assignment.route,
            RecordedInstance {
                sandbox_id: assignment.sandbox_id,
                generation: assignment.generation,
                writer: uuid::Uuid::new_v4().to_string(),
                published_at_ms: i64::try_from(now.as_millis()).unwrap(),
            },
        );
    }
}

/// Shared supervision whose pool records are installed, as the gateway does
/// before any instance launches.
fn pooled_supervision() -> SharedSupervision {
    let supervision = SharedSupervision::new();
    let placement = Arc::new(InMemoryPlacement::default());
    supervision.controller().install_placement(placement);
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
        Bridge::add_candidate(state, candidate).await.unwrap();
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
                    SharedInstanceGeneration {
                        route: launch.route.clone(),
                        sandbox_id: launch.sandbox_id.clone(),
                        generation: launch.generation.clone(),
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
async fn a_withdrawal_from_a_superseded_stream_cannot_remove_an_assignment() {
    let (bridge, supervision, authority) = bridge();
    let state = Mutex::new(StreamState::default());
    let old = bridge.begin_stream().await;
    recover(&old, &state, &[]).await;
    let launch = TestLaunch::new("sandbox-a");
    authority.set("sandbox-a", &launch.generation);
    old.launch(launch.request()).await.unwrap();
    let current = bridge.begin_stream().await;

    let reply = old
        .handle(
            &state,
            SharedSupervisionRequest {
                request_id: 1,
                operation: Some(shared_supervision_request::Operation::Withdraw(
                    SharedInstanceGeneration {
                        route: launch.route.clone(),
                        sandbox_id: launch.sandbox_id.clone(),
                        generation: launch.generation.clone(),
                    },
                )),
            },
        )
        .await;
    assert!(matches!(
        reply.result,
        Some(shared_supervision_reply::Result::Error(error))
            if error_code(&error) == SharedSupervisionErrorCode::Unavailable
    ));
    assert!(supervision.controller().assignment(&launch.route).is_some());

    // A delayed withdrawal on the current stream can still name the previous
    // generation that owned this route. The live generation keeps its slot.
    let previous_generation_reply = current
        .handle(
            &state,
            SharedSupervisionRequest {
                request_id: 2,
                operation: Some(shared_supervision_request::Operation::Withdraw(
                    SharedInstanceGeneration {
                        route: launch.route.clone(),
                        sandbox_id: launch.sandbox_id.clone(),
                        generation: "previous-generation".into(),
                    },
                )),
            },
        )
        .await;
    assert!(matches!(
        previous_generation_reply.result,
        Some(shared_supervision_reply::Result::Withdrawn(_))
    ));
    assert!(supervision.controller().assignment(&launch.route).is_some());

    let reply = current
        .handle(
            &state,
            SharedSupervisionRequest {
                request_id: 3,
                operation: Some(shared_supervision_request::Operation::Withdraw(
                    SharedInstanceGeneration {
                        route: launch.route.clone(),
                        sandbox_id: launch.sandbox_id.clone(),
                        generation: launch.generation.clone(),
                    },
                )),
            },
        )
        .await;
    assert!(matches!(
        reply.result,
        Some(shared_supervision_reply::Result::Withdrawn(_))
    ));
    assert!(supervision.controller().assignment(&launch.route).is_none());
}

#[tokio::test]
async fn local_capacity_after_durable_placement_is_retryable() {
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
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Unavailable);
    assert!(supervision.controller().assignment(&launch.route).is_none());
    assert!(
        !supervision
            .controller()
            .pool_withdrawals()
            .contains(&launch.route)
    );
}

#[tokio::test]
async fn a_large_stale_inventory_fits_the_gateway_reply() {
    use prost::Message as _;
    let (bridge, supervision, _) = bridge();
    supervision.set_pool_limits(openshell_supervisor_control::PoolLimits::new(1, 1).unwrap());
    let state = Mutex::new(StreamState::default());
    let candidates = (0..5000)
        .map(|index| SharedRecoveryCandidate {
            recovery_id: 0,
            route: format!("rt-route-{index:016}"),
            sandbox_id: format!("sandbox-{index:064}"),
            generation: "generation-1".into(),
            launch_material: Vec::new(),
        })
        .collect::<Vec<_>>();
    let result = recover(&bridge, &state, &candidates).await;
    assert_eq!(result.stale.len(), candidates.len());
    assert!(result.encoded_len() > MAX_DRIVER_MESSAGE_BYTES);
    assert!(result.encoded_len() < MAX_GATEWAY_MESSAGE_BYTES);
}

#[tokio::test]
async fn recovery_stages_1050_large_bundles_without_retaining_them_in_memory() {
    let (bridge, supervision, authority) = bridge();
    let state = Mutex::new(StreamState::default());
    let recovery_id = bridge.begin_recovery(&state).unwrap();
    let current = TestLaunch::new("sandbox-current");
    authority.set("sandbox-current", &current.generation);
    for index in 0..1050 {
        let candidate = if index == 0 {
            let mut candidate = current.candidate(recovery_id);
            candidate.launch_material.resize(64 * 1024, b' ');
            candidate
        } else {
            SharedRecoveryCandidate {
                recovery_id,
                route: format!("rt-route-{index:016}"),
                sandbox_id: format!("sandbox-{index:016}"),
                generation: "generation-1".into(),
                launch_material: vec![42; 64 * 1024],
            }
        };
        Bridge::add_candidate(&state, candidate).await.unwrap();
    }
    let weak_spool = {
        let state = state.lock().unwrap();
        let pass = state.recoveries.get(&recovery_id).unwrap();
        assert_eq!(pass.candidates.len(), 1050);
        assert!(
            pass.candidates
                .iter()
                .all(|candidate| candidate.material.is_some())
        );
        Arc::downgrade(pass.spool.as_ref().unwrap())
    };
    let result = bridge
        .complete_recovery(
            &state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: 1050,
            },
        )
        .await
        .unwrap();
    assert_eq!(result.stale.len(), 1049);
    assert!(
        supervision
            .controller()
            .placement()
            .unwrap()
            .recorded()
            .await
            .unwrap()
            .contains_key(&current.route)
    );
    assert!(
        weak_spool.upgrade().is_none(),
        "completed recovery closes its anonymous spool"
    );
}

#[tokio::test]
async fn corrupted_recovery_spool_does_not_publish_any_assignments() {
    let (bridge, supervision, authority) = bridge();
    let state = Mutex::new(StreamState::default());
    let first = TestLaunch::new("sandbox-a");
    let second = TestLaunch::new("sandbox-b");
    authority.set("sandbox-a", &first.generation);
    authority.set("sandbox-b", &second.generation);
    let recovery_id = bridge.begin_recovery(&state).unwrap();
    Bridge::add_candidate(&state, first.candidate(recovery_id))
        .await
        .unwrap();
    Bridge::add_candidate(&state, second.candidate(recovery_id))
        .await
        .unwrap();
    let (spool, offset) = {
        let state = state.lock().unwrap();
        let pass = state.recoveries.get(&recovery_id).unwrap();
        (
            pass.spool.clone().unwrap(),
            pass.candidates[1].material.unwrap().offset,
        )
    };
    {
        let mut file = spool.file.lock().unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut first = [0];
        file.read_exact(&mut first).unwrap();
        first[0] ^= 1;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&first).unwrap();
    }
    let error = bridge
        .complete_recovery(
            &state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: 2,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Unavailable);
    assert!(supervision.controller().assignments().is_empty());
    assert!(
        supervision
            .controller()
            .placement()
            .unwrap()
            .recorded()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn recovery_accepts_the_full_pool_of_empty_material_records() {
    let (bridge, supervision, _) = bridge();
    supervision.set_pool_limits(openshell_supervisor_control::PoolLimits::new(1024, 128).unwrap());
    let state = Mutex::new(StreamState::default());
    let recovery_id = bridge.begin_recovery(&state).unwrap();
    for index in 0..131_072 {
        Bridge::add_candidate(
            &state,
            SharedRecoveryCandidate {
                recovery_id,
                route: format!("rt-route-{index:016}"),
                sandbox_id: format!("sandbox-{index:016}"),
                generation: "generation-1".into(),
                launch_material: Vec::new(),
            },
        )
        .await
        .unwrap();
    }
    let result = bridge
        .complete_recovery(
            &state,
            SharedRecoveryComplete {
                recovery_id,
                candidate_count: 131_072,
            },
        )
        .await
        .unwrap();
    assert_eq!(result.stale.len(), 131_072);
}

#[tokio::test]
async fn dropping_an_incomplete_pass_releases_its_spool_and_global_permit() {
    let (bridge, _, _) = bridge();
    let mut states = Vec::new();
    let mut weak_spool = None;
    for index in 0..MAX_OPEN_RECOVERIES {
        let state = Mutex::new(StreamState::default());
        let id = bridge.begin_recovery(&state).unwrap();
        if index == 0 {
            let launch = TestLaunch::new("sandbox-a");
            Bridge::add_candidate(&state, launch.candidate(id))
                .await
                .unwrap();
            weak_spool = Some(Arc::downgrade(
                state
                    .lock()
                    .unwrap()
                    .recoveries
                    .get(&id)
                    .unwrap()
                    .spool
                    .as_ref()
                    .unwrap(),
            ));
        }
        states.push(state);
    }
    let next = Mutex::new(StreamState::default());
    assert_eq!(
        error_code(&bridge.begin_recovery(&next).unwrap_err()),
        SharedSupervisionErrorCode::Unavailable
    );
    drop(states.remove(0));
    assert!(weak_spool.unwrap().upgrade().is_none());
    bridge.begin_recovery(&next).unwrap();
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
    Bridge::add_candidate(&state, current.candidate(recovery_id))
        .await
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
    // The same sandbox and route can name a replacement generation. A driver
    // needs the retired generation in its reply to leave the replacement alone.
    let reused_route = SharedRecoveryCandidate {
        generation: "previous-generation".into(),
        launch_material: Vec::new(),
        ..current.candidate(0)
    };
    let result = recover(
        &bridge,
        &state,
        &[current.candidate(0), superseded.candidate(0), reused_route],
    )
    .await;
    assert_eq!(result.outcome, i32::from(SharedRecoveryOutcome::Published));
    assert_eq!(
        result.stale,
        vec![
            SharedInstanceGeneration {
                route: superseded.route.clone(),
                sandbox_id: superseded.sandbox_id.clone(),
                generation: superseded.generation.clone(),
            },
            SharedInstanceGeneration {
                route: current.route.clone(),
                sandbox_id: current.sandbox_id.clone(),
                generation: "previous-generation".into(),
            }
        ]
    );
    let recorded = placement.records.lock().unwrap().clone();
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
async fn superseded_recovery_releases_its_pass_before_blocked_authority_finishes() {
    let launch = TestLaunch::new("sandbox-a");
    let authority = gated(&launch);
    let supervision = pooled_supervision();
    let base = Bridge::new(SupervisionFence::new(supervision), authority.clone());
    let old = base.begin_stream().await;
    let state = Arc::new(Mutex::new(StreamState::default()));
    let id = old.begin_recovery(&state).unwrap();
    Bridge::add_candidate(&state, launch.candidate(id))
        .await
        .unwrap();
    let pending = tokio::spawn({
        let old = old.clone();
        let state = state.clone();
        async move {
            old.complete_recovery(
                &state,
                SharedRecoveryComplete {
                    recovery_id: id,
                    candidate_count: 1,
                },
            )
            .await
        }
    });
    authority.entered.notified().await;
    let current = base.begin_stream().await;
    let error = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error_code(&error), SharedSupervisionErrorCode::Unavailable);
    let next = Mutex::new(StreamState::default());
    current.begin_recovery(&next).unwrap();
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
        let generation = launch.generation.clone();
        async move { fence.retire_generation("sandbox-a", &generation).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!retire.is_finished(), "the fence must wait for the launch");
    authority.release.add_permits(1);
    pending.await.unwrap().unwrap();
    retire.await.unwrap().unwrap();
    assert!(supervision.controller().assignment(&launch.route).is_none());
}
