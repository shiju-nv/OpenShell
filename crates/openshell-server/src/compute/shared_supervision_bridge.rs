// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway side of `openshell.compute.v1.SharedSupervisionBridge`.
//!
//! An in-process compute driver receives the gateway's
//! [`SharedSupervision`] directly. An external driver that requires
//! [`COMPUTE_SHARED_SUPERVISION`](openshell_core::extension_protocol::COMPUTE_SHARED_SUPERVISION)
//! reaches the same coordination through this bridge: the gateway opens one
//! `Open` stream on the driver's socket, pushes its hello and every
//! supervisor token, and answers the driver's requests by calling the
//! coordinator. Every coordinator rule therefore stays in the gateway:
//! validation of launch material, pool placement and its limits, recovery,
//! and the interpretation of the pool's observations.
//!
//! The bridge adds gateway-owned fencing the in-process path does not need:
//!
//! - A launch or recovered generation must be the runtime generation the
//!   gateway's durable sandbox record names, and the record must still intend
//!   it to run (not stopping, stopped, completed, failed, or deleting).
//! - The check and the assignment happen under a per-sandbox lock that the
//!   gateway's own stop and delete completion also takes before withdrawing
//!   every instance of the sandbox ([`SupervisionFence::retire_sandbox`]). A
//!   launch that passed its check before a stop committed is therefore either
//!   assigned before the stop's withdrawal or refused afterwards; it can never
//!   outlive the stop.
//! - Every stream has an epoch. Assignments and recovery publications check
//!   that their stream is still current under the same lock that starts a new
//!   stream, and a stream's request tasks are aborted when it ends, so a
//!   delayed request from a superseded stream cannot assign after a
//!   replacement stream began. Withdrawals are always applied: removing an
//!   instance never needs fencing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openshell_core::proto::Sandbox;
use openshell_core::proto::compute::v1::shared_supervision_bridge_client::SharedSupervisionBridgeClient;
use openshell_core::proto::compute::v1::{
    SharedInstanceLaunch, SharedInstanceLaunched, SharedInstanceRef,
    SharedInstanceSupervisionResult, SharedInstanceSupervisionState, SharedInstanceWithdrawn,
    SharedRecoveryCandidate, SharedRecoveryCandidateAccepted, SharedRecoveryComplete,
    SharedRecoveryOutcome, SharedRecoveryResult, SharedRecoveryStarted, SharedSupervisionError,
    SharedSupervisionErrorCode, SharedSupervisionGatewayMessage, SharedSupervisionHello,
    SharedSupervisionReply, SharedSupervisionRequest, SharedSupervisorCredential,
    shared_supervision_driver_message, shared_supervision_gateway_message,
    shared_supervision_reply, shared_supervision_request,
};
use openshell_supervisor_control::{
    InstanceSupervision, LaunchError, MAX_LAUNCH_MATERIAL_BYTES, ObservedInstance,
    RecoverableInstance, RecoveryBaseline, RecoveryOutcome, SandboxInstancePhaseReport,
    SandboxInstanceRegistration, SandboxInstanceStatusReport, SharedSupervision,
};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tracing::{debug, info, warn};

use crate::persistence::Store;

/// Gateway-to-driver messages queued before the stream applies backpressure.
const OUTBOUND_QUEUE: usize = 256;
/// Driver requests handled concurrently on one stream.
const MAX_CONCURRENT_REQUESTS: usize = 64;
/// Largest driver message: one recovery candidate's launch material plus
/// framing.
const MAX_DRIVER_MESSAGE_BYTES: usize = MAX_LAUNCH_MATERIAL_BYTES + 64 * 1024;
/// Recovery passes a driver may hold open on one stream.
const MAX_OPEN_RECOVERIES: usize = 4;
const RECONNECT_BACKOFF_MIN: Duration = Duration::from_secs(1);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Per-sandbox and per-stream fencing shared by the bridge and the gateway's
/// lifecycle operations.
#[derive(Clone)]
pub struct SupervisionFence {
    inner: Arc<FenceInner>,
}

struct FenceInner {
    supervision: SharedSupervision,
    sandboxes: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Epoch of the current bridge stream. Held while an assignment or a
    /// recovery publication is applied and while a new stream begins.
    stream: tokio::sync::Mutex<u64>,
}

impl SupervisionFence {
    #[must_use]
    pub fn new(supervision: SharedSupervision) -> Self {
        Self {
            inner: Arc::new(FenceInner {
                supervision,
                sandboxes: Mutex::new(HashMap::new()),
                stream: tokio::sync::Mutex::new(0),
            }),
        }
    }

    #[must_use]
    pub fn supervision(&self) -> &SharedSupervision {
        &self.inner.supervision
    }

    fn sandbox_lock(&self, sandbox_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.inner
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(sandbox_id.to_string())
            .or_default()
            .clone()
    }

    /// Withdraw every instance of `sandbox_id` after the gateway committed a
    /// stop or delete. Serialized with launches of the same sandbox, so a
    /// launch whose intent check preceded the commit cannot assign after
    /// this returns. Returns how many instances were withdrawn.
    pub async fn retire_sandbox(&self, sandbox_id: &str) -> usize {
        let lock = self.sandbox_lock(sandbox_id);
        let withdrawn = {
            let _sandbox = lock.lock().await;
            self.inner.supervision.withdraw_sandbox(sandbox_id)
        };
        drop(lock);
        let mut sandboxes = self
            .inner
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if sandboxes
            .get(sandbox_id)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            sandboxes.remove(sandbox_id);
        }
        if withdrawn > 0 {
            info!(
                sandbox_id,
                withdrawn, "withdrew shared sandbox instances of a stopped or deleted sandbox"
            );
        }
        withdrawn
    }

    async fn begin_stream(&self) -> u64 {
        let mut stream = self.inner.stream.lock().await;
        *stream += 1;
        *stream
    }
}

/// Keep the bridge to an external driver open until shutdown, reconnecting
/// after every stream failure.
pub fn spawn(
    channel: Channel,
    fence: SupervisionFence,
    store: Arc<Store>,
    mut shutdown: watch::Receiver<bool>,
) {
    let bridge = Bridge {
        fence,
        authority: Arc::new(StoreGenerationAuthority { store }),
        epoch: 0,
    };
    tokio::spawn(async move {
        let mut backoff = RECONNECT_BACKOFF_MIN;
        loop {
            match bridge.run_stream(channel.clone(), shutdown.clone()).await {
                Ok(()) => return,
                Err(error) => {
                    warn!(%error, "shared supervision bridge to the compute driver ended; reconnecting");
                }
            }
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }
            backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
        }
    });
}

/// Source of the gateway's intent for a sandbox's runtime generation.
#[tonic::async_trait]
pub trait GenerationAuthority: Send + Sync + 'static {
    /// The runtime generation the gateway's durable record names for
    /// `sandbox_id` while it intends that generation to run; `None` when the
    /// sandbox does not exist, has no generation, or is stopping, stopped,
    /// completed, failed, or being deleted.
    async fn runnable_generation(&self, sandbox_id: &str) -> Result<Option<String>, String>;
}

/// The gateway store as the authority: the persisted generation annotation
/// and lifecycle phase of the sandbox record.
pub struct StoreGenerationAuthority {
    pub store: Arc<Store>,
}

/// The generation `sandbox` intends to run, from its persisted record.
#[must_use]
pub fn runnable_generation(sandbox: &Sandbox) -> Option<String> {
    use openshell_core::proto::SandboxPhase;
    let metadata = sandbox.metadata.as_ref()?;
    if metadata.deletion_time.is_some() {
        return None;
    }
    let runnable = matches!(
        SandboxPhase::try_from(sandbox.phase()),
        Ok(SandboxPhase::Provisioning
            | SandboxPhase::Starting
            | SandboxPhase::Ready
            | SandboxPhase::Unknown
            | SandboxPhase::Unspecified)
    );
    if !runnable {
        return None;
    }
    metadata
        .annotations
        .get(crate::auth::sandbox_session::RUNTIME_GENERATION_ANNOTATION)
        .cloned()
}

#[tonic::async_trait]
impl GenerationAuthority for StoreGenerationAuthority {
    async fn runnable_generation(&self, sandbox_id: &str) -> Result<Option<String>, String> {
        let sandbox = self
            .store
            .get_message::<Sandbox>(sandbox_id)
            .await
            .map_err(|error| format!("read sandbox record: {error}"))?;
        Ok(sandbox.as_ref().and_then(runnable_generation))
    }
}

#[derive(Clone)]
pub struct Bridge {
    fence: SupervisionFence,
    authority: Arc<dyn GenerationAuthority>,
    /// Epoch of the stream this bridge serves; 0 outside a stream.
    epoch: u64,
}

/// A recovery pass a driver opened on one stream.
struct OpenRecovery {
    baseline: RecoveryBaseline,
    candidates: Vec<SharedRecoveryCandidate>,
}

#[derive(Default)]
struct StreamState {
    next_recovery: u64,
    recoveries: HashMap<u64, OpenRecovery>,
}

type BridgeResult<T> = Result<T, SharedSupervisionError>;

fn bridge_error(
    code: SharedSupervisionErrorCode,
    message: impl Into<String>,
) -> SharedSupervisionError {
    SharedSupervisionError {
        code: code.into(),
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> SharedSupervisionError {
    bridge_error(SharedSupervisionErrorCode::Invalid, message)
}

fn superseded() -> SharedSupervisionError {
    bridge_error(
        SharedSupervisionErrorCode::Unavailable,
        "the bridge stream was superseded; retry on the current stream",
    )
}

impl Bridge {
    #[cfg(test)]
    pub fn new(fence: SupervisionFence, authority: Arc<dyn GenerationAuthority>) -> Self {
        Self {
            fence,
            authority,
            epoch: 0,
        }
    }

    fn supervision(&self) -> &SharedSupervision {
        self.fence.supervision()
    }

    /// Candidates one recovery pass may carry. Larger than the pool's capacity
    /// so stale records can still be reported back to the driver.
    fn max_recovery_candidates(&self) -> usize {
        4 * self.supervision().controller().max_pool_instances()
    }

    /// A bridge bound to a newly begun stream; every earlier stream is
    /// superseded from here on.
    pub async fn begin_stream(&self) -> Self {
        Self {
            fence: self.fence.clone(),
            authority: self.authority.clone(),
            epoch: self.fence.begin_stream().await,
        }
    }

    /// Run one `Open` stream until it fails (`Err`) or shutdown (`Ok`).
    async fn run_stream(
        &self,
        channel: Channel,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let (outbound, outbound_rx) = mpsc::channel(OUTBOUND_QUEUE);
        outbound
            .send(self.hello())
            .await
            .map_err(|_| "bridge stream closed before the hello".to_string())?;
        let mut client = SharedSupervisionBridgeClient::new(channel)
            .max_decoding_message_size(MAX_DRIVER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_DRIVER_MESSAGE_BYTES);
        let mut inbound = client
            .open(ReceiverStream::new(outbound_rx))
            .await
            .map_err(|status| format!("open bridge stream: {status}"))?
            .into_inner();
        let stream = self.begin_stream().await;
        info!(
            epoch = stream.epoch,
            "shared supervision bridge to the compute driver connected"
        );
        let mut credentials = self.supervision().credentials();
        credentials.mark_changed();
        let state = Arc::new(Mutex::new(StreamState::default()));
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
        // Dropped with this function: a superseded stream's requests are
        // aborted, and the epoch check refuses any that already passed.
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                changed = credentials.changed() => {
                    if changed.is_err() {
                        return Err("supervisor token publisher is gone".to_string());
                    }
                    let credential = credentials.borrow_and_update().clone();
                    if let Some(credential) = credential {
                        let message = credential_message(&credential);
                        outbound
                            .send(message)
                            .await
                            .map_err(|_| "bridge stream closed".to_string())?;
                    }
                }
                message = inbound.message() => {
                    let message = message
                        .map_err(|status| format!("bridge stream failed: {status}"))?
                        .ok_or_else(|| "compute driver closed the bridge stream".to_string())?;
                    let Some(shared_supervision_driver_message::Payload::Request(request)) =
                        message.payload
                    else {
                        return Err("compute driver sent an empty bridge message".to_string());
                    };
                    let permit = permits
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| "bridge request limiter closed".to_string())?;
                    let bridge = stream.clone();
                    let state = state.clone();
                    let outbound = outbound.clone();
                    while tasks.try_join_next().is_some() {}
                    tasks.spawn(async move {
                        let reply = bridge.handle(&state, request).await;
                        let _ = outbound
                            .send(SharedSupervisionGatewayMessage {
                                payload: Some(shared_supervision_gateway_message::Payload::Reply(
                                    reply,
                                )),
                            })
                            .await;
                        drop(permit);
                    });
                }
            }
        }
    }

    fn hello(&self) -> SharedSupervisionGatewayMessage {
        SharedSupervisionGatewayMessage {
            payload: Some(shared_supervision_gateway_message::Payload::Hello(
                SharedSupervisionHello {
                    bridge_id: uuid::Uuid::new_v4().to_string(),
                    max_instances: u32::try_from(
                        self.supervision().controller().max_pool_instances(),
                    )
                    .unwrap_or(u32::MAX),
                    initialized: self.supervision().controller().is_initialized(),
                },
            )),
        }
    }

    /// Answer one driver request.
    async fn handle(
        &self,
        state: &Mutex<StreamState>,
        request: SharedSupervisionRequest,
    ) -> SharedSupervisionReply {
        use shared_supervision_reply::Result as Reply;
        use shared_supervision_request::Operation;

        let result = match request.operation {
            Some(Operation::Launch(launch)) => self
                .launch(launch)
                .await
                .map(|revision| Reply::Launched(SharedInstanceLaunched { revision })),
            Some(Operation::Withdraw(withdraw)) => {
                self.supervision().withdraw(&withdraw.route);
                Ok(Reply::Withdrawn(SharedInstanceWithdrawn {}))
            }
            Some(Operation::BeginRecovery(_)) => self
                .begin_recovery(state)
                .map(|recovery_id| Reply::RecoveryStarted(SharedRecoveryStarted { recovery_id })),
            Some(Operation::RecoveryCandidate(candidate)) => self
                .add_candidate(state, candidate)
                .map(|()| Reply::CandidateAccepted(SharedRecoveryCandidateAccepted {})),
            Some(Operation::CompleteRecovery(complete)) => self
                .complete_recovery(state, complete)
                .await
                .map(Reply::RecoveryResult),
            Some(Operation::Query(query)) => Ok(Reply::Supervision(self.query(&query.instances))),
            None => Err(invalid("bridge request has no operation")),
        };
        SharedSupervisionReply {
            request_id: request.request_id,
            result: Some(result.unwrap_or_else(Reply::Error)),
        }
    }

    /// Assign one generation after checking its material and that the
    /// gateway's sandbox intent still runs that generation.
    pub async fn launch(&self, launch: SharedInstanceLaunch) -> BridgeResult<u64> {
        let registration =
            SandboxInstanceRegistration::from_launch_material(&launch.launch_material)
                .map_err(|error| invalid(error.to_string()))?;
        if registration.route != launch.route
            || registration.sandbox_id != launch.sandbox_id
            || registration.auth.runtime_generation.as_str() != launch.generation
        {
            return Err(invalid(
                "launch identifiers do not match the launch material",
            ));
        }
        let lock = self.fence.sandbox_lock(&launch.sandbox_id);
        let _sandbox = lock.lock().await;
        self.require_runnable_generation(&launch.sandbox_id, &launch.generation)
            .await?;
        let stream = self.fence.inner.stream.lock().await;
        if *stream != self.epoch {
            return Err(superseded());
        }
        // The driver persisted the material before sending the launch (the
        // bridge contract); the coordinator validates, encodes, and assigns.
        self.supervision()
            .assign_persisted(&registration)
            .await
            .map_err(|error| match error {
                LaunchError::Invalid(error) => invalid(error.to_string()),
                LaunchError::Persist(never) => match never {},
                LaunchError::Refused(error) => {
                    bridge_error(SharedSupervisionErrorCode::Capacity, error.to_string())
                }
                LaunchError::Unplaced(error) => {
                    bridge_error(SharedSupervisionErrorCode::Unavailable, error)
                }
            })?;
        drop(stream);
        debug!(
            sandbox_id = %launch.sandbox_id,
            route = %launch.route,
            "assigned an external driver's shared sandbox instance"
        );
        Ok(self.supervision().controller().revision())
    }

    async fn require_runnable_generation(
        &self,
        sandbox_id: &str,
        generation: &str,
    ) -> BridgeResult<()> {
        match self.authority.runnable_generation(sandbox_id).await {
            Ok(Some(current)) if current == generation => Ok(()),
            Ok(_) => Err(bridge_error(
                SharedSupervisionErrorCode::StaleGeneration,
                "the gateway's sandbox record does not intend this generation to run",
            )),
            Err(error) => Err(bridge_error(SharedSupervisionErrorCode::Unavailable, error)),
        }
    }

    fn begin_recovery(&self, state: &Mutex<StreamState>) -> BridgeResult<u64> {
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.recoveries.len() >= MAX_OPEN_RECOVERIES {
            return Err(invalid("too many open recovery passes"));
        }
        state.next_recovery += 1;
        let recovery_id = state.next_recovery;
        state.recoveries.insert(
            recovery_id,
            OpenRecovery {
                baseline: self.supervision().begin_recovery(),
                candidates: Vec::new(),
            },
        );
        Ok(recovery_id)
    }

    fn add_candidate(
        &self,
        state: &Mutex<StreamState>,
        candidate: SharedRecoveryCandidate,
    ) -> BridgeResult<()> {
        if candidate.launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(invalid("recovery candidate launch material is too large"));
        }
        openshell_sandbox_backend::runtime_routed::validate_route_handle(&candidate.route)
            .map_err(|error| invalid(error.to_string()))?;
        if candidate.sandbox_id.is_empty() || candidate.generation.is_empty() {
            return Err(invalid(
                "recovery candidate must name its sandbox and generation",
            ));
        }
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recovery = state
            .recoveries
            .get_mut(&candidate.recovery_id)
            .ok_or_else(|| invalid("unknown recovery pass"))?;
        if recovery.candidates.len() >= self.max_recovery_candidates() {
            return Err(invalid("recovery pass has too many candidates"));
        }
        recovery.candidates.push(candidate);
        Ok(())
    }

    async fn complete_recovery(
        &self,
        state: &Mutex<StreamState>,
        complete: SharedRecoveryComplete,
    ) -> BridgeResult<SharedRecoveryResult> {
        let recovery = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recoveries
            .remove(&complete.recovery_id)
            .ok_or_else(|| invalid("unknown recovery pass"))?;
        if recovery.candidates.len() != complete.candidate_count as usize {
            return Err(invalid(
                "recovery pass candidate count does not match the candidates sent",
            ));
        }
        // Hold every candidate sandbox's lock (in a fixed order) across the
        // intent checks and the publication, so a stop or delete that commits
        // meanwhile withdraws after the publication rather than being undone.
        let mut sandbox_ids = recovery
            .candidates
            .iter()
            .map(|candidate| candidate.sandbox_id.clone())
            .collect::<Vec<_>>();
        sandbox_ids.sort();
        sandbox_ids.dedup();
        let mut held = Vec::with_capacity(sandbox_ids.len());
        for sandbox_id in &sandbox_ids {
            held.push(self.fence.sandbox_lock(sandbox_id).lock_owned().await);
        }
        // Gateway intent is authoritative: only generations the durable
        // sandbox record currently names and intends to run may run. A failed
        // read keeps the previous set, like any incomplete recovery.
        let mut recoverable = Vec::with_capacity(recovery.candidates.len());
        let mut retired = Vec::new();
        for candidate in recovery.candidates {
            match self
                .authority
                .runnable_generation(&candidate.sandbox_id)
                .await
            {
                Ok(Some(current)) if current == candidate.generation => {
                    recoverable.push(RecoverableInstance {
                        route: candidate.route,
                        sandbox_id: candidate.sandbox_id,
                        record: (candidate.generation, candidate.launch_material),
                    });
                }
                Ok(_) => retired.push(SharedInstanceRef {
                    route: candidate.route,
                    sandbox_id: candidate.sandbox_id,
                }),
                Err(error) => {
                    return Err(bridge_error(SharedSupervisionErrorCode::Unavailable, error));
                }
            }
        }
        let stream = self.fence.inner.stream.lock().await;
        if *stream != self.epoch {
            return Err(superseded());
        }
        let outcome = self
            .supervision()
            .complete_recovery(
                recovery.baseline,
                recoverable,
                |(generation, material): &(String, Vec<u8>)| {
                    let generation = generation.clone();
                    let material = material.clone();
                    async move {
                        if material.is_empty() {
                            return Ok(None);
                        }
                        let registration =
                            SandboxInstanceRegistration::from_launch_material(&material)
                                .map_err(|error| error.to_string())?;
                        if registration.auth.runtime_generation.as_str() != generation {
                            return Err("launch material belongs to another generation".to_string());
                        }
                        Ok(Some(material))
                    }
                },
            )
            .await;
        drop(stream);
        drop(held);
        let (outcome, revision) = match outcome {
            RecoveryOutcome::Published(revision) => (SharedRecoveryOutcome::Published, revision),
            RecoveryOutcome::Kept => (
                SharedRecoveryOutcome::Kept,
                self.supervision().controller().revision(),
            ),
        };
        if !retired.is_empty() {
            info!(
                count = retired.len(),
                "shared supervision recovery excluded generations the gateway no longer runs"
            );
        }
        Ok(SharedRecoveryResult {
            outcome: outcome.into(),
            revision,
            stale: retired,
        })
    }

    fn query(&self, instances: &[SharedInstanceRef]) -> SharedInstanceSupervisionResult {
        let supervision = self.supervision();
        SharedInstanceSupervisionResult {
            states: instances
                .iter()
                .map(|instance| {
                    let state = supervision.supervision(&instance.route, &instance.sandbox_id);
                    i32::from(supervision_state(state))
                })
                .collect(),
            details: instances
                .iter()
                .map(|instance| failure_detail(supervision, instance))
                .collect(),
        }
    }
}

fn supervision_state(state: InstanceSupervision) -> SharedInstanceSupervisionState {
    match state {
        InstanceSupervision::Available => SharedInstanceSupervisionState::Available,
        InstanceSupervision::Degraded => SharedInstanceSupervisionState::Degraded,
        InstanceSupervision::Unavailable => SharedInstanceSupervisionState::Unavailable,
        InstanceSupervision::Unknown => SharedInstanceSupervisionState::Unknown,
    }
}

/// The pool's sanitized reason an instance failed or exited; empty otherwise.
fn failure_detail(supervision: &SharedSupervision, instance: &SharedInstanceRef) -> String {
    let ObservedInstance::Reported(status) = supervision.controller().observed(&instance.route)
    else {
        return String::new();
    };
    if status.sandbox_id != instance.sandbox_id {
        return String::new();
    }
    match SandboxInstanceStatusReport::from_proto(&status).phase {
        SandboxInstancePhaseReport::Failed { error } => error,
        SandboxInstancePhaseReport::Exited { exit_code } => {
            format!("the workload exited with code {exit_code}")
        }
        _ => String::new(),
    }
}

fn credential_message(
    credential: &openshell_supervisor_control::SupervisorCredential,
) -> SharedSupervisionGatewayMessage {
    SharedSupervisionGatewayMessage {
        payload: Some(shared_supervision_gateway_message::Payload::Credential(
            SharedSupervisorCredential {
                token: credential.token.expose_secret().to_string(),
                expires_at: credential.expires_at,
            },
        )),
    }
}

#[cfg(test)]
#[path = "shared_supervision_bridge_tests.rs"]
mod tests;
