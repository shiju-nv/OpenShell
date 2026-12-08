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
//!   stream, so a delayed request from a superseded stream cannot assign after a
//!   replacement stream began. Withdrawals check the epoch as well so an old
//!   stream cannot remove an assignment renewed by its replacement.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex, Weak};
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
    ExternalLaunchError, ExternalPlacementError, InstanceSupervision, MAX_LAUNCH_MATERIAL_BYTES,
    MAX_POOL_INSTANCES_CEILING, ObservedInstance, RecoverableInstance, RecoveryBaseline,
    RecoveryOutcome, SandboxInstancePhaseReport, SandboxInstanceRegistration,
    SandboxInstanceStatusReport, SharedSupervision,
};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::persistence::Store;

/// Gateway-to-driver messages queued before the stream applies backpressure.
const OUTBOUND_QUEUE: usize = 256;
/// Driver requests handled concurrently on one stream.
const MAX_CONCURRENT_REQUESTS: usize = 64;
/// Largest driver message: one recovery candidate's launch material plus
/// framing.
const MAX_DRIVER_MESSAGE_BYTES: usize = MAX_LAUNCH_MATERIAL_BYTES + 64 * 1024;
// A full recovery can report every candidate as stale in one reply. The
// pool-wide ceiling, bounded route and sandbox IDs keep that reply below this.
const MAX_GATEWAY_MESSAGE_BYTES: usize = 256 * 1024 * 1024;
const MAX_SANDBOX_ID_BYTES: usize = 128;
const MAX_QUERY_INSTANCES: usize = 1024;
/// Recovery passes a driver may hold open on one stream.
const MAX_OPEN_RECOVERIES: usize = 4;
#[cfg(unix)]
const RECOVERY_MIN_DISK_RESERVE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(unix)]
const RECOVERY_MAX_DISK_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;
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
    permits: Arc<Semaphore>,
    recovery_passes: Arc<Semaphore>,
    sandboxes: Mutex<SandboxLocks>,
    /// Epoch of the current bridge stream. Held while an assignment or a
    /// recovery publication is applied and while a new stream begins.
    stream: tokio::sync::Mutex<u64>,
    epoch_changes: watch::Sender<u64>,
}

struct SandboxLocks {
    entries: HashMap<String, Weak<tokio::sync::Mutex<()>>>,
    sweep_above: usize,
}

impl SupervisionFence {
    #[must_use]
    pub fn new(supervision: SharedSupervision) -> Self {
        Self {
            inner: Arc::new(FenceInner {
                supervision,
                permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
                recovery_passes: Arc::new(Semaphore::new(MAX_OPEN_RECOVERIES)),
                sandboxes: Mutex::new(SandboxLocks {
                    entries: HashMap::new(),
                    sweep_above: 64,
                }),
                stream: tokio::sync::Mutex::new(0),
                epoch_changes: watch::Sender::new(0),
            }),
        }
    }

    #[must_use]
    pub fn supervision(&self) -> &SharedSupervision {
        &self.inner.supervision
    }

    fn sandbox_lock(&self, sandbox_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut sandboxes = self
            .inner
            .sandboxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lock) = sandboxes.entries.get(sandbox_id).and_then(Weak::upgrade) {
            return lock;
        }
        if sandboxes.entries.len() >= sandboxes.sweep_above {
            sandboxes.entries.retain(|_, lock| lock.strong_count() > 0);
            sandboxes.sweep_above = (sandboxes.entries.len() * 2).max(64);
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        sandboxes
            .entries
            .insert(sandbox_id.to_string(), Arc::downgrade(&lock));
        lock
    }

    /// Withdraw every instance of `sandbox_id` after the gateway committed a
    /// stop or delete. Serialized with launches of the same sandbox, so a
    /// launch whose intent check preceded the commit cannot assign after
    /// this returns. Returns how many instances were withdrawn.
    #[cfg(test)]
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
            .entries
            .get(sandbox_id)
            .is_some_and(|lock| lock.strong_count() == 0)
        {
            sandboxes.entries.remove(sandbox_id);
        }
        if withdrawn > 0 {
            info!(
                sandbox_id,
                withdrawn, "withdrew shared sandbox instances of a stopped or deleted sandbox"
            );
        }
        withdrawn
    }

    pub async fn retire_generation(
        &self,
        sandbox_id: &str,
        generation: &str,
    ) -> Result<(), String> {
        let lock = self.sandbox_lock(sandbox_id);
        let _sandbox = lock.lock().await;
        let placement = self
            .inner
            .supervision
            .controller()
            .placement()
            .ok_or_else(|| "the supervisor pool is not ready to retire a generation".to_string())?;
        let retired = placement
            .retire_generation(sandbox_id.to_string(), generation.to_string())
            .await?;
        self.inner
            .supervision
            .controller()
            .retire_local_generations(sandbox_id, &retired, |candidate| candidate == generation);
        Ok(())
    }

    pub async fn retire_superseded(
        &self,
        sandbox_id: &str,
        current_generation: &str,
    ) -> Result<(), String> {
        let lock = self.sandbox_lock(sandbox_id);
        let _sandbox = lock.lock().await;
        let controller = self.inner.supervision.controller();
        let placement = self
            .inner
            .supervision
            .controller()
            .placement()
            .ok_or_else(|| "the supervisor pool is not ready to retire a generation".to_string())?;
        let retired = placement
            .retire_superseded(sandbox_id.to_string(), current_generation.to_string())
            .await?;
        controller.retire_local_generations(sandbox_id, &retired, |candidate| {
            retired
                .iter()
                .any(|(_, generation)| generation == candidate)
        });
        Ok(())
    }

    async fn begin_stream(&self) -> u64 {
        let mut stream = self.inner.stream.lock().await;
        *stream += 1;
        self.inner.epoch_changes.send_replace(*stream);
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
    candidates: Vec<StagedCandidate>,
    spool: Option<Arc<RecoverySpool>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

struct StagedCandidate {
    route: String,
    sandbox_id: String,
    generation: String,
    material: Option<RecoveryFrame>,
}

#[derive(Clone, Copy)]
struct RecoveryFrame {
    offset: u64,
    length: usize,
    ordinal: u64,
    nonce: [u8; openshell_crypto::aead::NONCE_LEN],
}

// The file is anonymous and contains only authenticated ciphertext. Its key
// exists only for this pass, and dropping the last owner closes the file.
struct RecoverySpool {
    file: Mutex<std::fs::File>,
    key: Zeroizing<[u8; openshell_crypto::aead::KEY_LEN]>,
}

impl RecoverySpool {
    async fn create() -> Result<Arc<Self>, String> {
        tokio::task::spawn_blocking(|| {
            let file = tempfile::tempfile().map_err(|e| format!("create recovery spool: {e}"))?;
            #[cfg(target_os = "linux")]
            let file = {
                const TMPFS_MAGIC: i64 = 0x0102_1994;
                let filesystem = rustix::fs::fstatfs(&file)
                    .map_err(|e| format!("check recovery filesystem: {e}"))?;
                if filesystem.f_type == TMPFS_MAGIC {
                    let state_dir =
                        openshell_core::paths::openshell_state_dir().map_err(|e| e.to_string())?;
                    std::fs::create_dir_all(&state_dir)
                        .map_err(|e| format!("create recovery state directory: {e}"))?;
                    let file = tempfile::tempfile_in(state_dir).map_err(|_| {
                        "recovery requires a disk-backed temporary directory; set TMPDIR"
                            .to_string()
                    })?;
                    let fallback = rustix::fs::fstatfs(&file)
                        .map_err(|e| format!("check recovery filesystem: {e}"))?;
                    if fallback.f_type == TMPFS_MAGIC {
                        return Err(
                            "recovery requires a disk-backed temporary directory; set TMPDIR"
                                .into(),
                        );
                    }
                    file
                } else {
                    file
                }
            };
            let key = openshell_crypto::random_bytes()
                .map_err(|e| format!("create recovery key: {e}"))?;
            Ok(Arc::new(Self {
                file: Mutex::new(file),
                key: Zeroizing::new(key),
            }))
        })
        .await
        .map_err(|e| format!("create recovery spool task: {e}"))?
    }

    async fn append(
        self: &Arc<Self>,
        ordinal: u64,
        material: Vec<u8>,
    ) -> Result<RecoveryFrame, String> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || {
            let material = Zeroizing::new(material);
            let sealed =
                openshell_crypto::aead::seal(&spool.key, &ordinal.to_be_bytes(), &material)
                    .map_err(|e| format!("seal recovery material: {e}"))?;
            let mut file = spool
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            #[cfg(unix)]
            {
                let space = rustix::fs::fstatvfs(&*file)
                    .map_err(|e| format!("check recovery storage: {e}"))?;
                let block_size = if space.f_frsize == 0 {
                    space.f_bsize
                } else {
                    space.f_frsize
                };
                let available = space.f_bavail.saturating_mul(block_size);
                let reserve = (space.f_blocks.saturating_mul(block_size) / 20).clamp(
                    RECOVERY_MIN_DISK_RESERVE_BYTES,
                    RECOVERY_MAX_DISK_RESERVE_BYTES,
                );
                if available < reserve.saturating_add(sealed.ciphertext.len() as u64) {
                    return Err("insufficient free space for recovery spool".into());
                }
            }
            let offset = file
                .seek(SeekFrom::End(0))
                .map_err(|e| format!("seek recovery spool: {e}"))?;
            file.write_all(&sealed.ciphertext)
                .map_err(|e| format!("write recovery spool: {e}"))?;
            Ok(RecoveryFrame {
                offset,
                length: sealed.ciphertext.len(),
                ordinal,
                nonce: sealed.nonce,
            })
        })
        .await
        .map_err(|e| format!("write recovery spool task: {e}"))?
    }

    async fn read(self: &Arc<Self>, frame: RecoveryFrame) -> Result<Vec<u8>, String> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut ciphertext = vec![0; frame.length];
            let mut file = spool
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            file.seek(SeekFrom::Start(frame.offset))
                .map_err(|e| format!("seek recovery spool: {e}"))?;
            file.read_exact(&mut ciphertext)
                .map_err(|e| format!("read recovery spool: {e}"))?;
            drop(file);
            openshell_crypto::aead::open(
                &spool.key,
                &frame.ordinal.to_be_bytes(),
                &frame.nonce,
                &ciphertext,
            )
            .map_err(|_| "invalid recovery spool frame".into())
        })
        .await
        .map_err(|e| format!("read recovery spool task: {e}"))?
    }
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

    /// Allow inventories created under larger earlier pool configurations.
    fn max_recovery_candidates(&self) -> usize {
        4 * MAX_POOL_INSTANCES_CEILING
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
        // Fence the previous stream before the driver can observe this hello.
        let stream = tokio::select! {
            stream = self.begin_stream() => stream,
            _ = shutdown.changed() => return Ok(()),
        };
        let (outbound, outbound_rx) = mpsc::channel(OUTBOUND_QUEUE);
        outbound
            .send(self.hello())
            .await
            .map_err(|_| "bridge stream closed before the hello".to_string())?;
        let mut client = SharedSupervisionBridgeClient::new(channel)
            .max_decoding_message_size(MAX_DRIVER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GATEWAY_MESSAGE_BYTES);
        let opened = tokio::select! {
            result = client.open(ReceiverStream::new(outbound_rx)) => result,
            _ = shutdown.changed() => return Ok(()),
        };
        let mut inbound = opened
            .map_err(|status| format!("open bridge stream: {status}"))?
            .into_inner();
        info!(
            epoch = stream.epoch,
            "shared supervision bridge to the compute driver connected"
        );
        let mut credentials = self.supervision().credentials();
        credentials.mark_changed();
        let state = Arc::new(Mutex::new(StreamState::default()));
        let permits = self.fence.inner.permits.clone();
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
                        tokio::select! {
                            result = outbound.send(message) => result.map_err(|_| "bridge stream closed".to_string())?,
                            _ = shutdown.changed() => return Ok(()),
                        }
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
                    // Recovery candidates must enter the inventory in stream
                    // order, before completion can take that inventory.
                    if matches!(request.operation,
                        Some(shared_supervision_request::Operation::BeginRecovery(_)
                            | shared_supervision_request::Operation::RecoveryCandidate(_))) {
                        let operation = stream.handle(&state, request);
                        tokio::pin!(operation);
                        let reply = loop {
                            tokio::select! {
                                reply = &mut operation => break reply,
                                changed = shutdown.changed() => {
                                    if changed.is_err() || *shutdown.borrow() { return Ok(()); }
                                }
                                changed = credentials.changed() => {
                                    if changed.is_err() { return Err("supervisor token publisher is gone".to_string()); }
                                    let credential = credentials.borrow_and_update().clone();
                                    if let Some(credential) = credential {
                                        tokio::select! {
                                            result = outbound.send(credential_message(&credential)) => result.map_err(|_| "bridge stream closed".to_string())?,
                                            _ = shutdown.changed() => return Ok(()),
                                        }
                                    }
                                }
                            }
                        };
                        let message = SharedSupervisionGatewayMessage {
                            payload: Some(shared_supervision_gateway_message::Payload::Reply(reply)),
                        };
                        tokio::select! {
                            result = outbound.send(message) => result.map_err(|_| "bridge stream closed".to_string())?,
                            _ = shutdown.changed() => return Ok(()),
                        }
                        continue;
                    }
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        let reply = SharedSupervisionReply {
                            request_id: request.request_id,
                            result: Some(shared_supervision_reply::Result::Error(bridge_error(
                                SharedSupervisionErrorCode::Unavailable,
                                "too many bridge requests; retry",
                            ))),
                        };
                        let message = SharedSupervisionGatewayMessage {
                            payload: Some(shared_supervision_gateway_message::Payload::Reply(reply)),
                        };
                        tokio::select! {
                            result = outbound.send(message) => result.map_err(|_| "bridge stream closed".to_string())?,
                            _ = shutdown.changed() => return Ok(()),
                        }
                        continue;
                    };
                    if let Some(shared_supervision_request::Operation::CompleteRecovery(complete)) = &request.operation {
                        let recovery = stream.take_recovery(&state, complete);
                        let bridge = stream.clone();
                        let outbound = outbound.clone();
                        let request_id = request.request_id;
                        tokio::spawn(async move {
                            let result = match recovery {
                                Ok(recovery) => bridge.publish_recovery(recovery).await.map(shared_supervision_reply::Result::RecoveryResult),
                                Err(error) => Err(error),
                            };
                            let reply = SharedSupervisionReply { request_id, result: Some(result.unwrap_or_else(shared_supervision_reply::Result::Error)) };
                            let _ = outbound.send(SharedSupervisionGatewayMessage {
                                payload: Some(shared_supervision_gateway_message::Payload::Reply(reply)),
                            }).await;
                            drop(permit);
                        });
                        continue;
                    }
                    let bridge = stream.clone();
                    // Non-recovery tasks must not retain incomplete passes
                    // after their stream disconnects.
                    let state = Arc::new(Mutex::new(StreamState::default()));
                    let outbound = outbound.clone();
                    // A pool write can continue after its caller is dropped.
                    // Keep the request's fencing locks until the write completes,
                    // even if this stream disconnects in the meantime.
                    tokio::spawn(async move {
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
                let stream = self.fence.inner.stream.lock().await;
                if *stream != self.epoch {
                    Err(superseded())
                } else {
                    self.supervision().withdraw(&withdraw.route);
                    Ok(Reply::Withdrawn(SharedInstanceWithdrawn {}))
                }
            }
            Some(Operation::BeginRecovery(_)) => self
                .begin_recovery(state)
                .await
                .map(|recovery_id| Reply::RecoveryStarted(SharedRecoveryStarted { recovery_id })),
            Some(Operation::RecoveryCandidate(candidate)) => self
                .add_candidate(state, candidate)
                .await
                .map(|()| Reply::CandidateAccepted(SharedRecoveryCandidateAccepted {})),
            Some(Operation::CompleteRecovery(complete)) => self
                .complete_recovery(state, complete)
                .await
                .map(Reply::RecoveryResult),
            Some(Operation::Query(query)) if query.instances.len() <= MAX_QUERY_INSTANCES => {
                Ok(Reply::Supervision(self.query(&query.instances)))
            }
            Some(Operation::Query(_)) => Err(invalid("supervision query has too many instances")),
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
                .map_err(|_| invalid("invalid launch material"))?;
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
                ExternalLaunchError::Invalid(_) => invalid("invalid launch material"),
                ExternalLaunchError::Placement(ExternalPlacementError::Capacity) => bridge_error(
                    SharedSupervisionErrorCode::Capacity,
                    "supervisor pool is at capacity",
                ),
                ExternalLaunchError::Placement(ExternalPlacementError::Unavailable(error)) => {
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

    async fn begin_recovery(&self, state: &Mutex<StreamState>) -> BridgeResult<u64> {
        let permit = self
            .fence
            .inner
            .recovery_passes
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                bridge_error(
                    SharedSupervisionErrorCode::Unavailable,
                    "too many active recovery passes",
                )
            })?;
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
                spool: None,
                _permit: permit,
            },
        );
        Ok(recovery_id)
    }

    async fn add_candidate(
        &self,
        state: &Mutex<StreamState>,
        candidate: SharedRecoveryCandidate,
    ) -> BridgeResult<()> {
        if candidate.launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(invalid("recovery candidate launch material is too large"));
        }
        openshell_sandbox_backend::runtime_routed::validate_route_handle(&candidate.route)
            .map_err(|error| invalid(error.to_string()))?;
        if candidate.sandbox_id.is_empty()
            || candidate.sandbox_id.len() > MAX_SANDBOX_ID_BYTES
            || openshell_core::sandbox_generation::SandboxGenerationId::parse(&candidate.generation)
                .is_err()
        {
            return Err(invalid(
                "recovery candidate must name its sandbox and generation",
            ));
        }
        let (mut spool, ordinal) = {
            let state = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let recovery = state
                .recoveries
                .get(&candidate.recovery_id)
                .ok_or_else(|| invalid("unknown recovery pass"))?;
            if recovery.candidates.len() >= self.max_recovery_candidates() {
                return Err(invalid("recovery pass has too many candidates"));
            }
            (recovery.spool.clone(), recovery.candidates.len() as u64)
        };
        let material = if candidate.launch_material.is_empty() {
            None
        } else {
            if spool.is_none() {
                match RecoverySpool::create().await {
                    Ok(created) => spool = Some(created),
                    Err(error) => {
                        state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .recoveries
                            .remove(&candidate.recovery_id);
                        return Err(bridge_error(SharedSupervisionErrorCode::Unavailable, error));
                    }
                }
            }
            let Some(active_spool) = spool.as_ref() else {
                return Err(invalid("recovery spool is unavailable"));
            };
            match active_spool
                .append(ordinal, candidate.launch_material)
                .await
            {
                Ok(frame) => Some(frame),
                Err(error) => {
                    state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .recoveries
                        .remove(&candidate.recovery_id);
                    return Err(bridge_error(SharedSupervisionErrorCode::Unavailable, error));
                }
            }
        };
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recovery = state
            .recoveries
            .get_mut(&candidate.recovery_id)
            .ok_or_else(|| invalid("unknown recovery pass"))?;
        if recovery.candidates.len() as u64 != ordinal {
            return Err(invalid("recovery candidates must be sent in order"));
        }
        recovery.spool = spool;
        recovery.candidates.push(StagedCandidate {
            route: candidate.route,
            sandbox_id: candidate.sandbox_id,
            generation: candidate.generation,
            material,
        });
        Ok(())
    }

    async fn complete_recovery(
        &self,
        state: &Mutex<StreamState>,
        complete: SharedRecoveryComplete,
    ) -> BridgeResult<SharedRecoveryResult> {
        let recovery = self.take_recovery(state, &complete)?;
        self.publish_recovery(recovery).await
    }

    fn take_recovery(
        &self,
        state: &Mutex<StreamState>,
        complete: &SharedRecoveryComplete,
    ) -> BridgeResult<OpenRecovery> {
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
        Ok(recovery)
    }

    async fn publish_recovery(&self, recovery: OpenRecovery) -> BridgeResult<SharedRecoveryResult> {
        let mut epochs = self.fence.inner.epoch_changes.subscribe();
        if *epochs.borrow() != self.epoch {
            return Err(superseded());
        }
        // Superseded preflight has made no durable changes and can release its
        // pass permit immediately. Publication below remains cancellation-safe.
        let preflight = async {
            // Verify every staged frame before the coordinator can change the pool.
            // Keep plaintext only for this one check and erase it immediately.
            for candidate in &recovery.candidates {
                if let Some(frame) = candidate.material {
                    let spool = recovery
                        .spool
                        .as_ref()
                        .ok_or_else(|| invalid("recovery spool is unavailable"))?;
                    let material = spool.read(frame).await.map_err(|error| {
                        bridge_error(SharedSupervisionErrorCode::Unavailable, error)
                    })?;
                    drop(Zeroizing::new(material));
                }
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
            let spool = recovery.spool.clone();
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
                            record: (candidate.generation, candidate.material),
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
            Ok::<_, SharedSupervisionError>((
                recovery.baseline,
                spool,
                held,
                recoverable,
                retired,
                recovery._permit,
            ))
        };
        let (baseline, spool, held, recoverable, retired, _permit) = tokio::select! {
            result = preflight => result?,
            _ = epochs.changed() => return Err(superseded()),
        };
        let stream = self.fence.inner.stream.lock().await;
        if *stream != self.epoch {
            return Err(superseded());
        }
        let outcome = self
            .supervision()
            .complete_recovery(
                baseline,
                recoverable,
                move |(generation, frame): &(String, Option<RecoveryFrame>)| {
                    let generation = generation.clone();
                    let frame = *frame;
                    let spool = spool.clone();
                    async move {
                        let Some(frame) = frame else {
                            return Ok(None);
                        };
                        let spool = spool
                            .as_ref()
                            .ok_or_else(|| "recovery spool is unavailable".to_string())?;
                        let material = spool.read(frame).await?;
                        let registration =
                            SandboxInstanceRegistration::from_launch_material(&material)
                                .map_err(|_| "invalid launch material".to_string())?;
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
        SandboxInstancePhaseReport::Failed { error } => error.chars().take(1024).collect(),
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

#[cfg(all(test, unix))]
#[path = "shared_supervision_bridge_tests.rs"]
mod tests;
