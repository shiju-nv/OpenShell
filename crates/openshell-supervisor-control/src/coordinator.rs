// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned coordination of the shared supervisor pool.
//!
//! The gateway constructs a [`SharedSupervision`] and hands it to the compute
//! driver that provisions the host's sandbox instances. The driver supplies
//! each instance's registration and operations over its own durable records;
//! this module owns the contracts those operations are sequenced by: launch
//! material is persisted before an instance is assigned, a recovery baseline
//! is captured before the driver lists its records, an incomplete recovery
//! never replaces the published set, and the host's observations are
//! interpreted in one place. The driver keeps everything that is specific to
//! its infrastructure: where the records live, how its workloads reach the
//! host, and which of its own objects must exist for an instance to count as
//! supervised.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

use crate::controller::{
    AssignmentError, ObservedInstance, SupervisorCredential, SupervisorHostController,
};
use crate::registration::{
    PreparedRuntimeRegistration, RegistrationError, SandboxInstanceRegistration,
};
use crate::status::SandboxInstanceStatusReport;

/// Interval at which [`SharedSupervision::wait_for_ready`] re-reads the
/// host's observations.
const READINESS_POLL: Duration = Duration::from_secs(1);
/// Age, before a driver recovery began listing, past which a pool record the
/// listing omits is withdrawn.
///
/// Younger records may come from a launch the listing raced on another
/// gateway replica, whose clock may also differ.
const RECOVERY_PRUNE_MARGIN: Duration = Duration::from_mins(1);

/// Why a launch was not assigned.
#[derive(Debug, thiserror::Error)]
pub enum LaunchError<E> {
    /// The registration is not valid; nothing was persisted or assigned.
    #[error("{0}")]
    Invalid(RegistrationError),
    /// The driver could not persist the launch material; nothing was assigned.
    #[error("{0}")]
    Persist(E),
    /// The local controller is at capacity after pool placement. For a driver
    /// that already persisted its material, the durable placement may remain.
    #[error("{0}")]
    Refused(AssignmentError),
    /// The pool could not place the instance: it is not ready, no member is
    /// attached or has room, or its records could not be read or written.
    /// The material was persisted; the caller rolls the generation back
    /// before its workload runs.
    #[error("{0}")]
    Unplaced(String),
}

/// A new pool instance to record durably before it is assigned.
#[derive(Clone, PartialEq, Eq)]
pub struct PlacementRequest {
    /// The instance's assignment, launch material included.
    pub assignment: crate::proto::SandboxInstanceAssignment,
    /// Credential epoch of the launch credentials.
    pub auth_epoch: u64,
}

impl std::fmt::Debug for PlacementRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PlacementRequest")
            .field("route", &self.assignment.route)
            .field("sandbox_id", &self.assignment.sandbox_id)
            .field("generation", &self.assignment.generation)
            .field("auth_epoch", &self.auth_epoch)
            .finish_non_exhaustive()
    }
}

/// Outcome of one durable pool operation.
pub type PlacementFuture<T = ()> = Pin<Box<dyn Future<Output = Result<T, String>> + Send>>;

/// Identity of a published assignment as observed by recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedInstance {
    /// Sandbox that owns the assignment.
    pub sandbox_id: String,
    /// Runtime generation assigned to this route.
    pub generation: String,
    /// Unique recording attempt, retained across owner changes.
    pub writer: String,
    /// Store timestamp when the assignment was published, in Unix milliseconds.
    pub published_at_ms: i64,
}

/// Identifies the assignment a withdrawal is allowed to remove.
#[derive(Clone, Debug)]
pub enum RecordedWithdrawal {
    /// An external driver is withdrawing this sandbox's generation.
    Generation {
        /// Sandbox named in the driver's request.
        sandbox_id: String,
        /// Runtime generation named in the driver's request.
        generation: String,
    },
    /// A recovery listing omitted this particular published assignment.
    Recovery(RecordedInstance),
}

/// A definite capacity refusal or an uncertain external placement failure.
#[derive(Debug, thiserror::Error)]
pub enum ExternalPlacementError {
    /// No instance was assigned because the pool is full.
    #[error("supervisor pool is at capacity")]
    Capacity,
    /// Placement could not be completed or its outcome is uncertain.
    #[error("{0}")]
    Unavailable(String),
}

/// Result of placing an external driver's persisted launch.
pub type ExternalPlacementFuture =
    Pin<Box<dyn Future<Output = Result<(), ExternalPlacementError>> + Send>>;

/// Failure to validate or place an external driver's launch.
#[derive(Debug, thiserror::Error)]
pub enum ExternalLaunchError {
    /// The launch material is invalid.
    #[error("{0}")]
    Invalid(RegistrationError),
    /// The pool refused or could not complete placement.
    #[error("{0}")]
    Placement(ExternalPlacementError),
}

/// A physical runtime's capacity reservation, before a Sandbox exists.
#[derive(Clone, Debug)]
pub struct PreparationRequest {
    pub registration: PreparedRuntimeRegistration,
    /// Durable pool journal that authorizes admission of this physical session.
    pub pool_id: String,
    /// Workspace whose warm pool owns this runtime and its stored material.
    pub workspace: String,
    /// Epoch installed in the runtime bootstrap; activation must use it.
    pub auth_epoch: openshell_core::jwt::CredentialEpoch,
}

/// Exact durable preparation observed by a warm-pool controller. Pass this
/// unchanged to release; a route alone cannot fence a concurrent claim or a
/// replacement reservation using the same route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparationRevision {
    pub workspace: String,
    pub route: String,
    pub reservation_id: String,
    pub resource_version: u64,
}

/// Permanently retire a single-use physical identity, even before admission.
///
/// The durable fence prevents a delayed prepare from reviving
/// it. It cannot retire an active Sandbox or a different physical generation.
#[derive(Clone, Debug)]
pub struct PreparationRetirement {
    pub workspace: String,
    pub pool_id: String,
    pub route: String,
    pub generation: openshell_core::sandbox_generation::SandboxGenerationId,
    pub auth_epoch: openshell_core::jwt::CredentialEpoch,
}

/// The process whose capacity is reserved for an unassigned runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedRuntimeOwner {
    pub member_id: String,
    pub process_id: String,
    /// The original process is live and not leaving at the time of the read.
    /// This is a hint for reconciliation, not a guarantee that activation succeeds.
    pub available: bool,
}

/// Durable warm-runtime inventory with public runtime coordinates.
///
/// Contains no private keys or Sandbox session tokens. A listing is not a transaction:
/// always release conditionally before deleting an unclaimed physical runtime.
#[derive(Clone, Debug)]
pub struct PreparedRuntime {
    pub revision: PreparationRevision,
    pub registration: PreparedRuntimeRegistration,
    pub auth_epoch: openshell_core::jwt::CredentialEpoch,
    pub published_at_ms: i64,
    /// Missing when no matching reservation owner remains.
    pub owner: Option<PreparedRuntimeOwner>,
}

/// Outcome of conditionally withdrawing an unclaimed runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparationRelease {
    /// A durable retirement fence prevents further preparation or activation.
    /// Host stop and capacity reclamation follow through pool reconciliation.
    Released,
    /// No reservation or assignment currently uses the route. This alone is
    /// not permission to delete resources: an in-flight prepare may publish.
    Absent,
    /// The route was claimed, replaced, or otherwise changed. Leave its
    /// physical resources alone and reconcile again from current records.
    Changed,
}

/// Claim a prepared physical generation for the Sandbox's current launch.
/// The expected identity fences concurrent restart, stop, and takeover.
#[derive(Clone)]
pub struct ActivationRequest {
    pub runtime_identity: String,
    pub assignment: crate::proto::SandboxInstanceAssignment,
    pub expected_generation: openshell_core::sandbox_generation::SandboxGenerationId,
    pub expected_auth_epoch: openshell_core::jwt::CredentialEpoch,
}

impl std::fmt::Debug for ActivationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActivationRequest")
            .field("route", &self.assignment.route)
            .field("sandbox_id", &self.assignment.sandbox_id)
            .field("expected_generation", &self.expected_generation)
            .field("expected_auth_epoch", &self.expected_auth_epoch)
            .finish_non_exhaustive()
    }
}

/// Durable intent for one logical Sandbox to adopt a physical runtime.
/// Sensitive fields live in the gateway credential store, never CR annotations.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmClaimIntent {
    /// Namespace of the reserved Kubernetes CR, including after workspace migration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub registration: SandboxInstanceRegistration,
    pub expected_generation: openshell_core::sandbox_generation::SandboxGenerationId,
    pub expected_auth_epoch: openshell_core::jwt::CredentialEpoch,
}

/// Source launch whose pending warm claim must be resolved before cold fallback.
#[derive(Clone, Debug)]
pub struct WarmClaimLookup {
    pub workspace: String,
    pub sandbox_id: String,
    pub expected_generation: openshell_core::sandbox_generation::SandboxGenerationId,
    pub expected_auth_epoch: openshell_core::jwt::CredentialEpoch,
}

/// A candidate can lose to retirement or another launch without failing create.
#[derive(Clone, Debug)]
pub enum WarmClaimReservation {
    Reserved(Box<WarmClaimIntent>),
    Unavailable,
}

/// Gateway-owned input for recovery before the physical CR has been bound.
#[derive(Clone, Debug)]
pub struct PendingWarmClaim {
    pub sandbox: openshell_core::proto::compute::v1::DriverSandbox,
    pub intent: WarmClaimIntent,
}

#[derive(Clone, Debug, Default)]
pub struct WarmClaimInventory {
    pub pending: Vec<PendingWarmClaim>,
    /// Durable fences, including cancelled claims whose CR binding arrived late.
    pub retired: Vec<PreparationRetirement>,
}

/// Recovery results by (workspace, pool). An unreadable claim only stalls its pool.
pub type WarmClaimInventories = BTreeMap<(String, String), Result<WarmClaimInventory, String>>;

/// The gateway's durable records of a supervisor pool's instances.
///
/// Installed by the gateway before instances launch, they make the pool's
/// desired set, ownership, and launch material available to every gateway
/// replica, whichever replica launched an instance or runs the compute
/// driver's watch.
pub trait InstancePlacement: Send + Sync + std::fmt::Debug {
    fn reserve_warm_claim(
        &self,
        workspace: String,
        intent: WarmClaimIntent,
    ) -> PlacementFuture<WarmClaimReservation> {
        let write = self.record_warm_claim(workspace, intent);
        Box::pin(async move {
            write
                .await
                .map(|intent| WarmClaimReservation::Reserved(Box::new(intent)))
        })
    }

    /// Atomically choose cold creation, or return the warm reservation that won.
    fn choose_cold_launch(
        &self,
        _lookup: WarmClaimLookup,
    ) -> PlacementFuture<Option<WarmClaimIntent>> {
        Box::pin(async { Err("cold launch arbitration is not supported".into()) })
    }

    /// Which observed physical routes have a durable retirement fence.
    fn retired_warm_routes(&self, _routes: Vec<String>) -> PlacementFuture<BTreeSet<String>> {
        Box::pin(async { Err("retirement lookup is not supported".into()) })
    }

    fn pending_warm_claims(
        &self,
        _pools: Vec<(String, String)>,
        _route: Option<String>,
    ) -> PlacementFuture<WarmClaimInventories> {
        Box::pin(async { Err("pending warm claim inventory is not supported".into()) })
    }

    fn dedicated_claim_started(
        &self,
        _sandbox_id: String,
        _session: openshell_core::SandboxSessionId,
    ) -> PlacementFuture<bool> {
        Box::pin(async { Err("dedicated warm claim readiness is not supported".into()) })
    }

    /// Cancel an unactivated reservation. False means activation already won.
    fn cancel_warm_claim(&self, _workspace: String, _route: String) -> PlacementFuture<bool> {
        Box::pin(async { Err("warm claim cancellation is not supported".into()) })
    }

    fn warm_claim_for_launch(
        &self,
        _lookup: WarmClaimLookup,
    ) -> PlacementFuture<Option<WarmClaimIntent>> {
        Box::pin(async { Err("warm claim lookup is not supported".into()) })
    }

    /// Persist before binding infrastructure. Repeated calls return the winning intent.
    fn record_warm_claim(
        &self,
        _workspace: String,
        _intent: WarmClaimIntent,
    ) -> PlacementFuture<WarmClaimIntent> {
        Box::pin(async { Err("warm claim persistence is not supported".into()) })
    }

    fn warm_claim(&self, _workspace: String, _route: String) -> PlacementFuture<WarmClaimIntent> {
        Box::pin(async { Err("warm claim persistence is not supported".into()) })
    }

    /// Gateway-owned material for a prepared or committed physical route.
    fn runtime_assignment(
        &self,
        _workspace: String,
        _route: String,
    ) -> PlacementFuture<Option<crate::proto::SandboxInstanceAssignment>> {
        Box::pin(async { Err("runtime lookup is not supported".into()) })
    }

    /// Public trust for preparing runtimes without minting tenant credentials.
    fn warm_runtime_trust(&self) -> PlacementFuture<crate::warm_pool::WarmRuntimeTrust> {
        Box::pin(async { Err("warm-pool trust is not supported".into()) })
    }

    /// Complete template inventory, including deleted pools that must drain.
    /// A sandbox filter selects its original template. A disabled reconciler
    /// requests recorded pools only, so it can finish draining them.
    fn warm_pool_targets(
        &self,
        _sandbox_id: Option<String>,
        _recorded_only: bool,
    ) -> PlacementFuture<Vec<crate::warm_pool::WarmPoolTarget>> {
        Box::pin(async { Err("template warm pools are not supported".into()) })
    }

    /// Read the creation journal; a failed read must never look like an empty pool.
    fn warm_pool_state(
        &self,
        _workspace: String,
        _pool_id: String,
    ) -> PlacementFuture<Option<crate::warm_pool::WarmPoolSnapshot>> {
        Box::pin(async { Err("warm-pool journals are not supported".into()) })
    }

    /// Compare-and-swap a bounded creation journal. False means another writer won.
    fn update_warm_pool(&self, _update: crate::warm_pool::WarmPoolUpdate) -> PlacementFuture<bool> {
        Box::pin(async { Err("warm-pool journals are not supported".into()) })
    }
    /// Durably record a new instance, launch material included, and the
    /// owner of its launch term: the pool member the consistent-hash ring
    /// prefers among live members with room, and its current process. Fails
    /// when no live member has room.
    fn place_launch(&self, request: PlacementRequest) -> PlacementFuture;

    /// Place an external launch and distinguish definite capacity from uncertainty.
    fn place_external_launch(&self, request: PlacementRequest) -> ExternalPlacementFuture {
        let result = self.place_launch(request);
        Box::pin(async move { result.await.map_err(ExternalPlacementError::Unavailable) })
    }

    /// Retire durable assignments and capacity for one stopped generation.
    fn retire_generation(
        &self,
        _sandbox_id: String,
        _generation: String,
    ) -> PlacementFuture<Vec<(String, String)>> {
        Box::pin(async { Err("generation retirement is not supported".into()) })
    }

    /// Retire earlier generations while preserving the claimed current generation.
    fn retire_superseded(
        &self,
        _sandbox_id: String,
        _current_generation: String,
    ) -> PlacementFuture<Vec<(String, String)>> {
        Box::pin(async { Err("superseded generation retirement is not supported".into()) })
    }

    /// Reserve a live member and one capacity slot before releasing a warm runtime.
    fn prepare_runtime(&self, request: PreparationRequest) -> PlacementFuture;

    /// Read admitted preparations for the requested pool routes in this workspace.
    fn prepared_runtimes(
        &self,
        workspace: String,
        routes: Vec<String>,
    ) -> PlacementFuture<Vec<PreparedRuntime>>;

    /// Remove only the observed preparation, never a concurrent claim.
    fn release_preparation(
        &self,
        revision: PreparationRevision,
    ) -> PlacementFuture<PreparationRelease>;

    /// Fence a physical runtime permanently, including before admission. A
    /// successful retry returns `Released`; this operation never returns `Absent`.
    fn retire_preparation(
        &self,
        retirement: PreparationRetirement,
    ) -> PlacementFuture<PreparationRelease>;

    /// Atomically claim an existing preparation on its reserved member and slot.
    fn activate_runtime(
        &self,
        request: ActivationRequest,
    ) -> PlacementFuture<crate::proto::SandboxInstanceAssignment>;

    /// Routes of the durably recorded instances, with when each was
    /// published (Unix milliseconds).
    fn recorded(&self) -> PlacementFuture<BTreeMap<String, RecordedInstance>>;

    /// Remove the named record if it still matches. True allows the caller to
    /// clear that identity locally. A replacement is left alone.
    fn withdraw_recorded(
        &self,
        _route: String,
        _condition: RecordedWithdrawal,
    ) -> PlacementFuture<bool> {
        Box::pin(async { Err("conditional withdrawal is not supported".into()) })
    }

    /// Durably record an instance a driver recovery found without a record,
    /// such as one launched before the host became a pool; the pool places
    /// it, fencing whichever process may supervise it.
    fn record_recovered(
        &self,
        assignment: crate::proto::SandboxInstanceAssignment,
    ) -> PlacementFuture;
}

/// When a recovery began, read before the driver listed its durable records.
///
/// A pool record published after it may come from a launch the listing raced,
/// so it is never withdrawn for missing from the listing.
#[must_use = "complete the recovery with the records listed after this baseline was read"]
pub struct RecoveryBaseline {
    /// When the baseline was read (Unix milliseconds).
    read_at_ms: i64,
}

/// A generation that may run on the shared supervisor, as the driver's
/// durable records describe it, with the record the driver needs to read its
/// persisted launch material.
pub struct RecoverableInstance<R> {
    pub route: String,
    pub sandbox_id: String,
    /// Runtime generation named by the driver's durable inventory.
    pub generation: String,
    pub record: R,
}

/// Result of a recovery pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// The records match the listing; carries the desired revision in force.
    Published(u64),
    /// The gateway has not installed its records yet, launch material could
    /// not be read or does not match its record, or a record could not be
    /// written; the next pass tries again.
    Kept,
}

/// What the host's observations say about one instance's supervision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceSupervision {
    /// The host supervises the instance and the gateway accepts it.
    Available,
    /// The host has not reconciled to the assigning snapshot yet, or hosts
    /// the instance but it is still starting.
    Degraded,
    /// The host reconciled past the assignment and does not host the
    /// instance, hosts it for another sandbox, or reports it ended.
    Unavailable,
    /// No host is connected, so nothing is known.
    Unknown,
}

/// The gateway's coordination of the shared supervisor pool: the desired set
/// it publishes, the token it delivers, and the observations it reads back.
///
/// Clones share one controller. The gateway keeps one for serving the host's
/// stream and minting its token, and gives one to the compute driver.
#[derive(Clone, Debug, Default)]
pub struct SharedSupervision {
    controller: SupervisorHostController,
}

impl SharedSupervision {
    pub async fn warm_pool_targets(
        &self,
        sandbox_id: Option<String>,
        recorded_only: bool,
    ) -> Result<Vec<crate::warm_pool::WarmPoolTarget>, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .warm_pool_targets(sandbox_id, recorded_only)
            .await
    }

    pub async fn warm_runtime_trust(&self) -> Result<crate::warm_pool::WarmRuntimeTrust, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .warm_runtime_trust()
            .await
    }

    pub async fn warm_pool_state(
        &self,
        workspace: &str,
        pool_id: &str,
    ) -> Result<Option<crate::warm_pool::WarmPoolSnapshot>, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .warm_pool_state(workspace.into(), pool_id.into())
            .await
    }

    pub async fn update_warm_pool(
        &self,
        update: crate::warm_pool::WarmPoolUpdate,
    ) -> Result<bool, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .update_warm_pool(update)
            .await
    }

    /// Resolve a durable intent even if the driver crashed before binding its CR.
    pub async fn warm_claim_for_launch(
        &self,
        lookup: WarmClaimLookup,
    ) -> Result<Option<WarmClaimIntent>, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .warm_claim_for_launch(lookup)
            .await
    }

    pub async fn record_warm_claim(
        &self,
        workspace: &str,
        intent: WarmClaimIntent,
    ) -> Result<WarmClaimIntent, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .record_warm_claim(workspace.into(), intent)
            .await
    }

    pub async fn reserve_warm_claim(
        &self,
        workspace: &str,
        intent: WarmClaimIntent,
    ) -> Result<WarmClaimReservation, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .reserve_warm_claim(workspace.into(), intent)
            .await
    }

    pub async fn choose_cold_launch(
        &self,
        lookup: WarmClaimLookup,
    ) -> Result<Option<WarmClaimIntent>, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .choose_cold_launch(lookup)
            .await
    }

    pub async fn retired_warm_routes(
        &self,
        routes: Vec<String>,
    ) -> Result<BTreeSet<String>, String> {
        if routes.is_empty() {
            return Ok(BTreeSet::new());
        }
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .retired_warm_routes(routes)
            .await
    }

    pub async fn pending_warm_claims(
        &self,
        pools: Vec<(String, String)>,
        route: Option<String>,
    ) -> Result<WarmClaimInventories, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .pending_warm_claims(pools, route)
            .await
    }

    pub async fn pool_claim_inventory(
        &self,
        workspace: &str,
        pool: &str,
        route: Option<String>,
    ) -> Result<WarmClaimInventory, String> {
        let scope = (workspace.to_owned(), pool.to_owned());
        self.pending_warm_claims(vec![scope.clone()], route)
            .await?
            .remove(&scope)
            .ok_or("missing warm claim inventory")?
    }

    pub async fn dedicated_claim_started(
        &self,
        sandbox_id: &str,
        session: openshell_core::SandboxSessionId,
    ) -> Result<bool, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .dedicated_claim_started(sandbox_id.into(), session)
            .await
    }

    pub async fn cancel_warm_claim(&self, workspace: &str, route: &str) -> Result<bool, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .cancel_warm_claim(workspace.into(), route.into())
            .await
    }

    pub async fn warm_claim(
        &self,
        workspace: &str,
        route: &str,
    ) -> Result<WarmClaimIntent, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .warm_claim(workspace.into(), route.into())
            .await
    }

    pub async fn runtime_assignment(
        &self,
        workspace: &str,
        route: &str,
    ) -> Result<Option<crate::proto::SandboxInstanceAssignment>, String> {
        self.controller
            .placement()
            .ok_or("supervisor pool is not ready")?
            .runtime_assignment(workspace.into(), route.into())
            .await
    }

    /// Activate exactly the gateway-persisted intent after infrastructure binding.
    pub async fn activate_warm_claim(
        &self,
        workspace: &str,
        route: &str,
        runtime_identity: String,
    ) -> Result<SandboxInstanceRegistration, String> {
        let intent = self.warm_claim(workspace, route).await?;
        self.activate(
            &intent.registration,
            runtime_identity,
            intent.expected_generation,
            intent.expected_auth_epoch,
        )
        .await
    }

    /// Readiness of a spare, separate from readiness of a supervising Sandbox.
    /// Only the current owner's acknowledged report is accepted.
    #[must_use]
    pub fn prepared_connection_ready(&self, route: &str) -> bool {
        matches!(self.controller.observed(route), ObservedInstance::Reported(status)
            if status.sandbox_id.is_empty() && status.phase == crate::proto::SandboxInstancePhase::Prepared as i32 && status.ready)
    }
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Offer each instance's runtime `recovery_timeout_secs` instead of
    /// [`POOL_RECOVERY_TIMEOUT_SECS`](crate::controller::POOL_RECOVERY_TIMEOUT_SECS).
    /// The gateway also installs its durable records with
    /// [`SupervisorHostController::install_placement`] before instances
    /// launch.
    pub fn set_recovery_timeout_secs(&self, recovery_timeout_secs: u32) {
        self.controller
            .set_recovery_timeout_secs(recovery_timeout_secs);
    }

    /// Size the pool and each member by `limits` instead of the defaults.
    pub fn set_pool_limits(&self, limits: crate::PoolLimits) {
        self.controller.set_pool_limits(limits);
    }

    /// The controller the gateway serves to the host and publishes the
    /// supervisor token into.
    #[must_use]
    pub fn controller(&self) -> &SupervisorHostController {
        &self.controller
    }

    /// The current supervisor token and every renewal after it, for the
    /// driver to deliver to the host (see
    /// [`deliver_credentials`](crate::credential::deliver_credentials)).
    #[must_use]
    pub fn credentials(&self) -> watch::Receiver<Option<SupervisorCredential>> {
        self.controller.credential()
    }

    /// Reserve capacity durably after every bootstrap delivery write succeeds,
    /// before the driver releases the runtime to connect. This is the recoverable
    /// preparation milestone. Warm pooling requires no additional workspace
    /// Secret-read permissions: incomplete attempts expire into retirement;
    /// completed attempts recover from this gateway-owned record.
    pub async fn prepare(&self, request: PreparationRequest) -> Result<(), String> {
        request.registration.validate().map_err(|e| e.to_string())?;
        let placement = self
            .controller
            .placement()
            .ok_or("the supervisor pool is not ready to prepare runtimes")?;
        // Publish through durable pool reconciliation. A local assign after this
        // await could revive a route that another replica already retired.
        placement.prepare_runtime(request).await
    }

    /// Recover a pool's admitted warm runtimes independently of assigned
    /// Sandbox recovery. Failed reads return an error, never an empty inventory.
    pub async fn prepared_runtimes(
        &self,
        workspace: &str,
        routes: Vec<String>,
    ) -> Result<Vec<PreparedRuntime>, String> {
        self.controller
            .placement()
            .ok_or("the supervisor pool is not ready to list prepared runtimes")?
            .prepared_runtimes(workspace.to_string(), routes)
            .await
    }

    /// Retire exactly the preparation observed in an inventory read. A changed
    /// result is not permission to delete its Pod or other physical resources.
    /// Delete infrastructure by its immutable UID after a successful release;
    /// never reuse a retired route for a new physical runtime.
    ///
    /// This does not enqueue an unconditional route withdrawal: that could
    /// remove a concurrent claim on a later reconciliation pass.
    pub async fn release_preparation(
        &self,
        revision: PreparationRevision,
    ) -> Result<PreparationRelease, String> {
        self.controller
            .placement()
            .ok_or("the supervisor pool is not ready to release prepared runtimes")?
            .release_preparation(revision)
            .await
    }

    /// Fence a single-use physical identity before deleting its infrastructure.
    /// The driver must first journal retirement so its own retries cannot launch
    /// or claim the resource. Only `Released` authorizes UID-fenced deletion.
    pub async fn retire_preparation(
        &self,
        retirement: PreparationRetirement,
    ) -> Result<PreparationRelease, String> {
        self.controller
            .placement()
            .ok_or("the supervisor pool is not ready to retire prepared runtimes")?
            .retire_preparation(retirement)
            .await
    }

    /// Claim a prepared runtime. Persist the driver's claim before calling this;
    /// on an ambiguous failure, retry the same registration. The gateway fences
    /// competing claims and retains the reservation's owner and capacity charge.
    /// `expected_generation` and `expected_auth_epoch` name the Sandbox launch
    /// being replaced; the registration names the prepared physical generation.
    /// The gateway replaces its session tokens and returns the committed launch
    /// material. Warm claims recover that result from gateway persistence.
    pub async fn activate(
        &self,
        registration: &SandboxInstanceRegistration,
        runtime_identity: String,
        expected_generation: openshell_core::sandbox_generation::SandboxGenerationId,
        expected_auth_epoch: openshell_core::jwt::CredentialEpoch,
    ) -> Result<SandboxInstanceRegistration, String> {
        registration.validate().map_err(|e| e.to_string())?;
        let assignment = registration.to_assignment().map_err(|e| e.to_string())?;
        let placement = self
            .controller
            .placement()
            .ok_or("the supervisor pool is not ready to activate runtimes")?;
        let assignment = placement
            .activate_runtime(ActivationRequest {
                runtime_identity,
                assignment: assignment.clone(),
                expected_generation,
                expected_auth_epoch,
            })
            .await?;
        let activated = SandboxInstanceRegistration::from_assignment(&assignment)
            .map_err(|error| error.to_string())?;
        self.controller
            .await_activation(&activated.route, &activated.sandbox_id);
        // Publication belongs to durable pool reconciliation. An assign after
        // this await could revive a claim another replica already stopped.
        Ok(activated)
    }

    /// Register a generation's sandbox instance: validate `registration`,
    /// persist its encoded launch material through `persist`, and only then
    /// assign the instance so the host starts it. The launch material is
    /// persisted first so a restarted gateway recovers the assignment from the
    /// generation's own records. The pool records the instance durably for
    /// every gateway replica, on a live member with room; without one the
    /// launch fails as [`LaunchError::Unplaced`], and beyond the pool's
    /// capacity as [`LaunchError::Refused`], so the caller fails its create
    /// before the workload runs. An identical assignment changes nothing.
    pub async fn launch<E, F>(
        &self,
        registration: &SandboxInstanceRegistration,
        persist: impl FnOnce(Vec<u8>) -> F + Send,
    ) -> Result<(), LaunchError<E>>
    where
        E: Send,
        F: Future<Output = Result<(), E>> + Send,
    {
        registration.validate().map_err(LaunchError::Invalid)?;
        let assignment = registration.to_assignment().map_err(LaunchError::Invalid)?;
        persist(assignment.launch_material.clone())
            .await
            .map_err(LaunchError::Persist)?;
        // The instance and the owner of its launch term are durable before
        // any member is assigned it, so every gateway replica serves it and a
        // later failure of that member is recovered by takeover.
        let Some(placement) = self.controller.placement() else {
            const NOT_READY: &str = "the supervisor pool is not ready to place sandbox instances";
            tracing::warn!(route = %registration.route, "{NOT_READY}");
            return Err(LaunchError::Unplaced(NOT_READY.to_string()));
        };
        if let Err(error) = placement
            .place_launch(PlacementRequest {
                assignment: assignment.clone(),
                auth_epoch: registration.auth.auth_epoch.get(),
            })
            .await
        {
            tracing::warn!(
                route = %registration.route,
                sandbox_id = %registration.sandbox_id,
                %error,
                "could not place a shared sandbox instance in the supervisor pool"
            );
            return Err(LaunchError::Unplaced(error));
        }
        let route = assignment.route.clone();
        self.controller.assign(assignment).map_err(|error| {
            // A refused instance must not stay desired durably.
            self.controller.unassign(&route);
            LaunchError::Refused(error)
        })
    }

    /// Assign a generation whose launch material its driver already
    /// persisted: the same validation, encoding, and pool placement as
    /// [`Self::launch`], for an external driver that persists before it asks
    /// the gateway to assign.
    pub async fn assign_persisted(
        &self,
        registration: &SandboxInstanceRegistration,
    ) -> Result<(), ExternalLaunchError> {
        registration
            .validate()
            .map_err(ExternalLaunchError::Invalid)?;
        let assignment = registration
            .to_assignment()
            .map_err(ExternalLaunchError::Invalid)?;
        let placement = self.controller.placement().ok_or_else(|| {
            ExternalLaunchError::Placement(ExternalPlacementError::Unavailable(
                "supervisor pool is not ready".into(),
            ))
        })?;
        placement
            .place_external_launch(PlacementRequest {
                assignment: assignment.clone(),
                auth_epoch: registration.auth.auth_epoch.get(),
            })
            .await
            .map_err(ExternalLaunchError::Placement)?;
        // Placement is durable and may already be visible on another replica.
        // A route-only withdrawal here could remove a successful retry.
        self.controller.assign(assignment).map_err(|error| {
            ExternalLaunchError::Placement(ExternalPlacementError::Unavailable(error.to_string()))
        })
    }

    /// Withdraw the external driver's recorded generation. A reused route
    /// keeps the replacement assignment and its capacity.
    pub async fn withdraw_persisted(
        &self,
        route: &str,
        sandbox_id: &str,
        generation: &str,
    ) -> Result<(), String> {
        let placement = self
            .controller
            .placement()
            .ok_or("supervisor pool is not ready")?;
        let condition = RecordedWithdrawal::Generation {
            sandbox_id: sandbox_id.to_string(),
            generation: generation.to_string(),
        };
        if placement
            .withdraw_recorded(route.to_string(), condition)
            .await?
        {
            self.controller
                .retire_local_record(route, sandbox_id, generation);
        }
        Ok(())
    }

    /// Withdraw every instance of `sandbox_id`; see
    /// [`SupervisorHostController::withdraw_sandbox`].
    pub fn withdraw_sandbox(&self, sandbox_id: &str) -> usize {
        self.controller.withdraw_sandbox(sandbox_id)
    }

    /// Withdraw a generation's sandbox instance so its owner stops it. The
    /// gateway removes the instance's durable record right after.
    pub fn withdraw(&self, route: &str) {
        self.controller.unassign(route);
    }

    /// Start a recovery pass. Call it before listing the durable records the
    /// pass derives the desired set from, so a lifecycle edit that lands
    /// during the list is detected by [`Self::complete_recovery`] instead of
    /// being undone.
    pub fn begin_recovery(&self) -> RecoveryBaseline {
        RecoveryBaseline {
            read_at_ms: unix_millis(),
        }
    }

    /// Reconcile the pool's durable records, which are the desired set every
    /// gateway replica serves, with `candidates`, the generations that may run
    /// according to the records the driver listed after `baseline` was read.
    /// A candidate without a record is recorded from its launch material,
    /// read by `read` from the driver's record (`None` when it is gone);
    /// material is decoded without quoting values, bound to the recorded route
    /// and sandbox, and validated. A record the listing omits is withdrawn
    /// when it was published before the listing. Until the gateway installs
    /// its records, or when a read fails or material is unusable, the pass
    /// reports [`RecoveryOutcome::Kept`].
    pub async fn complete_recovery<R, E, F>(
        &self,
        baseline: RecoveryBaseline,
        candidates: Vec<RecoverableInstance<R>>,
        read: impl Fn(&R) -> F + Send + Sync,
    ) -> RecoveryOutcome
    where
        R: Send + Sync,
        E: Display,
        F: Future<Output = Result<Option<Vec<u8>>, E>> + Send,
    {
        self.reconcile_pool(&baseline, &candidates, read).await
    }

    /// Reconcile a pool's durable records with the generations a driver
    /// recovery listed after `baseline`.
    async fn reconcile_pool<R, E, F>(
        &self,
        baseline: &RecoveryBaseline,
        candidates: &[RecoverableInstance<R>],
        read: impl Fn(&R) -> F + Send + Sync,
    ) -> RecoveryOutcome
    where
        R: Send + Sync,
        E: Display,
        F: Future<Output = Result<Option<Vec<u8>>, E>> + Send,
    {
        let Some(placement) = self.controller.placement() else {
            return RecoveryOutcome::Kept;
        };
        let recorded = match placement.recorded().await {
            Ok(recorded) => recorded,
            Err(error) => {
                tracing::warn!(%error, "could not list the supervisor pool's instances; recovery skipped");
                return RecoveryOutcome::Kept;
            }
        };
        let mut outcome = RecoveryOutcome::Published(self.controller.revision());
        for candidate in candidates {
            if let Some(existing) = recorded.get(&candidate.route) {
                if existing.sandbox_id != candidate.sandbox_id
                    || existing.generation != candidate.generation
                {
                    // Lifecycle cleanup must retire the older generation before
                    // another pass can publish the replacement on this route.
                    outcome = RecoveryOutcome::Kept;
                }
                continue;
            }
            let assignment = match read(&candidate.record).await {
                Ok(Some(material)) => recovered_assignment(candidate, &material),
                Ok(None) => continue,
                Err(error) => {
                    tracing::warn!(
                        sandbox_id = %candidate.sandbox_id,
                        route = %candidate.route,
                        %error,
                        "could not read shared sandbox instance launch material"
                    );
                    outcome = RecoveryOutcome::Kept;
                    continue;
                }
            };
            let recorded = match assignment {
                Ok(assignment) => placement.record_recovered(assignment).await,
                Err(_) => Err("invalid recovered launch material".to_string()),
            };
            if let Err(error) = recorded {
                tracing::warn!(
                    sandbox_id = %candidate.sandbox_id,
                    route = %candidate.route,
                    %error,
                    "could not record a recovered shared sandbox instance in the supervisor pool"
                );
                outcome = RecoveryOutcome::Kept;
            }
        }
        let listed = candidates
            .iter()
            .map(|candidate| candidate.route.as_str())
            .collect::<BTreeSet<_>>();
        let margin = i64::try_from(RECOVERY_PRUNE_MARGIN.as_millis()).unwrap_or(i64::MAX);
        for (route, record) in &recorded {
            if !listed.contains(route.as_str())
                && record.published_at_ms < baseline.read_at_ms.saturating_sub(margin)
            {
                tracing::info!(
                    route,
                    "withdrawing a supervisor pool instance its driver no longer runs"
                );
                match placement
                    .withdraw_recorded(route.clone(), RecordedWithdrawal::Recovery(record.clone()))
                    .await
                {
                    Ok(true) => self.controller.retire_local_record(
                        route,
                        &record.sandbox_id,
                        &record.generation,
                    ),
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(route, %error, "could not withdraw an omitted supervisor pool record");
                        outcome = RecoveryOutcome::Kept;
                    }
                }
            }
        }
        outcome
    }

    /// What the host's observations say about the instance of `sandbox_id`
    /// on `route`. Only a host that has reconciled to the assigning snapshot
    /// renders a verdict; a disconnected or still-reconciling host is not
    /// evidence that a running instance is gone. For a pool only the owning
    /// process's host renders it, so an instance being taken over by another
    /// member reads as degraded or unknown, never unavailable, until its new
    /// owner has reconciled.
    #[must_use]
    pub fn supervision(&self, route: &str, sandbox_id: &str) -> InstanceSupervision {
        match self.controller.observed(route) {
            ObservedInstance::Reported(status) => {
                // Activation preserves the physical owner. A PREPARED report
                // can therefore precede the activated snapshot on local and
                // remote streams; it is not a verdict on the logical launch.
                if !sandbox_id.is_empty()
                    && status.sandbox_id.is_empty()
                    && status.phase == crate::proto::SandboxInstancePhase::Prepared as i32
                {
                    return InstanceSupervision::Degraded;
                }
                let status = SandboxInstanceStatusReport::from_proto(&status);
                if status.sandbox_id != sandbox_id || status.phase.is_terminal() {
                    InstanceSupervision::Unavailable
                } else if status.ready {
                    InstanceSupervision::Available
                } else {
                    InstanceSupervision::Degraded
                }
            }
            ObservedInstance::Pending => InstanceSupervision::Degraded,
            ObservedInstance::Absent => InstanceSupervision::Unavailable,
            ObservedInstance::NoHost => InstanceSupervision::Unknown,
        }
    }

    /// Wait for the instance to become available: `true` once the host
    /// reports it ready, `false` once the host has reconciled past the
    /// assignment without hosting it or reports it ended. A disconnected or
    /// still-reconciling host is not a verdict, so the caller bounds the wait
    /// with its own bootstrap grace.
    pub async fn wait_for_ready(&self, route: &str, sandbox_id: &str) -> bool {
        loop {
            match self.supervision(route, sandbox_id) {
                InstanceSupervision::Available => return true,
                InstanceSupervision::Unavailable => return false,
                InstanceSupervision::Degraded | InstanceSupervision::Unknown => {
                    tokio::time::sleep(READINESS_POLL).await;
                }
            }
        }
    }
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Decode persisted launch material for `candidate`, binding it to the
/// recorded route and sandbox before trusting it.
fn recovered_assignment<R>(
    candidate: &RecoverableInstance<R>,
    material: &[u8],
) -> Result<crate::proto::SandboxInstanceAssignment, RegistrationError> {
    let registration = SandboxInstanceRegistration::from_launch_material(material)?;
    if registration.route != candidate.route
        || registration.sandbox_id != candidate.sandbox_id
        || registration.auth.runtime_generation.as_str() != candidate.generation
    {
        return Err(RegistrationError::new(
            "shared sandbox instance launch material does not match the recorded generation",
        ));
    }
    registration.validate()?;
    registration.to_assignment()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::SandboxInstanceAssignment;
    use std::sync::Mutex;

    /// Durable pool records kept in memory.
    #[derive(Debug, Default)]
    struct RecordedPool {
        records: Mutex<BTreeMap<String, RecordedInstance>>,
        recovered: Mutex<Vec<String>>,
    }

    impl InstancePlacement for std::sync::Arc<RecordedPool> {
        fn retire_preparation(
            &self,
            _: PreparationRetirement,
        ) -> PlacementFuture<PreparationRelease> {
            Box::pin(async { Err("retirement not installed in this fixture".into()) })
        }
        fn prepare_runtime(&self, _request: PreparationRequest) -> PlacementFuture {
            Box::pin(async { Err("preparation not installed in this fixture".into()) })
        }

        fn prepared_runtimes(
            &self,
            _workspace: String,
            _: Vec<String>,
        ) -> PlacementFuture<Vec<PreparedRuntime>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn release_preparation(
            &self,
            _revision: PreparationRevision,
        ) -> PlacementFuture<PreparationRelease> {
            Box::pin(async { Err("preparation release not installed in this fixture".into()) })
        }

        fn activate_runtime(
            &self,
            _request: ActivationRequest,
        ) -> PlacementFuture<SandboxInstanceAssignment> {
            Box::pin(async { Err("activation not installed in this fixture".into()) })
        }
        fn place_launch(&self, request: PlacementRequest) -> PlacementFuture {
            let assignment = request.assignment;
            self.records.lock().unwrap().insert(
                assignment.route,
                RecordedInstance {
                    sandbox_id: assignment.sandbox_id,
                    generation: assignment.generation,
                    writer: "writer".into(),
                    published_at_ms: unix_millis(),
                },
            );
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
            let RecordedWithdrawal::Recovery(observed) = condition else {
                panic!("expected a recovery withdrawal");
            };
            let mut records = self.records.lock().unwrap();
            let removed = records.get(&route) == Some(&observed);
            if removed {
                records.remove(&route);
            }
            Box::pin(async move { Ok(removed) })
        }

        fn record_recovered(&self, assignment: SandboxInstanceAssignment) -> PlacementFuture {
            self.recovered.lock().unwrap().push(assignment.route);
            Box::pin(async { Ok(()) })
        }
    }

    fn candidate(route: &str, sandbox_id: &str) -> RecoverableInstance<&'static str> {
        RecoverableInstance {
            route: route.to_string(),
            sandbox_id: sandbox_id.to_string(),
            generation: "generation".into(),
            record: if route.starts_with("rt-unreadable") {
                "unreadable"
            } else {
                "record"
            },
        }
    }

    #[tokio::test]
    async fn preparation_inventory_and_release_require_installed_placement() {
        let supervision = SharedSupervision::new();
        assert!(
            supervision
                .prepared_runtimes("default", vec![])
                .await
                .is_err()
        );
        assert!(
            supervision
                .release_preparation(PreparationRevision {
                    workspace: "default".into(),
                    route: "rt-prepared-0123456789".into(),
                    reservation_id: "reservation".into(),
                    resource_version: 1,
                })
                .await
                .is_err()
        );
        assert!(supervision.controller().pool_withdrawals().is_empty());
    }

    #[test]
    fn activation_debug_omits_launch_credentials() {
        let request = ActivationRequest {
            runtime_identity: "runtime".into(),
            assignment: SandboxInstanceAssignment {
                route: "rt-1234567890".into(),
                launch_material: b"private-credential-material".to_vec(),
                ..Default::default()
            },
            expected_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
                "generation",
            )
            .unwrap(),
            expected_auth_epoch: openshell_core::jwt::CredentialEpoch::new(1).unwrap(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("private-credential-material"));
        assert!(!debug.contains("launch_material"));
    }

    #[tokio::test]
    async fn pool_recovery_reconciles_durable_records_with_the_drivers_listing() {
        let supervision = SharedSupervision::new();
        let records = std::sync::Arc::new(RecordedPool::default());
        // A recovery before the gateway installed its records changes nothing.
        let outcome = supervision
            .complete_recovery(
                supervision.begin_recovery(),
                vec![candidate("rt-listed-0123456789", "sandbox-a")],
                |_record| async { Ok::<Option<Vec<u8>>, &str>(None) },
            )
            .await;
        assert_eq!(outcome, RecoveryOutcome::Kept);
        supervision
            .controller()
            .install_placement(std::sync::Arc::new(records.clone()));

        let old = unix_millis() - 2 * 60 * 1000;
        let record = |published_at_ms| RecordedInstance {
            sandbox_id: "sandbox-a".into(),
            generation: "generation".into(),
            writer: "writer".into(),
            published_at_ms,
        };
        records.records.lock().unwrap().extend([
            ("rt-listed-0123456789".to_string(), record(old)),
            ("rt-stale-0123456789".to_string(), record(old)),
        ]);
        let baseline = supervision.begin_recovery();
        // A launch the listing raced on another replica is younger than it.
        records
            .records
            .lock()
            .unwrap()
            .insert("rt-raced-0123456789".into(), record(unix_millis()));
        let outcome = supervision
            .complete_recovery(
                baseline,
                vec![
                    candidate("rt-listed-0123456789", "sandbox-a"),
                    candidate("rt-unreadable-0123456789", "sandbox-b"),
                    candidate("rt-gone-0123456789", "sandbox-c"),
                ],
                |record: &&str| {
                    let unreadable = *record == "unreadable";
                    async move {
                        if unreadable {
                            Ok::<_, &str>(Some(b"{\"secret\":1}".to_vec()))
                        } else {
                            Ok(None)
                        }
                    }
                },
            )
            .await;
        // Unusable material keeps the pass from reporting success and is
        // never recorded; a listed record is not read again.
        assert_eq!(outcome, RecoveryOutcome::Kept);
        assert!(records.recovered.lock().unwrap().is_empty());
        // Only the old record the listing omits is withdrawn.
        assert!(
            !records
                .records
                .lock()
                .unwrap()
                .contains_key("rt-stale-0123456789")
        );
        assert!(
            records
                .records
                .lock()
                .unwrap()
                .contains_key("rt-raced-0123456789")
        );
    }

    #[tokio::test]
    async fn recovery_keeps_a_reused_route_until_the_record_matches_the_generation() {
        let supervision = SharedSupervision::new();
        let records = std::sync::Arc::new(RecordedPool::default());
        let route = "rt-reused-0123456789";
        records.records.lock().unwrap().insert(
            route.into(),
            RecordedInstance {
                sandbox_id: "sandbox-a".into(),
                generation: "old".into(),
                writer: "old-record".into(),
                published_at_ms: 0,
            },
        );
        supervision
            .controller()
            .install_placement(std::sync::Arc::new(records));
        let outcome = supervision
            .complete_recovery(
                supervision.begin_recovery(),
                vec![candidate(route, "sandbox-a")],
                |_| async { Ok::<_, &str>(None) },
            )
            .await;
        assert_eq!(outcome, RecoveryOutcome::Kept);
    }

    #[test]
    fn withdrawing_a_sandbox_removes_its_assigned_instances() {
        let assignment = |route: &str, sandbox_id: &str| SandboxInstanceAssignment {
            route: route.to_string(),
            sandbox_id: sandbox_id.to_string(),
            generation: "gen".to_string(),
            launch_material: b"opaque".to_vec(),
            ..Default::default()
        };
        let supervision = SharedSupervision::new();
        let controller = supervision.controller();
        controller
            .assign(assignment("rt-a-0123456789", "sandbox-a"))
            .unwrap();
        controller
            .assign(assignment("rt-b-0123456789", "sandbox-b"))
            .unwrap();
        controller
            .assign(assignment("rt-c-0123456789", "sandbox-b"))
            .unwrap();
        assert_eq!(supervision.withdraw_sandbox("sandbox-a"), 1);
        assert!(controller.assignment("rt-a-0123456789").is_none());
        assert!(controller.assignment("rt-b-0123456789").is_some());
        let revision = controller.revision();
        assert_eq!(supervision.withdraw_sandbox("sandbox-b"), 2);
        assert!(controller.revision() > revision);
        assert!(controller.assignment("rt-c-0123456789").is_none());
        let revision = controller.revision();
        assert_eq!(supervision.withdraw_sandbox("sandbox-b"), 0);
        assert_eq!(controller.revision(), revision);
    }
}
