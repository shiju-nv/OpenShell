// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway side of the private supervisor host protocol
//! (`openshell.supervisor.host.v1`).
//!
//! Shared supervisors always run as a pool (high availability) that the
//! gateway coordinates. The [`SharedSupervision`](crate::SharedSupervision)
//! coordinator publishes launches and withdrawals here on behalf of a compute
//! driver; the gateway's gRPC server hands each member stream authenticated
//! by a supervisor token to [`SupervisorHostController::attach_with_app_endpoint`], which sends
//! complete snapshots and records what the member reports. The gateway also
//! mints that token and publishes each renewal here for the driver to deliver.
//!
//! The pool's desired set, the durable owner of every instance (a member's
//! process and an ownership term), and the latest reports of owners served by
//! other gateway replicas come from the gateway's durable records through
//! [`PoolView`], on every gateway replica alike; each member is sent only the
//! instances its current process owns, with the credentials of their term. A
//! member releases, without stopping, an instance a snapshot omits; only
//! withdrawn instances are listed for stopping. Nothing is sent to members
//! until the first view has been loaded, so a restarted gateway never
//! releases running instances.
//!
//! Every member names itself in its hello. A new attach from a newer
//! connection of the same member process, or from a new process of the
//! member, supersedes the member's current session; reports and acks from a
//! superseded stream are dropped, and a delayed hello from an older
//! connection of the current process is refused. Several members are served
//! at once.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

use crate::pool_limits::PoolLimits;
use crate::proto::{
    AssignmentSnapshot, HostAccepted, HostGatewayHeartbeat, HostGatewayMessage, HostHello,
    HostMessage, HostRedirect, HostStatus, PoolMember, RouteOwner, SandboxInstanceAssignment,
    SandboxInstanceStatus, SandboxInstanceTakeover, host_gateway_message, host_message,
};

/// Recovery deadline a supervisor pool offers each sandbox runtime unless the
/// gateway configures another.
///
/// Membership expiry, one reconciliation pass, and a replacement instance's
/// startup fit with room to spare.
pub const POOL_RECOVERY_TIMEOUT_SECS: u32 = 60;

/// Recovery deadlines, in seconds, a gateway may configure for its pool. The
/// minimum outlasts detecting a failed member.
pub const POOL_RECOVERY_TIMEOUT_RANGE: std::ops::RangeInclusive<u32> = 30..=300;

/// Heartbeat interval of pool members, whose liveness drives failover.
pub const POOL_HEARTBEAT_INTERVAL: Duration = crate::pool_timing::HEARTBEAT_INTERVAL;
/// Silence after which the gateway closes a pool member's stream.
const POOL_SILENCE_TIMEOUT: Duration = crate::pool_timing::GATEWAY_SILENCE_TIMEOUT;
/// Bound on the host sending its hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
// Leave room for authentication and delivery within the host's reconnect budget.
const APP_ENDPOINT_CACHE_TIMEOUT: Duration = Duration::from_millis(250);
const APP_ENDPOINT_REGISTRATION_TIMEOUT: Duration = Duration::from_secs(5);
const APP_ENDPOINT_RETRY_INTERVAL: Duration = Duration::from_secs(2);
/// Bound on queueing one gateway-to-host message. A member's served stream
/// keeps its membership record alive, so a member that stops reading is
/// dropped as soon as one that stops writing.
const SEND_TIMEOUT: Duration = crate::pool_timing::GATEWAY_SILENCE_TIMEOUT;
/// Gateway-to-host messages queued before the stream applies backpressure.
const OUTBOUND_QUEUE: usize = 16;
/// How long a withdrawn pool instance stays on its owner's stop list.
const POOL_STOP_RETENTION: Duration = Duration::from_mins(2);

/// Verified identity of a connected supervisor host: the claims of the
/// supervisor token that authenticated its stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostIdentity {
    /// Subject of the supervisor token (`openshell-supervisor:<gateway_id>`).
    pub subject: String,
    /// `jti` of the supervisor token.
    pub token_id: String,
    /// The earlier `exp` of the supervisor token and the identity token
    /// (Unix seconds). The gateway ends the stream when it passes; the host
    /// reconnects with renewed tokens.
    pub expires_at: i64,
    /// Node the host's identity token proves its Pod runs on.
    pub node: Option<String>,
}

/// Metadata header carrying a host's pod-bound projected `ServiceAccount`
/// token beside its host token.
pub const HOST_IDENTITY_TOKEN_HEADER: &str = "x-openshell-host-identity-token";

/// Audience of a supervisor's identity token.
pub const SUPERVISOR_IDENTITY_TOKEN_AUDIENCE: &str = "openshell-supervisor";

/// The current supervisor token, as the gateway mints and renews it.
///
/// A compute driver delivers it to the supervisor process by whatever means
/// its deployment packaging provides; the Kubernetes driver writes a Secret.
#[derive(Clone, Debug)]
pub struct SupervisorCredential {
    pub token: openshell_core::jwt::SecretJwt,
    /// Unix seconds.
    pub expires_at: i64,
}

/// What the gateway knows about one assigned route on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservedInstance {
    /// No host session is connected (for a pool: the owner's process is not
    /// connected to this gateway, or the route has no owner yet).
    NoHost,
    /// A host is connected but has not reconciled to the snapshot that
    /// assigned this route.
    Pending,
    /// The host reconciled to that snapshot (or the route is not assigned)
    /// and does not host the route, or the pool reports the route expired.
    Absent,
    /// The host's latest report of the instance.
    Reported(SandboxInstanceStatus),
}

/// The process and ownership term that supervise one pool instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceOwner {
    /// Pool member that owns the instance.
    pub member_id: String,
    /// Host process of that member that owns the term.
    pub process_id: String,
    /// Ownership term: the sandbox credential epoch of the owner.
    pub auth_epoch: u64,
    /// Supervisor process identity a term after the launch term was granted
    /// for; absent for the launch term.
    pub supervisor_instance_id: Option<String>,
    /// Credentials of a term after the launch term, for the owner's host.
    /// Absent for the launch term, whose credentials the launch material
    /// carries. Minted by this gateway only for members it serves.
    pub takeover: Option<SandboxInstanceTakeover>,
    /// The node a node-pinned instance runs on. Only a session whose
    /// identity token proved that node is sent the instance.
    pub pinned_node: Option<String>,
}

impl InstanceOwner {
    /// The takeover term an assignment carries: with its credentials when
    /// this gateway minted them, else the term alone, so a host already
    /// running the instance for that term keeps it. Credentials minted for
    /// one term differ between gateway replicas; the term does not.
    fn takeover_term(&self) -> Option<SandboxInstanceTakeover> {
        let supervisor_instance_id = self.supervisor_instance_id.as_ref()?;
        Some(
            self.takeover
                .clone()
                .unwrap_or_else(|| SandboxInstanceTakeover {
                    auth_epoch: self.auth_epoch,
                    supervisor_instance_id: supervisor_instance_id.clone(),
                    ..SandboxInstanceTakeover::default()
                }),
        )
    }
}

/// A live pool member as the gateway's durable membership records show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberView {
    pub member_id: String,
    /// Host process currently serving the member.
    pub process_id: String,
    /// Routed runtime listener address of the member.
    pub runtime_address: String,
    /// The member announced it is leaving the pool.
    pub leaving: bool,
    /// The node the member's identity token proved.
    pub node: Option<String>,
}

/// The gateway's durable view of a supervisor pool, replaced as a whole by
/// the gateway's pool reconciler on every replica.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PoolView {
    pub members: Vec<MemberView>,
    /// Owner of each placed route.
    pub owners: BTreeMap<String, InstanceOwner>,
    /// Every route the pool must run, from the gateway's durable records. An
    /// owned route that is not desired was withdrawn.
    pub desired: BTreeSet<String>,
    /// Assignments, launch material included, this gateway replica loaded
    /// for routes its members own. An owned desired route missing here is
    /// kept by its owner as it is.
    pub assignments: BTreeMap<String, SandboxInstanceAssignment>,
    /// Latest report of each route's current owner term, recorded by the
    /// gateway replica that serves the owner, for judging instances whose
    /// owner streams to another replica.
    pub reports: BTreeMap<String, SandboxInstanceStatus>,
    /// Routes whose owner's process has been gone past the runtime's
    /// recovery deadline, so the runtime has ended their workloads.
    pub expired: BTreeSet<String>,
}

impl std::fmt::Debug for PoolView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PoolView")
            .field("members", &self.members)
            .field("owners", &self.owners)
            .field("desired", &self.desired)
            .field("assignments", &self.assignments.keys().collect::<Vec<_>>())
            .field("reports", &self.reports.keys().collect::<Vec<_>>())
            .field("expired", &self.expired)
            .finish()
    }
}

/// What a pool member's stream served here last reported of one instance,
/// for the gateway to record durably under the ownership term it belongs to,
/// so other replicas can judge the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberReport {
    pub member_id: String,
    pub process_id: String,
    /// Ownership term the reporting stream had applied for the route when it
    /// reported: the term of the snapshot that last installed the route on
    /// the stream, once the stream acknowledged it.
    pub auth_epoch: u64,
    /// When the reporting stream was accepted (Unix milliseconds).
    pub connected_at_ms: i64,
    pub status: SandboxInstanceStatus,
}

/// A connected pool member's stream, for the gateway's membership records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectedMember {
    pub member_id: String,
    pub process_id: String,
    pub runtime_address: String,
    pub app_endpoint: Option<AppListenerEndpoint>,
    pub app_listener_port: u32,
    /// The member reported that it is leaving.
    pub leaving: bool,
    /// When this stream was accepted (Unix milliseconds); a newer stream of a
    /// member supersedes an older one on another gateway replica.
    pub connected_at_ms: i64,
    /// The node the stream's identity token proved its Pod runs on.
    pub node: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppListenerEndpoint {
    pub host: String,
    pub port: u32,
}

struct Assigned {
    assignment: SandboxInstanceAssignment,
    /// Snapshot revision that first carried this exact assignment.
    revision: u64,
}

#[derive(Default)]
struct Desired {
    initialized: bool,
    pending_activations: BTreeMap<String, String>,
    revision: u64,
    assignments: BTreeMap<String, Assigned>,
    /// Withdrawn instances to stop, with the owner and the time of
    /// withdrawal.
    stopping: BTreeMap<String, (InstanceOwner, tokio::time::Instant)>,
}

impl Desired {
    /// Insert or replace one assignment; returns whether anything changed.
    fn put(&mut self, assignment: SandboxInstanceAssignment, revision: u64) -> bool {
        match self.assignments.get(&assignment.route) {
            Some(existing) if existing.assignment == assignment => false,
            _ => {
                self.assignments.insert(
                    assignment.route.clone(),
                    Assigned {
                        assignment,
                        revision,
                    },
                );
                true
            }
        }
    }
}

/// Pool state: the durable view and when each owner term was first recorded
/// here, for telling a reconciling host from one that dropped an instance.
struct Pool {
    loaded: bool,
    view: PoolView,
    owned_since: BTreeMap<String, u64>,
    /// Owners placed by launches on this gateway, with when, so a view whose
    /// records were listed before a placement does not drop it.
    placed: BTreeMap<String, (InstanceOwner, tokio::time::Instant)>,
    /// Instances launched through this gateway, with when, kept over views
    /// listed before them.
    launched: BTreeMap<String, tokio::time::Instant>,
    /// Instances withdrawn here whose durable records the gateway has not
    /// removed yet; they are not desired whatever a view says.
    withdrawals: BTreeSet<String>,
    /// Recovery deadline offered to every instance's runtime.
    recovery_timeout_secs: u32,
}

impl Pool {
    fn new(recovery_timeout_secs: u32) -> Self {
        Self {
            loaded: false,
            view: PoolView::default(),
            owned_since: BTreeMap::new(),
            placed: BTreeMap::new(),
            launched: BTreeMap::new(),
            withdrawals: BTreeSet::new(),
            recovery_timeout_secs,
        }
    }
}

struct HostSession {
    id: u64,
    identity: HostIdentity,
    instance_id: String,
    connection_epoch: u64,
    member: PoolMember,
    app_endpoint: Option<AppListenerEndpoint>,
    app_listener_port: u32,
    superseded: watch::Sender<bool>,
    /// Highest snapshot revision sent on this stream; acks beyond it are
    /// impossible and rejected.
    sent_revision: u64,
    /// Latest report of this session.
    status: Option<HostStatus>,
    connected_at_ms: i64,
    /// Ownership term of each route the snapshots sent on this stream assign
    /// or keep, with the revision that first installed that term.
    terms: BTreeMap<String, (u64, u64)>,
    /// Terms of the last snapshot built for this stream, committed to
    /// `terms` once that snapshot is sent.
    pending_terms: Option<PendingTerms>,
}

/// Terms of one snapshot: the revision, the routes it assigns, and the routes
/// it keeps as they are.
struct PendingTerms {
    revision: u64,
    assigned: BTreeMap<String, u64>,
    kept: BTreeMap<String, u64>,
}

impl HostSession {
    fn member_id(&self) -> &str {
        &self.member.member_id
    }
}

#[derive(Default)]
struct Observed {
    sessions: BTreeMap<u64, HostSession>,
    next_session: u64,
}

struct Inner {
    desired: Mutex<Desired>,
    /// The supervisor pool: its durable view and what this gateway placed,
    /// launched, and withdrawn since.
    pool: Mutex<Pool>,
    /// The gateway's durable placement of new pool instances.
    placement: Mutex<Option<Arc<dyn crate::coordinator::InstancePlacement>>>,
    /// Latest supervisor token the gateway minted; `None` until the first.
    credential: watch::Sender<Option<SupervisorCredential>>,
    /// Current revision of everything snapshots are derived from; 0 while
    /// uninitialized.
    revision: watch::Sender<u64>,
    /// Counts changes to the pool members this gateway serves: a member
    /// stream attached or ended, or a member announced leaving.
    membership: watch::Sender<u64>,
    observed: Mutex<Observed>,
    /// This replica's peer endpoint, sent in every `HostAccepted`.
    peer_endpoint: Mutex<String>,
    /// Size limits of the pool and each member.
    limits: Mutex<PoolLimits>,
    /// Live gateway replicas serving the pool, which scale its capacity.
    gateway_replicas: AtomicUsize,
    /// Set by [`SupervisorHostController::require_host_identity`].
    supervisor_account: Mutex<Option<HostAccount>>,
    /// Set by [`SupervisorHostController::bind_members_to_nodes`].
    members_bound_to_nodes: AtomicBool,
}

/// The Kubernetes `ServiceAccount` whose pod-bound tokens prove that a
/// holder of a host token is one of the host's Pods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAccount {
    pub namespace: String,
    pub service_account: String,
    /// Refuse a host token that arrives without an identity token.
    pub identity_required: bool,
}

/// Gateway-owned desired assignments and observed status of the shared
/// supervisor pool.
#[derive(Clone)]
pub struct SupervisorHostController {
    inner: Arc<Inner>,
}

impl Default for SupervisorHostController {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SupervisorHostController {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupervisorHostController")
            .finish_non_exhaustive()
    }
}

/// Why a change to the desired set was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssignmentError {
    /// The change would assign more instances than the pool runs, or no
    /// member has room.
    #[error("the shared supervisor has no capacity for another sandbox instance")]
    Capacity,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SupervisorHostController {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                desired: Mutex::new(Desired::default()),
                pool: Mutex::new(Pool::new(POOL_RECOVERY_TIMEOUT_SECS)),
                placement: Mutex::new(None),
                credential: watch::Sender::new(None),
                revision: watch::Sender::new(0),
                membership: watch::Sender::new(0),
                observed: Mutex::new(Observed::default()),
                peer_endpoint: Mutex::new(String::new()),
                limits: Mutex::new(PoolLimits::default()),
                gateway_replicas: AtomicUsize::new(1),
                supervisor_account: Mutex::new(None),
                members_bound_to_nodes: AtomicBool::new(false),
            }),
        }
    }

    /// Size the pool and each member by `limits` instead of the defaults.
    /// Call it before any host attaches.
    pub fn set_pool_limits(&self, limits: PoolLimits) {
        *lock(&self.inner.limits) = limits;
    }

    /// The pool's size limits.
    #[must_use]
    pub fn pool_limits(&self) -> PoolLimits {
        *lock(&self.inner.limits)
    }

    /// Record how many gateway replicas are live; the pool's capacity scales
    /// with them.
    pub fn set_gateway_replicas(&self, gateway_replicas: usize) {
        self.inner
            .gateway_replicas
            .store(gateway_replicas.max(1), Ordering::Relaxed);
    }

    /// Most sandbox instances the pool runs with the live gateway replicas.
    #[must_use]
    pub fn max_pool_instances(&self) -> usize {
        self.pool_limits()
            .max_pool_instances(self.inner.gateway_replicas.load(Ordering::Relaxed))
    }

    /// Verify host identity tokens as issued for `account`. Call it before
    /// any host attaches.
    pub fn require_host_identity(&self, account: HostAccount) {
        *lock(&self.inner.supervisor_account) = Some(account);
    }

    /// The account supervisor identity tokens must be issued for, when set.
    #[must_use]
    pub fn host_account(&self) -> Option<HostAccount> {
        lock(&self.inner.supervisor_account).clone()
    }

    /// Accept only supervisors whose pool member ID is the node their
    /// identity token proves, and keep unpinned instances off them. Call it
    /// before any host attaches.
    pub fn bind_members_to_nodes(&self) {
        self.inner
            .members_bound_to_nodes
            .store(true, Ordering::Relaxed);
    }

    /// Whether [`Self::bind_members_to_nodes`] was called.
    #[must_use]
    pub fn members_bound_to_nodes(&self) -> bool {
        self.inner.members_bound_to_nodes.load(Ordering::Relaxed)
    }

    /// Tell attaching hosts to dial their sandbox sessions to `peer_endpoint`.
    /// Call it before any host attaches.
    pub fn set_peer_endpoint(&self, peer_endpoint: String) {
        *lock(&self.inner.peer_endpoint) = peer_endpoint;
    }

    /// Offer every instance's runtime `recovery_timeout_secs` instead of
    /// [`POOL_RECOVERY_TIMEOUT_SECS`]. Call it before any host attaches.
    pub fn set_recovery_timeout_secs(&self, recovery_timeout_secs: u32) {
        lock(&self.inner.pool).recovery_timeout_secs = recovery_timeout_secs;
    }

    /// Install the gateway's durable placement of new pool instances.
    pub fn install_placement(&self, placement: Arc<dyn crate::coordinator::InstancePlacement>) {
        *lock(&self.inner.placement) = Some(placement);
    }

    /// The installed placement of new pool instances.
    #[must_use]
    pub fn placement(&self) -> Option<Arc<dyn crate::coordinator::InstancePlacement>> {
        lock(&self.inner.placement).clone()
    }

    /// Publish a freshly minted supervisor token for delivery to the host.
    pub fn publish_credential(&self, credential: SupervisorCredential) {
        self.inner.credential.send_replace(Some(credential));
    }

    /// The current supervisor token and every renewal after it.
    #[must_use]
    pub fn credential(&self) -> watch::Receiver<Option<SupervisorCredential>> {
        self.inner.credential.subscribe()
    }

    /// The complete desired set has been derived from durable records at
    /// least once.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        lock(&self.inner.desired).initialized
    }

    /// Current desired revision: 0 while uninitialized. The coordinator reads
    /// it through
    /// [`SharedSupervision::begin_recovery`](crate::SharedSupervision::begin_recovery).
    #[must_use]
    pub fn revision(&self) -> u64 {
        lock(&self.inner.desired).revision
    }

    /// The current assignment of `route`, if any.
    #[must_use]
    pub fn assignment(&self, route: &str) -> Option<SandboxInstanceAssignment> {
        lock(&self.inner.desired)
            .assignments
            .get(route)
            .map(|assigned| assigned.assignment.clone())
    }

    /// Every current assignment.
    #[must_use]
    pub fn assignments(&self) -> Vec<SandboxInstanceAssignment> {
        lock(&self.inner.desired)
            .assignments
            .values()
            .map(|assigned| assigned.assignment.clone())
            .collect()
    }

    fn bump(&self, desired: &mut Desired) -> u64 {
        desired.revision += 1;
        self.inner.revision.send_replace(desired.revision);
        desired.revision
    }

    /// Assign one instance, served at once and kept over views listed
    /// before it; its durable record makes it desired on every gateway
    /// replica. Refused beyond the pool's capacity, so the caller fails its
    /// create before anything runs.
    pub fn assign(&self, assignment: SandboxInstanceAssignment) -> Result<(), AssignmentError> {
        let max_pool_instances = self.max_pool_instances();
        let mut desired = lock(&self.inner.desired);
        // A delayed preparation response must not undo a claim already seen
        // on this replica. The host also rejects an active-to-prepared change.
        if assignment.prepared
            && desired
                .assignments
                .get(&assignment.route)
                .is_some_and(|current| !current.assignment.prepared)
        {
            return Ok(());
        }
        if !desired.assignments.contains_key(&assignment.route)
            && desired.assignments.len() >= max_pool_instances
        {
            return Err(AssignmentError::Capacity);
        }
        {
            let mut pool = lock(&self.inner.pool);
            pool.launched
                .insert(assignment.route.clone(), tokio::time::Instant::now());
            pool.withdrawals.remove(&assignment.route);
            pool.view.desired.insert(assignment.route.clone());
        }
        let next = desired.revision + 1;
        desired.stopping.remove(&assignment.route);
        if desired.put(assignment, next) {
            desired.revision = next;
            self.inner.revision.send_replace(next);
        }
        Ok(())
    }

    /// Fence observations after activation without publishing launch material.
    /// Only durable reconciliation may publish the new logical assignment.
    pub fn await_activation(&self, route: &str, sandbox_id: &str) {
        let mut desired = lock(&self.inner.desired);
        let pool = lock(&self.inner.pool);
        if desired.stopping.contains_key(route) || pool.withdrawals.contains(route) {
            return;
        }
        desired
            .pending_activations
            .insert(route.into(), sandbox_id.into());
        self.bump(&mut desired);
    }

    /// Withdraw one instance so its owner stops it. The withdrawal is also
    /// listed for the gateway to remove the instance's durable record (see
    /// [`Self::pool_withdrawals`]).
    pub fn unassign(&self, route: &str) {
        let mut desired = lock(&self.inner.desired);
        let owner = {
            let mut pool = lock(&self.inner.pool);
            pool.launched.remove(route);
            pool.withdrawals.insert(route.to_string());
            pool.view.desired.remove(route);
            pool.view.owners.get(route).cloned()
        };
        desired.pending_activations.remove(route);
        let removed = desired.assignments.remove(route).is_some();
        if let Some(owner) = &owner {
            desired.stopping.insert(
                route.to_string(),
                (owner.clone(), tokio::time::Instant::now()),
            );
        }
        if removed || owner.is_some() {
            self.bump(&mut desired);
        }
    }

    /// Replace the durable pool view, derived from records listed at
    /// `listed_at`; the view's loaded assignments become the desired
    /// assignments this gateway serves. Owners placed and instances launched
    /// here since then are kept until a view includes them, and instances
    /// withdrawn here stay withdrawn until their records are gone. An owned
    /// instance that leaves the desired set is listed for its owner to stop.
    /// Owners whose term is new to this gateway are recorded as assigned at
    /// the next revision, so their host is considered reconciling until it
    /// acknowledges it.
    pub fn update_pool(&self, mut view: PoolView, listed_at: tokio::time::Instant) {
        let mut desired = lock(&self.inner.desired);
        let mut pool_guard = lock(&self.inner.pool);
        let pool = &mut *pool_guard;
        pool.placed
            .retain(|_, (_, placed_at)| *placed_at >= listed_at);
        for (route, (owner, _)) in &pool.placed {
            view.owners
                .entry(route.clone())
                .or_insert_with(|| owner.clone());
        }
        pool.launched
            .retain(|_, launched_at| *launched_at >= listed_at);
        for route in pool.launched.keys() {
            view.desired.insert(route.clone());
            if let Some(assigned) = desired.assignments.get(route) {
                view.assignments
                    .entry(route.clone())
                    .or_insert_with(|| assigned.assignment.clone());
            }
        }
        for route in &pool.withdrawals {
            view.desired.remove(route);
            view.assignments.remove(route);
        }
        let now = tokio::time::Instant::now();
        let stopping_before = desired.stopping.len();
        if pool.loaded {
            for route in pool.view.desired.difference(&view.desired) {
                if let Some(owner) = pool.view.owners.get(route) {
                    desired
                        .stopping
                        .entry(route.clone())
                        .or_insert_with(|| (owner.clone(), now));
                }
            }
        }
        // A desired route is not being stopped, whatever an earlier
        // withdrawal recorded.
        desired
            .stopping
            .retain(|route, _| !view.desired.contains(route));
        let stops_changed = desired.stopping.len() != stopping_before;
        desired.pending_activations.retain(|route, expected| {
            view.desired.contains(route)
                && !view.assignments.get(route).is_some_and(|assignment| {
                    !assignment.prepared && assignment.sandbox_id == *expected
                })
        });
        if pool.loaded && desired.initialized && pool.view == view && !stops_changed {
            return;
        }
        let next = desired.revision + 1;
        let previous = std::mem::take(&mut pool.owned_since);
        for (route, owner) in &view.owners {
            let unchanged = pool.view.owners.get(route).is_some_and(|current| {
                current.member_id == owner.member_id
                    && current.process_id == owner.process_id
                    && current.auth_epoch == owner.auth_epoch
            });
            let since = previous
                .get(route)
                .copied()
                .filter(|_| unchanged)
                .unwrap_or(next);
            pool.owned_since.insert(route.clone(), since);
        }
        let assignments = view
            .assignments
            .iter()
            .map(|(route, assignment)| {
                let revision = desired
                    .assignments
                    .get(route)
                    .filter(|assigned| assigned.assignment == *assignment)
                    .map_or(next, |assigned| assigned.revision);
                (
                    route.clone(),
                    Assigned {
                        assignment: assignment.clone(),
                        revision,
                    },
                )
            })
            .collect();
        desired.assignments = assignments;
        desired.initialized = true;
        pool.view = view;
        pool.loaded = true;
        drop(pool_guard);
        desired.revision = next;
        self.inner.revision.send_replace(next);
    }

    /// Routes withdrawn here whose durable records the gateway still has to
    /// remove; see [`Self::forget_withdrawal`].
    #[must_use]
    pub fn pool_withdrawals(&self) -> Vec<String> {
        lock(&self.inner.pool).withdrawals.iter().cloned().collect()
    }

    /// The durable record of a route withdrawn here is gone.
    pub fn forget_withdrawal(&self, route: &str) {
        lock(&self.inner.pool).withdrawals.remove(route);
    }

    /// Recovery deadline the pool offers each instance's runtime.
    #[must_use]
    pub fn pool_recovery_timeout_secs(&self) -> u32 {
        lock(&self.inner.pool).recovery_timeout_secs
    }

    /// What the pool members served here last reported of their instances.
    /// The caller attributes each report to the owner term its own records
    /// show, and drops reports of routes the reporting process does not own.
    #[must_use]
    pub fn member_reports(&self) -> Vec<MemberReport> {
        let observed = lock(&self.inner.observed);
        let mut reports = Vec::new();
        for session in observed.sessions.values() {
            let member_id = session.member_id();
            let Some(status) = &session.status else {
                continue;
            };
            // A report counts only for a term the stream acknowledged; a
            // status from before the term's snapshot describes an earlier
            // term, even from the same process.
            reports.extend(status.instances.iter().filter_map(|instance| {
                let (auth_epoch, since) = session.terms.get(&instance.route)?;
                (status.applied_revision >= *since).then(|| MemberReport {
                    member_id: member_id.to_string(),
                    process_id: session.instance_id.clone(),
                    auth_epoch: *auth_epoch,
                    connected_at_ms: session.connected_at_ms,
                    status: instance.clone(),
                })
            }));
        }
        reports
    }

    /// Pool routes withdrawn for stopping; they must not be placed or taken
    /// over again.
    #[must_use]
    pub fn stopping_routes(&self) -> BTreeSet<String> {
        let mut desired = lock(&self.inner.desired);
        let now = tokio::time::Instant::now();
        desired
            .stopping
            .retain(|_, (_, since)| now.duration_since(*since) < POOL_STOP_RETENTION);
        desired.stopping.keys().cloned().collect()
    }

    /// Record a newly placed owner without waiting for the next pool
    /// reconciliation, so a launched instance is served at once.
    pub fn place_owner(&self, route: &str, owner: InstanceOwner) {
        let mut desired = lock(&self.inner.desired);
        let mut pool_guard = lock(&self.inner.pool);
        let pool = &mut *pool_guard;
        pool.placed.insert(
            route.to_string(),
            (owner.clone(), tokio::time::Instant::now()),
        );
        // Until the first load, the reconciler's view will include it.
        if !pool.loaded || pool.view.owners.get(route) == Some(&owner) {
            return;
        }
        let next = desired.revision + 1;
        pool.view.owners.insert(route.to_string(), owner);
        pool.owned_since.insert(route.to_string(), next);
        drop(pool_guard);
        desired.revision = next;
        self.inner.revision.send_replace(next);
    }

    /// The durable pool view this gateway serves, once loaded.
    #[must_use]
    pub fn pool_view(&self) -> Option<PoolView> {
        let pool = lock(&self.inner.pool);
        pool.loaded.then(|| pool.view.clone())
    }

    /// Sandbox sessions that must be idle to hand off this member's gateway.
    /// Missing assignment material means reconciliation has not loaded the
    /// complete member yet. Prepared routes have no sandbox control session.
    #[must_use]
    pub fn member_sandboxes(&self, member_id: &str) -> Option<Vec<String>> {
        let pool = lock(&self.inner.pool);
        if !pool.loaded {
            return None;
        }
        let mut sandbox_ids = Vec::new();
        for (route, owner) in &pool.view.owners {
            if owner.member_id != member_id {
                continue;
            }
            let assignment = pool.view.assignments.get(route)?;
            if !assignment.prepared {
                sandbox_ids.push(assignment.sandbox_id.clone());
            }
        }
        Some(sandbox_ids)
    }

    /// Pool members whose streams this gateway serves, for its durable
    /// membership records.
    #[must_use]
    pub fn connected_members(&self) -> Vec<ConnectedMember> {
        lock(&self.inner.observed)
            .sessions
            .values()
            .map(|session| ConnectedMember {
                member_id: session.member.member_id.clone(),
                process_id: session.instance_id.clone(),
                runtime_address: session.member.runtime_address.clone(),
                app_endpoint: session.app_endpoint.clone(),
                app_listener_port: session.app_listener_port,
                leaving: session.status.as_ref().is_some_and(|status| status.leaving),
                connected_at_ms: session.connected_at_ms,
                node: session.identity.node.clone(),
            })
            .collect()
    }

    /// Changes whenever [`Self::connected_members`] gains or loses a stream
    /// or a member announces leaving, so membership records follow at once.
    #[must_use]
    pub fn membership_changes(&self) -> watch::Receiver<u64> {
        self.inner.membership.subscribe()
    }

    fn membership_changed(&self) {
        self.inner
            .membership
            .send_modify(|changes| *changes = changes.wrapping_add(1));
    }

    /// Whether a host session is currently connected.
    #[must_use]
    pub fn host_connected(&self) -> bool {
        !lock(&self.inner.observed).sessions.is_empty()
    }

    /// What the pool reports for `route`: the session of the route's owning
    /// process, or the owner's recorded report when it streams elsewhere.
    #[must_use]
    pub fn observed(&self, route: &str) -> ObservedInstance {
        let desired = lock(&self.inner.desired);
        let pool = lock(&self.inner.pool);
        let observed = lock(&self.inner.observed);
        if pool.view.expired.contains(route) {
            return ObservedInstance::Absent;
        }
        let Some(owner) = pool.view.owners.get(route) else {
            return ObservedInstance::NoHost;
        };
        let report = |status: &SandboxInstanceStatus| {
            let expected = desired
                .pending_activations
                .get(route)
                .map(String::as_str)
                .or_else(|| {
                    desired
                        .assignments
                        .get(route)
                        .filter(|assigned| !assigned.assignment.prepared)
                        .map(|assigned| assigned.assignment.sandbox_id.as_str())
                });
            if expected.is_some_and(|expected| status.sandbox_id != expected) {
                ObservedInstance::Pending
            } else {
                ObservedInstance::Reported(status.clone())
            }
        };
        let Some(session) = observed.sessions.values().find(|session| {
            session.member_id() == owner.member_id && session.instance_id == owner.process_id
        }) else {
            // The owner streams to another gateway replica, which records its
            // reports for every replica.
            return pool
                .view
                .reports
                .get(route)
                .map_or(ObservedInstance::NoHost, report);
        };
        let assigned = desired
            .assignments
            .get(route)
            .map(|assigned| assigned.revision);
        let assigned_revision = assigned.max(pool.owned_since.get(route).copied());
        let Some(status) = &session.status else {
            return ObservedInstance::Pending;
        };
        // As for [`Self::member_reports`]: a status renders a verdict only
        // once the stream acknowledged the owner's current term; one from
        // before describes an earlier term, even from the same process.
        if !session.terms.get(route).is_some_and(|(auth_epoch, since)| {
            *auth_epoch == owner.auth_epoch && status.applied_revision >= *since
        }) {
            return ObservedInstance::Pending;
        }
        // Preparation and activation share an ownership term; an older
        // PREPARED report cannot render a verdict on the new claim.
        if assigned_revision.is_some_and(|revision| revision > status.applied_revision) {
            return ObservedInstance::Pending;
        }
        if let Some(instance) = status
            .instances
            .iter()
            .find(|instance| instance.route == route)
        {
            return report(instance);
        }
        ObservedInstance::Absent
    }

    /// Serve one authenticated host stream. Reads the hello, supersedes any
    /// session it replaces, and returns the host's member ID and the
    /// gateway-to-host stream. `home` sees every member and whether its host
    /// accepts a redirect; a host that does is redirected, without a session,
    /// to the peer endpoint `home` names.
    pub async fn attach_with_app_endpoint<
        C: Future<Output = Result<Option<AppListenerEndpoint>, Status>>,
        F: Future<Output = Result<Option<AppListenerEndpoint>, Status>> + Send + 'static,
    >(
        &self,
        identity: HostIdentity,
        inbound: Streaming<HostMessage>,
        home: impl FnOnce(&str, bool) -> Option<String>,
        cached: impl FnOnce(HostHello) -> C,
        register: impl FnMut(HostHello) -> F + Send + 'static,
    ) -> Result<(String, ReceiverStream<Result<HostGatewayMessage, Status>>), Status> {
        self.attach_stream_with_app_endpoint(identity, inbound, home, cached, register)
            .await
    }

    async fn attach_stream_with_app_endpoint<
        S: tokio_stream::Stream<Item = Result<HostMessage, Status>> + Unpin + Send + 'static,
        C: Future<Output = Result<Option<AppListenerEndpoint>, Status>>,
        F: Future<Output = Result<Option<AppListenerEndpoint>, Status>> + Send + 'static,
    >(
        &self,
        identity: HostIdentity,
        mut inbound: S,
        home: impl FnOnce(&str, bool) -> Option<String>,
        cached: impl FnOnce(HostHello) -> C,
        register: impl FnMut(HostHello) -> F + Send + 'static,
    ) -> Result<(String, ReceiverStream<Result<HostGatewayMessage, Status>>), Status> {
        let hello = match tokio::time::timeout(HELLO_TIMEOUT, inbound.next()).await {
            Ok(Some(Ok(HostMessage {
                payload: Some(host_message::Payload::Hello(hello)),
            }))) => hello,
            Ok(Some(Ok(_))) => {
                return Err(Status::invalid_argument(
                    "supervisor host stream must start with a hello",
                ));
            }
            Ok(Some(Err(status))) => return Err(status),
            Ok(None) => {
                return Err(Status::invalid_argument(
                    "supervisor host stream ended before its hello",
                ));
            }
            Err(_) => {
                return Err(Status::deadline_exceeded(
                    "supervisor host did not send its hello in time",
                ));
            }
        };
        if hello.instance_id.is_empty() {
            return Err(Status::invalid_argument(
                "supervisor host hello names no instance",
            ));
        }
        let Some(member) = &hello.member else {
            return Err(Status::failed_precondition(MISSING_MEMBER));
        };
        validate_member(member).map_err(Status::invalid_argument)?;
        if self.members_bound_to_nodes() {
            validate_node(identity.node.as_deref(), &member.member_id)?;
        }
        let member_id = member.member_id.clone();
        let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE);
        let home = home(&member_id, hello.accepts_redirect);
        if hello.accepts_redirect
            && let Some(peer_endpoint) = home
        {
            tracing::info!(member_id, peer_endpoint, "redirecting supervisor host");
            let _ = tx.try_send(Ok(redirect(peer_endpoint)));
            return Ok((member_id, ReceiverStream::new(rx)));
        }
        let heartbeat = POOL_HEARTBEAT_INTERVAL;
        let expires_at = identity.expires_at;
        // Reuse durable registration before membership refresh can overwrite it.
        // Neither cache availability nor driver resolution gates host capacity.
        let app_endpoint =
            match tokio::time::timeout(APP_ENDPOINT_CACHE_TIMEOUT, cached(hello.clone())).await {
                Ok(Ok(endpoint)) => endpoint,
                Ok(Err(status)) if status.code() == tonic::Code::FailedPrecondition => {
                    return Err(status);
                }
                _ => None,
            };
        if credential_remaining(expires_at).is_zero() {
            return Err(Status::unauthenticated(
                "supervisor token expired before attachment",
            ));
        }
        let (session_id, superseded) =
            self.begin_registered_session(identity, &hello, app_endpoint)?;
        let peer_endpoint = lock(&self.inner.peer_endpoint).clone();
        tx.send(Ok(HostGatewayMessage {
            payload: Some(host_gateway_message::Payload::Accepted(HostAccepted {
                session_id: session_id.to_string(),
                heartbeat_interval: Some(prost_types::Duration {
                    seconds: i64::try_from(heartbeat.as_secs()).unwrap_or(15),
                    nanos: 0,
                }),
                peer_endpoint,
                route_lookups: true,
            })),
        }))
        .await
        .map_err(|_| Status::unavailable("supervisor host stream closed"))?;
        let controller = self.clone();
        tokio::spawn(async move {
            let session = controller.run_session(session_id, expires_at, inbound, tx, superseded);
            tokio::pin!(session);
            tokio::select! {
                () = &mut session => {},
                () = controller.register_app_endpoint(session_id, hello, register) => session.await,
            }
            controller.end_session(session_id);
        });
        Ok((member_id, ReceiverStream::new(rx)))
    }

    async fn register_app_endpoint<
        F: Future<Output = Result<Option<AppListenerEndpoint>, Status>>,
    >(
        &self,
        session_id: u64,
        hello: HostHello,
        mut register: impl FnMut(HostHello) -> F,
    ) {
        loop {
            let pending = lock(&self.inner.observed)
                .sessions
                .get(&session_id)
                .is_some_and(|session| session.app_endpoint.is_none());
            if !pending {
                return;
            }
            match tokio::time::timeout(APP_ENDPOINT_REGISTRATION_TIMEOUT, register(hello.clone()))
                .await
            {
                Ok(Ok(Some(endpoint))) => {
                    self.set_app_endpoint(session_id, endpoint);
                    return;
                }
                // No listener configured: no registration work is needed.
                Ok(Ok(None)) => return,
                Ok(Err(error)) => tracing::warn!(
                    session_id,
                    %error,
                    "supervisor listener registration pending; host capacity remains available"
                ),
                Err(_) => tracing::warn!(
                    session_id,
                    "supervisor listener registration timed out; host capacity remains available"
                ),
            }
            tokio::time::sleep(APP_ENDPOINT_RETRY_INTERVAL).await;
        }
    }

    fn set_app_endpoint(&self, session_id: u64, endpoint: AppListenerEndpoint) -> bool {
        let mut observed = lock(&self.inner.observed);
        let Some(session) = observed.sessions.get_mut(&session_id) else {
            return false;
        };
        if credential_remaining(session.identity.expires_at).is_zero() {
            return false;
        }
        session.app_endpoint = Some(endpoint);
        drop(observed);
        self.membership_changed();
        true
    }

    /// Start a session for `hello`, superseding the same member's session. A
    /// hello that names no member is refused. A hello from the current host
    /// process with a connection epoch that is not newer is a delayed or
    /// replayed connection and is refused.
    #[cfg(test)]
    fn begin_session(
        &self,
        identity: HostIdentity,
        hello: &HostHello,
    ) -> Result<(u64, watch::Receiver<bool>), Status> {
        self.begin_registered_session(identity, hello, None)
    }

    fn begin_registered_session(
        &self,
        identity: HostIdentity,
        hello: &HostHello,
        app_endpoint: Option<AppListenerEndpoint>,
    ) -> Result<(u64, watch::Receiver<bool>), Status> {
        let member = hello
            .member
            .clone()
            .ok_or_else(|| Status::failed_precondition(MISSING_MEMBER))?;
        let mut observed = lock(&self.inner.observed);
        let member_id = member.member_id.clone();
        let replaced = observed
            .sessions
            .values()
            .filter(|session| session.member_id() == member_id)
            .map(|session| session.id)
            .collect::<Vec<_>>();
        if let Some(current) = replaced
            .iter()
            .filter_map(|id| observed.sessions.get(id))
            .find(|session| session.instance_id == hello.instance_id)
        {
            if current.member.runtime_address != member.runtime_address {
                return Err(Status::failed_precondition(
                    "supervisor process changed runtime address",
                ));
            }
            if hello.connection_epoch <= current.connection_epoch {
                return Err(Status::failed_precondition(
                    "supervisor host connection epoch is not newer than the current session",
                ));
            }
        }
        observed.next_session += 1;
        let id = observed.next_session;
        for previous in replaced {
            if let Some(previous) = observed.sessions.remove(&previous) {
                tracing::info!(
                    subject = %previous.identity.subject,
                    instance_id = %previous.instance_id,
                    member = previous.member_id(),
                    connection_epoch = previous.connection_epoch,
                    "superseding supervisor host session"
                );
                previous.superseded.send_replace(true);
            }
        }
        tracing::info!(
            subject = %identity.subject,
            instance_id = %hello.instance_id,
            member = %member_id,
            connection_epoch = hello.connection_epoch,
            session = id,
            "supervisor host attached"
        );
        let (superseded, watch) = watch::channel(false);
        observed.sessions.insert(
            id,
            HostSession {
                id,
                identity,
                instance_id: hello.instance_id.clone(),
                connection_epoch: hello.connection_epoch,
                member,
                app_endpoint,
                app_listener_port: hello.app_listener_port,
                superseded,
                sent_revision: 0,
                status: None,
                connected_at_ms: unix_millis(),
                terms: BTreeMap::new(),
                pending_terms: None,
            },
        );
        drop(observed);
        self.membership_changed();
        Ok((id, watch))
    }

    fn end_session(&self, id: u64) {
        let mut observed = lock(&self.inner.observed);
        let Some(session) = observed.sessions.remove(&id) else {
            return;
        };
        drop(observed);
        tracing::info!(
            subject = %session.identity.subject,
            instance_id = %session.instance_id,
            member = session.member_id(),
            session = id,
            "supervisor host detached; hosted instances keep running"
        );
        self.membership_changed();
    }

    /// Note that `revision` was sent on session `id`. A route keeps the
    /// revision that installed its term while snapshots repeat the term; a
    /// new term is installed by `revision`; a kept route keeps only the term
    /// it already had, and a route the snapshot omits has none.
    fn record_sent(&self, id: u64, revision: u64) {
        let mut observed = lock(&self.inner.observed);
        if let Some(session) = observed.sessions.get_mut(&id) {
            session.sent_revision = session.sent_revision.max(revision);
            if let Some(pending) = session
                .pending_terms
                .take()
                .filter(|pending| pending.revision == revision)
            {
                let previous = std::mem::take(&mut session.terms);
                let installed = |route: &String, epoch: u64| {
                    previous
                        .get(route)
                        .filter(|(installed, _)| *installed == epoch)
                        .map(|(_, since)| *since)
                };
                session.terms = pending
                    .assigned
                    .iter()
                    .map(|(route, epoch)| {
                        let since = installed(route, *epoch).unwrap_or(revision);
                        (route.clone(), (*epoch, since))
                    })
                    .chain(pending.kept.iter().filter_map(|(route, epoch)| {
                        let since = installed(route, *epoch)?;
                        Some((route.clone(), (*epoch, since)))
                    }))
                    .collect();
            }
        }
    }

    /// Record a report from session `id`. Reports from other sessions, acks
    /// of revisions never sent on this session, regressing acks, and
    /// oversized reports are dropped.
    fn record_status(&self, id: u64, status: HostStatus) -> Result<(), &'static str> {
        let max_reported_instances = self.pool_limits().max_reported_instances();
        let mut observed = lock(&self.inner.observed);
        let Some(session) = observed.sessions.get_mut(&id) else {
            return Err("report from a superseded supervisor host session");
        };
        if status.applied_revision > session.sent_revision {
            return Err("supervisor host acknowledged a revision it was never sent");
        }
        if status.instances.len() > max_reported_instances {
            return Err("supervisor host status reports too many instances");
        }
        if session
            .status
            .as_ref()
            .is_some_and(|previous| status.applied_revision < previous.applied_revision)
        {
            return Err("supervisor host acknowledged an older revision than before");
        }
        let leaving = status.leaving
            && !session
                .status
                .as_ref()
                .is_some_and(|previous| previous.leaving);
        session.status = Some(status);
        drop(observed);
        if leaving {
            // Membership records follow the leaving flag at once.
            self.membership_changed();
            let mut desired = lock(&self.inner.desired);
            self.bump(&mut desired);
        }
        Ok(())
    }

    /// Where `route` is supervised: the runtime listener of the live member
    /// that owns it, or empty when none does.
    fn route_owner(&self, route: String) -> RouteOwner {
        let pool = lock(&self.inner.pool);
        let runtime_address = pool
            .view
            .owners
            .get(&route)
            .and_then(|owner| {
                pool.view
                    .members
                    .iter()
                    .find(|member| member.member_id == owner.member_id)
            })
            .map(|member| member.runtime_address.clone())
            .unwrap_or_default();
        RouteOwner {
            route,
            runtime_address,
        }
    }

    /// The snapshot for session `id`'s member: the instances its process
    /// owns and the stop list. `None` until it can be authoritative.
    fn snapshot(&self, id: u64) -> Option<AssignmentSnapshot> {
        let mut desired = lock(&self.inner.desired);
        if !desired.initialized {
            return None;
        }
        let pool = lock(&self.inner.pool);
        if !pool.loaded {
            return None;
        }
        let mut observed = lock(&self.inner.observed);
        let session = observed.sessions.get_mut(&id)?;
        let member_id = session.member_id().to_string();
        let instance_id = session.instance_id.clone();
        let proven_node = session.identity.node.clone();
        let owned_by_session = |owner: &InstanceOwner| {
            owner.member_id == member_id
                && owner.process_id == instance_id
                && owner
                    .pinned_node
                    .as_ref()
                    .is_none_or(|node| proven_node.as_ref() == Some(node))
        };
        let mut assigned_terms = BTreeMap::new();
        let instances = desired
            .assignments
            .values()
            .filter_map(|assigned| {
                let owner = pool.view.owners.get(&assigned.assignment.route)?;
                owned_by_session(owner).then(|| {
                    assigned_terms.insert(assigned.assignment.route.clone(), owner.auth_epoch);
                    SandboxInstanceAssignment {
                        takeover: owner.takeover_term(),
                        ..assigned.assignment.clone()
                    }
                })
            })
            .collect();
        let now = tokio::time::Instant::now();
        desired
            .stopping
            .retain(|_, (_, since)| now.duration_since(*since) < POOL_STOP_RETENTION);
        // Withdrawn here, or owned yet no longer desired anywhere.
        let stop_routes = desired
            .stopping
            .iter()
            .filter(|(_, (owner, _))| owner.member_id == *member_id)
            .map(|(route, _)| route.clone())
            .chain(
                pool.view
                    .owners
                    .iter()
                    .filter(|(route, owner)| {
                        owner.member_id == *member_id
                            && !pool.view.desired.contains(*route)
                            && !desired.stopping.contains_key(*route)
                    })
                    .map(|(route, _)| route.clone()),
            )
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        // Owned desired instances whose launch material this gateway has not
        // loaded yet are kept as they are rather than released.
        let kept_terms = pool
            .view
            .owners
            .iter()
            .filter(|(route, owner)| {
                owned_by_session(owner)
                    && pool.view.desired.contains(*route)
                    && !desired.assignments.contains_key(*route)
                    && !desired.stopping.contains_key(*route)
            })
            .map(|(route, owner)| (route.clone(), owner.auth_epoch))
            .collect::<BTreeMap<_, _>>();
        let keep_routes = kept_terms.keys().cloned().collect();
        session.pending_terms = Some(PendingTerms {
            revision: desired.revision,
            assigned: assigned_terms,
            kept: kept_terms,
        });
        Some(AssignmentSnapshot {
            revision: desired.revision,
            instances,
            pool: true,
            stop_routes,
            keep_routes,
            recovery_timeout: Some(prost_types::Duration {
                seconds: i64::from(pool.recovery_timeout_secs),
                nanos: 0,
            }),
            ..AssignmentSnapshot::default()
        })
    }

    fn snapshot_requires_ack(&self, snapshot: &AssignmentSnapshot, previous_revision: u64) -> bool {
        let desired = lock(&self.inner.desired);
        let pool = lock(&self.inner.pool);
        snapshot
            .instances
            .iter()
            .map(|instance| instance.route.as_str())
            .chain(snapshot.keep_routes.iter().map(String::as_str))
            .any(|route| {
                desired
                    .assignments
                    .get(route)
                    .is_some_and(|assigned| assigned.revision > previous_revision)
                    || pool
                        .owned_since
                        .get(route)
                        .is_some_and(|revision| *revision > previous_revision)
            })
    }

    async fn run_session(
        &self,
        session_id: u64,
        expires_at: i64,
        mut inbound: impl tokio_stream::Stream<Item = Result<HostMessage, Status>> + Unpin,
        tx: mpsc::Sender<Result<HostGatewayMessage, Status>>,
        mut superseded: watch::Receiver<bool>,
    ) {
        // A bearer is verified once per stream, so the stream lives no longer
        // than the token did. Hosted instances are unaffected; the host
        // reconnects with the renewed token it has been delivered.
        let credential_expiry = tokio::time::sleep(credential_remaining(expires_at));
        tokio::pin!(credential_expiry);
        let (heartbeat_interval, silence_timeout, send_timeout) =
            (POOL_HEARTBEAT_INTERVAL, POOL_SILENCE_TIMEOUT, SEND_TIMEOUT);
        let mut revision = self.inner.revision.subscribe();
        let mut last_snapshot: Option<AssignmentSnapshot> = None;
        let mut processed_revision = 0;
        let mut last_heard = tokio::time::Instant::now();
        let mut heartbeat = tokio::time::interval(heartbeat_interval);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // A send that cannot complete within the bound ends the session, so a
        // stalled host can neither block supersession nor delay heartbeats.
        let send = |message: host_gateway_message::Payload| {
            let tx = tx.clone();
            async move {
                tx.send_timeout(
                    Ok(HostGatewayMessage {
                        payload: Some(message),
                    }),
                    send_timeout,
                )
                .await
                .is_ok()
            }
        };
        loop {
            let current = *revision.borrow_and_update();
            if current > processed_revision
                && let Some(snapshot) = self.snapshot(session_id)
            {
                // Members are only sent snapshots that change something they
                // act on.
                let unchanged = last_snapshot.as_ref().is_some_and(|previous| {
                    previous.instances == snapshot.instances
                        && previous.stop_routes == snapshot.stop_routes
                        && previous.keep_routes == snapshot.keep_routes
                });
                let needs_ack = last_snapshot.as_ref().is_some_and(|previous| {
                    self.snapshot_requires_ack(&snapshot, previous.revision)
                });
                if !unchanged || needs_ack {
                    tracing::debug!(
                        session = session_id,
                        revision = snapshot.revision,
                        instances = snapshot.instances.len(),
                        "sending supervisor host assignment snapshot"
                    );
                    let revision_sent = snapshot.revision;
                    if !send(host_gateway_message::Payload::Assignments(snapshot.clone())).await {
                        return;
                    }
                    self.record_sent(session_id, revision_sent);
                    last_snapshot = Some(snapshot);
                }
                processed_revision = current;
            }
            tokio::select! {
                () = tx.closed() => return,
                changed = revision.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                message = inbound.next() => match message {
                    Some(Ok(HostMessage { payload: Some(host_message::Payload::Status(status)) })) => {
                        last_heard = tokio::time::Instant::now();
                        if let Err(reason) = self.record_status(session_id, status) {
                            tracing::warn!(session = session_id, reason, "dropped supervisor host status report");
                        }
                    }
                    Some(Ok(HostMessage { payload: Some(host_message::Payload::Heartbeat(_)) })) => {
                        last_heard = tokio::time::Instant::now();
                    }
                    Some(Ok(HostMessage { payload: Some(host_message::Payload::RouteLookup(lookup)) })) => {
                        last_heard = tokio::time::Instant::now();
                        let owner = self.route_owner(lookup.route);
                        if !send(host_gateway_message::Payload::RouteOwner(owner)).await {
                            return;
                        }
                    }
                    Some(Ok(_)) => {
                        let _ = tx
                            .send_timeout(
                                Err(Status::invalid_argument(
                                    "unexpected message on supervisor host stream",
                                )),
                                send_timeout,
                            )
                            .await;
                        return;
                    }
                    Some(Err(status)) => {
                        tracing::debug!(session = session_id, %status, "supervisor host stream failed");
                        return;
                    }
                    None => return,
                },
                _ = heartbeat.tick() => {
                    if last_heard.elapsed() > silence_timeout {
                        tracing::warn!(session = session_id, "supervisor host stream went silent; closing it");
                        return;
                    }
                    if !send(host_gateway_message::Payload::Heartbeat(HostGatewayHeartbeat {})).await {
                        return;
                    }
                }
                _ = superseded.changed() => return,
                () = &mut credential_expiry => {
                    tracing::info!(session = session_id, "supervisor credential expired; closing the stream for reconnection");
                    return;
                }
            }
        }
    }
}

/// Why a hello without a pool member is refused.
const MISSING_MEMBER: &str = "the shared supervisor did not name its pool member; set \
OPENSHELL_SUPERVISOR_POOL_MEMBER_ID to a stable member ID and \
OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP to an IP reachable from sandbox runtimes";

/// Sends a host to another gateway replica.
#[must_use]
pub fn redirect(peer_endpoint: String) -> HostGatewayMessage {
    HostGatewayMessage {
        payload: Some(host_gateway_message::Payload::Redirect(HostRedirect {
            peer_endpoint,
        })),
    }
}

/// A node supervisor's member ID is its node name, so the node its token
/// proves must be that member.
fn validate_node(node: Option<&str>, member_id: &str) -> Result<(), Status> {
    if node == Some(member_id) {
        Ok(())
    } else {
        Err(Status::permission_denied(
            "the shared supervisor's pool member id is not the node its identity token proves",
        ))
    }
}

/// Check a pool member's identity, naming the setting that is wrong.
fn validate_member(member: &PoolMember) -> Result<(), &'static str> {
    let valid = |value: &str| {
        !value.is_empty() && value.len() <= 253 && !value.chars().any(char::is_whitespace)
    };
    if !valid(&member.member_id) {
        return Err(
            "the shared supervisor's pool member id is empty or invalid; set \
OPENSHELL_SUPERVISOR_POOL_MEMBER_ID to a stable member ID",
        );
    }
    if member
        .runtime_address
        .parse::<std::net::SocketAddr>()
        .is_err()
    {
        return Err(
            "the shared supervisor's pool member runtime address is invalid; set \
OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP to an IP reachable from sandbox runtimes",
        );
    }
    Ok(())
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Time until `expires_at` (Unix seconds); zero once it has passed.
fn credential_remaining(expires_at: i64) -> Duration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    Duration::from_secs(u64::try_from(expires_at.saturating_sub(now)).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(route: &str, material: &[u8]) -> SandboxInstanceAssignment {
        SandboxInstanceAssignment {
            route: route.to_string(),
            sandbox_id: format!("sandbox-{route}"),
            generation: "gen".to_string(),
            launch_material: material.to_vec(),
            takeover: None,
            prepared: false,
        }
    }

    fn status(applied_revision: u64, routes: &[&str]) -> HostStatus {
        HostStatus {
            leaving: false,
            applied_revision,
            instances: routes
                .iter()
                .map(|route| SandboxInstanceStatus {
                    route: (*route).to_string(),
                    sandbox_id: format!("sandbox-{route}"),
                    phase: 2,
                    ready: true,
                    exit_code: 0,
                    error: String::new(),
                })
                .collect(),
        }
    }

    #[test]
    fn assignments_are_refused_beyond_the_pools_capacity() {
        let controller = SupervisorHostController::new();
        controller.set_pool_limits(PoolLimits::new(16, 2).unwrap());
        assert_eq!(controller.max_pool_instances(), 32);
        for index in 0..32 {
            controller
                .assign(assignment(&format!("rt-{index}"), b"x"))
                .unwrap();
        }
        assert_eq!(
            controller.assign(assignment("rt-one-too-many", b"x")),
            Err(AssignmentError::Capacity)
        );
        // Assigning a route again is not a new instance.
        assert_eq!(controller.assign(assignment("rt-0", b"x")), Ok(()));
        // Another live gateway replica adds its members' capacity.
        controller.set_gateway_replicas(2);
        assert_eq!(controller.max_pool_instances(), 64);
        assert_eq!(
            controller.assign(assignment("rt-one-too-many", b"x")),
            Ok(())
        );
    }

    mod app_registration {
        use super::*;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        fn endpoint() -> AppListenerEndpoint {
            AppListenerEndpoint {
                host: "10.0.0.7".into(),
                port: 9443,
            }
        }

        async fn until(condition: impl Fn() -> bool + Send + Sync) {
            tokio::time::timeout(Duration::from_secs(10), async {
                while !condition() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("host state converges");
        }

        async fn attach<
            F: Future<Output = Result<Option<AppListenerEndpoint>, Status>> + Send + 'static,
        >(
            controller: &SupervisorHostController,
            identity: HostIdentity,
            register: impl FnMut(HostHello) -> F + Send + 'static,
        ) -> (
            mpsc::Sender<Result<HostMessage, Status>>,
            ReceiverStream<Result<HostGatewayMessage, Status>>,
        ) {
            let (tx, rx) = mpsc::channel(8);
            tx.send(Ok(HostMessage {
                payload: Some(host_message::Payload::Hello(member_hello(
                    "host", "process", 1,
                ))),
            }))
            .await
            .unwrap();
            let (_, mut outbound) = tokio::time::timeout(
                Duration::from_millis(500),
                controller.attach_stream_with_app_endpoint(
                    identity,
                    ReceiverStream::new(rx),
                    |_, _| None,
                    |_| async { Ok(None) },
                    register,
                ),
            )
            .await
            .expect("registration must not delay host acceptance")
            .unwrap();
            assert!(matches!(
                outbound.next().await.unwrap().unwrap().payload,
                Some(host_gateway_message::Payload::Accepted(_))
            ));
            (tx, outbound)
        }

        #[tokio::test]
        async fn failures_keep_assignments_available_and_retry_without_reconnecting() {
            let controller = SupervisorHostController::new();
            controller.update_pool(
                loaded_view(
                    vec![member_view("host", "process")],
                    [("rt-a", owner("host", "process", 1))],
                ),
                tokio::time::Instant::now(),
            );
            let ready = Arc::new(AtomicBool::new(false));
            let attempts = Arc::new(AtomicUsize::new(0));
            let (tx, mut outbound) = attach(&controller, identity(), {
                let ready = ready.clone();
                let attempts = attempts.clone();
                move |_| {
                    let ready = ready.clone();
                    let attempts = attempts.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        if ready.load(Ordering::SeqCst) {
                            Ok(Some(endpoint()))
                        } else {
                            Err(Status::unavailable("driver unavailable"))
                        }
                    }
                }
            })
            .await;
            let snapshot = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if let Some(host_gateway_message::Payload::Assignments(snapshot)) =
                        outbound.next().await.unwrap().unwrap().payload
                    {
                        break snapshot;
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(routes(&snapshot), ["rt-a"]);
            tx.send(Ok(HostMessage {
                payload: Some(host_message::Payload::Status(status(
                    snapshot.revision,
                    &["rt-a"],
                ))),
            }))
            .await
            .unwrap();
            until(|| matches!(controller.observed("rt-a"), ObservedInstance::Reported(report) if report.ready)).await;
            assert!(controller.connected_members()[0].app_endpoint.is_none());
            until(|| attempts.load(Ordering::SeqCst) > 0).await;
            let mut changes = controller.membership_changes();
            ready.store(true, Ordering::SeqCst);
            until(|| controller.connected_members()[0].app_endpoint == Some(endpoint())).await;
            assert!(changes.has_changed().unwrap());
            changes.borrow_and_update();
            assert!(attempts.load(Ordering::SeqCst) >= 2);
            drop(outbound);
            until(|| !controller.host_connected()).await;
        }

        #[tokio::test]
        async fn stalled_resolution_retries_without_closing_the_host() {
            let controller = SupervisorHostController::new();
            let attempts = Arc::new(AtomicUsize::new(0));
            let (tx, outbound) = attach(&controller, identity(), {
                let attempts = attempts.clone();
                move |_| {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    std::future::pending()
                }
            })
            .await;
            tokio::time::timeout(Duration::from_secs(10), async {
                while attempts.load(Ordering::SeqCst) < 2 {
                    tx.send(Ok(HostMessage {
                        payload: Some(host_message::Payload::Heartbeat(
                            crate::proto::HostHeartbeat::default(),
                        )),
                    }))
                    .await
                    .unwrap();
                    tokio::time::sleep(POOL_HEARTBEAT_INTERVAL).await;
                }
            })
            .await
            .unwrap();
            assert!(controller.host_connected());
            assert!(controller.connected_members()[0].app_endpoint.is_none());
            drop(outbound);
            until(|| !controller.host_connected()).await;
        }

        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        #[tokio::test]
        async fn ending_or_expiring_a_session_cancels_pending_registration() {
            for expiry in [false, true] {
                let controller = SupervisorHostController::new();
                let started = Arc::new(AtomicBool::new(false));
                let dropped = Arc::new(AtomicBool::new(false));
                let mut credentials = identity();
                if expiry {
                    credentials.expires_at = unix_millis() / 1000 + 2;
                }
                let (_tx, outbound) = attach(&controller, credentials, {
                    let started = started.clone();
                    let dropped = dropped.clone();
                    move |_| {
                        let started = started.clone();
                        let dropped = dropped.clone();
                        async move {
                            let _guard = Dropped(dropped);
                            started.store(true, Ordering::SeqCst);
                            std::future::pending().await
                        }
                    }
                })
                .await;
                until(|| started.load(Ordering::SeqCst)).await;
                if expiry {
                    until(|| !controller.host_connected()).await;
                    drop(outbound);
                } else {
                    drop(outbound);
                    until(|| !controller.host_connected()).await;
                }
                until(|| dropped.load(Ordering::SeqCst)).await;
            }
        }

        #[test]
        fn late_results_cannot_modify_replacement_or_expired_sessions() {
            for (process, epoch) in [("replacement", 1), ("process", 2)] {
                let controller = SupervisorHostController::new();
                let (old, _) = controller
                    .begin_session(identity(), &member_hello("host", "process", 1))
                    .unwrap();
                let (current, _) = controller
                    .begin_session(identity(), &member_hello("host", process, epoch))
                    .unwrap();
                assert!(!controller.set_app_endpoint(old, endpoint()));
                assert!(controller.connected_members()[0].app_endpoint.is_none());
                assert!(controller.set_app_endpoint(current, endpoint()));
                controller.end_session(current);
                assert!(!controller.set_app_endpoint(current, endpoint()));
            }
            let controller = SupervisorHostController::new();
            let mut expired = identity();
            expired.expires_at = 0;
            let (id, _) = controller
                .begin_session(expired, &member_hello("host", "process", 1))
                .unwrap();
            assert!(!controller.set_app_endpoint(id, endpoint()));
        }

        #[tokio::test]
        async fn cached_or_disabled_listeners_finish_without_retrying() {
            for cached in [None, Some(endpoint())] {
                let controller = SupervisorHostController::new();
                let hello = member_hello("host", "process", 1);
                let expected_calls = usize::from(cached.is_none());
                let (id, _) = controller
                    .begin_registered_session(identity(), &hello, cached)
                    .unwrap();
                let mut calls = 0;
                controller
                    .register_app_endpoint(id, hello, |_| {
                        calls += 1;
                        std::future::ready(Ok(None))
                    })
                    .await;
                assert_eq!(calls, expected_calls);
                assert!(controller.host_connected());
            }
        }

        #[tokio::test]
        async fn address_conflicts_never_supersede_a_live_session_even_after_cache_timeout() {
            for cache_timeout in [false, true] {
                let controller = SupervisorHostController::new();
                let (_original_tx, original) =
                    attach(&controller, identity(), |_| async { Ok(Some(endpoint())) }).await;
                until(|| controller.connected_members()[0].app_endpoint.is_some()).await;
                let before = controller.connected_members();
                let (tx, rx) = mpsc::channel(8);
                let mut hello = member_hello("host", "process", 2);
                hello.member.as_mut().unwrap().runtime_address = "10.99.0.2:5500".into();
                tx.send(Ok(HostMessage {
                    payload: Some(host_message::Payload::Hello(hello)),
                }))
                .await
                .unwrap();
                let result = controller
                    .attach_stream_with_app_endpoint(
                        identity(),
                        ReceiverStream::new(rx),
                        |_, _| None,
                        move |_| async move {
                            if cache_timeout {
                                std::future::pending().await
                            } else {
                                Err(Status::failed_precondition(
                                    "supervisor process changed runtime address",
                                ))
                            }
                        },
                        |_| async { panic!("a rejected reconnect must not resolve a listener") },
                    )
                    .await;
                assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
                assert_eq!(controller.connected_members(), before);
                drop(original);
                until(|| !controller.host_connected()).await;
            }
        }

        #[tokio::test]
        async fn durable_address_conflict_rejects_attach_on_a_new_replica() {
            let controller = SupervisorHostController::new();
            let (tx, rx) = mpsc::channel(8);
            tx.send(Ok(HostMessage {
                payload: Some(host_message::Payload::Hello(member_hello(
                    "host", "process", 2,
                ))),
            }))
            .await
            .unwrap();
            let result = controller
                .attach_stream_with_app_endpoint(
                    identity(),
                    ReceiverStream::new(rx),
                    |_, _| None,
                    |_| async {
                        Err(Status::failed_precondition(
                            "supervisor process changed runtime address",
                        ))
                    },
                    |_| async { panic!("a conflicting reconnect must not resolve a listener") },
                )
                .await;
            assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
            assert!(!controller.host_connected());
        }

        #[tokio::test]
        async fn unavailable_cache_does_not_block_host_admission() {
            let controller = SupervisorHostController::new();
            let (tx, rx) = mpsc::channel(8);
            tx.send(Ok(HostMessage {
                payload: Some(host_message::Payload::Hello(member_hello(
                    "host", "process", 1,
                ))),
            }))
            .await
            .unwrap();
            let (_, mut outbound) = tokio::time::timeout(
                crate::pool_timing::HOST_ATTEMPT_TIMEOUT,
                controller.attach_stream_with_app_endpoint(
                    identity(),
                    ReceiverStream::new(rx),
                    |_, _| None,
                    |_| std::future::pending::<Result<Option<AppListenerEndpoint>, Status>>(),
                    |_| async { Ok(None) },
                ),
            )
            .await
            .expect("cache timeout stays inside the host reconnect budget")
            .unwrap();
            assert!(matches!(
                outbound.next().await.unwrap().unwrap().payload,
                Some(host_gateway_message::Payload::Accepted(_))
            ));
            assert!(controller.connected_members()[0].app_endpoint.is_none());
            drop(outbound);
            until(|| !controller.host_connected()).await;
        }
    }

    #[test]
    fn listener_registration_belongs_to_the_accepted_host_process() {
        let controller = SupervisorHostController::new();
        let endpoint = AppListenerEndpoint {
            host: "10.0.0.7".into(),
            port: 9443,
        };
        let (previous, _) = controller
            .begin_registered_session(
                identity(),
                &member_hello("host", "process-a", 1),
                Some(endpoint.clone()),
            )
            .unwrap();
        assert_eq!(
            controller.connected_members()[0].app_endpoint,
            Some(endpoint)
        );
        controller
            .begin_registered_session(identity(), &member_hello("host", "process-b", 1), None)
            .unwrap();
        controller.end_session(previous);
        let members = controller.connected_members();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].process_id, "process-b");
        assert!(members[0].app_endpoint.is_none());
    }

    #[test]
    fn sessions_fence_stale_streams_epochs_and_acks() {
        let controller = SupervisorHostController::new();
        controller.update_pool(
            loaded_view(
                vec![member_view("m1", "boot-1")],
                [("rt-a", owner("m1", "boot-1", 1))],
            ),
            tokio::time::Instant::now(),
        );
        assert_eq!(controller.observed("rt-a"), ObservedInstance::NoHost);

        let (first, superseded) = controller
            .begin_session(identity(), &member_hello("m1", "boot-1", 1))
            .unwrap();
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);

        // A delayed hello from an older connection of the same process is
        // refused; a newer one supersedes the stream.
        assert!(
            controller
                .begin_session(identity(), &member_hello("m1", "boot-1", 1))
                .is_err()
        );
        let (current, _) = controller
            .begin_session(identity(), &member_hello("m1", "boot-1", 2))
            .unwrap();
        assert!(*superseded.borrow());
        assert!(controller.record_status(first, status(0, &[])).is_err());

        // Acks are bounded by what this stream was sent and never regress.
        let revision = controller.snapshot(current).unwrap().revision;
        assert!(
            controller
                .record_status(current, status(revision, &[]))
                .is_err()
        );
        controller.record_sent(current, revision);
        controller
            .record_status(current, status(revision, &["rt-a"]))
            .unwrap();
        assert!(controller.record_status(current, status(0, &[])).is_err());
        assert!(matches!(
            controller.observed("rt-a"),
            ObservedInstance::Reported(status) if status.ready
        ));

        // A newer instance of the process is pending until its member
        // reconciles past it; a route without an owner has no verdict.
        controller.assign(assignment("rt-b", b"b")).unwrap();
        controller.place_owner("rt-b", owner("m1", "boot-1", 1));
        assert_eq!(controller.observed("rt-b"), ObservedInstance::Pending);
        assert_eq!(controller.observed("rt-unknown"), ObservedInstance::NoHost);
        let next = controller.snapshot(current).unwrap().revision;
        controller.record_sent(current, next);
        controller
            .record_status(current, status(next, &[]))
            .unwrap();
        assert_eq!(controller.observed("rt-b"), ObservedInstance::Absent);

        // A new process of the member always takes over; ending a stale
        // session is a no-op.
        let (replacement, _) = controller
            .begin_session(identity(), &member_hello("m1", "boot-2", 1))
            .unwrap();
        controller.end_session(current);
        assert!(controller.host_connected());
        controller.end_session(replacement);
        assert_eq!(controller.observed("rt-a"), ObservedInstance::NoHost);
    }

    fn member_hello(member: &str, process: &str, connection_epoch: u64) -> HostHello {
        HostHello {
            instance_id: process.to_string(),
            connection_epoch,
            member: Some(PoolMember {
                member_id: member.to_string(),
                runtime_address: format!("10.0.0.{}:5500", member.len()),
            }),
            accepts_redirect: false,
            app_listener_port: 0,
        }
    }

    fn owner(member: &str, process: &str, auth_epoch: u64) -> InstanceOwner {
        InstanceOwner {
            member_id: member.to_string(),
            process_id: process.to_string(),
            auth_epoch,
            supervisor_instance_id: (auth_epoch > 1).then(|| format!("instance-{auth_epoch}")),
            takeover: (auth_epoch > 1).then(|| SandboxInstanceTakeover {
                auth_epoch,
                supervisor_instance_id: format!("instance-{auth_epoch}"),
                grant: format!("grant-{auth_epoch}"),
                ..SandboxInstanceTakeover::default()
            }),
            pinned_node: None,
        }
    }

    fn member_view(member: &str, process: &str) -> MemberView {
        MemberView {
            member_id: member.to_string(),
            process_id: process.to_string(),
            runtime_address: format!("10.0.0.{}:5500", member.len()),
            leaving: false,
            node: None,
        }
    }

    fn identity() -> HostIdentity {
        HostIdentity {
            subject: "openshell-supervisor:test".to_string(),
            token_id: "token".to_string(),
            expires_at: i64::MAX,
            node: None,
        }
    }

    /// A pool view in which every owned route is desired and loaded.
    fn loaded_view(
        members: Vec<MemberView>,
        owners: impl IntoIterator<Item = (&'static str, InstanceOwner)>,
    ) -> PoolView {
        let owners = owners
            .into_iter()
            .map(|(route, owner)| (route.to_string(), owner))
            .collect::<BTreeMap<_, _>>();
        PoolView {
            members,
            desired: owners.keys().cloned().collect(),
            assignments: owners
                .keys()
                .map(|route| (route.clone(), assignment(route, route.as_bytes())))
                .collect(),
            owners,
            reports: BTreeMap::new(),
            expired: BTreeSet::new(),
        }
    }

    fn routes(snapshot: &AssignmentSnapshot) -> Vec<&str> {
        snapshot
            .instances
            .iter()
            .map(|instance| instance.route.as_str())
            .collect()
    }

    #[test]
    fn membership_changes_follow_member_streams_and_leaving() {
        let controller = SupervisorHostController::new();
        let mut changes = controller.membership_changes();
        changes.mark_unchanged();
        let (first, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        assert!(changes.has_changed().unwrap(), "a member attached");
        changes.mark_unchanged();
        // A newer stream of the same member supersedes the first.
        let (second, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 2))
            .unwrap();
        assert!(changes.has_changed().unwrap(), "a member reconnected");
        changes.mark_unchanged();
        // Ending the superseded stream changes nothing anyone serves.
        controller.end_session(first);
        assert!(!changes.has_changed().unwrap());
        let status = |leaving| HostStatus {
            applied_revision: 0,
            instances: Vec::new(),
            leaving,
        };
        controller.record_status(second, status(false)).unwrap();
        assert!(!changes.has_changed().unwrap(), "an ordinary report");
        controller.record_status(second, status(true)).unwrap();
        assert!(changes.has_changed().unwrap(), "the member is leaving");
        changes.mark_unchanged();
        controller.end_session(second);
        assert!(changes.has_changed().unwrap(), "the member's stream ended");
    }

    #[tokio::test]
    async fn node_pinned_instances_reach_only_a_session_proven_on_their_node() {
        let pinned = || InstanceOwner {
            pinned_node: Some("node-a".to_string()),
            ..owner("node-a", "p1", 1)
        };
        let view = || {
            loaded_view(
                vec![member_view("node-a", "p1")],
                [
                    ("rt-pinned", pinned()),
                    ("rt-free", owner("node-a", "p1", 1)),
                ],
            )
        };
        for (node, expected) in [
            (None, vec!["rt-free"]),
            (Some("node-b"), vec!["rt-free"]),
            (Some("node-a"), vec!["rt-free", "rt-pinned"]),
        ] {
            let controller = SupervisorHostController::new();
            let session_identity = HostIdentity {
                node: node.map(str::to_string),
                ..identity()
            };
            let (session, _) = controller
                .begin_session(session_identity, &member_hello("node-a", "p1", 1))
                .unwrap();
            controller.update_pool(view(), tokio::time::Instant::now());
            let snapshot = controller.snapshot(session).unwrap();
            assert_eq!(routes(&snapshot), expected, "proven node {node:?}");
        }
    }

    #[tokio::test]
    async fn a_member_snapshot_does_not_grow_with_the_pool() {
        use prost::Message as _;

        let controller = SupervisorHostController::new();
        let (one, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        let mut view = loaded_view(
            vec![member_view("m1", "p1"), member_view("m-2", "p2")],
            [("rt-own-0000000000000", owner("m1", "p1", 1))],
        );
        for index in 0..crate::pool_limits::MAX_POOL_INSTANCES_CEILING {
            let route = format!("rt-{index:029}");
            view.desired.insert(route.clone());
            view.owners.insert(route, owner("m-2", "p2", 1));
        }
        controller.update_pool(view, tokio::time::Instant::now());

        let snapshot = controller.snapshot(one).unwrap();
        assert_eq!(routes(&snapshot), ["rt-own-0000000000000"]);
        assert!(
            snapshot.encoded_len() <= PoolLimits::new(1, 1).unwrap().max_gateway_message_bytes()
        );
    }

    #[tokio::test]
    async fn pool_members_receive_only_what_their_process_owns() {
        let controller = SupervisorHostController::new();
        controller.set_recovery_timeout_secs(75);
        let (one, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        let (two, _) = controller
            .begin_session(identity(), &member_hello("m-2", "p2", 1))
            .unwrap();
        // Members coexist; nothing is authoritative before ownership loads,
        // so a restarted gateway never makes a member release its instances.
        assert!(controller.snapshot(one).is_none());
        assert_eq!(controller.connected_members().len(), 2);

        controller.update_pool(
            loaded_view(
                vec![member_view("m1", "p1"), member_view("m-2", "p2")],
                [
                    ("rt-a", owner("m1", "p1", 1)),
                    ("rt-b", owner("m-2", "p2", 1)),
                ],
            ),
            tokio::time::Instant::now(),
        );
        let first = controller.snapshot(one).unwrap();
        assert!(first.pool);
        // Every member offers its instances' runtimes the pool's deadline.
        assert_eq!(
            first.recovery_timeout,
            Some(prost_types::Duration {
                seconds: 75,
                nanos: 0
            })
        );
        assert_eq!(routes(&first), ["rt-a"]);
        assert!(first.instances[0].takeover.is_none());
        assert_eq!(routes(&controller.snapshot(two).unwrap()), ["rt-b"]);
        // Every member can look up any instance's owner to redirect runtimes.
        let owner_of = |route: &str| controller.route_owner(route.to_string()).runtime_address;
        assert_eq!(
            [owner_of("rt-a"), owner_of("rt-b"), owner_of("rt-unknown")],
            ["10.0.0.2:5500", "10.0.0.3:5500", ""]
        );

        // A takeover moves rt-b to m1 with the new term's credentials; m2's
        // snapshot omits it, which releases it without stopping it.
        controller.update_pool(
            loaded_view(
                vec![member_view("m1", "p1"), member_view("m-2", "p2")],
                [
                    ("rt-a", owner("m1", "p1", 1)),
                    ("rt-b", owner("m1", "p1", 2)),
                ],
            ),
            tokio::time::Instant::now(),
        );
        let moved = controller.snapshot(one).unwrap();
        assert_eq!(routes(&moved), ["rt-a", "rt-b"]);
        assert_eq!(
            moved.instances[1]
                .takeover
                .as_ref()
                .map(|takeover| takeover.auth_epoch),
            Some(2)
        );
        let released = controller.snapshot(two).unwrap();
        assert!(released.instances.is_empty());
        assert!(released.stop_routes.is_empty());

        // A term whose credentials another gateway replica minted still names
        // its term, so a host that runs the instance for it keeps it.
        let mut unminted = owner("m1", "p1", 2);
        unminted.takeover = None;
        controller.update_pool(
            loaded_view(
                vec![member_view("m1", "p1"), member_view("m-2", "p2")],
                [("rt-a", owner("m1", "p1", 1)), ("rt-b", unminted)],
            ),
            tokio::time::Instant::now(),
        );
        let term = controller.snapshot(one).unwrap().instances[1]
            .takeover
            .clone()
            .expect("takeover term");
        assert_eq!(
            (term.auth_epoch, term.supervisor_instance_id.as_str()),
            (2, "instance-2")
        );
        assert!(term.grant.is_empty() && term.gateway_token.is_empty());

        // Withdrawing an instance lists it for its owner, and only its owner,
        // to stop, and for the gateway to remove its durable record.
        controller.unassign("rt-a");
        assert_eq!(controller.snapshot(one).unwrap().stop_routes, ["rt-a"]);
        assert!(controller.snapshot(two).unwrap().stop_routes.is_empty());
        assert!(controller.stopping_routes().contains("rt-a"));
        assert_eq!(controller.pool_withdrawals(), ["rt-a"]);

        // A restarted process of a member supersedes that member's stream
        // only; it owns nothing until the gateway grants it a term.
        let (restarted, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1-restarted", 1))
            .unwrap();
        assert!(controller.snapshot(one).is_none());
        assert!(controller.snapshot(restarted).unwrap().instances.is_empty());
        assert_eq!(
            routes(&controller.snapshot(two).unwrap()),
            Vec::<&str>::new()
        );
        // A delayed hello from an older connection of a member's current
        // process is refused.
        assert!(
            controller
                .begin_session(identity(), &member_hello("m-2", "p2", 1))
                .is_err()
        );
    }

    #[test]
    fn activation_waits_for_its_revision_even_with_the_same_owner_term() {
        let supervision = crate::SharedSupervision::new();
        let controller = supervision.controller();
        let (session, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        let mut view = loaded_view(
            vec![member_view("m1", "p1")],
            [("rt-a", owner("m1", "p1", 1))],
        );
        let prepared = view.assignments.get_mut("rt-a").unwrap();
        prepared.prepared = true;
        prepared.sandbox_id.clear();
        let prepared = prepared.clone();
        controller.update_pool(view, tokio::time::Instant::now());
        let revision = controller.snapshot(session).unwrap().revision;
        controller.record_sent(session, revision);
        let mut report = status(revision, &["rt-a"]);
        report.instances[0].sandbox_id.clear();
        report.instances[0].phase = crate::proto::SandboxInstancePhase::Prepared as i32;
        report.instances[0].ready = false;
        controller.record_status(session, report.clone()).unwrap();
        assert!(!supervision.prepared_connection_ready("rt-a"));
        report.instances[0].ready = true;
        controller.record_status(session, report).unwrap();
        assert!(supervision.prepared_connection_ready("rt-a"));
        assert_ne!(
            supervision.supervision("rt-a", ""),
            crate::InstanceSupervision::Available
        );
        controller.await_activation("rt-a", &assignment("rt-a", b"claimed").sandbox_id);
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        assert_eq!(
            supervision.supervision("rt-a", "sandbox-rt-a"),
            crate::InstanceSupervision::Degraded
        );
        controller.assign(assignment("rt-a", b"claimed")).unwrap();
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        assert!(!supervision.prepared_connection_ready("rt-a"));
        controller.assign(prepared).unwrap();
        assert!(!controller.assignment("rt-a").unwrap().prepared);
        let revision = controller.snapshot(session).unwrap().revision;
        controller.record_sent(session, revision);
        controller
            .record_status(session, status(revision, &["rt-a"]))
            .unwrap();
        assert!(
            matches!(controller.observed("rt-a"), ObservedInstance::Reported(status) if status.ready)
        );
        assert!(!supervision.prepared_connection_ready("rt-a"));
    }

    #[test]
    fn reports_count_only_for_the_term_their_stream_acknowledged() {
        use crate::coordinator::{InstanceSupervision, SharedSupervision};
        let supervision = SharedSupervision::new();
        let controller = supervision.controller();
        let supervised = || supervision.supervision("rt-a", "sandbox-rt-a");
        let (one, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        let members = || vec![member_view("m1", "p1"), member_view("m-2", "p2")];
        let send = |owner: InstanceOwner| {
            controller.update_pool(
                loaded_view(members(), [("rt-a", owner)]),
                tokio::time::Instant::now(),
            );
            let revision = controller.snapshot(one).unwrap().revision;
            controller.record_sent(one, revision);
            revision
        };
        let terms = || {
            controller
                .member_reports()
                .into_iter()
                .map(|report| (report.status.route, report.auth_epoch))
                .collect::<Vec<_>>()
        };
        let first = send(owner("m1", "p1", 1));
        controller
            .record_status(one, status(first, &["rt-a"]))
            .unwrap();
        assert_eq!(terms(), [("rt-a".to_string(), 1)]);
        // Another member takes rt-a over, then it returns to the same,
        // still running process at a later term, before the process applied
        // either snapshot.
        send(owner("m-2", "p2", 2));
        assert!(terms().is_empty());
        let third = send(owner("m1", "p1", 3));
        // Its status from term 1 still lists rt-a as ready; that is not term
        // 3's readiness.
        controller
            .record_status(one, status(first, &["rt-a"]))
            .unwrap();
        assert!(terms().is_empty());
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        assert_eq!(supervised(), InstanceSupervision::Degraded);
        // Nor does term 1 ending, or no longer listing rt-a, end term 3.
        let mut ended = status(first, &["rt-a"]);
        ended.instances[0].phase = crate::proto::SandboxInstancePhase::Exited as i32;
        ended.instances[0].ready = false;
        controller.record_status(one, ended).unwrap();
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        assert_eq!(supervised(), InstanceSupervision::Degraded);
        controller.record_status(one, status(first, &[])).unwrap();
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        assert_eq!(supervised(), InstanceSupervision::Degraded);
        controller
            .record_status(one, status(third, &["rt-a"]))
            .unwrap();
        assert_eq!(terms(), [("rt-a".to_string(), 3)]);
        assert_eq!(supervised(), InstanceSupervision::Available);
        // A later snapshot that repeats the term keeps it installed.
        let later = send(owner("m1", "p1", 3));
        assert!(later >= third);
        assert_eq!(terms(), [("rt-a".to_string(), 3)]);
        // Once the current term is acknowledged, a process that no longer
        // hosts rt-a reports it absent.
        controller.record_status(one, status(later, &[])).unwrap();
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Absent);
        assert_eq!(supervised(), InstanceSupervision::Unavailable);
    }

    #[test]
    fn pool_observations_follow_the_owning_process_through_a_takeover() {
        let controller = SupervisorHostController::new();
        let (two, _) = controller
            .begin_session(identity(), &member_hello("m-2", "p2", 1))
            .unwrap();
        let (one, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        // An unplaced instance has no verdict.
        assert_eq!(controller.observed("rt-b"), ObservedInstance::NoHost);
        controller.update_pool(
            loaded_view(
                vec![member_view("m1", "p1"), member_view("m-2", "p2")],
                [("rt-b", owner("m-2", "p2", 1))],
            ),
            tokio::time::Instant::now(),
        );
        let revision = controller.snapshot(two).unwrap().revision;
        controller.record_sent(two, revision);
        controller
            .record_status(two, status(revision, &["rt-b"]))
            .unwrap();
        assert!(matches!(
            controller.observed("rt-b"),
            ObservedInstance::Reported(status) if status.ready
        ));
        // m1 reconciled before the takeover; it does not host rt-b, but that
        // is not evidence against the instance.
        controller.record_sent(one, revision);
        controller
            .record_status(one, status(revision, &[]))
            .unwrap();

        controller.update_pool(
            loaded_view(
                vec![member_view("m1", "p1"), member_view("m-2", "p2")],
                [("rt-b", owner("m1", "p1", 2))],
            ),
            tokio::time::Instant::now(),
        );
        // The new owner has not reconciled to the takeover yet.
        assert_eq!(controller.observed("rt-b"), ObservedInstance::Pending);
        let takeover = controller.snapshot(one).unwrap().revision;
        controller.record_sent(one, takeover);
        controller
            .record_status(one, status(takeover, &["rt-b"]))
            .unwrap();
        assert!(matches!(
            controller.observed("rt-b"),
            ObservedInstance::Reported(_)
        ));
        // Each stream's reports are offered for recording under the term it
        // acknowledged: the new owner's under term 2, and the previous
        // owner's, which has not applied its release yet, under term 1.
        let mut reports = controller
            .member_reports()
            .into_iter()
            .map(|report| {
                (
                    report.status.route,
                    report.member_id,
                    report.process_id,
                    report.auth_epoch,
                )
            })
            .collect::<Vec<_>>();
        reports.sort();
        assert_eq!(
            reports,
            [
                ("rt-b".to_string(), "m-2".to_string(), "p2".to_string(), 1),
                ("rt-b".to_string(), "m1".to_string(), "p1".to_string(), 2),
            ]
        );

        // An owner process this gateway does not serve gives no verdict of
        // its own; another replica's recorded report of the owner gives one.
        let mut elsewhere = loaded_view(
            vec![member_view("m1", "p1")],
            [("rt-b", owner("m-3", "p3", 3))],
        );
        controller.update_pool(elsewhere.clone(), tokio::time::Instant::now());
        assert_eq!(controller.observed("rt-b"), ObservedInstance::NoHost);
        let mut recorded = status(0, &["rt-b"]).instances.remove(0);
        recorded.ready = false;
        elsewhere
            .reports
            .insert("rt-b".to_string(), recorded.clone());
        controller.update_pool(elsewhere, tokio::time::Instant::now());
        assert_eq!(
            controller.observed("rt-b"),
            ObservedInstance::Reported(recorded)
        );
    }

    #[tokio::test]
    async fn pool_views_keep_fresh_placements_and_owned_instances() {
        let controller = SupervisorHostController::new();
        let (one, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        // `loaded` routes carry material this replica read; the rest are
        // desired and owned only.
        let view = |owned: &[&'static str], loaded: &[&str]| {
            let mut view = loaded_view(
                vec![member_view("m1", "p1")],
                owned.iter().map(|route| (*route, owner("m1", "p1", 1))),
            );
            view.assignments
                .retain(|route, _| loaded.contains(&route.as_str()));
            view
        };
        controller.update_pool(view(&["rt-a"], &["rt-a"]), tokio::time::Instant::now());

        // A launch through this gateway places and assigns rt-b while a
        // reconciliation pass that listed records before it runs; the pass's
        // view must not release the new instance.
        let listed_before_launch = tokio::time::Instant::now();
        controller.place_owner("rt-b", owner("m1", "p1", 1));
        controller.assign(assignment("rt-b", b"b")).unwrap();
        controller.update_pool(view(&["rt-a"], &["rt-a"]), listed_before_launch);
        assert_eq!(routes(&controller.snapshot(one).unwrap()), ["rt-a", "rt-b"]);
        controller.update_pool(
            view(&["rt-a", "rt-b"], &["rt-a", "rt-b"]),
            tokio::time::Instant::now(),
        );
        assert_eq!(routes(&controller.snapshot(one).unwrap()), ["rt-a", "rt-b"]);

        // An owned instance whose launch material this gateway has not loaded
        // yet, such as one launched through another gateway, is kept as is.
        controller.update_pool(
            view(&["rt-a", "rt-b", "rt-c"], &["rt-a", "rt-b"]),
            tokio::time::Instant::now(),
        );
        let snapshot = controller.snapshot(one).unwrap();
        assert_eq!(routes(&snapshot), ["rt-a", "rt-b"]);
        assert_eq!(snapshot.keep_routes, ["rt-c"]);
        assert!(
            !controller
                .route_owner("rt-c".to_string())
                .runtime_address
                .is_empty()
        );
        // Once loaded, it is assigned.
        controller.update_pool(
            view(&["rt-a", "rt-b", "rt-c"], &["rt-a", "rt-b", "rt-c"]),
            tokio::time::Instant::now(),
        );
        let snapshot = controller.snapshot(one).unwrap();
        assert_eq!(routes(&snapshot), ["rt-a", "rt-b", "rt-c"]);
        assert!(snapshot.keep_routes.is_empty());

        // A withdrawal here is stopped, not kept, and stays withdrawn over
        // views that still list its record, until the record is gone.
        controller.unassign("rt-b");
        let snapshot = controller.snapshot(one).unwrap();
        assert_eq!(snapshot.stop_routes, ["rt-b"]);
        controller.update_pool(
            view(&["rt-a", "rt-b", "rt-c"], &["rt-a", "rt-b", "rt-c"]),
            tokio::time::Instant::now(),
        );
        let snapshot = controller.snapshot(one).unwrap();
        assert_eq!(routes(&snapshot), ["rt-a", "rt-c"]);
        assert_eq!(snapshot.stop_routes, ["rt-b"]);
        controller.forget_withdrawal("rt-b");
        assert!(controller.pool_withdrawals().is_empty());

        // An instance withdrawn through another replica leaves the desired
        // set while its owner record remains: its owner stops it.
        let mut withdrawn_elsewhere = view(&["rt-a", "rt-c"], &["rt-a", "rt-c"]);
        withdrawn_elsewhere.desired.remove("rt-c");
        withdrawn_elsewhere.assignments.remove("rt-c");
        controller.update_pool(withdrawn_elsewhere, tokio::time::Instant::now());
        let snapshot = controller.snapshot(one).unwrap();
        assert_eq!(routes(&snapshot), ["rt-a"]);
        assert_eq!(snapshot.stop_routes, ["rt-b", "rt-c"]);
        assert!(snapshot.keep_routes.is_empty());

        // An instance desired again is no longer stopped.
        controller.update_pool(
            view(&["rt-a", "rt-b", "rt-c"], &["rt-a", "rt-b", "rt-c"]),
            tokio::time::Instant::now(),
        );
        assert!(controller.snapshot(one).unwrap().stop_routes.is_empty());
        assert!(controller.stopping_routes().is_empty());
    }

    #[test]
    fn activation_waits_for_remote_identity_without_reviving_a_stopped_route() {
        let controller = SupervisorHostController::new();
        let mut view = loaded_view(
            vec![member_view("m1", "p1")],
            [("rt-a", owner("m1", "p1", 1))],
        );
        let prepared = view.assignments.get_mut("rt-a").unwrap();
        prepared.prepared = true;
        prepared.sandbox_id.clear();
        let mut report = status(1, &["rt-a"]).instances.remove(0);
        report.sandbox_id.clear();
        report.phase = crate::proto::SandboxInstancePhase::Prepared as i32;
        view.reports.insert("rt-a".into(), report);
        controller.update_pool(view.clone(), tokio::time::Instant::now());
        let claimed = assignment("rt-a", b"claimed");
        controller.await_activation("rt-a", &claimed.sandbox_id);
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        view.assignments.insert("rt-a".into(), claimed.clone());
        controller.update_pool(view.clone(), tokio::time::Instant::now());
        assert_eq!(controller.observed("rt-a"), ObservedInstance::Pending);
        view.reports.get_mut("rt-a").unwrap().sandbox_id = claimed.sandbox_id.clone();
        controller.update_pool(view, tokio::time::Instant::now());
        assert!(matches!(
            controller.observed("rt-a"),
            ObservedInstance::Reported(_)
        ));
        controller.unassign("rt-a");
        controller.await_activation("rt-a", &claimed.sandbox_id);
        assert!(controller.assignment("rt-a").is_none());
        assert!(
            !lock(&controller.inner.desired)
                .pending_activations
                .contains_key("rt-a")
        );
    }

    #[test]
    fn identical_restored_snapshot_requires_ack_but_unrelated_changes_do_not() {
        let controller = SupervisorHostController::new();
        let (session, _) = controller
            .begin_session(identity(), &member_hello("m1", "p1", 1))
            .unwrap();
        let view = loaded_view(
            vec![member_view("m1", "p1")],
            [("rt-a", owner("m1", "p1", 1))],
        );
        controller.update_pool(view.clone(), tokio::time::Instant::now());
        let sent = controller.snapshot(session).unwrap();
        controller.record_sent(session, sent.revision);
        assert!(!controller.snapshot_requires_ack(&sent, sent.revision));
        let mut kept = view.clone();
        kept.assignments.clear();
        controller.update_pool(kept, tokio::time::Instant::now());
        controller.update_pool(view, tokio::time::Instant::now());
        let restored = controller.snapshot(session).unwrap();
        assert_eq!(restored.instances, sent.instances);
        assert!(controller.snapshot_requires_ack(&restored, sent.revision));
        controller.record_sent(session, restored.revision);
        controller
            .record_status(session, status(restored.revision, &["rt-a"]))
            .unwrap();
        assert!(matches!(
            controller.observed("rt-a"),
            ObservedInstance::Reported(_)
        ));
    }

    #[test]
    fn pool_member_identities_name_the_setting_to_fix() {
        let member = member_hello("m1", "p1", 1).member.unwrap();
        assert_eq!(validate_member(&member), Ok(()));
        for (broken, setting) in [
            (
                PoolMember {
                    member_id: String::new(),
                    ..member.clone()
                },
                "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID",
            ),
            (
                PoolMember {
                    member_id: "id with space".to_string(),
                    ..member.clone()
                },
                "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID",
            ),
            (
                PoolMember {
                    runtime_address: "not-an-address".to_string(),
                    ..member
                },
                "OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP",
            ),
        ] {
            let error = validate_member(&broken).unwrap_err();
            assert!(error.contains(setting), "{error}");
        }
        // A host that names no member is told every setting.
        let controller = SupervisorHostController::new();
        let error = controller
            .begin_session(
                identity(),
                &HostHello {
                    instance_id: "p1".to_string(),
                    connection_epoch: 1,
                    member: None,
                    accepts_redirect: false,
                    app_listener_port: 0,
                },
            )
            .unwrap_err();
        for setting in [
            "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID",
            "OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP",
        ] {
            assert!(error.message().contains(setting), "{}", error.message());
        }
        assert!(!error.message().contains("  "), "{}", error.message());
    }
}
