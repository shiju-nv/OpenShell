// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A materialized join of desired declarations and acknowledged attachments.
//! Control-session liveness does not revoke an installed route.

use std::collections::{BTreeSet, HashMap, HashSet};

use openshell_core::proto::{SandboxStatus, ServiceEndpoint};

use super::*;
use crate::persistence::ObjectType;
use crate::persistence::object_view::{ObjectReader, ObjectView};

#[cfg(test)]
mod tests;

const RECOVERY_REFRESH: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);

type Frame = Option<(u64, usize, Result<ServiceRouteSnapshot, Status>)>;

pub(super) struct Slot {
    pub index: tokio::sync::Mutex<Index>,
    changes: tokio::sync::watch::Sender<u64>,
    frame: tokio::sync::watch::Sender<Frame>,
    evicted: tokio::sync::watch::Sender<bool>,
    usage: std::sync::Mutex<Usage>,
    index_bytes: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    queued_workers: Arc<std::sync::atomic::AtomicUsize>,
}

struct Usage {
    used_at: tokio::time::Instant,
    running: bool,
    waiters: usize,
}

struct ReaderGuard<'a>(&'a Slot);

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        let mut usage = self.0.usage.lock().expect("discovery index usage lock");
        usage.waiters = usage.waiters.saturating_sub(1);
    }
}

#[cfg(test)]
struct QueuedGuard(Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
impl QueuedGuard {
    fn enter(counter: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

#[cfg(test)]
impl Drop for QueuedGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryIndexSlot")
            .field("running", &self.usage.lock().is_ok_and(|u| u.running))
            .finish_non_exhaustive()
    }
}

impl Slot {
    pub fn new() -> Self {
        Self {
            index: tokio::sync::Mutex::new(Index::default()),
            changes: tokio::sync::watch::channel(0).0,
            frame: tokio::sync::watch::channel(None).0,
            evicted: tokio::sync::watch::channel(false).0,
            usage: std::sync::Mutex::new(Usage {
                used_at: tokio::time::Instant::now(),
                running: false,
                waiters: 0,
            }),
            index_bytes: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            queued_workers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn cached_bytes(&self) -> usize {
        let frame = self
            .frame
            .borrow()
            .as_ref()
            .map_or(0, |(_, bytes, _)| *bytes);
        self.index_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_add(frame)
    }

    pub fn mark_evicted(&self) {
        let _ = self.evicted.send(true);
    }

    pub fn set_index_bytes(&self, bytes: usize) {
        self.index_bytes
            .store(bytes, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub fn set_cached_bytes_for_test(&self, bytes: usize) {
        self.set_index_bytes(bytes);
    }

    pub fn is_running(&self) -> bool {
        self.usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .running
    }

    #[cfg(test)]
    pub fn set_running_for_test(&self, running: bool) {
        self.usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .running = running;
    }

    pub fn generation(&self) -> u64 {
        *self.changes.borrow()
    }

    pub fn invalidate(&self) {
        self.changes
            .send_modify(|generation| *generation = generation.saturating_add(1));
    }

    pub fn publish(&self, generation: u64, result: Result<ServiceRouteSnapshot, Status>) {
        let bytes = frame_bytes(&result);
        self.frame.send_replace(Some((generation, bytes, result)));
    }

    fn apply_freshness_hint(
        &self,
        generation: u64,
        previous_revision: &str,
        next: &ServiceRouteSnapshot,
    ) -> bool {
        let mut updated = false;
        let next_bytes = snapshot_bytes(next);
        self.frame.send_if_modified(|frame| {
            if let Some((current_generation, current_bytes, Ok(current))) = frame
                && *current_generation == generation
                && current.revision == previous_revision
            {
                current.clone_from(next);
                *current_bytes = next_bytes;
                updated = true;
                true
            } else {
                false
            }
        });
        updated
    }

    pub async fn read(
        self: &Arc<Self>,
        state: &Arc<ServerState>,
        workspace: &str,
    ) -> Result<ServiceRouteSnapshot, Status> {
        // A read waits for changes known at admission, not for a globally
        // quiet fleet. Later writes must not indefinitely postpone this read.
        let required_generation = self.generation();
        let _reader = ReaderGuard(self);
        let start = {
            let mut usage = self.usage.lock().expect("discovery index usage lock");
            usage.used_at = tokio::time::Instant::now();
            usage.waiters = usage.waiters.saturating_add(1);
            let start = !std::mem::replace(&mut usage.running, true);
            if start {
                self.frame.send_replace(None);
            }
            start
        };
        if start {
            state.discovery.record_slot_bytes(workspace, self);
            let weak_slot = Arc::downgrade(self);
            let weak_state = Arc::downgrade(state);
            let mut changes = self.changes.subscribe();
            let mut evicted = self.evicted.subscribe();
            #[cfg(test)]
            let queued_workers = Arc::clone(&self.queued_workers);
            let workspace = workspace.to_string();
            tokio::spawn(async move {
                loop {
                    let generation = *changes.borrow_and_update();
                    let collections = {
                        let (Some(slot), Some(state)) = (weak_slot.upgrade(), weak_state.upgrade())
                        else {
                            return;
                        };
                        if stop_if_idle(&slot) {
                            drop(slot);
                            state.discovery.evict_excess("");
                            return;
                        }
                        Arc::clone(&state.discovery.collections)
                    };
                    // Wait without pinning the slot or server state so evicted
                    // slots drop out of the queue while permits are saturated.
                    if *evicted.borrow_and_update() {
                        return;
                    }
                    let acquired = {
                        #[cfg(test)]
                        let _queued = QueuedGuard::enter(&queued_workers);
                        tokio::select! {
                            biased;
                            _ = evicted.wait_for(|done| *done) => return,
                            acquired = collections.acquire() => acquired,
                        }
                    };
                    let Ok(permit) = acquired else {
                        if let Some(slot) = weak_slot.upgrade() {
                            slot.usage
                                .lock()
                                .expect("discovery index usage lock")
                                .running = false;
                            slot.publish(
                                generation,
                                Err(Status::unavailable("discovery index closed")),
                            );
                            if let Some(state) = weak_state.upgrade() {
                                state.discovery.record_slot_bytes(&workspace, &slot);
                                drop(slot);
                                state.discovery.evict_excess("");
                            }
                        }
                        return;
                    };
                    let (Some(slot), Some(state)) = (weak_slot.upgrade(), weak_state.upgrade())
                    else {
                        return;
                    };
                    if stop_if_idle(&slot) {
                        drop(permit);
                        drop(slot);
                        state.discovery.evict_excess("");
                        return;
                    }
                    // Startup hydration survives an individual RPC's deadline.
                    let (result, index_bytes) = {
                        let mut index = slot.index.lock().await;
                        let result = index.refresh(&state, &workspace).await;
                        (result, index.cached_bytes())
                    };
                    drop(permit);
                    let failed = result.is_err();
                    slot.set_index_bytes(index_bytes);
                    slot.publish(generation, result);
                    state.discovery.record_slot_bytes(&workspace, &slot);
                    state.discovery.evict_excess(&workspace);
                    drop(state);
                    drop(slot);
                    let recovery = tokio::time::sleep(if failed {
                        IDLE_TIMEOUT
                    } else {
                        RECOVERY_REFRESH
                    });
                    tokio::pin!(recovery);
                    loop {
                        tokio::select! {
                            result = changes.changed() => {
                                if result.is_err() { return; }
                                // Coalesce bulk declaration/installation notifications.
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                break;
                            }
                            () = &mut recovery => break,
                            () = tokio::time::sleep(IDLE_TIMEOUT) => {}
                        }
                        let Some(slot) = weak_slot.upgrade() else {
                            return;
                        };
                        if stop_if_idle(&slot) {
                            drop(slot);
                            if let Some(state) = weak_state.upgrade() {
                                state.discovery.evict_excess("");
                            }
                            return;
                        }
                    }
                }
            });
        }
        let mut rx = self.frame.subscribe();
        tokio::time::timeout(SNAPSHOT_TIMEOUT, async {
            loop {
                let frame = rx.borrow_and_update().clone();
                if let Some((generation, _, result)) = frame
                    && generation >= required_generation
                {
                    let mut snapshot = result?;
                    let expires_at = openshell_core::time::timestamp_from_millis(
                        (current_time_ms() / 5000) * 5000 + 30_000,
                    )
                    .map_err(|_| Status::internal("invalid discovery freshness deadline"))?;
                    if snapshot
                        .routes
                        .iter()
                        .all(|route| route.expires_at == Some(expires_at))
                    {
                        return Ok(snapshot);
                    }
                    let previous_revision = snapshot.revision.clone();
                    for route in &mut snapshot.routes {
                        route.expires_at = Some(expires_at);
                    }
                    let next = finish_snapshot(snapshot.routes)?;
                    // Share the refreshed hint frame without overwriting a
                    // concurrent synchronization (including its error).
                    if self.apply_freshness_hint(generation, &previous_revision, &next) {
                        state.discovery.record_slot_bytes(workspace, self);
                        state.discovery.evict_excess(workspace);
                    }
                    return Ok(next);
                }
                rx.changed()
                    .await
                    .map_err(|_| Status::unavailable("discovery index stopped"))?;
            }
        })
        .await
        .map_err(|_| Status::unavailable("service discovery index not ready"))?
    }
}

fn stop_if_idle(slot: &Slot) -> bool {
    let mut usage = slot.usage.lock().expect("discovery index usage lock");
    if usage.waiters == 0 && usage.used_at.elapsed() >= IDLE_TIMEOUT {
        usage.running = false;
        true
    } else {
        false
    }
}

fn snapshot_bytes(snapshot: &ServiceRouteSnapshot) -> usize {
    prost::Message::encoded_len(snapshot)
        .saturating_add(
            snapshot
                .routes
                .capacity()
                .saturating_mul(size_of::<DiscoveredServiceRoute>()),
        )
        .saturating_add(snapshot.revision.capacity())
}

fn frame_bytes(result: &Result<ServiceRouteSnapshot, Status>) -> usize {
    match result {
        Ok(snapshot) => snapshot_bytes(snapshot),
        Err(status) => status.message().len(),
    }
}

enum RefreshError {
    Storage(crate::persistence::PersistenceError),
    Route(Status),
}

impl From<Status> for RefreshError {
    fn from(status: Status) -> Self {
        Self::Route(status)
    }
}

#[derive(Default)]
pub(super) struct Index {
    view: ObjectView,
    authority: ObjectView,
    #[cfg(test)]
    pub refreshes: usize,
}

impl Index {
    pub fn cached_bytes(&self) -> usize {
        self.view
            .retained_bytes()
            .saturating_add(self.authority.retained_bytes())
    }

    fn installations(&self, workspace: &str) -> Result<Vec<Installation>, Status> {
        let records: Vec<_> = self
            .view
            .records
            .values()
            .filter(|r| r.object_type == OBJECT_TYPE && r.workspace == workspace)
            .collect();
        if records.iter().map(|r| r.payload.len()).sum::<usize>() > MAX_BYTES {
            return Err(Status::resource_exhausted(
                "service discovery collection limit exceeded",
            ));
        }
        records
            .into_iter()
            .map(|r| {
                serde_json::from_slice(&r.payload)
                    .map_err(|_| Status::internal("invalid service installation record"))
            })
            .collect()
    }

    pub async fn refresh(
        &mut self,
        state: &ServerState,
        workspace: &str,
    ) -> Result<ServiceRouteSnapshot, Status> {
        #[cfg(test)]
        {
            self.refreshes += 1;
        }
        match self.refresh_inner(state, workspace).await {
            Ok(snapshot) => Ok(snapshot),
            Err(RefreshError::Storage(error)) => {
                if matches!(error, crate::persistence::PersistenceError::ViewCapacity) {
                    self.view = ObjectView::default();
                    self.authority = ObjectView::default();
                }
                Err(storage_status(error))
            }
            Err(RefreshError::Route(status)) => Err(status),
        }
    }

    async fn refresh_inner(
        &mut self,
        state: &ServerState,
        workspace: &str,
    ) -> Result<ServiceRouteSnapshot, RefreshError> {
        let changes = self
            .view
            .synchronize(
                &state.store,
                workspace,
                &[
                    OBJECT_TYPE,
                    Sandbox::object_type(),
                    ServiceEndpoint::object_type(),
                ],
                state.discovery.max_workspace_cache_bytes,
            )
            .await
            .map_err(RefreshError::Storage)?;
        for changed in changes {
            if changed.object_type == Sandbox::object_type()
                && let Some(record) = self.view.records.get_mut(&changed.id)
            {
                let sandbox = crate::persistence::decode_record::<Sandbox>(record.clone())
                    .map_err(|_| Status::internal("invalid sandbox record"))?;
                // Publication needs attachment identity and explicit lifecycle,
                // not a duplicate copy of workload configuration or policy.
                record.payload = Sandbox {
                    metadata: sandbox.metadata,
                    status: sandbox.status.map(|s| SandboxStatus {
                        phase: s.phase,
                        ..Default::default()
                    }),
                    ..Default::default()
                }
                .encode_to_vec();
            }
        }
        let installations = self.installations(workspace)?;
        let mut authority_names = BTreeSet::new();
        for installation in &installations {
            if installation.routes.is_empty()
                || !self
                    .view
                    .records
                    .get(&installation.sandbox_id)
                    .is_some_and(|r| {
                        r.object_type == Sandbox::object_type() && r.workspace == workspace
                    })
            {
                continue;
            }
            authority_names.insert((
                crate::supervisor_owner::OWNER_OBJECT_TYPE,
                installation.sandbox_id.clone(),
            ));
            if !installation.pool_route.is_empty() {
                authority_names.extend(crate::supervisor_pool::app_endpoint_authority_names(
                    &installation.pool_route,
                    installation.ownership_epoch,
                ));
            }
        }
        self.authority
            .synchronize_named(
                &state.store,
                &authority_names.into_iter().collect::<Vec<_>>(),
                state
                    .discovery
                    .max_workspace_cache_bytes
                    .saturating_sub(self.view.cache_bytes()),
            )
            .await
            .map_err(RefreshError::Storage)?;
        let names = self
            .view
            .records
            .values()
            .filter(|r| r.object_type == Sandbox::object_type() && r.workspace == workspace)
            .map(|r| {
                crate::persistence::decode_record::<Sandbox>(r.clone())
                    .map(|sandbox| sandbox.object_name().to_string())
                    .map_err(|_| Status::internal("invalid sandbox record"))
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let mut declarations: HashMap<String, Vec<ServiceEndpoint>> = HashMap::new();
        for record in
            self.view.records.values().filter(|r| {
                r.object_type == ServiceEndpoint::object_type() && r.workspace == workspace
            })
        {
            let labels: HashMap<String, String> =
                serde_json::from_str(record.labels.as_deref().unwrap_or("{}"))
                    .map_err(|_| Status::internal("invalid service declaration labels"))?;
            if let Some(sandbox) = labels.get("sandbox")
                && names.contains(sandbox)
            {
                let endpoint = crate::persistence::decode_record::<ServiceEndpoint>(record.clone())
                    .map_err(|_| Status::internal("invalid service declaration"))?;
                declarations
                    .entry(sandbox.clone())
                    .or_default()
                    .push(endpoint);
            }
        }
        let mut routes = Vec::new();
        for (position, installation) in installations.into_iter().enumerate() {
            if position % 64 == 0 {
                tokio::task::yield_now().await;
            }
            let Some(sandbox) = super::super::service_advertisement::current_sandbox_from(
                state,
                &installation,
                self,
            )
            .await?
            else {
                continue;
            };
            let declared = super::super::service::configured_app_routes_from_endpoints(
                state,
                &sandbox,
                declarations
                    .get(sandbox.object_name())
                    .cloned()
                    .unwrap_or_default(),
            )?;
            let installed = installation
                .routes
                .iter()
                .map(|bytes| openshell_core::proto::SandboxServiceRoute::decode(bytes.as_slice()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Status::internal("invalid stored service route"))?;
            // A changed or withdrawn service does not revoke unrelated routes
            // while the supervisor applies its next complete configuration.
            let current = installed
                .into_iter()
                .filter(|route| declared.contains(route))
                .collect();
            routes.extend(materialize_routes(
                state,
                workspace,
                &installation,
                &sandbox,
                current,
            )?);
        }
        finish_snapshot(routes).map_err(RefreshError::Route)
    }
}

#[async_trait::async_trait]
impl ObjectReader for Index {
    async fn record(
        &self,
        object_type: &str,
        id: &str,
    ) -> crate::persistence::PersistenceResult<Option<crate::persistence::ObjectRecord>> {
        match self.view.record(object_type, id).await? {
            Some(record) => Ok(Some(record)),
            None => self.authority.record(object_type, id).await,
        }
    }

    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> crate::persistence::PersistenceResult<Option<crate::persistence::ObjectRecord>> {
        match self.view.named_record(object_type, workspace, name).await? {
            Some(record) => Ok(Some(record)),
            None => {
                self.authority
                    .named_record(object_type, workspace, name)
                    .await
            }
        }
    }
}

fn storage_status(error: crate::persistence::PersistenceError) -> Status {
    match error {
        crate::persistence::PersistenceError::ViewCapacity => {
            Status::resource_exhausted("service discovery workspace cache budget exceeded")
        }
        _ => Status::unavailable("discovery index storage unavailable or changing"),
    }
}
