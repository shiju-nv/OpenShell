// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Attachment-scoped installation evidence. Supervisor hosts register listener addresses
//! on authenticated sessions; sandbox reports supply only installed declarations.

use std::sync::Arc;
use std::time::Duration;

use openshell_core::proto::{Sandbox, SandboxServiceRoute, SupervisorServiceAdvertisement};
use openshell_core::{ObjectId, ObjectWorkspace};
#[cfg(test)]
use prost::Message as _;
use serde::{Deserialize, Serialize};
use tonic::Status;

use crate::ServerState;
use crate::compute::{COMPUTE_RUNTIME_IDENTITY_ANNOTATION, MutationScope};
use crate::persistence::{ObjectCursor, ObjectRecord, ObjectType, WriteCondition, current_time_ms};
use crate::supervisor_owner::{OWNER_TTL, OwnerGuard, SupervisorOwnerIndex};

pub mod dedicated;

pub const OBJECT_TYPE: &str = "supervisor_service_installation";
const MAX_ROUTES: usize = 1024;

/// One acknowledged installation per immutable sandbox identity. Validity follows
/// its declaration and attachment generation, without timed serving permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installation {
    pub sandbox_id: String,
    pub session_id: String,
    pub supervisor_instance_id: String,
    pub connection_epoch: u64,
    pub runtime_identity: String,
    #[serde(default)]
    pub ownership_epoch: u64,
    #[serde(default)]
    pub pool_route: String,
    pub service_domain: String,
    pub configuration_instance_id: String,
    pub config_revision: u64,
    pub sequence: u64,
    pub host: String,
    pub port: u32,
    #[serde(default)]
    pub installed_at_ms: i64,
    pub routes: Vec<Vec<u8>>,
}

impl Installation {
    /// Report ordering and observation time do not change installed configuration.
    pub(super) fn same_identity(&self, other: &Self) -> bool {
        let mut identity = self.clone();
        identity.sequence = other.sequence;
        identity.installed_at_ms = other.installed_at_ms;
        identity == *other
    }
}

fn runtime_identity(sandbox: &Sandbox) -> Result<&str, Status> {
    sandbox
        .metadata
        .as_ref()
        .and_then(|meta| meta.annotations.get(COMPUTE_RUNTIME_IDENTITY_ANNOTATION))
        .filter(|identity| !identity.is_empty())
        .map(String::as_str)
        .ok_or_else(|| Status::failed_precondition("sandbox runtime identity unavailable"))
}

pub(super) fn validate_routes(
    report: &SupervisorServiceAdvertisement,
    declared: &[SandboxServiceRoute],
) -> Result<(), Status> {
    if report.routes.len() > MAX_ROUTES {
        return Err(Status::resource_exhausted(
            "too many installed service routes",
        ));
    }
    let mut ids = std::collections::BTreeSet::new();
    for route in &report.routes {
        if !ids.insert(&route.endpoint_id)
            || route.endpoint_id.is_empty()
            || !declared.contains(route)
        {
            return Err(Status::failed_precondition(
                "installed service route is not a current declaration",
            ));
        }
    }
    // Nonempty reports are complete replacements, never partial declarations.
    if !report.routes.is_empty() && report.routes.len() != declared.len() {
        return Err(Status::failed_precondition(
            "incomplete installed service report",
        ));
    }
    Ok(())
}

fn sandbox_term_matches(
    sandbox: &Sandbox,
    epoch: Option<openshell_core::jwt::CredentialEpoch>,
) -> bool {
    let stored = sandbox.metadata.as_ref().and_then(|m| {
        m.annotations
            .get(crate::auth::sandbox_session::AUTH_EPOCH_ANNOTATION)
    });
    match (stored, epoch) {
        (None, None) => true,
        (Some(value), Some(epoch)) => value.parse::<u64>().ok() == Some(epoch.get()),
        _ => false,
    }
}

async fn endpoint_authority_current(
    state: &ServerState,
    sandbox: &Sandbox,
    owner: &OwnerGuard,
    endpoint: &crate::supervisor_pool::app_registration::ApplicationAttachment,
) -> Result<bool, Status> {
    if !sandbox_term_matches(sandbox, owner.auth_epoch)
        || endpoint.port != u32::from(state.config.supervisor_app_listener.port)
        || endpoint.host.parse::<std::net::IpAddr>().is_err()
    {
        return Ok(false);
    }
    if endpoint.pool_route.is_empty() {
        return Ok(
            dedicated::endpoint(sandbox, state.config.supervisor_app_listener.port)?.as_ref()
                == Some(endpoint),
        );
    }
    if owner
        .auth_epoch
        .map_or(0, openshell_core::jwt::CredentialEpoch::get)
        != endpoint.ownership_epoch
        || !crate::supervisor_pool::app_endpoint_current(&state.store, sandbox, endpoint)
            .await
            .map_err(|_| Status::unavailable("pool application authority unavailable"))?
    {
        return Ok(false);
    }
    Ok(true)
}

async fn current_endpoint(
    state: &ServerState,
    sandbox: &Sandbox,
    owner: &OwnerGuard,
) -> Result<Option<crate::supervisor_pool::app_registration::ApplicationAttachment>, Status> {
    let endpoint = if let Some(endpoint) =
        dedicated::endpoint(sandbox, state.config.supervisor_app_listener.port)?
    {
        Some(endpoint)
    } else {
        crate::supervisor_pool::app_registration::endpoint(&state.store, sandbox).await?
    };
    let Some(endpoint) = endpoint else {
        return Ok(None);
    };
    Ok(endpoint_authority_current(state, sandbox, owner, &endpoint)
        .await?
        .then_some(endpoint))
}

/// Accept an installation snapshot on the current authenticated session.
pub async fn accept(
    state: &Arc<ServerState>,
    owner: &OwnerGuard,
    report: &SupervisorServiceAdvertisement,
) -> Result<(), Status> {
    if !state.config.supervisor_app_listener.enabled {
        if report.routes.is_empty() {
            return Ok(());
        }
        return Err(Status::failed_precondition(
            "supervisor app listener is disabled",
        ));
    }
    if report.routes.len() > MAX_ROUTES {
        return Err(Status::resource_exhausted(
            "too many installed service routes",
        ));
    }
    let initial = state
        .store
        .get_message::<Sandbox>(&owner.sandbox_id)
        .await
        .map_err(|_| Status::unavailable("sandbox storage unavailable"))?
        .ok_or_else(|| Status::not_found("sandbox removed"))?;
    let _guard = state
        .compute
        .mutation_guard(MutationScope::sandbox(
            initial.object_workspace(),
            &owner.sandbox_id,
        ))
        .await
        .map_err(|_| Status::unavailable("service installation lock unavailable"))?;
    let sandbox = state
        .store
        .get_message::<Sandbox>(&owner.sandbox_id)
        .await
        .map_err(|_| Status::unavailable("sandbox storage unavailable"))?
        .ok_or_else(|| Status::not_found("sandbox removed"))?;
    if sandbox
        .metadata
        .as_ref()
        .is_some_and(|m| m.deletion_time.is_some())
    {
        return Err(Status::failed_precondition("sandbox deleting"));
    }
    let index = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    let current = index
        .read(&owner.sandbox_id)
        .await
        .map_err(|_| Status::unavailable("supervisor ownership unavailable"))?
        .ok_or_else(|| Status::failed_precondition("supervisor ownership missing"))?;
    if !current.is_fresh(OWNER_TTL)
        || current.session_id != owner.session_id
        || current.supervisor_instance_id != owner.supervisor_instance_id
        || current.connection_epoch != owner.connection_epoch
        || current.auth_epoch != owner.auth_epoch
    {
        return Err(Status::failed_precondition("supervisor ownership replaced"));
    }
    let mut record = Installation {
        sandbox_id: owner.sandbox_id.clone(),
        session_id: owner.session_id.clone(),
        supervisor_instance_id: owner.supervisor_instance_id.clone(),
        connection_epoch: owner.connection_epoch,
        runtime_identity: runtime_identity(&sandbox)?.to_string(),
        ownership_epoch: owner
            .auth_epoch
            .map_or(0, openshell_core::jwt::CredentialEpoch::get),
        pool_route: String::new(),
        service_domain: report.service_domain.clone(),
        configuration_instance_id: report.configuration_instance_id.clone(),
        config_revision: report.config_revision,
        sequence: report.lease_sequence,
        host: String::new(),
        port: 0,
        installed_at_ms: current_time_ms(),
        routes: report
            .routes
            .iter()
            .map(prost::Message::encode_to_vec)
            .collect(),
    };
    if !report.routes.is_empty() {
        if report.service_domain != state.config.supervisor_app_listener.domain() {
            return Err(Status::failed_precondition(
                "installed listener domain is not current",
            ));
        }
        let instance_id = sandbox
            .status
            .as_ref()
            .and_then(|status| status.configuration_admission.as_ref())
            .map_or("", |admission| admission.instance_id.as_str());
        if instance_id != report.configuration_instance_id {
            return Err(Status::failed_precondition(
                "installed configuration instance replaced",
            ));
        }
        let declared = super::service::configured_app_routes(state, &sandbox).await?;
        validate_routes(report, &declared)?;
        let endpoint = current_endpoint(state, &sandbox, owner)
            .await?
            .ok_or_else(|| {
                Status::failed_precondition("trusted supervisor app endpoint unavailable")
            })?;
        record.pool_route = endpoint.pool_route;
        record.host = endpoint.host;
        record.port = endpoint.port;
    }
    // Recheck after external calls: a session replacement need not take the
    // sandbox mutation lock. Readers make the same ownership check.
    let current = index
        .read(&owner.sandbox_id)
        .await
        .map_err(|_| Status::unavailable("supervisor ownership unavailable"))?
        .ok_or_else(|| Status::failed_precondition("supervisor ownership missing"))?;
    if !current.is_fresh(OWNER_TTL)
        || current.session_id != record.session_id
        || current.supervisor_instance_id != record.supervisor_instance_id
        || current.connection_epoch != record.connection_epoch
        || current.auth_epoch != owner.auth_epoch
    {
        return Err(Status::failed_precondition("supervisor ownership replaced"));
    }
    let installation_id = format!("service-installation:{}", sandbox.object_id());
    let previous = state
        .store
        .get(OBJECT_TYPE, &installation_id)
        .await
        .map_err(|_| Status::unavailable("service installation storage unavailable"))?;
    if let Some(previous) = &previous {
        let old: Installation = serde_json::from_slice(&previous.payload)
            .map_err(|_| Status::internal("invalid stored installation"))?;
        if old.session_id == record.session_id && old.sequence >= record.sequence {
            if old.sequence == record.sequence && old.same_identity(&record) {
                return Ok(());
            }
            return Err(Status::failed_precondition(
                "service installation report replayed",
            ));
        }
    }
    let payload =
        serde_json::to_vec(&record).map_err(|_| Status::internal("encode service installation"))?;
    state
        .store
        .put_if(
            OBJECT_TYPE,
            &installation_id,
            sandbox.object_id(),
            sandbox.object_workspace(),
            &payload,
            None,
            previous.map_or(WriteCondition::MustCreate, |p| {
                WriteCondition::MatchResourceVersion(p.resource_version)
            }),
        )
        .await
        .map_err(|_| Status::unavailable("service installation write failed"))?;
    crate::config_delivery::discovery_changed(state, Some(sandbox.object_workspace()));
    Ok(())
}

/// Discovery must call this before publishing each persisted installation.
/// Withdrawn attachments are absence; storage/decoding failures are errors.
pub async fn is_current(state: &ServerState, record: &Installation) -> Result<bool, Status> {
    Ok(current_sandbox(state, record).await?.is_some())
}

#[cfg(test)]
pub(super) async fn current_routes(
    state: &ServerState,
    record: &Installation,
) -> Result<Option<Vec<SandboxServiceRoute>>, Status> {
    Ok(validated_routes(state, record)
        .await?
        .map(|(_, routes)| routes))
}

/// Recheck the live sandbox, owner and shared-pool authority without rebuilding
/// configuration. Callers may not treat this as configuration validation.
pub(super) async fn current_sandbox(
    state: &ServerState,
    record: &Installation,
) -> Result<Option<Sandbox>, Status> {
    current_sandbox_from(state, record, state.store.as_ref()).await
}

pub(super) async fn current_sandbox_from(
    state: &ServerState,
    record: &Installation,
    reader: &impl crate::persistence::object_view::ObjectReader,
) -> Result<Option<Sandbox>, Status> {
    if !state.config.supervisor_app_listener.enabled
        || record.service_domain != state.config.supervisor_app_listener.domain()
        || record.routes.is_empty()
    {
        return Ok(None);
    }
    // A reconnect or missing heartbeat is not a new attachment. A known
    // replacement process is, even before its first installation arrives.
    if let Some(owner) = reader
        .record(
            crate::supervisor_owner::OWNER_OBJECT_TYPE,
            &format!("supervisor-owner:{}", record.sandbox_id),
        )
        .await
        .map_err(|_| Status::unavailable("supervisor ownership unavailable"))?
    {
        let (_, owner) = crate::supervisor_owner::decode_owner_record(&owner)
            .map_err(|_| Status::internal("invalid supervisor owner record"))?;
        if owner.supervisor_instance_id != record.supervisor_instance_id {
            return Ok(None);
        }
    }
    let Some(sandbox) = reader
        .record(Sandbox::object_type(), &record.sandbox_id)
        .await
        .map_err(|_| Status::unavailable("sandbox storage unavailable"))?
    else {
        return Ok(None);
    };
    let sandbox: Sandbox = crate::persistence::decode_record(sandbox)
        .map_err(|_| Status::internal("invalid sandbox record"))?;
    if sandbox.metadata.as_ref().is_some_and(|m| {
        m.deletion_time.is_some()
            || m.annotations
                .get(crate::supervisor_owner::SUPERVISOR_INSTANCE_ANNOTATION)
                .is_some_and(|instance| instance != &record.supervisor_instance_id)
    }) || runtime_identity(&sandbox)? != record.runtime_identity
    {
        return Ok(None);
    }
    if sandbox.status.as_ref().is_some_and(|status| {
        matches!(
            openshell_core::proto::SandboxPhase::try_from(status.phase).ok(),
            Some(
                openshell_core::proto::SandboxPhase::Stopping
                    | openshell_core::proto::SandboxPhase::Stopped
                    | openshell_core::proto::SandboxPhase::Deleting
                    | openshell_core::proto::SandboxPhase::Completed
                    | openshell_core::proto::SandboxPhase::Suspending
                    | openshell_core::proto::SandboxPhase::Suspended
            )
        )
    }) || !sandbox_term_matches(
        &sandbox,
        openshell_core::jwt::CredentialEpoch::new(record.ownership_epoch).ok(),
    ) {
        return Ok(None);
    }
    let endpoint = crate::supervisor_pool::app_registration::ApplicationAttachment {
        host: record.host.clone(),
        port: record.port,
        pool_route: record.pool_route.clone(),
        ownership_epoch: record.ownership_epoch,
    };
    let attached = if endpoint.pool_route.is_empty() {
        dedicated::endpoint(&sandbox, state.config.supervisor_app_listener.port)?.as_ref()
            == Some(&endpoint)
    } else {
        crate::supervisor_pool::app_endpoint_attached_from(reader, &sandbox, &endpoint)
            .await
            .map_err(|_| Status::unavailable("pool application authority unavailable"))?
    };
    if !attached {
        return Ok(None);
    }
    Ok(Some(sandbox))
}

#[cfg(test)]
pub(super) async fn validated_routes(
    state: &ServerState,
    record: &Installation,
) -> Result<Option<(Sandbox, Vec<SandboxServiceRoute>)>, Status> {
    let Some(sandbox) = current_sandbox(state, record).await? else {
        return Ok(None);
    };
    let declared = super::service::configured_app_routes(state, &sandbox).await?;
    let routes = record
        .routes
        .iter()
        .map(|bytes| SandboxServiceRoute::decode(bytes.as_slice()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Status::internal("invalid stored service route"))?;
    let routes = routes
        .into_iter()
        .filter(|route| declared.contains(route))
        .collect();
    Ok(Some((sandbox, routes)))
}

const CLEANUP_PAGE_SIZE: u16 = 128;
const CLEANUP_RECORD_TIMEOUT: Duration = Duration::from_secs(1);

async fn retain_installation(
    state: &ServerState,
    installation: &Installation,
) -> Result<bool, Status> {
    if !installation.routes.is_empty()
        && state
            .store
            .get_message::<Sandbox>(&installation.sandbox_id)
            .await
            .map_err(|_| Status::unavailable("sandbox storage unavailable"))?
            .and_then(|sandbox| sandbox.status)
            .is_some_and(|status| {
                matches!(
                    openshell_core::proto::SandboxPhase::try_from(status.phase).ok(),
                    Some(
                        openshell_core::proto::SandboxPhase::Stopping
                            | openshell_core::proto::SandboxPhase::Suspending
                            | openshell_core::proto::SandboxPhase::Deleting
                    )
                )
            })
    {
        // Failed lifecycle operations can restore the same attachment without
        // changing its acknowledged report. Suppress publication, but retain
        // the evidence until the transition commits or rolls back.
        return Ok(true);
    }
    is_current(state, installation).await
}

async fn cleanup_record(state: &Arc<ServerState>, record: ObjectRecord) -> Result<(), Status> {
    let installation: Installation = serde_json::from_slice(&record.payload)
        .map_err(|_| Status::internal("invalid stored service installation"))?;
    if retain_installation(state, &installation).await? {
        return Ok(());
    }

    // Deleting and recreating a row resets its resource version. Serialize
    // with reports and other collectors, then recheck the scanned identity.
    let _guard = state
        .compute
        .mutation_guard(MutationScope::sandbox(
            &record.workspace,
            &installation.sandbox_id,
        ))
        .await
        .map_err(|_| Status::unavailable("service installation cleanup lock unavailable"))?;
    let Some(current) = state
        .store
        .get(OBJECT_TYPE, &record.id)
        .await
        .map_err(|_| Status::unavailable("service installation storage unavailable"))?
    else {
        return Ok(());
    };
    if current.resource_version != record.resource_version
        || current.payload != record.payload
        || retain_installation(state, &installation).await?
    {
        return Ok(());
    }
    state
        .store
        .delete_if(OBJECT_TYPE, &current.id, current.resource_version)
        .await
        .map_err(|_| Status::unavailable("service installation cleanup failed"))?;
    crate::config_delivery::discovery_changed(state, Some(&record.workspace));
    Ok(())
}

async fn cleanup_page<F, Fut>(
    page: Vec<ObjectRecord>,
    cursor: &mut Option<ObjectCursor>,
    mut process: F,
) where
    F: FnMut(ObjectRecord) -> Fut,
    Fut: Future<Output = Result<(), Status>>,
{
    let last_page = page.len() < usize::from(CLEANUP_PAGE_SIZE);
    for record in page {
        let next = ObjectCursor::from(&record);
        if !matches!(
            tokio::time::timeout(CLEANUP_RECORD_TIMEOUT, process(record)).await,
            Ok(Ok(()))
        ) {
            tracing::debug!("service installation cleanup attempt failed or timed out");
        }
        // Commit progress before the sweep can be cancelled. A failed bounded
        // attempt leaves the record intact and revisits it on the next scan.
        *cursor = Some(next);
    }
    if last_page {
        *cursor = None;
    }
}

pub fn spawn_cleanup(state: Arc<ServerState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut cursor: Option<ObjectCursor> = None;
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = interval.tick() => {}
            }
            let sweep = async {
                let page = state
                    .store
                    .list_by_type_after(OBJECT_TYPE, cursor.as_ref(), u32::from(CLEANUP_PAGE_SIZE))
                    .await?;
                cleanup_page(page, &mut cursor, |record| cleanup_record(&state, record)).await;
                Ok::<_, crate::persistence::PersistenceError>(())
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::timeout(Duration::from_secs(5), sweep) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::test_support::installed_fixture;
    use super::*;

    fn cleanup_test_record(index: usize) -> ObjectRecord {
        ObjectRecord {
            object_type: OBJECT_TYPE.into(),
            id: format!("{index:04}"),
            name: format!("{index:04}"),
            workspace: "default".into(),
            payload: Vec::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
            labels: None,
            resource_version: 1,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_resumes_timed_out_pages_and_wraps_after_the_final_page() {
        let records: Vec<_> = (0..130).map(cleanup_test_record).collect();
        let mut cursor: Option<ObjectCursor> = None;
        let processed = std::sync::Mutex::new(Vec::new());
        let mut sweeps = 0;
        loop {
            let page = records
                .iter()
                .filter(|record| cursor.as_ref().is_none_or(|c| record.id > c.id))
                .take(usize::from(CLEANUP_PAGE_SIZE))
                .cloned()
                .collect();
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                cleanup_page(page, &mut cursor, |record| {
                    let processed = &processed;
                    async move {
                        tokio::time::sleep(Duration::from_millis(900)).await;
                        processed.lock().unwrap().push(record.id);
                        Ok(())
                    }
                }),
            )
            .await;
            sweeps += 1;
            if cursor.is_none() {
                assert!(result.is_ok());
                break;
            }
            assert!(sweeps < 40, "cleanup did not advance");
        }
        assert!(sweeps > 1);
        assert_eq!(
            *processed.lock().unwrap(),
            records.iter().map(|r| r.id.clone()).collect::<Vec<_>>()
        );
        // The final partial page resets the cursor so retained records are revisited.
        assert!(cursor.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_skips_failed_and_stalled_attempts_without_starving_later_records() {
        let mut cursor = None;
        let processed = std::sync::Mutex::new(Vec::new());
        cleanup_page(
            (0..3).map(cleanup_test_record).collect(),
            &mut cursor,
            |record| {
                let processed = &processed;
                async move {
                    match record.id.as_str() {
                        "0000" => Err(Status::internal("malformed record")),
                        "0001" => std::future::pending().await,
                        _ => {
                            processed.lock().unwrap().push(record.id);
                            Ok(())
                        }
                    }
                }
            },
        )
        .await;
        assert_eq!(*processed.lock().unwrap(), vec!["0002"]);
        assert!(cursor.is_none());
    }

    #[tokio::test]
    async fn cleanup_preserves_installation_recreated_after_an_older_scan() {
        let (state, owner, report) = installed_fixture().await;
        assert_stale_cleanup_preserves_recreated_installation(&state, &state, &owner, report).await;
    }

    #[tokio::test]
    async fn cleanup_retains_reversible_lifecycle_transitions_until_they_commit() {
        use openshell_core::proto::SandboxPhase;

        for (transition, terminal) in [
            (SandboxPhase::Stopping, Some(SandboxPhase::Stopped)),
            (SandboxPhase::Suspending, Some(SandboxPhase::Suspended)),
            (SandboxPhase::Deleting, None),
        ] {
            let (state, owner, report) = installed_fixture().await;
            let mut sandbox = state
                .store
                .get_message::<Sandbox>("sandbox")
                .await
                .unwrap()
                .unwrap();
            sandbox.status.get_or_insert_with(Default::default).phase = SandboxPhase::Ready.into();
            state.store.put_message(&sandbox).await.unwrap();
            accept(&state, &owner, &report).await.unwrap();
            let id = "service-installation:sandbox";
            let record = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
            let installation: Installation = serde_json::from_slice(&record.payload).unwrap();

            sandbox.status.as_mut().unwrap().phase = transition.into();
            state.store.put_message(&sandbox).await.unwrap();
            assert!(!is_current(&state, &installation).await.unwrap());
            cleanup_record(&state, record.clone()).await.unwrap();
            assert_eq!(
                state
                    .store
                    .get(OBJECT_TYPE, id)
                    .await
                    .unwrap()
                    .unwrap()
                    .payload,
                record.payload
            );

            // Rollback must recover publication without another supervisor report.
            sandbox.status.as_mut().unwrap().phase = SandboxPhase::Ready.into();
            state.store.put_message(&sandbox).await.unwrap();
            assert_eq!(
                current_routes(&state, &installation)
                    .await
                    .unwrap()
                    .unwrap(),
                report.routes
            );
            if let Some(terminal) = terminal {
                sandbox.status.as_mut().unwrap().phase = terminal.into();
                state.store.put_message(&sandbox).await.unwrap();
            } else {
                state.store.delete("sandbox", "sandbox").await.unwrap();
            }
            cleanup_record(&state, record).await.unwrap();
            assert!(state.store.get(OBJECT_TYPE, id).await.unwrap().is_none());
        }
    }

    async fn assert_stale_cleanup_preserves_recreated_installation(
        state: &Arc<ServerState>,
        collector: &Arc<ServerState>,
        owner: &OwnerGuard,
        mut report: SupervisorServiceAdvertisement,
    ) {
        let mut empty = report.clone();
        empty.routes.clear();
        accept(state, owner, &empty).await.unwrap();
        let id = "service-installation:sandbox";
        let scanned = collector.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();

        // Another replica cleans up the initial empty report before the
        // supervisor installs its services. Recreating the row restarts its
        // resource version, so a version check alone cannot identify it.
        cleanup_record(state, scanned.clone()).await.unwrap();
        report.lease_sequence += 1;
        accept(state, owner, &report).await.unwrap();
        let installed = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
        assert_eq!(installed.resource_version, scanned.resource_version);

        cleanup_record(collector, scanned).await.unwrap();
        assert!(
            state.store.get(OBJECT_TYPE, id).await.unwrap().is_some(),
            "an older cleanup scan must not delete the newly acknowledged installation"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
    async fn postgres_installation_cleanup_preserves_recreation_across_replicas() {
        let (mut writer, owner, report) = installed_fixture().await;
        let (mut collector, _, _) = installed_fixture().await;
        let schema =
            crate::persistence::test_postgres::TestSchema::create("installation_cleanup").await;
        let store = Arc::new(schema.connect_store().await);
        for kind in [
            "workspace",
            "sandbox",
            "service_endpoint",
            "supervisor_session_owner",
            "provider_profile",
            "supervisor_pool_member",
            "supervisor_instance_assignment",
            "supervisor_instance_owner",
            "supervisor_instance_report",
            "supervisor_application_assignment",
        ] {
            for row in writer.store.list_by_type(kind, 1000, 0).await.unwrap() {
                store
                    .put_if(
                        kind,
                        &row.id,
                        &row.name,
                        &row.workspace,
                        &row.payload,
                        row.labels.as_deref(),
                        WriteCondition::MustCreate,
                    )
                    .await
                    .unwrap();
            }
        }
        let other_store = Arc::new(schema.connect_store().await);
        for (state, store) in [(&mut writer, store), (&mut collector, other_store)] {
            let inner = Arc::get_mut(state).unwrap();
            inner.compute = crate::compute::new_test_runtime_with_driver(
                store.clone(),
                "test",
                Arc::new(crate::compute::NoopTestDriver::default()),
            );
            inner.store = store;
        }
        assert_stale_cleanup_preserves_recreated_installation(&writer, &collector, &owner, report)
            .await;
        schema.drop_schema().await;
    }

    #[tokio::test]
    async fn cleanup_preserves_newer_installations_and_rejects_malformed_records() {
        let (state, owner, mut report) = installed_fixture().await;
        accept(&state, &owner, &report).await.unwrap();
        let id = "service-installation:sandbox";
        let row = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
        let mut obsolete: Installation = serde_json::from_slice(&row.payload).unwrap();
        obsolete.runtime_identity = "old-runtime".into();
        state
            .store
            .put_if(
                OBJECT_TYPE,
                id,
                &row.name,
                &row.workspace,
                &serde_json::to_vec(&obsolete).unwrap(),
                None,
                WriteCondition::MatchResourceVersion(row.resource_version),
            )
            .await
            .unwrap();
        let obsolete_record = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
        report.lease_sequence += 1;
        accept(&state, &owner, &report).await.unwrap();
        let renewed = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
        let _ = cleanup_record(&state, obsolete_record).await;
        assert_eq!(
            state
                .store
                .get(OBJECT_TYPE, id)
                .await
                .unwrap()
                .unwrap()
                .resource_version,
            renewed.resource_version
        );
        let mut malformed = renewed;
        malformed.payload = b"invalid JSON".to_vec();
        assert!(cleanup_record(&state, malformed).await.is_err());
        assert!(state.store.get(OBJECT_TYPE, id).await.unwrap().is_some());
    }

    fn route() -> SandboxServiceRoute {
        SandboxServiceRoute {
            endpoint_id: "endpoint".into(),
            name: "web".into(),
            target_port: 8080,
            authorization_mode: 1,
            backend_http_version: 0,
            resource_version: 2,
            application_hostname: String::new(),
        }
    }

    #[tokio::test]
    async fn reports_are_idempotent_and_old_sessions_or_sequences_are_rejected() {
        let (state, owner, mut report) = installed_fixture().await;
        accept(&state, &owner, &report).await.unwrap();
        let id = "service-installation:sandbox";
        let first = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
        accept(&state, &owner, &report).await.unwrap();
        assert_eq!(
            state
                .store
                .get(OBJECT_TYPE, id)
                .await
                .unwrap()
                .unwrap()
                .resource_version,
            first.resource_version
        );
        let mut replay = report.clone();
        replay.lease_sequence = 0;
        assert!(accept(&state, &owner, &replay).await.is_err());
        report.lease_sequence += 1;
        report.routes.clear();
        accept(&state, &owner, &report).await.unwrap();
        let row = state.store.get(OBJECT_TYPE, id).await.unwrap().unwrap();
        let installation: Installation = serde_json::from_slice(&row.payload).unwrap();
        assert!(installation.routes.is_empty());
        assert!(!is_current(&state, &installation).await.unwrap());
        SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL)
            .publish_term(
                "sandbox",
                "new-session",
                "instance",
                2,
                owner.auth_epoch,
                "other",
                "local://other",
            )
            .await
            .unwrap();
        assert!(accept(&state, &owner, &report).await.is_err());
    }

    #[tokio::test]
    async fn a_missing_control_session_does_not_revoke_an_attached_installation() {
        let (state, owner, report) = installed_fixture().await;
        accept(&state, &owner, &report).await.unwrap();
        let row = state
            .store
            .get(OBJECT_TYPE, "service-installation:sandbox")
            .await
            .unwrap()
            .unwrap();
        let mut installation: Installation = serde_json::from_slice(&row.payload).unwrap();
        installation.installed_at_ms = 1;
        SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL)
            .release_if_current(&owner)
            .await
            .unwrap();
        assert_eq!(
            current_routes(&state, &installation).await.unwrap(),
            Some(report.routes)
        );
        assert!(
            accept(&state, &owner, &SupervisorServiceAdvertisement::default())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn accepted_installs_use_trusted_endpoints_and_withdraw_on_declaration_or_owner_change() {
        let (state, owner, mut report) = installed_fixture().await;
        accept(&state, &owner, &report).await.unwrap();
        let stored = state
            .store
            .get(OBJECT_TYPE, "service-installation:sandbox")
            .await
            .unwrap()
            .unwrap();
        let installation: Installation = serde_json::from_slice(&stored.payload).unwrap();
        assert_eq!(installation.host, "10.0.0.7");
        assert_eq!(installation.port, 9443);
        assert!(is_current(&state, &installation).await.unwrap());
        report.lease_sequence += 1;
        report.routes[0].resource_version += 1;
        assert!(accept(&state, &owner, &report).await.is_err());
        let mut endpoint = state
            .store
            .get_message::<openshell_core::proto::ServiceEndpoint>("endpoint")
            .await
            .unwrap()
            .unwrap();
        endpoint.target_port = 9090;
        state.store.put_message(&endpoint).await.unwrap();
        assert!(
            current_routes(&state, &installation)
                .await
                .unwrap()
                .unwrap()
                .is_empty()
        );
        let index = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
        index
            .publish_term(
                "sandbox",
                "replacement",
                "instance",
                2,
                owner.auth_epoch,
                "other-replica",
                "local://other",
            )
            .await
            .unwrap();
        assert!(accept(&state, &owner, &report).await.is_err());
    }

    #[tokio::test]
    async fn disabled_listener_refuses_to_acknowledge_nonempty_installation() {
        let (mut state, owner, report) = installed_fixture().await;
        Arc::get_mut(&mut state)
            .unwrap()
            .config
            .supervisor_app_listener
            .enabled = false;
        let status = accept(&state, &owner, &report).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        accept(&state, &owner, &SupervisorServiceAdvertisement::default())
            .await
            .unwrap();
    }

    #[test]
    fn reports_cannot_broaden_or_partially_install_declarations() {
        let declared = route();
        let mut report = SupervisorServiceAdvertisement {
            routes: vec![declared.clone()],
            ..Default::default()
        };
        validate_routes(&report, std::slice::from_ref(&declared)).unwrap();
        report.routes[0].backend_http_version =
            openshell_core::proto::ServiceBackendHttpVersion::Http2 as i32;
        assert!(validate_routes(&report, std::slice::from_ref(&declared)).is_err());
        report.routes[0] = declared.clone();
        report.routes[0].target_port = 9090;
        assert!(validate_routes(&report, std::slice::from_ref(&declared)).is_err());
        report.routes = vec![declared.clone(), declared.clone()];
        assert!(validate_routes(&report, std::slice::from_ref(&declared)).is_err());
        report.routes = vec![declared.clone()];
        let mut second = declared.clone();
        second.endpoint_id = "second".into();
        second.name = "other".into();
        assert!(validate_routes(&report, &[declared.clone(), second]).is_err());
        report.routes.clear();
        validate_routes(&report, &[declared]).unwrap();
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;

    pub async fn put_authority(
        state: &ServerState,
        kind: &str,
        id: &str,
        name: &str,
        value: serde_json::Value,
    ) {
        state
            .store
            .put(
                kind,
                id,
                name,
                "",
                &serde_json::to_vec(&value).unwrap(),
                None,
            )
            .await
            .unwrap();
    }

    pub async fn shared_assignment(state: &ServerState, sandbox: &Sandbox) -> String {
        let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::read(
            &sandbox.metadata.as_ref().unwrap().annotations,
        )
        .unwrap();
        let route = format!("pool-route:{}", sandbox.object_id());
        let hello = openshell_supervisor_control::proto::HostHello {
            instance_id: "host-process".into(),
            app_listener_port: 9443,
            connection_epoch: 1,
            member: Some(openshell_supervisor_control::proto::PoolMember {
                member_id: "host".into(),
                runtime_address: "10.0.0.7:5500".into(),
            }),
            ..Default::default()
        };
        let endpoint = crate::supervisor_pool::app_registration::register(state, &hello)
            .await
            .unwrap()
            .unwrap();
        put_authority(state, "supervisor_pool_member", "supervisor-pool-member:host", "host", serde_json::json!({
            "member_id": "host", "process_id": "host-process", "runtime_address": "10.0.0.7:5500", "gateway_replica": "replica", "app_endpoint": endpoint
        })).await;
        put_authority(state, "supervisor_instance_assignment", &format!("assignment:{}", sandbox.object_id()), &route, serde_json::json!({
            "route": route, "sandbox_id": sandbox.object_id(), "generation": identity.runtime_generation.as_str(),
            "workspace": sandbox.object_workspace(), "phase": "published", "writer": "writer", "material_handle": []
        })).await;
        let binding_id = crate::supervisor_pool::app_assignment::object_id(
            sandbox.object_id(),
            identity.runtime_generation.as_str(),
        );
        put_authority(state, crate::supervisor_pool::app_assignment::OBJECT_TYPE, &binding_id, &binding_id, serde_json::json!({
            "sandbox_id": sandbox.object_id(), "generation": identity.runtime_generation.as_str(), "route": route
        })).await;
        put_authority(state, "supervisor_instance_owner", &format!("supervisor-instance-owner:{route}"), &route, serde_json::json!({
            "route": route, "sandbox_id": sandbox.object_id(), "generation": identity.runtime_generation.as_str(),
            "member_id": "host", "process_id": "host-process", "auth_epoch": identity.auth_epoch.get(), "phase": "granted"
        })).await;
        let report_name = format!("{route}:{}", identity.auth_epoch.get());
        put_authority(state, "supervisor_instance_report", &format!("supervisor-instance-report:{report_name}"), &report_name, serde_json::json!({
            "route": route, "sandbox_id": sandbox.object_id(), "member_id": "host", "process_id": "host-process", "auth_epoch": identity.auth_epoch.get(),
            "phase": openshell_supervisor_control::proto::SandboxInstancePhase::Supervising as i32, "ready": true, "exit_code": 0
        })).await;
        route
    }
    pub async fn installed_fixture()
    -> (Arc<ServerState>, OwnerGuard, SupervisorServiceAdvertisement) {
        installed_fixture_for_gateway(
            "gateway-a",
            openshell_core::config::ServiceHostnameFormat::Readable,
        )
        .await
    }

    pub async fn installed_fixture_for_gateway(
        gateway: &str,
        format: openshell_core::config::ServiceHostnameFormat,
    ) -> (Arc<ServerState>, OwnerGuard, SupervisorServiceAdvertisement) {
        use openshell_core::proto::datamodel::v1::ObjectMeta;
        use openshell_core::proto::{SandboxPolicy, SandboxSpec, ServiceEndpoint};
        let mut state = crate::grpc::test_support::test_server_state_with_compute_driver(
            "test",
            Arc::new(crate::compute::NoopTestDriver::default()),
        )
        .await;
        Arc::get_mut(&mut state)
            .unwrap()
            .config
            .supervisor_app_listener = openshell_core::app_listener::AppListenerConfig {
            base_url: Some("https://services.example.com".into()),
            enabled: true,
            port: 9443,
            ..Default::default()
        };
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.config.name = gateway.into();
        inner.config.service_routing.service_hostname_format = format;
        inner.admin_role = "openshell-admin".into();
        let mut sandbox = Sandbox {
            metadata: Some(ObjectMeta {
                id: "sandbox".into(),
                name: "demo".into(),
                workspace: "default".into(),
                annotations: [(
                    COMPUTE_RUNTIME_IDENTITY_ANNOTATION.into(),
                    "runtime-a".into(),
                )]
                .into(),
                ..Default::default()
            }),
            spec: Some(SandboxSpec {
                policy: Some(SandboxPolicy::default()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::new().unwrap();
        identity.write(&mut sandbox.metadata.as_mut().unwrap().annotations);
        state.store.put_message(&sandbox).await.unwrap();
        shared_assignment(&state, &sandbox).await;
        let endpoint = ServiceEndpoint {
            metadata: Some(ObjectMeta {
                id: "endpoint".into(),
                name: "demo--web".into(),
                workspace: "default".into(),
                labels: [("sandbox".into(), "demo".into())].into(),
                ..Default::default()
            }),
            sandbox_id: "sandbox".into(),
            sandbox: "demo".into(),
            name: "web".into(),
            target_port: 8080,
            domain: true,
            authorization_mode: 1,
            backend_http_version: 0,
        };
        state.store.put_message(&endpoint).await.unwrap();
        let owner = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL)
            .publish_term(
                "sandbox",
                "session",
                "instance",
                1,
                Some(identity.auth_epoch),
                "replica",
                "local://replica",
            )
            .await
            .unwrap();
        let config = super::super::policy::build_sandbox_config_snapshot(&state, &sandbox)
            .await
            .unwrap();
        assert!(
            config.configuration_admitted,
            "{}",
            config.configuration_error
        );
        let report = SupervisorServiceAdvertisement {
            service_domain: "services.example.com".into(),
            lease_sequence: 1,
            configuration_instance_id: config.configuration_instance_id,
            config_revision: config.config_revision,
            routes: config.service_routes,
        };
        (state, owner, report)
    }
}
