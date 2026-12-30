// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::supervisor_owner::{OWNER_TTL, SupervisorOwnerIndex};
use openshell_core::proto::SupervisorServiceAdvertisement;

#[tokio::test]
async fn workspace_indexes_retain_only_referenced_authority() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    for n in 0..50 {
        owners
            .publish(
                &format!("unrelated-{n}"),
                "session",
                "instance",
                1,
                "replica",
                "local://replica",
            )
            .await
            .unwrap();
    }
    let mut populated = Index::default();
    assert_eq!(
        populated
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    assert_eq!(populated.authority.records.len(), 4);
    assert!(
        populated
            .authority
            .records
            .contains_key("supervisor-owner:sandbox")
    );
    for workspace in ["empty-a", "empty-b"] {
        let mut empty = Index::default();
        assert!(
            empty
                .refresh(&state, workspace)
                .await
                .unwrap()
                .routes
                .is_empty()
        );
        assert!(empty.authority.records.is_empty());
        assert!(empty.authority.versions.is_empty());
    }

    report.routes.clear();
    report.lease_sequence += 1;
    accept(&state, &owner, &report).await.unwrap();
    assert!(
        populated
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert!(populated.authority.records.is_empty());
}

#[tokio::test]
async fn oversized_workspace_does_not_publish_a_partial_join_and_recovers_after_removal() {
    let (mut state, owner, report) = installed_fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .discovery
        .max_workspace_cache_bytes = 16 * 1024;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = Index::default();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
    // An uninstalled declaration is still retained by the object index.
    state
        .store
        .put_if(
            "service_endpoint",
            "uninstalled",
            "uninstalled",
            "default",
            &vec![0; 32 * 1024],
            None,
            crate::persistence::WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    let error = index.refresh(&state, "default").await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::ResourceExhausted);
    assert!(index.view.records.is_empty());
    assert!(index.authority.records.is_empty());
    state
        .store
        .delete("service_endpoint", "uninstalled")
        .await
        .unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
}

#[tokio::test]
async fn hints_refresh_without_one_second_scans_and_missed_notifications_have_a_backstop() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    let slot = state.discovery.slot("default");
    let first = slot.index.lock().await.refreshes;
    let mut frame = slot.frame.borrow().clone().unwrap();
    frame.2.as_mut().unwrap().routes[0].expires_at =
        Some(openshell_core::time::timestamp_from_millis(current_time_ms() - 1).unwrap());
    slot.frame.send_replace(Some(frame));
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .iter()
            .all(route_is_live)
    );
    assert_eq!(
        slot.index.lock().await.refreshes,
        first,
        "fresh hints require no DB synchronization"
    );

    // Bypass publication to simulate a lost notification from another writer.
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    let mut frames = slot.frame.subscribe();
    frames.borrow_and_update();
    tokio::time::pause();
    for _ in 0..7 {
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(
            cached_snapshot(&state, "default")
                .await
                .unwrap()
                .routes
                .len(),
            1
        );
        assert_eq!(
            slot.index.lock().await.refreshes,
            first,
            "quiet workspaces do not scan once per second"
        );
    }
    frames.borrow_and_update();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(5), frames.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert_eq!(slot.index.lock().await.refreshes, first + 1);
    slot.publish(
        state.discovery.slot("default").generation(),
        Err(Status::unavailable("synchronization failed")),
    );
    assert_eq!(
        cached_snapshot(&state, "default").await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
}

#[tokio::test]
async fn local_report_and_authenticated_peer_invalidation_refresh_without_config_push() {
    use crate::auth::principal::PeerPrincipal;
    use openshell_core::proto::{
        PeerNotifyConfigUpdateRequest, peer_notify_config_update_request::Scope,
    };

    let (mut state, owner, mut report) = installed_fixture().await;
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .config_delivery_mode = openshell_core::config::ConfigDeliveryMode::Poll;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    let routes = report.routes.clone();
    report.lease_sequence += 1;
    report.routes.clear();
    accept(&state, &owner, &report).await.unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    report.lease_sequence += 1;
    report.routes = routes;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );

    // Store changes from another gateway are followed by an authenticated peer
    // notification; the receiving gateway must not need a local push session.
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    let mut request = Request::new(PeerNotifyConfigUpdateRequest {
        scope: Some(Scope::Discovery(openshell_core::proto::WorkspaceSelector {
            selection: Some(
                openshell_core::proto::workspace_selector::Selection::Workspace("default".into()),
            ),
        })),
    });
    let before = state.discovery.slot("default").generation();
    assert_eq!(
        crate::config_delivery::handle_peer_notify_config_update(
            &state,
            Request::new(PeerNotifyConfigUpdateRequest {
                scope: Some(Scope::Discovery(openshell_core::proto::WorkspaceSelector {
                    selection: Some(
                        openshell_core::proto::workspace_selector::Selection::Workspace(
                            "default".into()
                        )
                    )
                }))
            })
        )
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(state.discovery.slot("default").generation(), before);
    request
        .extensions_mut()
        .insert(Principal::Peer(PeerPrincipal {
            replica_id: "other".into(),
            pod_uid: "other-pod".into(),
        }));
    crate::config_delivery::handle_peer_notify_config_update(&state, request).unwrap();
    assert_eq!(state.discovery.slot("default").generation(), before + 1);
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

#[tokio::test]
async fn workspace_and_authority_indexes_share_one_budget() {
    let (mut state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = Index::default();
    index.refresh(&state, "default").await.unwrap();
    let workspace_bytes = index.view.cache_bytes();
    let authority_bytes = index.authority.cache_bytes();
    assert!(workspace_bytes > 0 && authority_bytes > 0);
    Arc::get_mut(&mut state)
        .unwrap()
        .discovery
        .max_workspace_cache_bytes = workspace_bytes + authority_bytes - 1;
    assert_eq!(
        index.refresh(&state, "default").await.unwrap_err().code(),
        tonic::Code::ResourceExhausted
    );
    assert_eq!(index.view.cache_bytes() + index.authority.cache_bytes(), 0);
}

#[tokio::test]
async fn ongoing_notifications_do_not_starve_an_already_admitted_read() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let snapshot = cached_snapshot(&state, "default").await.unwrap();
    let slot = state.discovery.slot("default");
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();
    state.discovery.invalidate(Some("default"));
    let admitted = state.discovery.slot("default").generation();
    let mut read = Box::pin(cached_snapshot(&state, "default"));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut read)
            .await
            .is_err()
    );
    state.discovery.invalidate(Some("default"));
    // A consistent frame that covers this caller's invalidation is sufficient,
    // even if a later write has queued another background synchronization.
    slot.publish(admitted, Ok(snapshot));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), read)
            .await
            .unwrap()
            .unwrap()
            .routes
            .len(),
        1
    );
    drop(busy);
}

#[tokio::test]
async fn deleting_a_sandbox_invalidates_its_cached_discovery_routes() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    crate::grpc::sandbox::handle_delete_sandbox(
        &state,
        crate::grpc::test_support::authed_request(openshell_core::proto::DeleteSandboxRequest {
            name: "demo".into(),
            workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

async fn second_sandbox(state: &Arc<ServerState>) {
    let mut sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let meta = sandbox.metadata.as_mut().unwrap();
    meta.id = "second".into();
    meta.name = "other".into();
    meta.annotations
        .remove(crate::supervisor_owner::SUPERVISOR_INSTANCE_ANNOTATION);
    let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::new().unwrap();
    identity.write(&mut meta.annotations);
    state.store.put_message(&sandbox).await.unwrap();
    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    let meta = endpoint.metadata.as_mut().unwrap();
    meta.id = "second-endpoint".into();
    meta.name = "other--web".into();
    meta.labels.insert("sandbox".into(), "other".into());
    endpoint.sandbox_id = "second".into();
    endpoint.sandbox = "other".into();
    state.store.put_message(&endpoint).await.unwrap();
    let owner = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL)
        .publish_term(
            "second",
            "second-session",
            "second-instance",
            1,
            Some(identity.auth_epoch),
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    crate::grpc::service_advertisement::test_support::shared_assignment(state, &sandbox).await;
    let config = crate::grpc::policy::build_sandbox_config_snapshot(state, &sandbox)
        .await
        .unwrap();
    let report = SupervisorServiceAdvertisement {
        service_domain: state.config.supervisor_app_listener.domain(),
        configuration_instance_id: config.configuration_instance_id,
        config_revision: config.config_revision,
        routes: config.service_routes,
        lease_sequence: 1,
    };
    accept(state, &owner, &report).await.unwrap();
}

#[tokio::test]
async fn repeated_reports_and_operational_status_keep_the_attachment() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    assert_eq!(first.routes.len(), 1);
    for _ in 0..5 {
        report.lease_sequence += 1;
        accept(&state, &owner, &report).await.unwrap();
        let mut sandbox = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        sandbox.status.get_or_insert_with(Default::default).phase =
            openshell_core::proto::SandboxPhase::Ready.into();
        state.store.put_message(&sandbox).await.unwrap();
        let next = index.refresh(&state, "default").await.unwrap();
        assert_eq!(next.routes.len(), 1);
        assert_eq!(
            next.routes[0].installation_version,
            first.routes[0].installation_version
        );
    }
}

fn assert_only_unchanged_route(
    routes: &[DiscoveredServiceRoute],
    expected: &DiscoveredServiceRoute,
) {
    let [actual] = routes else {
        panic!("expected only the unaffected route, got {routes:?}");
    };
    // Refreshing the index can advance the freshness hint without changing the route.
    assert_eq!(
        DiscoveredServiceRoute {
            expires_at: None,
            ..actual.clone()
        },
        DiscoveredServiceRoute {
            expires_at: None,
            ..expected.clone()
        }
    );
}

#[tokio::test]
async fn declaration_edits_revalidate_only_the_affected_sandbox() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    second_sandbox(&state).await;
    let mut index = Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    assert_eq!(first.routes.len(), 2);
    let unaffected = first.routes.iter().find(|r| r.sandbox == "other").unwrap();

    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    endpoint.target_port += 1;
    state.store.put_message(&endpoint).await.unwrap();
    let withdrawn = index.refresh(&state, "default").await.unwrap();
    assert_only_unchanged_route(&withdrawn.routes, unaffected);
    // Rejected old evidence is cached until configuration or installation changes.
    let cached = index.refresh(&state, "default").await.unwrap();
    assert_only_unchanged_route(&cached.routes, unaffected);

    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let config = crate::grpc::policy::build_sandbox_config_snapshot(&state, &sandbox)
        .await
        .unwrap();
    report.lease_sequence += 1;
    report.config_revision = config.config_revision;
    report.routes = config.service_routes;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        2
    );
}

#[tokio::test]
async fn a_declaration_label_change_invalidates_its_previous_sandbox() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    second_sandbox(&state).await;
    let mut index = Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    assert_eq!(first.routes.len(), 2);
    let unaffected = first.routes.iter().find(|r| r.sandbox == "other").unwrap();
    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    endpoint
        .metadata
        .as_mut()
        .unwrap()
        .labels
        .insert("sandbox".into(), "other".into());
    state.store.put_message(&endpoint).await.unwrap();
    let refreshed = index.refresh(&state, "default").await.unwrap();
    assert_only_unchanged_route(&refreshed.routes, unaffected);
}

#[tokio::test]
async fn compute_driver_changes_do_not_replace_a_registered_process_address() {
    let (mut state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let first = snapshot(&state, "default").await.unwrap();
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.compute = crate::compute::new_test_runtime_with_driver(
        inner.store.clone(),
        "different-driver",
        Arc::new(crate::compute::NoopTestDriver::default()),
    );
    report.lease_sequence += 1;
    accept(&state, &owner, &report).await.unwrap();
    let next = snapshot(&state, "default").await.unwrap();
    assert_eq!(next.routes.len(), 1);
    assert_eq!(next.routes[0].endpoint.as_ref().unwrap().host, "10.0.0.7");
    assert_eq!(
        next.routes[0].installation_version,
        first.routes[0].installation_version
    );
}

#[tokio::test]
async fn cancelling_a_reader_does_not_cancel_hydration() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            cached_snapshot(&state, "default")
        )
        .await
        .is_err()
    );
    drop(busy);
    let view = tokio::time::timeout(Duration::from_secs(3), cached_snapshot(&state, "default"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view.routes.len(), 1);
}

#[tokio::test]
async fn unused_workers_stop_polling_and_restart_on_demand() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    tokio::time::pause();
    tokio::task::yield_now().await;
    tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let slot = state.discovery.slot("default");
    assert!(!slot.usage.lock().unwrap().running);
    let stopped_at = slot.index.lock().await.refreshes;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(slot.index.lock().await.refreshes, stopped_at);
    tokio::time::resume();
    state
        .store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    assert!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_replicas_hydrate_and_track_remote_renewal_and_configuration_changes() {
    use crate::persistence::WriteCondition;
    use crate::persistence::test_postgres::TestSchema;
    let (mut state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let schema = TestSchema::create("discovery_index").await;
    let first_store = Arc::new(schema.connect_store().await);
    for kind in [
        "sandbox",
        "service_endpoint",
        "supervisor_session_owner",
        "supervisor_pool_member",
        "supervisor_instance_assignment",
        "supervisor_instance_owner",
        "supervisor_instance_report",
        "supervisor_application_assignment",
        "provider_profile",
        OBJECT_TYPE,
    ] {
        for row in state.store.list_by_type(kind, 1000, 0).await.unwrap() {
            first_store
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
    Arc::get_mut(&mut state).unwrap().store = first_store.clone();
    let second_store = schema.connect_store().await;
    let mut first = Index::default();
    let a = first.refresh(&state, "default").await.unwrap();
    assert_eq!(a.routes.len(), 1);
    let mut second = Index::default();
    assert_eq!(
        second.refresh(&state, "default").await.unwrap().routes[0].installation_version,
        a.routes[0].installation_version
    );

    let stored = second_store
        .get(OBJECT_TYPE, "service-installation:sandbox")
        .await
        .unwrap()
        .unwrap();
    let mut receipt: Installation = serde_json::from_slice(&stored.payload).unwrap();
    receipt.sequence += 1;
    receipt.installed_at_ms += 1000;
    second_store
        .put_if(
            OBJECT_TYPE,
            &stored.id,
            &stored.name,
            &stored.workspace,
            &serde_json::to_vec(&receipt).unwrap(),
            None,
            WriteCondition::MatchResourceVersion(stored.resource_version),
        )
        .await
        .unwrap();
    let renewed = first.refresh(&state, "default").await.unwrap();
    assert_eq!(
        renewed.routes[0].installation_version,
        a.routes[0].installation_version
    );

    second_store
        .delete("service_endpoint", "endpoint")
        .await
        .unwrap();
    assert!(
        first
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    assert!(
        second
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
    second_store.close().await;
    first_store.close().await;
    schema.drop_schema().await;
}

#[tokio::test]
async fn transient_storage_errors_preserve_indexes_without_publishing_stale_routes() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    let slot = state.discovery.slot("default");
    let (versions, authority, endpoint_payload) = {
        let index = slot.index.lock().await;
        (
            index.view.versions.len(),
            index.authority.versions.len(),
            index.view.records["endpoint"].payload.as_ptr() as usize,
        )
    };
    state
        .store
        .execute_for_test("ALTER TABLE objects RENAME COLUMN payload TO unavailable_payload")
        .await;
    state.discovery.invalidate(Some("default"));
    assert_eq!(
        cached_snapshot(&state, "default").await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    {
        let index = slot.index.lock().await;
        assert_eq!(index.view.versions.len(), versions);
        assert_eq!(index.authority.versions.len(), authority);
        assert_eq!(
            index.view.records["endpoint"].payload.as_ptr() as usize,
            endpoint_payload
        );
    }
    state
        .store
        .execute_for_test("ALTER TABLE objects RENAME COLUMN unavailable_payload TO payload")
        .await;
    state.discovery.invalidate(Some("default"));
    assert_eq!(
        cached_snapshot(&state, "default")
            .await
            .unwrap()
            .routes
            .len(),
        1
    );
    assert_eq!(
        slot.index.lock().await.view.records["endpoint"]
            .payload
            .as_ptr() as usize,
        endpoint_payload
    );
}

#[tokio::test]
async fn invalidations_are_local_to_cached_workspaces_and_ignore_config_only_changes() {
    use crate::auth::principal::PeerPrincipal;
    use openshell_core::proto::{
        PeerNotifyConfigUpdateRequest, WorkspaceSelector, peer_notify_config_update_request::Scope,
        workspace_selector::Selection,
    };
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    cached_snapshot(&state, "default").await.unwrap();
    cached_snapshot(&state, "unrelated").await.unwrap();
    let changed = state.discovery.slot("default");
    let unrelated = state.discovery.slot("unrelated");
    let changed_before = changed.generation();
    let unrelated_before = unrelated.generation();
    let unrelated_refreshes = unrelated.index.lock().await.refreshes;
    crate::config_delivery::publish_sandbox(&state, "sandbox");
    crate::config_delivery::publish_provider(&state, "default", "provider");
    crate::config_delivery::publish_workspace(&state, "default");
    assert_eq!(changed.generation(), changed_before);
    assert_eq!(unrelated.generation(), unrelated_before);
    let cached = state.discovery.cache.lock().unwrap().slots.len();
    state.discovery.invalidate(Some("not-cached"));
    assert_eq!(state.discovery.cache.lock().unwrap().slots.len(), cached);
    let notify = |selection| {
        let mut request = Request::new(PeerNotifyConfigUpdateRequest {
            scope: Some(Scope::Discovery(WorkspaceSelector { selection })),
        });
        request
            .extensions_mut()
            .insert(Principal::Peer(PeerPrincipal {
                replica_id: "peer".into(),
                pod_uid: "peer-pod".into(),
            }));
        crate::config_delivery::handle_peer_notify_config_update(&state, request)
    };
    assert_eq!(
        notify(None).unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    notify(Some(Selection::Workspace("default".into()))).unwrap();
    cached_snapshot(&state, "default").await.unwrap();
    cached_snapshot(&state, "unrelated").await.unwrap();
    assert_eq!(changed.generation(), changed_before + 1);
    assert_eq!(unrelated.generation(), unrelated_before);
    assert_eq!(unrelated.index.lock().await.refreshes, unrelated_refreshes);
    notify(Some(Selection::AllWorkspaces(
        openshell_core::proto::AllWorkspaces::default(),
    )))
    .unwrap();
    assert_eq!(changed.generation(), changed_before + 2);
    assert_eq!(unrelated.generation(), unrelated_before + 1);
}

async fn populate_workspace(state: &Arc<ServerState>, workspace: &str) {
    let mut sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    let sandbox_id = format!("sandbox-{workspace}");
    let meta = sandbox.metadata.as_mut().unwrap();
    meta.id = sandbox_id.clone();
    meta.workspace = workspace.to_string();
    meta.annotations
        .remove(crate::supervisor_owner::SUPERVISOR_INSTANCE_ANNOTATION);
    let identity = crate::auth::sandbox_session::PersistedSandboxIdentity::new().unwrap();
    identity.write(&mut meta.annotations);
    state.store.put_message(&sandbox).await.unwrap();
    let mut endpoint = state
        .store
        .get_message::<ServiceEndpoint>("endpoint")
        .await
        .unwrap()
        .unwrap();
    let meta = endpoint.metadata.as_mut().unwrap();
    meta.id = format!("endpoint-{workspace}");
    meta.workspace = workspace.to_string();
    endpoint.sandbox_id = sandbox_id.clone();
    state.store.put_message(&endpoint).await.unwrap();
    let owner = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL)
        .publish_term(
            &sandbox_id,
            &format!("session-{workspace}"),
            &format!("instance-{workspace}"),
            1,
            Some(identity.auth_epoch),
            "replica",
            "local://replica",
        )
        .await
        .unwrap();
    crate::grpc::service_advertisement::test_support::shared_assignment(state, &sandbox).await;
    let config = crate::grpc::policy::build_sandbox_config_snapshot(state, &sandbox)
        .await
        .unwrap();
    let report = SupervisorServiceAdvertisement {
        service_domain: state.config.supervisor_app_listener.domain(),
        configuration_instance_id: config.configuration_instance_id,
        config_revision: config.config_revision,
        routes: config.service_routes,
        lease_sequence: 1,
    };
    accept(state, &owner, &report).await.unwrap();
}

#[tokio::test]
async fn more_than_16_populated_workspaces_hydrate_concurrently_without_thrash() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let workspaces: Vec<String> = (0..20).map(|i| format!("ws-{i:02}")).collect();
    for ws in &workspaces {
        populate_workspace(&state, ws).await;
    }

    // Concurrent cold hydration across 20 populated workspaces (exceeding the
    // old 16-slot limit and the 4-permit collections semaphore) must succeed.
    let initial =
        futures::future::try_join_all(workspaces.iter().map(|ws| cached_snapshot(&state, ws)))
            .await
            .unwrap();
    assert_eq!(initial.len(), 20);
    for snapshot in &initial {
        assert_eq!(snapshot.routes.len(), 1);
    }
    assert_eq!(state.discovery.cache.lock().unwrap().slots.len(), 20);

    let mut before = Vec::new();
    for ws in &workspaces {
        let slot = state.discovery.slot(ws);
        let refreshes = slot.index.lock().await.refreshes;
        before.push((ws.clone(), slot, refreshes));
    }

    // Repeated reads must reuse the same cached slots and incremental indexes
    // without evicting or forcing cold rebuilds.
    let repeated =
        futures::future::try_join_all(workspaces.iter().map(|ws| cached_snapshot(&state, ws)))
            .await
            .unwrap();
    for snapshot in &repeated {
        assert_eq!(snapshot.routes.len(), 1);
    }
    for (ws, old_slot, refreshes_before) in before {
        let slot = state.discovery.slot(&ws);
        assert!(Arc::ptr_eq(&old_slot, &slot));
        assert_eq!(slot.index.lock().await.refreshes, refreshes_before);
    }
}

#[tokio::test]
async fn byte_budget_evicts_stopped_slots_and_cleans_up_after_release() {
    use openshell_core::config::DiscoveryLimits;
    let (mut state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    // Combined budget is 16 * 1024 = 16_384 bytes (including SLOT_OVERHEAD_BYTES).
    Arc::get_mut(&mut state).unwrap().discovery = DiscoveryState::new(&DiscoveryLimits {
        max_workspace_cache_bytes: 1024,
        ..DiscoveryLimits::default()
    })
    .unwrap();
    let discovery = &state.discovery;
    let stopped = discovery.slot("stopped-old");
    stopped.set_cached_bytes_for_test(6000);
    stopped.set_running_for_test(false);
    discovery.record_slot_bytes("stopped-old", &stopped);
    let running = discovery.slot("running-old");
    running.set_cached_bytes_for_test(3000);
    running.set_running_for_test(true);
    discovery.record_slot_bytes("running-old", &running);
    let current = discovery.slot("current");
    current.set_cached_bytes_for_test(3000);
    current.set_running_for_test(true);
    // A simulated running worker must have a frame for the later cached read.
    current.publish(current.generation(), Ok(ServiceRouteSnapshot::default()));
    discovery.record_slot_bytes("current", &current);
    drop((stopped, running, current));

    discovery.evict_excess("current");
    {
        let cache = discovery.cache.lock().unwrap();
        assert!(!cache.slots.contains_key("stopped-old"));
        assert!(cache.slots.contains_key("running-old"));
        assert!(cache.slots.contains_key("current"));
    }

    // Temporary overshoot is allowed while all candidates remain referenced,
    // then cleaned up automatically when the caller releases its handle via
    // cached_snapshot's drop guard.
    let pinned_running = discovery.slot("running-old");
    pinned_running.set_cached_bytes_for_test(10_000);
    discovery.record_slot_bytes("running-old", &pinned_running);
    discovery.evict_excess("current");
    assert!(
        discovery
            .cache
            .lock()
            .unwrap()
            .slots
            .contains_key("running-old")
    );
    drop(pinned_running);
    cached_snapshot(&state, "current").await.unwrap();
    assert!(
        !discovery
            .cache
            .lock()
            .unwrap()
            .slots
            .contains_key("running-old")
    );
    assert!(
        discovery
            .cache
            .lock()
            .unwrap()
            .slots
            .contains_key("current")
    );
}

#[test]
fn empty_workspace_slots_charge_overhead_and_evict_under_budget() {
    use openshell_core::config::DiscoveryLimits;
    // Budget is 16 * 1024 = 16_384 bytes. Each empty slot charges
    // SLOT_OVERHEAD_BYTES (4096) + workspace name length (8) = 4104 bytes, so
    // at most 3 empty slots fit simultaneously (3 * 4104 = 12_312 <= 16_384).
    let discovery = DiscoveryState::new(&DiscoveryLimits {
        max_workspace_cache_bytes: 1024,
        ..DiscoveryLimits::default()
    })
    .unwrap();
    for i in 0..10 {
        let _ = discovery.slot(&format!("empty-{i:02}"));
    }
    let cache = discovery.cache.lock().unwrap();
    assert_eq!(cache.slots.len(), 3);
    assert!(cache.slots.contains_key("empty-07"));
    assert!(cache.slots.contains_key("empty-08"));
    assert!(cache.slots.contains_key("empty-09"));
}

#[tokio::test]
async fn warm_reads_do_not_scan_cache_below_budget_and_evict_when_over() {
    use openshell_core::config::DiscoveryLimits;
    let (mut state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    // Combined budget is 16 * 8192 = 131_072 bytes, enough for both warm sizes.
    Arc::get_mut(&mut state).unwrap().discovery = DiscoveryState::new(&DiscoveryLimits {
        max_workspace_cache_bytes: 8192,
        ..DiscoveryLimits::default()
    })
    .unwrap();

    for count in [5usize, 20usize] {
        let names: Vec<String> = (0..count)
            .map(|i| format!("empty-{count}-{i:02}"))
            .collect();
        for name in &names {
            cached_snapshot(&state, name).await.unwrap();
        }
        state.discovery.cache.lock().unwrap().scan_visits = 0;
        for name in &names {
            cached_snapshot(&state, name).await.unwrap();
        }
        assert_eq!(state.discovery.cache.lock().unwrap().scan_visits, 0);
    }

    let pinned = state.discovery.slot("empty-5-00");
    pinned.set_cached_bytes_for_test(200_000);
    state.discovery.record_slot_bytes("empty-5-00", &pinned);
    state.discovery.evict_excess("empty-5-01");
    assert!(
        state
            .discovery
            .cache
            .lock()
            .unwrap()
            .slots
            .contains_key("empty-5-00")
    );
    drop(pinned);
    cached_snapshot(&state, "empty-5-01").await.unwrap();
    let cache = state.discovery.cache.lock().unwrap();
    assert!(cache.scan_visits > 0);
    assert!(!cache.slots.contains_key("empty-5-00"));
}

#[tokio::test]
async fn emptied_index_compacts_tables_and_frame_size_is_charged() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = Index::default();
    index.refresh(&state, "default").await.unwrap();
    assert!(index.cached_bytes() > 0);

    let to_delete: Vec<(String, String)> = index
        .view
        .versions
        .values()
        .map(|v| (v.object_type.clone(), v.id.clone()))
        .collect();
    for (object_type, id) in to_delete {
        state.store.delete(&object_type, &id).await.unwrap();
    }
    index.refresh(&state, "default").await.unwrap();
    assert_eq!(index.cached_bytes(), 0);

    let slot = state.discovery.slot("default");
    slot.publish(slot.generation(), Ok(ServiceRouteSnapshot::default()));
    let empty_frame_bytes = slot.cached_bytes();
    let larger = ServiceRouteSnapshot {
        routes: (0..8)
            .map(|i| DiscoveredServiceRoute {
                workspace: "default".into(),
                sandbox: format!("sandbox-{i}"),
                name: format!("svc-{i}"),
                hostname: format!("svc-{i}.sandbox-{i}.default.example.test"),
                ..Default::default()
            })
            .collect(),
        revision: "rev-larger".into(),
    };
    slot.publish(slot.generation(), Ok(larger));
    assert!(slot.cached_bytes() > empty_frame_bytes);
}

#[tokio::test]
async fn abandoned_hydrations_skip_storage_and_stay_evictable_after_idle_timeout() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();

    tokio::time::pause();
    let stale_a = {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(20),
                cached_snapshot(&state, "stale-a"),
            )
            .await;
        })
    };
    let stale_b = {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(20),
                cached_snapshot(&state, "stale-b"),
            )
            .await;
        })
    };
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    stale_a.await.unwrap();
    stale_b.await.unwrap();

    // Queued workers hold only Weak references, so cancelled slots are evictable.
    {
        let cache = state.discovery.cache.lock().unwrap();
        assert_eq!(Arc::strong_count(&cache.slots["stale-a"].slot), 1);
        assert_eq!(Arc::strong_count(&cache.slots["stale-b"].slot), 1);
    }

    tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let live = {
        let state = state.clone();
        tokio::spawn(async move { cached_snapshot(&state, "default").await })
    };
    tokio::task::yield_now().await;
    drop(busy);
    tokio::time::resume();

    let snapshot = tokio::time::timeout(Duration::from_secs(3), live)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.routes.len(), 1);

    let first_slot = state.discovery.slot("stale-a");
    let second_slot = state.discovery.slot("stale-b");
    tokio::time::timeout(Duration::from_secs(3), async {
        while first_slot.is_running() || second_slot.is_running() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(first_slot.index.lock().await.refreshes, 0);
    assert_eq!(second_slot.index.lock().await.refreshes, 0);
}

#[tokio::test]
async fn live_reader_waiting_past_idle_timeout_still_hydrates() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();

    tokio::time::pause();
    let live = {
        let state = state.clone();
        tokio::spawn(async move { cached_snapshot(&state, "default").await })
    };
    tokio::task::yield_now().await;
    tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    drop(busy);
    tokio::time::resume();

    let snapshot = tokio::time::timeout(Duration::from_secs(3), live)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.routes.len(), 1);
}

#[tokio::test]
async fn evicted_queued_worker_exits_before_permits_release() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();

    let queued_counter = {
        let reader = tokio::time::timeout(
            Duration::from_millis(20),
            cached_snapshot(&state, "evict-me"),
        )
        .await;
        assert!(reader.is_err());
        // Fill the aggregate budget without reducing the per-workspace budget
        // needed to hydrate the populated default workspace after eviction.
        let slot = state.discovery.slot("evict-me");
        slot.set_cached_bytes_for_test(
            state.discovery.total_cache_budget() - slot_accounted_bytes("evict-me", &slot),
        );
        state.discovery.record_slot_bytes("evict-me", &slot);
        Arc::clone(&slot.queued_workers)
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        while queued_counter.load(std::sync::atomic::Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Inserting a newer slot exceeds the budget and evicts "evict-me".
    let live_slot = state.discovery.slot("default");
    assert!(
        !state
            .discovery
            .cache
            .lock()
            .unwrap()
            .slots
            .contains_key("evict-me")
    );

    // The evicted worker must exit while permits remain held.
    tokio::time::timeout(Duration::from_secs(3), async {
        while queued_counter.load(std::sync::atomic::Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    drop(live_slot);
    drop(busy);
    let snapshot = tokio::time::timeout(Duration::from_secs(3), cached_snapshot(&state, "default"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.routes.len(), 1);
}

#[tokio::test]
async fn freshness_update_and_publish_keep_frame_charge_consistent() {
    let (state, _, _) = installed_fixture().await;
    let slot = state.discovery.slot("default");
    let small = ServiceRouteSnapshot {
        routes: vec![DiscoveredServiceRoute {
            workspace: "default".into(),
            sandbox: "s".into(),
            name: "a".into(),
            hostname: "a.s.default.example.test".into(),
            ..Default::default()
        }],
        revision: "rev-1".into(),
    };
    let larger = ServiceRouteSnapshot {
        routes: (0..8)
            .map(|i| DiscoveredServiceRoute {
                workspace: "default".into(),
                sandbox: format!("sandbox-{i}"),
                name: format!("svc-{i}"),
                hostname: format!("svc-{i}.sandbox-{i}.default.example.test"),
                ..Default::default()
            })
            .collect(),
        revision: "rev-2".into(),
    };
    let larger_bytes = snapshot_bytes(&larger);

    for i in 0..50u64 {
        let generation = i * 2 + 1;
        slot.publish(generation, Ok(small.clone()));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let publish_slot = Arc::clone(&slot);
        let publish_frame = larger.clone();
        let publish_barrier = Arc::clone(&barrier);
        let pub_task = tokio::spawn(async move {
            publish_barrier.wait().await;
            publish_slot.publish(generation + 1, Ok(publish_frame));
        });
        let fresh_slot = Arc::clone(&slot);
        let fresh_frame = small.clone();
        let fresh_barrier = Arc::clone(&barrier);
        let fresh_task = tokio::spawn(async move {
            fresh_barrier.wait().await;
            fresh_slot.apply_freshness_hint(generation, "rev-1", &fresh_frame);
        });
        pub_task.await.unwrap();
        fresh_task.await.unwrap();
        state.discovery.record_slot_bytes("default", &slot);

        let stored = slot.frame.borrow().clone().unwrap();
        assert_eq!(stored.0, generation + 1);
        assert_eq!(stored.1, larger_bytes);
        assert_eq!(
            stored.1,
            frame_bytes(&stored.2),
            "frame charge must stay serialized with frame contents"
        );
        let cache = state.discovery.cache.lock().unwrap();
        assert_eq!(
            cache.accounted_bytes,
            slot_accounted_bytes("default", &slot)
        );
    }
}

#[tokio::test]
async fn expired_reader_does_not_reset_idle_clock_before_live_read() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    populate_workspace(&state, "other").await;
    let rest = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS - 1).unwrap())
        .await
        .unwrap();
    let extra = state
        .discovery
        .collections
        .clone()
        .acquire_owned()
        .await
        .unwrap();

    tokio::time::pause();
    let expired = {
        let state = state.clone();
        tokio::spawn(async move { cached_snapshot(&state, "default").await })
    };
    tokio::task::yield_now().await;
    tokio::time::advance(SNAPSHOT_TIMEOUT + Duration::from_secs(1)).await;
    assert_eq!(
        expired.await.unwrap().unwrap_err().code(),
        tonic::Code::Unavailable
    );

    let live = {
        let state = state.clone();
        tokio::spawn(async move { cached_snapshot(&state, "other").await })
    };
    tokio::task::yield_now().await;
    drop(extra);
    tokio::time::resume();

    let snapshot = tokio::time::timeout(Duration::from_secs(3), live)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.routes.len(), 1);

    let expired_slot = state.discovery.slot("default");
    tokio::time::timeout(Duration::from_secs(3), async {
        while expired_slot.is_running() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(expired_slot.index.lock().await.refreshes, 0);
    drop(rest);
}
