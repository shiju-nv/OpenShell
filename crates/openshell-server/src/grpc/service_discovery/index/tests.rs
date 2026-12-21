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
    let slot = state.discovery.slot("default").unwrap();
    let first = slot.index.lock().await.refreshes;
    let mut frame = slot.frame.borrow().clone().unwrap();
    frame.1.as_mut().unwrap().routes[0].expires_at =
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
        state.discovery.slot("default").unwrap().generation(),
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
    let before = state.discovery.slot("default").unwrap().generation();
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
    assert_eq!(
        state.discovery.slot("default").unwrap().generation(),
        before
    );
    request
        .extensions_mut()
        .insert(Principal::Peer(PeerPrincipal {
            replica_id: "other".into(),
            pod_uid: "other-pod".into(),
        }));
    crate::config_delivery::handle_peer_notify_config_update(&state, request).unwrap();
    assert_eq!(
        state.discovery.slot("default").unwrap().generation(),
        before + 1
    );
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
    let slot = state.discovery.slot("default").unwrap();
    let busy = state
        .discovery
        .collections
        .clone()
        .acquire_many_owned(u32::try_from(MAX_COLLECTIONS).unwrap())
        .await
        .unwrap();
    state.discovery.invalidate(Some("default"));
    let admitted = state.discovery.slot("default").unwrap().generation();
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
    let slot = state.discovery.slot("default").unwrap();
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
    let slot = state.discovery.slot("default").unwrap();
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
    let changed = state.discovery.slot("default").unwrap();
    let unrelated = state.discovery.slot("unrelated").unwrap();
    let changed_before = changed.generation();
    let unrelated_before = unrelated.generation();
    let unrelated_refreshes = unrelated.index.lock().await.refreshes;
    crate::config_delivery::publish_sandbox(&state, "sandbox");
    crate::config_delivery::publish_provider(&state, "default", "provider");
    crate::config_delivery::publish_workspace(&state, "default");
    assert_eq!(changed.generation(), changed_before);
    assert_eq!(unrelated.generation(), unrelated_before);
    let cached = state.discovery.cache.lock().unwrap().len();
    state.discovery.invalidate(Some("not-cached"));
    assert_eq!(state.discovery.cache.lock().unwrap().len(), cached);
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
