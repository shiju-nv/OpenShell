// SPDX-License-Identifier: Apache-2.0

//! Logical persistence operations and connection checkout, without object IDs or SQL.

use super::{PersistenceError, PersistenceResult};
use futures::FutureExt as _;
use std::future::Future;
use std::time::Instant;

pub const OPERATION_DURATION: &str = "openshell_server_database_operation_duration_seconds";
pub const POOL_WAIT: &str = "openshell_server_database_pool_acquire_duration_seconds";

pub fn describe() {
    metrics::describe_counter!(
        "openshell_server_database_operations_total",
        "Logical store calls, including cancelled calls; a call can execute multiple SQL statements."
    );
    metrics::describe_histogram!(
        OPERATION_DURATION,
        metrics::Unit::Seconds,
        "Logical store latency including connection checkout, SQL and decoding."
    );
    metrics::describe_counter!(
        "openshell_server_database_pool_acquires_total",
        "Database connection checkout attempts, including failures and cancellation."
    );
    metrics::describe_histogram!(
        POOL_WAIT,
        metrics::Unit::Seconds,
        "Connection checkout latency including connection creation and credential refresh when required."
    );
}

fn object_label(object_type: &str) -> &'static str {
    match object_type {
        "sandbox" => "sandbox",
        "sandbox_provisioning_event" => "sandbox_provisioning_event",
        "workspace" => "workspace",
        "workspace_member" => "workspace_member",
        "workspace_secret" => "workspace_secret",
        "provider" => "provider",
        "provider_profile" => "provider_profile",
        "provider_credential_refresh_state" => "provider_credential_refresh_state",
        "credential.gateway-encrypted" => "credential.gateway-encrypted",
        "sandbox_workload_template" => "sandbox_workload_template",
        "sandbox_policy" => "sandbox_policy",
        "draft_policy_chunk" => "draft_policy_chunk",
        "sandbox_settings" => "sandbox_settings",
        "gateway_settings" => "gateway_settings",
        "gateway_member" => "gateway_member",
        "supervisor_session_owner" => "supervisor_session_owner",
        "supervisor_pool_member" => "supervisor_pool_member",
        "supervisor_instance_owner" => "supervisor_instance_owner",
        "supervisor_instance_assignment" => "supervisor_instance_assignment",
        "supervisor_instance_retired" => "supervisor_instance_retired",
        "supervisor_instance_report" => "supervisor_instance_report",
        "supervisor_instance_material_candidate" => "supervisor_instance_material_candidate",
        "supervisor_pool_capacity" => "supervisor_pool_capacity",
        "supervisor_application_assignment" => "supervisor_application_assignment",
        "supervisor_service_installation" => "supervisor_service_installation",
        "service_endpoint" => "service_endpoint",
        "reconciler_lease" => "reconciler_lease",
        "warm_pool_journal" => "warm_pool_journal",
        "mutation_admission_v1" => "mutation_admission_v1",
        "mutation_admission_count_v1" => "mutation_admission_count_v1",
        "config_update_operation" => "config_update_operation",
        "sandbox_image_state" => "sandbox_image_state",
        "sandbox_ssh_identity_v1" => "sandbox_ssh_identity_v1",
        "ssh_session" => "ssh_session",
        "mixed" => "mixed",
        _ => "other",
    }
}

pub(super) fn batch_object_label<'a>(types: impl IntoIterator<Item = &'a str>) -> &'static str {
    let mut types = types.into_iter();
    match types.next() {
        Some(first) if types.all(|object_type| object_type == first) => object_label(first),
        Some(_) => "mixed",
        None => "other",
    }
}

pub fn observe<T>(
    backend: &'static str,
    operation: &'static str,
    object_type: &str,
    future: impl Future<Output = PersistenceResult<T>>,
) -> impl Future<Output = PersistenceResult<T>> {
    let mut observation = OperationTimer::new(backend, operation, object_type);
    future.inspect(move |result| observation.finish(result))
}

struct OperationTimer {
    started: Instant,
    backend: &'static str,
    operation: &'static str,
    object_type: &'static str,
    outcome: &'static str,
}

impl OperationTimer {
    fn new(backend: &'static str, operation: &'static str, object_type: &str) -> Self {
        Self {
            started: Instant::now(),
            backend,
            operation,
            object_type: object_label(object_type),
            outcome: "cancelled",
        }
    }

    fn finish<T>(&mut self, result: &PersistenceResult<T>) {
        self.outcome = match result {
            Ok(_) => "success",
            Err(PersistenceError::Conflict { .. }) => "conflict",
            Err(PersistenceError::UniqueViolation { .. }) => "unique_violation",
            Err(PersistenceError::Unavailable(_)) => "unavailable",
            Err(PersistenceError::LockTimeout(_)) => "lock_timeout",
            Err(_) => "error",
        };
    }
}

impl Drop for OperationTimer {
    fn drop(&mut self) {
        let labels = [
            ("backend", self.backend),
            ("operation", self.operation),
            ("object_type", self.object_type),
            ("outcome", self.outcome),
        ];
        metrics::counter!("openshell_server_database_operations_total", &labels).increment(1);
        metrics::histogram!(OPERATION_DURATION, &labels)
            .record(self.started.elapsed().as_secs_f64());
    }
}

pub(super) struct PoolAcquire {
    started: Instant,
    pool: &'static str,
    outcome: &'static str,
}

impl PoolAcquire {
    pub(super) fn new(pool: &'static str) -> Self {
        Self {
            started: Instant::now(),
            pool,
            outcome: "cancelled",
        }
    }

    pub(super) fn finish<T>(&mut self, result: &Result<T, sqlx::Error>, deadline_elapsed: bool) {
        self.outcome = match result {
            Ok(_) => "success",
            Err(sqlx::Error::PoolTimedOut) => "timeout",
            Err(_) if deadline_elapsed => "timeout",
            Err(sqlx::Error::PoolClosed) => "closed",
            Err(_) => "error",
        };
    }
}

impl Drop for PoolAcquire {
    fn drop(&mut self) {
        let labels = [("pool", self.pool), ("outcome", self.outcome)];
        metrics::counter!("openshell_server_database_pool_acquires_total", &labels).increment(1);
        metrics::histogram!(POOL_WAIT, &labels).record(self.started.elapsed().as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_metrics::MetricsCapture;
    use crate::persistence::object_view::ObjectView;
    use crate::persistence::{AtomicWrite, ObjectListQuery, Store, WriteCondition};

    fn assert_operation(
        capture: &MetricsCapture,
        operation: &str,
        object_type: &str,
        outcome: &str,
        count: i64,
    ) {
        let labels = format!(
            "{{backend=\"sqlite\",operation=\"{operation}\",object_type=\"{object_type}\",outcome=\"{outcome}\"}}"
        );
        for metric in [
            "openshell_server_database_operations_total",
            "openshell_server_database_operation_duration_seconds_count",
        ] {
            assert_eq!(capture.value(&format!("{metric}{labels}")), Some(count));
        }
    }

    fn create(object_type: &str, id: &str) -> AtomicWrite {
        AtomicWrite::Create {
            object_type: object_type.into(),
            id: id.into(),
            name: id.into(),
            workspace: String::new(),
            payload: b"{}".to_vec(),
        }
    }

    #[tokio::test]
    async fn maintenance_batches_only_observe_nonempty_database_work() {
        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        for _ in 0..2 {
            assert!(store.existing_ids("sandbox", &[]).await.unwrap().is_empty());
            assert!(
                store
                    .object_stamps("sandbox", "", &[])
                    .await
                    .unwrap()
                    .is_empty()
            );
            store.list_by_type("ssh_session", 100, 0).await.unwrap();
            assert_eq!(store.delete_many("ssh_session", &[]).await.unwrap(), 0);
        }
        assert_operation(&capture, "list_by_type", "ssh_session", "success", 2);
        let rendered = capture.render();
        for operation in ["existing_ids", "object_stamps", "delete_many"] {
            assert!(!rendered.contains(&format!("operation=\"{operation}\"")));
        }

        store
            .put("sandbox", "id", "name", "", b"{}", None)
            .await
            .unwrap();
        assert_eq!(
            store
                .object_stamps("sandbox", "", &["name".into()])
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .existing_ids("sandbox", &["id".into()])
                .await
                .unwrap()
                .contains("id")
        );
        assert_eq!(
            store.delete_many("sandbox", &["id".into()]).await.unwrap(),
            1
        );
        for operation in ["existing_ids", "object_stamps", "delete_many"] {
            assert_operation(&capture, operation, "sandbox", "success", 1);
        }
        store.close_for_test().await;
        assert!(store.existing_ids("sandbox", &[]).await.unwrap().is_empty());
        assert!(
            store
                .object_stamps("sandbox", "", &[])
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.delete_many("ssh_session", &[]).await.unwrap(), 0);
        for operation in ["existing_ids", "object_stamps", "delete_many"] {
            assert_operation(&capture, operation, "sandbox", "success", 1);
        }
    }

    #[tokio::test]
    async fn handled_unspanned_store_errors_leave_the_caller_span_unmarked() {
        use tracing::Instrument as _;

        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        store.close_for_test().await;
        let traced = crate::otel_tracing::test_exporter::install_traced();
        async {
            assert!(
                store
                    .expired_supervisor_retirements(0, None, 10)
                    .await
                    .is_err()
            );
            assert!(
                store
                    .list_object_page("sandbox", ObjectListQuery::AllWorkspaces, None, 10)
                    .await
                    .is_err()
            );
            assert!(
                store
                    .list_with_membership("sandbox", "workspace_member", "member", 10, 0)
                    .await
                    .is_err()
            );
            assert!(
                store
                    .list_with_membership_and_selector(
                        "sandbox",
                        "workspace_member",
                        "member",
                        "env=prod",
                        10,
                        0
                    )
                    .await
                    .is_err()
            );
        }
        .instrument(tracing::info_span!(
            "handled_store_errors",
            otel.status_code = tracing::field::Empty
        ))
        .await;
        let span = traced.span_named("handled_store_errors");
        assert!(!matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        for (operation, object_type) in [
            (
                "expired_supervisor_retirements",
                "supervisor_instance_retired",
            ),
            ("list_object_page", "sandbox"),
            ("list_with_membership", "sandbox"),
            ("list_with_membership_and_selector", "sandbox"),
        ] {
            assert_operation(&capture, operation, object_type, "error", 1);
        }
    }

    #[tokio::test]
    async fn policy_and_draft_operations_record_once_with_their_object_types() {
        use crate::persistence::{DraftChunkRecord, PolicyRecord};
        use crate::policy_store::{AtomicPolicyRevisionWrite, PolicyStoreExt};
        use openshell_core::proto::{Sandbox, SandboxPolicy, SandboxSpec};
        use prost::Message as _;

        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        let sandbox = Sandbox {
            metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
                id: "sandbox".into(),
                name: "sandbox".into(),
                workspace: "default".into(),
                ..Default::default()
            }),
            spec: Some(SandboxSpec::default()),
            ..Default::default()
        };
        store.put_message(&sandbox).await.unwrap();
        let record = PolicyRecord {
            id: "initial".into(),
            sandbox_id: "sandbox".into(),
            version: 1,
            policy_payload: SandboxPolicy::default().encode_to_vec(),
            status: "loaded".into(),
            ..Default::default()
        };
        let write = AtomicPolicyRevisionWrite {
            id: "atomic".into(),
            sandbox_id: "sandbox".into(),
            workspace: "default".into(),
            version: 3,
            policy_payload: record.policy_payload.clone(),
            policy_hash: String::new(),
            provenance: std::collections::HashMap::new(),
            annotations: std::collections::HashMap::new(),
            expected_resource_version: 0,
            backfill_policy: None,
        };
        let chunk = DraftChunkRecord {
            id: "draft".into(),
            sandbox_id: "sandbox".into(),
            status: "pending".into(),
            ..Default::default()
        };
        macro_rules! check {
            ($method:ident($($arg:expr),*), $object_type:literal) => {
                let _ = store.$method($($arg),*).await.unwrap();
                assert_operation(&capture, stringify!($method), $object_type, "success", 1);
            };
        }
        check!(
            put_initial_policy_revision(&record, "default"),
            "sandbox_policy"
        );
        check!(
            put_policy_revision(
                "revision",
                "sandbox",
                "default",
                2,
                &record.policy_payload,
                "hash"
            ),
            "sandbox_policy"
        );
        check!(put_policy_revision_atomic(&write), "sandbox_policy");
        check!(get_latest_policy("sandbox"), "sandbox_policy");
        check!(get_latest_loaded_policy("sandbox"), "sandbox_policy");
        check!(get_policy_by_version("sandbox", 1), "sandbox_policy");
        check!(list_policies("sandbox", 10, 0), "sandbox_policy");
        check!(list_policies_before("sandbox", 10, None), "sandbox_policy");
        check!(
            update_policy_status("sandbox", 3, "loaded", None, None),
            "sandbox_policy"
        );
        check!(supersede_older_policies("sandbox", 3), "sandbox_policy");
        check!(
            put_draft_chunk(&chunk, None, "default"),
            "draft_policy_chunk"
        );
        check!(get_draft_chunk("draft"), "draft_policy_chunk");
        check!(list_draft_chunks("sandbox", None), "draft_policy_chunk");
        check!(update_draft_chunk_evaluation(&chunk), "draft_policy_chunk");
        check!(
            update_draft_chunk_evaluation_if_unchanged(&chunk, &chunk),
            "draft_policy_chunk"
        );
        check!(
            update_draft_chunk_status("draft", "pending", None, None),
            "draft_policy_chunk"
        );
        check!(
            conditionally_reject_draft_chunk("draft", 1, "reason"),
            "draft_policy_chunk"
        );
        check!(get_draft_version("sandbox"), "draft_policy_chunk");
        check!(
            delete_draft_chunks("sandbox", "rejected"),
            "draft_policy_chunk"
        );

        let Store::Sqlite(backend) = &store else {
            unreachable!()
        };
        let connection = backend.pool.acquire().await.unwrap();
        {
            let read = store.get_latest_policy("sandbox");
            tokio::pin!(read);
            assert!(futures::poll!(read.as_mut()).is_pending());
        }
        assert_operation(
            &capture,
            "get_latest_policy",
            "sandbox_policy",
            "cancelled",
            1,
        );
        drop(connection);
        store.close_for_test().await;
        assert!(store.get_latest_policy("sandbox").await.is_err());
        assert!(store.list_draft_chunks("sandbox", None).await.is_err());
        assert_operation(&capture, "get_latest_policy", "sandbox_policy", "error", 1);
        assert_operation(
            &capture,
            "list_draft_chunks",
            "draft_policy_chunk",
            "error",
            1,
        );
    }

    #[tokio::test]
    async fn store_metrics_classify_results_and_bound_labels() {
        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        store
            .get("supervisor_session_owner", "secret-object-id")
            .await
            .unwrap();
        store
            .get("unbounded-user-input", "another-secret-id")
            .await
            .unwrap();
        store
            .put_if(
                "sandbox",
                "sandbox-id",
                "sandbox",
                "",
                b"{}",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .put_if(
                    "sandbox",
                    "sandbox-id",
                    "sandbox",
                    "",
                    b"{}",
                    None,
                    WriteCondition::MatchResourceVersion(999)
                )
                .await,
            Err(PersistenceError::Conflict { .. })
        ));
        store.close_for_test().await;
        assert!(store.get("sandbox", "missing").await.is_err());
        let rendered = capture.render();
        for value in [
            "supervisor_session_owner",
            "other",
            "conflict",
            "success",
            "error",
        ] {
            assert!(rendered.contains(value), "{value}: {rendered}");
        }
        for secret in [
            "secret-object-id",
            "another-secret-id",
            "unbounded-user-input",
        ] {
            assert!(!rendered.contains(secret));
        }
    }

    #[tokio::test]
    async fn keyset_reads_record_success_failure_and_cancellation_once() {
        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        store
            .put("sandbox", "sandbox-id", "sandbox", "", b"{}", None)
            .await
            .unwrap();
        let records = store
            .collect_records("sandbox", ObjectListQuery::AllWorkspaces)
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_operation(&capture, "list_object_page", "sandbox", "success", 1);

        let Store::Sqlite(backend) = &store else {
            unreachable!()
        };
        let connection = backend.pool.acquire().await.unwrap();
        {
            let read = store.list_object_page("sandbox", ObjectListQuery::AllWorkspaces, None, 10);
            tokio::pin!(read);
            assert!(futures::poll!(read.as_mut()).is_pending());
        }
        assert_operation(&capture, "list_object_page", "sandbox", "cancelled", 1);
        drop(connection);
        store.close_for_test().await;
        assert!(
            store
                .list_object_page("sandbox", ObjectListQuery::AllWorkspaces, None, 10)
                .await
                .is_err()
        );
        assert_operation(&capture, "list_object_page", "sandbox", "error", 1);
        assert!(!capture.render().contains("operation=\"collect_records\""));
    }

    #[tokio::test]
    async fn empty_view_refreshes_only_record_the_inventory_query() {
        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        let mut workspace = ObjectView::default();
        let mut authority = ObjectView::default();
        for _ in 0..2 {
            assert!(
                workspace
                    .synchronize(&store, "empty", &["sandbox"], 1024 * 1024)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                authority
                    .synchronize_named(&store, &[], 1024 * 1024)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        store.close_for_test().await;
        assert!(
            store
                .object_versions("empty", &[], 1024 * 1024)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .named_object_versions(&[], 1024 * 1024)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .object_records(&[], 1024 * 1024)
                .await
                .unwrap()
                .is_empty()
        );
        assert_operation(&capture, "object_versions", "sandbox", "success", 2);
        let rendered = capture.render();
        for operation in ["named_object_versions", "object_records"] {
            assert!(!rendered.contains(&format!("operation=\"{operation}\"")));
        }
        assert!(!rendered.contains("object_type=\"other\""));
    }

    #[tokio::test]
    async fn nonempty_view_reads_record_failure_and_cancellation() {
        fn cancel_pending(future: impl Future) {
            let mut future = std::pin::pin!(future);
            let mut context = std::task::Context::from_waker(futures::task::noop_waker_ref());
            assert!(future.as_mut().poll(&mut context).is_pending());
        }

        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        let Store::Sqlite(backend) = &store else {
            unreachable!()
        };
        let connection = backend.pool.acquire().await.unwrap();
        let names = [("sandbox", "missing".into())];
        cancel_pending(store.object_versions("empty", &["sandbox"], 1024 * 1024));
        cancel_pending(store.named_object_versions(&names, 1024 * 1024));
        cancel_pending(store.object_records(&["missing"], 1024 * 1024));
        for (operation, object_type) in [
            ("object_versions", "sandbox"),
            ("named_object_versions", "sandbox"),
            ("object_records", "mixed"),
        ] {
            assert_operation(&capture, operation, object_type, "cancelled", 1);
        }
        drop(connection);
        store.close_for_test().await;
        assert!(
            store
                .object_versions("empty", &["sandbox"], 1024 * 1024)
                .await
                .is_err()
        );
        assert!(
            store
                .named_object_versions(&names, 1024 * 1024)
                .await
                .is_err()
        );
        assert!(
            store
                .object_records(&["missing"], 1024 * 1024)
                .await
                .is_err()
        );
        for (operation, object_type) in [
            ("object_versions", "sandbox"),
            ("named_object_versions", "sandbox"),
            ("object_records", "mixed"),
        ] {
            assert_operation(&capture, operation, object_type, "error", 1);
        }
    }

    #[tokio::test]
    async fn object_view_and_image_queries_record_backend_calls() {
        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        store
            .put(
                "supervisor_session_owner",
                "sandbox-id",
                "sandbox",
                "",
                b"{}",
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .object_versions("", &["supervisor_session_owner"], 1024 * 1024)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .named_object_versions(
                    &[("supervisor_session_owner", "sandbox".into())],
                    1024 * 1024
                )
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .object_records(&["sandbox-id"], 1024 * 1024)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .get_sandbox_image_state("sandbox-id")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .list_pending_sandbox_update_ids(None, 10)
                .await
                .unwrap()
                .is_empty()
        );
        for (operation, object_type) in [
            ("object_versions", "supervisor_session_owner"),
            ("named_object_versions", "supervisor_session_owner"),
            ("object_records", "mixed"),
            ("get_sandbox_image_state", "sandbox_image_state"),
            ("list_pending_sandbox_update_ids", "sandbox_image_state"),
        ] {
            assert_operation(&capture, operation, object_type, "success", 1);
        }
        store.close_for_test().await;
        assert!(store.get_sandbox_image_state("sandbox-id").await.is_err());
        assert_operation(
            &capture,
            "get_sandbox_image_state",
            "sandbox_image_state",
            "error",
            1,
        );
    }

    #[tokio::test]
    async fn built_in_types_and_atomic_batch_scopes_remain_distinct() {
        let capture = MetricsCapture::install();
        let store = super::super::test_store().await;
        for object_type in [
            "workspace_member",
            "workspace_secret",
            "sandbox_workload_template",
            "provider_profile",
            "provider_credential_refresh_state",
            "ssh_session",
            "mutation_admission_count_v1",
            "credential.gateway-encrypted",
        ] {
            store
                .put(object_type, object_type, object_type, "", b"{}", None)
                .await
                .unwrap();
            assert_operation(&capture, "put", object_type, "success", 1);
        }
        store
            .write_atomically(&[create("sandbox", "single-a"), create("sandbox", "single-b")])
            .await
            .unwrap();
        assert_operation(&capture, "write_atomically", "sandbox", "success", 1);
        store
            .write_atomically(&[
                create("sandbox", "mixed-a"),
                create("workspace_secret", "mixed-b"),
            ])
            .await
            .unwrap();
        assert_operation(&capture, "write_atomically", "mixed", "success", 1);
        store
            .write_atomically(&[create("custom-unknown-type", "unknown")])
            .await
            .unwrap();
        assert_operation(&capture, "write_atomically", "other", "success", 1);
        store.write_atomically(&[]).await.unwrap();
        assert_operation(&capture, "write_atomically", "other", "success", 2);
        assert!(!capture.render().contains("custom-unknown-type"));
    }

    #[test]
    fn pool_metrics_include_failed_and_cancelled_acquisitions() {
        let capture = MetricsCapture::install();
        drop(PoolAcquire::new("data"));
        let mut attempt = PoolAcquire::new("mutation_lock");
        attempt.finish::<()>(&Err(sqlx::Error::PoolTimedOut), false);
        drop(attempt);
        let rendered = capture.render();
        assert!(rendered.contains("pool=\"data\",outcome=\"cancelled\""));
        assert!(rendered.contains("pool=\"mutation_lock\",outcome=\"timeout\""));
    }
}
