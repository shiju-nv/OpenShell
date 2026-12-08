// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::persistence::WriteCondition;

#[tokio::test]
async fn named_authority_views_scope_batch_and_refresh_records() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    assert_scoped_authority(&store).await;
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_named_authority_views_scope_batch_and_refresh_records() {
    let schema = crate::persistence::test_postgres::TestSchema::create("authority_view").await;
    let store = schema.connect_store().await;
    assert_scoped_authority(&store).await;
    store.close().await;
    schema.drop_schema().await;
}

async fn assert_scoped_authority(store: &Store) {
    let count = super::super::EXISTING_IDS_BATCH_SIZE;
    let mut names = Vec::new();
    for n in 0..count {
        let name = format!("sandbox-{n}");
        store
            .put_if(
                "supervisor_session_owner",
                &format!("owner-{n}"),
                &name,
                "",
                b"owner",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
        names.push(("supervisor_session_owner", name));
    }
    for (kind, workspace, id) in [
        ("supervisor_instance_owner", "", "unrelated-type"),
        ("supervisor_session_owner", "team-a", "unrelated-workspace"),
    ] {
        store
            .put_if(
                kind,
                id,
                "sandbox-0",
                workspace,
                b"other",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
    }
    let mut view = ObjectView::default();
    view.synchronize(
        store,
        "empty",
        &["supervisor_session_owner"],
        32 * 1024 * 1024,
    )
    .await
    .unwrap();
    assert!(view.records.is_empty());
    view.synchronize_named(store, &names, 32 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), count);

    store
        .delete("supervisor_session_owner", "owner-0")
        .await
        .unwrap();
    store
        .put_if(
            "supervisor_session_owner",
            "replacement",
            "sandbox-0",
            "",
            b"new owner",
            None,
            WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    store
        .delete("supervisor_session_owner", "owner-1")
        .await
        .unwrap();
    view.synchronize_named(store, &names, 32 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), count - 1);
    assert!(!view.records.contains_key("owner-0"));
    assert_eq!(
        view.named_record("supervisor_session_owner", "", "sandbox-0")
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"new owner"
    );
    assert!(
        view.named_record("supervisor_session_owner", "", "sandbox-1")
            .await
            .unwrap()
            .is_none()
    );

    view.synchronize_named(store, &names[..1], 32 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), 1);
    view.synchronize_named(store, &[], 32 * 1024 * 1024)
        .await
        .unwrap();
    assert!(view.records.is_empty());
    assert!(view.versions.is_empty());
    assert!(
        view.named_record("supervisor_session_owner", "", "sandbox-0")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn bounded_views_reject_oversized_inventory_payloads_and_labels_without_mutating() {
    let store = Store::connect("sqlite::memory:").await.unwrap();
    assert_bounded_views(&store).await;
}

#[tokio::test]
#[ignore = "requires OPENSHELL_TEST_POSTGRES_URL; mise run test:rust:postgres"]
async fn postgres_bounded_views_reject_oversized_inventory_payloads_and_labels_without_mutating() {
    let schema = crate::persistence::test_postgres::TestSchema::create("bounded_view").await;
    let store = schema.connect_store().await;
    assert_bounded_views(&store).await;
    store.close().await;
    schema.drop_schema().await;
}

async fn assert_bounded_views(store: &Store) {
    let mut view = ObjectView::default();
    store
        .put_if(
            "service_endpoint",
            "small",
            "small",
            "team",
            b"small",
            None,
            WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    view.synchronize(store, "team", &["service_endpoint"], 4096)
        .await
        .unwrap();
    let original = view.cache_bytes();
    // Each field of the view, including labels and undeployed declarations,
    // consumes the same budget; a small response alone cannot bound the cache.
    for (payload, labels) in [
        (vec![0; 8192], None),
        (
            b"small".to_vec(),
            Some(format!("{{\"label\":\"{}\"}}", "🦀".repeat(2048))),
        ),
        (
            b"small".to_vec(),
            Some(format!("{{\"label\":\"{}\"}}", "x".repeat(8192))),
        ),
    ] {
        store
            .put_if(
                "service_endpoint",
                "large",
                "large",
                "team",
                &payload,
                labels.as_deref(),
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
        assert!(matches!(
            view.synchronize(store, "team", &["service_endpoint"], 4096)
                .await,
            Err(super::super::PersistenceError::ViewCapacity)
        ));
        // Also exercise the fetch-side guard: a record can grow after its
        // header was inventoried, so inventory admission alone is insufficient.
        assert!(matches!(
            store.object_records(&["large"], 4096).await,
            Err(super::super::PersistenceError::ViewCapacity)
        ));
        assert_eq!(view.cache_bytes(), original);
        assert_eq!(view.records.len(), 1);
        store.delete("service_endpoint", "large").await.unwrap();
    }
    for n in 0..8 {
        store
            .put_if(
                "service_endpoint",
                &format!("tiny-{n}"),
                &format!("tiny-{n}"),
                "team",
                b"",
                None,
                WriteCondition::MustCreate,
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        view.synchronize(store, "team", &["service_endpoint"], 4096)
            .await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
    assert_eq!(view.records.len(), 1);
    view.synchronize(store, "team", &["service_endpoint"], 32 * 1024)
        .await
        .unwrap();
    assert_eq!(view.records.len(), 9);
    // Named, globally stored authority uses the same bounded path.
    store
        .put_if(
            "supervisor_session_owner",
            "owner",
            "sandbox",
            "",
            &vec![0; 8192],
            None,
            WriteCondition::MustCreate,
        )
        .await
        .unwrap();
    let mut authority = ObjectView::default();
    assert!(matches!(
        authority
            .synchronize_named(
                store,
                &[("supervisor_session_owner", "sandbox".into())],
                4096
            )
            .await,
        Err(super::super::PersistenceError::ViewCapacity)
    ));
    assert!(authority.records.is_empty());
}
