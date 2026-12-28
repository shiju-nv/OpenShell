// SPDX-License-Identifier: Apache-2.0

//! Small, shared outbox for driver events which precede supervisor ownership.
//! Sandbox-row locks serialize appends with deletion. The foreign key also
//! covers bulk/workspace deletion and prevents a delayed event resurrecting data.

use super::{PersistenceError, PersistenceResult, Store, current_time_ms, map_db_error, metrics};
use openshell_core::proto::PlatformEvent;
use prost::Message;

pub const EVENT_ID_KEY: &str = "openshell.provisioning_event_id";
pub const MAX_EVENTS: i64 = 50;
const MAX_EVENT_BYTES: usize = 8 * 1024;
const RETENTION_MS: i64 = 60 * 60 * 1000;
const HANDOFF_GRACE_MS: i64 = 60 * 1000;

#[derive(Debug)]
pub struct JournalEvent {
    pub sequence: i64,
    pub event: PlatformEvent,
}

// Both engines accept numbered $ parameters. Expand the body separately so
// sqlx retains each engine's concrete transaction and row types.
macro_rules! backend {
    ($store:expr, |$tx:ident| $body:block) => {
        match $store {
            Store::Sqlite(store) => {
                let mut $tx = store
                    .pool
                    .begin_with("BEGIN IMMEDIATE")
                    .await
                    .map_err(|e| map_db_error(&e))?;
                $body
            }
            Store::Postgres(store) => {
                let mut $tx = store.pool.begin().await.map_err(|e| map_db_error(&e))?;
                $body
            }
        }
    };
}

impl Store {
    /// Returns false for a deleted/deleting sandbox. Only platform events enter
    /// this bounded outbox; workload and gateway tracing logs never do.
    pub(crate) async fn journal_provisioning_event(
        &self,
        sandbox_id: &str,
        event: &PlatformEvent,
    ) -> PersistenceResult<bool> {
        metrics::observe(self.backend_name(), "journal_append", "sandbox_provisioning_event", async {
            let mut event = event.clone();
            event.metadata.remove(EVENT_ID_KEY);
            let payload = event.encode_to_vec();
            if payload.len() > MAX_EVENT_BYTES {
                return Err(PersistenceError::Encode("provisioning event exceeds 8 KiB".into()));
            }
            // Native driver watches may report the same event on several
            // gateway replicas. Hash a canonical representation (protobuf maps
            // have no encoding order) so those copies share one journal ID.
            let metadata: std::collections::BTreeMap<_, _> = event.metadata.drain().collect();
            let canonical = serde_json::to_vec(&(event.encode_to_vec(), metadata))
                .map_err(|e| PersistenceError::Encode(e.to_string()))?;
            let key = openshell_crypto::sha256(&canonical).map_err(|e| PersistenceError::Encode(e.to_string()))?;
            let now = current_time_ms();
            let lock_sql = if matches!(self, Self::Postgres(_)) {
                "SELECT payload FROM objects WHERE object_type = 'sandbox' AND id = $1 FOR UPDATE"
            } else {
                "SELECT payload FROM objects WHERE object_type = 'sandbox' AND id = $1"
            };
            backend!(self, |tx| {
                let sandbox = sqlx::query_scalar::<_, Vec<u8>>(lock_sql)
                    .bind(sandbox_id).fetch_optional(&mut *tx).await.map_err(|e| map_db_error(&e))?;
                let Some(sandbox) = sandbox else { return Ok(false); };
                let sandbox = openshell_core::proto::Sandbox::decode(sandbox.as_slice())
                    .map_err(|e| PersistenceError::Decode(e.to_string()))?;
                if sandbox.metadata.as_ref().is_some_and(|m| m.deletion_time.is_some())
                    || sandbox.phase() == openshell_core::proto::SandboxPhase::Deleting as i32
                { return Ok(false); }
                let inserted = sqlx::query("INSERT INTO sandbox_provisioning_events (sandbox_id, payload, expires_at_ms, event_key) VALUES ($1, $2, $3, $4) ON CONFLICT (sandbox_id, event_key) DO NOTHING")
                    .bind(sandbox_id).bind(&payload).bind(now + RETENTION_MS).bind(key.as_slice())
                    .execute(&mut *tx).await.map_err(|e| map_db_error(&e))?.rows_affected();
                let removed = sqlx::query("DELETE FROM sandbox_provisioning_events WHERE sandbox_id = $1 AND (expires_at_ms <= $2 OR sequence NOT IN (SELECT sequence FROM sandbox_provisioning_events WHERE sandbox_id = $1 ORDER BY sequence DESC LIMIT $3))")
                    .bind(sandbox_id).bind(now).bind(MAX_EVENTS)
                    .execute(&mut *tx).await.map_err(|e| map_db_error(&e))?.rows_affected();
                tx.commit().await.map_err(|e| map_db_error(&e))?;
                ::metrics::counter!("openshell_provisioning_journal_events_total", "outcome" => if inserted == 0 { "duplicate" } else { "retained" }).increment(1);
                ::metrics::counter!("openshell_provisioning_journal_trimmed_total").increment(removed);
                Ok(true)
            })
        }).await
    }

    pub(crate) async fn provisioning_events(
        &self,
        sandbox_id: &str,
    ) -> PersistenceResult<Vec<JournalEvent>> {
        use sqlx::Row as _;
        metrics::observe(self.backend_name(), "journal_read", "sandbox_provisioning_event", async {
            let now = current_time_ms();
            macro_rules! read {
                ($pool:expr) => {{
                    let rows = sqlx::query("SELECT sequence, payload FROM sandbox_provisioning_events WHERE sandbox_id = $1 AND expires_at_ms > $2 ORDER BY sequence LIMIT $3")
                        .bind(sandbox_id).bind(now).bind(MAX_EVENTS).fetch_all($pool).await.map_err(|e| map_db_error(&e))?;
                    rows.into_iter().map(|row| {
                        let sequence: i64 = row.get("sequence");
                        let payload: Vec<u8> = row.get("payload");
                        let mut event = PlatformEvent::decode(payload.as_slice()).map_err(|e| PersistenceError::Decode(e.to_string()))?;
                        event.metadata.insert(EVENT_ID_KEY.into(), sequence.to_string());
                        Ok(JournalEvent { sequence, event })
                    }).collect()
                }};
            }
            match self { Self::Sqlite(s) => read!(&s.pool), Self::Postgres(s) => read!(&s.pool) }
        }).await
    }

    /// Only called after the supervisor has synced the imported batch to disk.
    pub(crate) async fn acknowledge_provisioning_events(
        &self,
        sandbox_id: &str,
        through: i64,
    ) -> PersistenceResult<()> {
        metrics::observe(self.backend_name(), "journal_ack", "sandbox_provisioning_event", async {
            let expiry = current_time_ms() + HANDOFF_GRACE_MS;
            macro_rules! ack {
                ($pool:expr) => {
                    sqlx::query("UPDATE sandbox_provisioning_events SET handed_off = TRUE, expires_at_ms = CASE WHEN expires_at_ms < $3 THEN expires_at_ms ELSE $3 END WHERE sandbox_id = $1 AND sequence <= $2 AND handed_off = FALSE")
                        .bind(sandbox_id).bind(through).bind(expiry).execute($pool).await.map_err(|e| map_db_error(&e))?
                };
            }
            match self { Self::Sqlite(s) => { ack!(&s.pool); }, Self::Postgres(s) => { ack!(&s.pool); } }
            Ok(())
        }).await
    }

    /// Bounded sweep; only pending outboxes need supervisor lookups or relays.
    pub(crate) async fn pending_provisioning_journals(
        &self,
        after: &str,
    ) -> PersistenceResult<Vec<String>> {
        metrics::observe(self.backend_name(), "journal_pending", "sandbox_provisioning_event", async {
            macro_rules! pending {
                ($pool:expr) => {{
                    sqlx::query("DELETE FROM sandbox_provisioning_events WHERE sequence IN (SELECT sequence FROM sandbox_provisioning_events WHERE expires_at_ms <= $1 LIMIT 256)")
                        .bind(current_time_ms()).execute($pool).await.map_err(|e| map_db_error(&e))?;
                    sqlx::query_scalar::<_, String>("SELECT sandbox_id FROM sandbox_provisioning_events WHERE handed_off = FALSE AND sandbox_id > $1 GROUP BY sandbox_id ORDER BY sandbox_id LIMIT 64")
                        .bind(after).fetch_all($pool).await.map_err(|e| map_db_error(&e))
                }};
            }
            match self { Self::Sqlite(s) => pending!(&s.pool), Self::Postgres(s) => pending!(&s.pool) }
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::{Sandbox, datamodel::v1::ObjectMeta};

    async fn seed(store: &Store) {
        store
            .put_message(&Sandbox {
                metadata: Some(ObjectMeta {
                    id: "journal-test".into(),
                    name: "journal-test".into(),
                    workspace: "default".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    async fn exercise(store: &Store) {
        seed(store).await;
        let event = PlatformEvent {
            reason: "Pulling".into(),
            ..Default::default()
        };
        for i in 0..MAX_EVENTS + 3 {
            let event = PlatformEvent {
                message: i.to_string(),
                ..event.clone()
            };
            assert!(
                store
                    .journal_provisioning_event("journal-test", &event)
                    .await
                    .unwrap()
            );
        }
        let rows = store.provisioning_events("journal-test").await.unwrap();
        assert_eq!(rows.len(), usize::try_from(MAX_EVENTS).unwrap());
        assert!(rows.windows(2).all(|w| w[0].sequence < w[1].sequence));
        assert!(
            rows.iter()
                .all(|r| r.event.metadata[EVENT_ID_KEY] == r.sequence.to_string())
        );
        let last = rows.last().unwrap().sequence;
        store
            .acknowledge_provisioning_events("journal-test", last)
            .await
            .unwrap();
        assert_eq!(
            store
                .provisioning_events("journal-test")
                .await
                .unwrap()
                .len(),
            usize::try_from(MAX_EVENTS).unwrap()
        );
        assert!(
            store
                .pending_provisioning_journals("")
                .await
                .unwrap()
                .is_empty()
        );
        store.delete("sandbox", "journal-test").await.unwrap();
        assert!(
            store
                .provisioning_events("journal-test")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            !store
                .journal_provisioning_event("journal-test", &event)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn sqlite_bounds_acknowledgement_and_delete_cascade() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        exercise(&store).await;
    }

    #[tokio::test]
    async fn independent_gateways_observe_the_same_journal() {
        let root = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            root.path().join("gateway.db").display()
        );
        let a = Store::connect(&url).await.unwrap();
        let b = Store::connect(&url).await.unwrap();
        seed(&a).await;
        let mut event = PlatformEvent {
            reason: "Scheduled".into(),
            ..Default::default()
        };
        event.metadata.insert(EVENT_ID_KEY.into(), "forged".into());
        a.journal_provisioning_event("journal-test", &event)
            .await
            .unwrap();
        b.journal_provisioning_event("journal-test", &event)
            .await
            .unwrap();
        let observed = b.provisioning_events("journal-test").await.unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].event.reason, "Scheduled");
        assert_ne!(observed[0].event.metadata[EVENT_ID_KEY], "forged");
        b.delete("sandbox", "journal-test").await.unwrap();
        assert!(
            !a.journal_provisioning_event("journal-test", &event)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn oversize_deleting_expired_and_acknowledged_outboxes_are_bounded() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        seed(&store).await;
        let mut event = PlatformEvent {
            reason: "Pulling".into(),
            message: "x".repeat(MAX_EVENT_BYTES),
            ..Default::default()
        };
        assert!(
            store
                .journal_provisioning_event("journal-test", &event)
                .await
                .is_err()
        );
        event.message.clear();
        store
            .journal_provisioning_event("journal-test", &event)
            .await
            .unwrap();
        let first = store.provisioning_events("journal-test").await.unwrap()[0].sequence;
        event.reason = "Pulled".into();
        store
            .journal_provisioning_event("journal-test", &event)
            .await
            .unwrap();
        // A stale acknowledgement cannot erase a concurrently appended event.
        store
            .acknowledge_provisioning_events("journal-test", first)
            .await
            .unwrap();
        assert_eq!(
            store.pending_provisioning_journals("").await.unwrap(),
            ["journal-test"]
        );
        if let Store::Sqlite(s) = &store {
            sqlx::query("UPDATE sandbox_provisioning_events SET expires_at_ms = 0")
                .execute(&s.pool)
                .await
                .unwrap();
        }
        assert!(
            store
                .provisioning_events("journal-test")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .pending_provisioning_journals("")
                .await
                .unwrap()
                .is_empty()
        );
        let mut sandbox = store
            .get_message::<Sandbox>("journal-test")
            .await
            .unwrap()
            .unwrap();
        sandbox.status = Some(openshell_core::proto::SandboxStatus {
            phase: openshell_core::proto::SandboxPhase::Deleting as i32,
            ..Default::default()
        });
        store.put_message(&sandbox).await.unwrap();
        assert!(
            !store
                .journal_provisioning_event("journal-test", &event)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL; run mise run test:rust:postgres"]
    async fn postgres_bounds_acknowledgement_and_delete_cascade() {
        let schema =
            crate::persistence::test_postgres::TestSchema::create("provisioning_journal").await;
        let store = schema.connect_store().await;
        exercise(&store).await;
        schema.drop_schema().await;
    }
}
