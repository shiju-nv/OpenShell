// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Batched durable change tracking for derived in-memory views.

use std::collections::HashMap;
use std::fmt::Write as _;

use futures::TryStreamExt as _;
use sqlx::Row as _;

use super::{
    ObjectRecord, PersistenceResult, PostgresStore, SqliteStore, Store, map_db_error, metrics,
};

#[cfg(test)]
mod tests;

/// A small inventory entry. Payloads are fetched only for changed records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersion {
    pub id: String,
    pub object_type: String,
    pub workspace: String,
    pub name: String,
    pub scope: Option<String>,
    pub labels: Option<String>,
    pub resource_version: u64,
    pub updated_at_ms: i64,
    pub payload_bytes: usize,
}

impl ObjectVersion {
    // Includes payload, duplicated map keys/headers and conservative hash-table
    // overhead. Synchronization also bounds its temporary inventory and fetches.
    fn cache_bytes(&self) -> usize {
        1024_usize
            .saturating_add(self.payload_bytes)
            .saturating_add(
                4 * (self.id.len()
                    + self.object_type.len()
                    + self.workspace.len()
                    + self.name.len()
                    + self.scope.as_ref().map_or(0, String::len)
                    + self.labels.as_ref().map_or(0, String::len)),
            )
    }
}

/// The same authority predicates run against durable storage at admission and
/// against a synchronized object view during discovery publication.
#[async_trait::async_trait]
pub trait ObjectReader: Sync {
    async fn record(&self, object_type: &str, id: &str) -> PersistenceResult<Option<ObjectRecord>>;
    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> PersistenceResult<Option<ObjectRecord>>;
}

#[async_trait::async_trait]
impl ObjectReader for Store {
    async fn record(&self, object_type: &str, id: &str) -> PersistenceResult<Option<ObjectRecord>> {
        self.get(object_type, id).await
    }

    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> PersistenceResult<Option<ObjectRecord>> {
        self.get_by_name(object_type, workspace, name).await
    }
}

#[derive(Default)]
pub struct ObjectView {
    pub versions: HashMap<String, ObjectVersion>,
    pub records: HashMap<String, ObjectRecord>,
    names: HashMap<(String, String, String), String>,
}

impl ObjectView {
    pub fn cache_bytes(&self) -> usize {
        self.versions.values().map(ObjectVersion::cache_bytes).sum()
    }

    /// Live-record estimate plus retained hash-table backing capacity.
    pub fn retained_bytes(&self) -> usize {
        self.cache_bytes()
            .saturating_add(
                self.versions
                    .capacity()
                    .saturating_mul(size_of::<(String, ObjectVersion)>()),
            )
            .saturating_add(
                self.records
                    .capacity()
                    .saturating_mul(size_of::<(String, ObjectRecord)>()),
            )
            .saturating_add(
                self.names
                    .capacity()
                    .saturating_mul(size_of::<((String, String, String), String)>()),
            )
    }

    fn compact_tables(&mut self) {
        compact_map(&mut self.versions);
        compact_map(&mut self.records);
        compact_map(&mut self.names);
    }

    /// One consistent version inventory detects writes and deletions made by
    /// any replica. Reading headers also detects a late-committing write; this
    /// does not depend on wall-clock or sequence allocation commit ordering.
    pub async fn synchronize(
        &mut self,
        store: &Store,
        workspace: &str,
        types: &[&str],
        max_bytes: usize,
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        self.synchronize_versions(
            store,
            store.object_versions(workspace, types, max_bytes).await?,
            max_bytes,
        )
        .await
    }

    /// Refresh only the globally stored authority objects referenced by a
    /// workspace's installations, including removals and same-name replacements.
    pub async fn synchronize_named(
        &mut self,
        store: &Store,
        names: &[(&str, String)],
        max_bytes: usize,
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        self.synchronize_versions(
            store,
            store.named_object_versions(names, max_bytes).await?,
            max_bytes,
        )
        .await
    }

    async fn synchronize_versions(
        &mut self,
        store: &Store,
        versions: Vec<ObjectVersion>,
        max_bytes: usize,
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        let mut versions: HashMap<_, _> = versions.into_iter().map(|v| (v.id.clone(), v)).collect();
        let changed: Vec<_> = versions
            .values()
            .filter(|v| self.versions.get(&v.id) != Some(*v))
            .cloned()
            .collect();
        let ids: Vec<_> = changed.iter().map(|v| v.id.as_str()).collect();
        let fetched = store.object_records(&ids, max_bytes).await?;
        // Configuration stamps must match their payload. Receipt/authority
        // renewal is expected during the read: use its newer identity and
        // deadline together, and let the common authority predicates check it.
        if changed.iter().any(|v| {
            fetched.get(&v.id).is_some_and(|r| {
                r.object_type != v.object_type
                    || r.workspace != v.workspace
                    || r.name != v.name
                    || (!v.object_type.starts_with("supervisor_")
                        && (r.resource_version != v.resource_version
                            || r.updated_at_ms != v.updated_at_ms))
            })
        }) {
            return Err(super::PersistenceError::Unavailable(
                "objects changed during view synchronization".into(),
            ));
        }
        for v in &changed {
            if let Some(record) = fetched.get(&v.id) {
                let current = versions.get_mut(&v.id).expect("inventoried object");
                current.resource_version = record.resource_version;
                current.updated_at_ms = record.updated_at_ms;
                current.labels.clone_from(&record.labels);
                current.payload_bytes = record.payload.len();
            } else {
                // A concurrent deletion is a withdrawal, not a reason to
                // retain the old object until its deadline.
                versions.remove(&v.id);
            }
        }
        if versions
            .values()
            .map(ObjectVersion::cache_bytes)
            .sum::<usize>()
            > max_bytes
        {
            return Err(super::PersistenceError::ViewCapacity);
        }
        let mut events = changed;
        events.extend(
            self.versions
                .values()
                // Invalidate the previous dependency as well when a name,
                // label or scope moves an object to another sandbox.
                .filter(|v| versions.get(&v.id) != Some(*v))
                .cloned(),
        );
        for event in &events {
            let name = (
                event.object_type.clone(),
                event.workspace.clone(),
                event.name.clone(),
            );
            if self.names.get(&name) == Some(&event.id) {
                self.names.remove(&name);
            }
            if !versions.contains_key(&event.id) {
                self.records.remove(&event.id);
            }
        }
        for (id, record) in fetched {
            self.names.insert(
                (
                    record.object_type.clone(),
                    record.workspace.clone(),
                    record.name.clone(),
                ),
                id.clone(),
            );
            self.records.insert(id, record);
        }
        self.versions = versions;
        self.compact_tables();
        Ok(events)
    }
}

fn compact_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    if map.is_empty() {
        *map = HashMap::new();
    } else if map.capacity() > 16 && map.len().saturating_mul(4) < map.capacity() {
        map.shrink_to_fit();
    }
}

#[async_trait::async_trait]
impl ObjectReader for ObjectView {
    async fn record(&self, object_type: &str, id: &str) -> PersistenceResult<Option<ObjectRecord>> {
        Ok(self
            .records
            .get(id)
            .filter(|r| r.object_type == object_type)
            .cloned())
    }

    async fn named_record(
        &self,
        object_type: &str,
        workspace: &str,
        name: &str,
    ) -> PersistenceResult<Option<ObjectRecord>> {
        Ok(self
            .names
            .get(&(object_type.into(), workspace.into(), name.into()))
            .and_then(|id| self.records.get(id))
            .cloned())
    }
}

impl Store {
    pub(crate) async fn object_versions(
        &self,
        workspace: &str,
        types: &[&str],
        max_bytes: usize,
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        if types.is_empty() {
            return Ok(Vec::new());
        }
        let object_type = metrics::batch_object_label(types.iter().copied());
        metrics::observe(self.backend_name(), "object_versions", object_type, async {
            match self {
                Self::Postgres(s) => s.object_versions(workspace, types, max_bytes).await,
                Self::Sqlite(s) => s.object_versions(workspace, types, max_bytes).await,
            }
        })
        .await
    }

    pub(crate) async fn named_object_versions(
        &self,
        names: &[(&str, String)],
        max_bytes: usize,
    ) -> PersistenceResult<Vec<ObjectVersion>> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let object_type =
            metrics::batch_object_label(names.iter().map(|(object_type, _)| *object_type));
        metrics::observe(
            self.backend_name(),
            "named_object_versions",
            object_type,
            async {
                match self {
                    Self::Postgres(s) => s.named_object_versions(names, max_bytes).await,
                    Self::Sqlite(s) => s.named_object_versions(names, max_bytes).await,
                }
            },
        )
        .await
    }

    pub(crate) async fn object_records(
        &self,
        ids: &[&str],
        max_bytes: usize,
    ) -> PersistenceResult<HashMap<String, ObjectRecord>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        metrics::observe(self.backend_name(), "object_records", "mixed", async {
            match self {
                Self::Postgres(s) => s.object_records(ids, max_bytes).await,
                Self::Sqlite(s) => s.object_records(ids, max_bytes).await,
            }
        })
        .await
    }
}

// Mask oversized rows in SQL before the driver allocates their strings/blobs.
// The row remains visible so exceeding a budget fails instead of omitting data.
fn object_select(max_bytes: usize, payload: bool, byte_length: fn(&str) -> String) -> String {
    let fields = [
        "id",
        "object_type",
        "workspace",
        "name",
        "scope",
        "CAST(labels AS TEXT)",
    ];
    let metadata_bytes = fields
        .iter()
        .map(|column| format!("COALESCE({}, 0)", byte_length(column)))
        .collect::<Vec<_>>()
        .join(" + ");
    let mut columns = fields
        .into_iter()
        .zip(["id", "object_type", "workspace", "name", "scope", "labels"])
        .map(|(column, alias)| {
            format!("CASE WHEN ({metadata_bytes}) <= {max_bytes} THEN {column} END AS {alias}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    if payload {
        write!(
            columns,
            ", CASE WHEN length(payload) <= {max_bytes} THEN payload END AS payload, created_at_ms"
        )
        .expect("writing to String cannot fail");
    }
    format!(
        "SELECT {columns}, CAST(({metadata_bytes}) AS BIGINT) AS metadata_bytes, CAST(length(payload) AS BIGINT) AS payload_bytes, resource_version, updated_at_ms FROM objects o WHERE "
    )
}

macro_rules! implement_view_reads {
    ($store:ty, $db:ty, $byte_length:expr) => {
        impl $store {
            async fn object_versions(&self, workspace: &str, types: &[&str], max_bytes: usize) -> PersistenceResult<Vec<ObjectVersion>> {
                if types.is_empty() { return Ok(Vec::new()); }
                let mut sql = sqlx::QueryBuilder::<$db>::new(object_select(max_bytes, false, $byte_length));
                sql.push("workspace = ").push_bind(workspace).push(" AND object_type IN (");
                let mut items = sql.separated(", ");
                for kind in types { items.push_bind(*kind); }
                items.push_unseparated(")");
                sql.push(" AND (object_type <> 'sandbox' OR EXISTS (SELECT 1 FROM objects receipt WHERE receipt.object_type = 'supervisor_service_installation' AND receipt.name = o.id AND receipt.workspace = o.workspace))");
                let mut bytes = 0;
                self.read_object_versions(&mut sql, &mut bytes, max_bytes).await
            }

            async fn named_object_versions(&self, names: &[(&str, String)], max_bytes: usize) -> PersistenceResult<Vec<ObjectVersion>> {
                let mut by_type: std::collections::BTreeMap<_, Vec<_>> = std::collections::BTreeMap::new();
                for (kind, name) in names {
                    by_type.entry(*kind).or_default().push(name);
                }
                let mut versions = Vec::new();
                let mut bytes = 0;
                // Keep indexed, type-grouped reads below both backends' bind limits.
                for (kind, names) in by_type {
                    for batch in names.chunks(super::EXISTING_IDS_BATCH_SIZE - 1) {
                        let mut sql = sqlx::QueryBuilder::<$db>::new(object_select(max_bytes, false, $byte_length));
                        sql.push("workspace = '' AND object_type = ").push_bind(kind).push(" AND name IN (");
                        let mut items = sql.separated(", ");
                        for name in batch { items.push_bind(*name); }
                        items.push_unseparated(")");
                        versions.extend(self.read_object_versions(&mut sql, &mut bytes, max_bytes).await?);
                    }
                }
                Ok(versions)
            }

            async fn read_object_versions(&self, sql: &mut sqlx::QueryBuilder<$db>, bytes: &mut usize, max_bytes: usize) -> PersistenceResult<Vec<ObjectVersion>> {
                let mut versions = Vec::new();
                // Every accounted row costs at least 1024 bytes. One extra
                // row detects overflow without transferring an unbounded set.
                sql.push(" LIMIT ").push_bind(i64::try_from(max_bytes / 1024 + 1).unwrap_or(i64::MAX));
                let query = sql.build();
                let mut rows = query.fetch(&self.pool);
                while let Some(row) = rows.try_next().await.map_err(|e| map_db_error(&e))? {
                    let metadata_bytes: i64 = row.get("metadata_bytes");
                    let payload_bytes: i64 = row.get("payload_bytes");
                    if usize::try_from(metadata_bytes).unwrap_or(usize::MAX) > max_bytes {
                        return Err(super::PersistenceError::ViewCapacity);
                    }
                    let version: i64 = row.get("resource_version");
                    let object = ObjectVersion {
                        id: row.get("id"), object_type: row.get("object_type"), workspace: row.get("workspace"),
                        name: row.get::<Option<String>,_>("name").unwrap_or_default(), scope: row.get("scope"),
                        labels: row.get("labels"), resource_version: version.max(1).cast_unsigned(), updated_at_ms: row.get("updated_at_ms"),
                        payload_bytes: usize::try_from(payload_bytes).unwrap_or(usize::MAX),
                    };
                    *bytes = bytes.saturating_add(object.cache_bytes());
                    if *bytes > max_bytes { return Err(super::PersistenceError::ViewCapacity); }
                    versions.push(object);
                }
                Ok(versions)
            }

            async fn object_records(&self, ids: &[&str], max_bytes: usize) -> PersistenceResult<HashMap<String,ObjectRecord>> {
                let mut records = HashMap::new();
                let mut bytes: usize = 0;
                for batch in ids.chunks(super::EXISTING_IDS_BATCH_SIZE) {
                    // Protect against a payload or labels growing after inventory.
                    let mut sql = sqlx::QueryBuilder::<$db>::new(object_select(max_bytes, true, $byte_length));
                    sql.push("id IN (");
                    let mut items = sql.separated(", ");
                    for id in batch { items.push_bind(*id); }
                    items.push_unseparated(")");
                    let query = sql.build();
                    let mut rows = query.fetch(&self.pool);
                    while let Some(row) = rows.try_next().await.map_err(|e| map_db_error(&e))? {
                        let version: i64 = row.get("resource_version");
                        let payload: Option<Vec<u8>> = row.get("payload");
                        let metadata_bytes: i64 = row.get("metadata_bytes");
                        let metadata_bytes = usize::try_from(metadata_bytes).unwrap_or(usize::MAX);
                        let payload = payload.ok_or(super::PersistenceError::ViewCapacity)?;
                        bytes = bytes.saturating_add(payload.len()).saturating_add(metadata_bytes.saturating_mul(4)).saturating_add(1024);
                        if bytes > max_bytes { return Err(super::PersistenceError::ViewCapacity); }
                        let record = ObjectRecord {
                            id: row.get("id"), object_type: row.get("object_type"), workspace: row.get("workspace"),
                            name: row.get::<Option<String>,_>("name").unwrap_or_default(), payload,
                            created_at_ms: row.get("created_at_ms"), updated_at_ms: row.get("updated_at_ms"), labels: row.get("labels"),
                            resource_version: version.max(1).cast_unsigned(),
                        };
                        records.insert(record.id.clone(), record);
                    }
                }
                Ok(records)
            }
        }
    }
}

implement_view_reads!(PostgresStore, sqlx::Postgres, |column| format!(
    "octet_length({column})"
));
implement_view_reads!(SqliteStore, sqlx::Sqlite, |column| format!(
    "length(CAST({column} AS BLOB))"
));
