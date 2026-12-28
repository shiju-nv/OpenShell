// SPDX-License-Identifier: Apache-2.0

//! Local, supervisor-owned history for one sandbox's logs and platform events.
//!
//! This is the blocking storage primitive, not a tracing sink. Its owner must
//! schedule disk operations away from workload and control-plane tasks. A store
//! holds an exclusive directory lock; reopening surviving storage preserves the
//! cursor space. Object shipping and sandbox-mirror recovery are separate work.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use openshell_core::proto::{PlatformEvent, SandboxLogLine};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

const SCHEMA_VERSION: u32 = 1;
// Format safety bound, independent of configurable limits for new writes.
const MAX_RECORD_BYTES: usize = 64 * 1024;
const UNAVAILABLE_MARKER: &str = ".history-unavailable";
const UNAVAILABLE_CONTENT: &[u8] = b"openshell-history-unavailable-v1\n";

pub mod budget;
mod disk;
pub mod integrity;
mod restore;
pub mod runtime;

/// Byte limits include the serialized envelope and its terminating newline.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_record_bytes: usize,
    pub memory_bytes: usize,
    pub segment_bytes: u64,
    pub disk_bytes: u64,
    pub max_segments: usize,
    #[serde(rename = "segment_age_secs", with = "duration_seconds")]
    pub segment_age: Duration,
    pub broadcast_capacity: usize,
}

mod duration_seconds {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(
        value: &std::time::Duration,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(value.as_secs())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<std::time::Duration, D::Error> {
        u64::deserialize(deserializer).map(std::time::Duration::from_secs)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_record_bytes: 64 * 1024,
            memory_bytes: 512 * 1024,
            segment_bytes: 4 * 1024 * 1024,
            disk_bytes: 32 * 1024 * 1024,
            max_segments: 8,
            segment_age: Duration::from_hours(1),
            broadcast_capacity: 64,
        }
    }
}

impl Limits {
    pub fn validate(&self) -> io::Result<()> {
        if self.max_record_bytes == 0
            || self.max_record_bytes > self.memory_bytes
            || self.max_record_bytes as u64 > self.segment_bytes
            || self.segment_bytes > self.disk_bytes
            || self.max_segments == 0
            || self.segment_age.is_zero()
            || self.broadcast_capacity == 0
            || self.broadcast_capacity > 1024
            || self.max_record_bytes > MAX_RECORD_BYTES
            || self.memory_bytes > 64 * 1024 * 1024
        {
            return Err(invalid_input("invalid supervisor log storage limits"));
        }
        Ok(())
    }
}

/// Preserves timestamp presence and nanoseconds without changing public protos.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTime {
    pub seconds: i64,
    pub nanos: i32,
}

/// A log and a platform event share the same ingestion sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    Log {
        event_time: Option<EventTime>,
        source: String,
        level: String,
        target: String,
        message: String,
        fields: HashMap<String, String>,
        /// Historical native OCSF payload. New captures store only shorthand.
        /// Keep serialization stable for existing journal and mirror integrity checks.
        ocsf: Option<serde_json::Value>,
    },
    Platform {
        event_time: Option<EventTime>,
        source: String,
        event_type: String,
        reason: String,
        message: String,
        metadata: HashMap<String, String>,
    },
}

/// Versioned NDJSON envelope. Identity comes from the trusted store owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub schema_version: u32,
    pub sandbox_id: String,
    pub epoch: String,
    pub sequence: u64,
    pub ingested_at_ms: i64,
    pub entry: Entry,
    #[serde(default)]
    pub recovered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<integrity::Seal>,
}

impl Record {
    /// Opaque to clients; fixed-width sequence preserves lexical ordering.
    pub fn cursor(&self) -> String {
        format!("sl1:{}:{:020}", self.epoch, self.sequence)
    }
}

#[derive(Debug)]
struct Segment {
    path: PathBuf,
    first: u64,
    bytes: u64,
    opened_at_ms: i64,
}

/// A bounded disk-history page. Use its last cursor to request the next page.
#[derive(Debug)]
pub struct Page {
    pub records: Vec<Arc<Record>>,
    pub has_more: bool,
}

/// Replay is captured after subscribing, under exclusive access to the store.
/// Callers must handle `RecvError::Lagged` as a gap, never an empty success.
pub struct Subscription {
    pub replay: Vec<Arc<Record>>,
    pub receiver: broadcast::Receiver<Arc<Record>>,
}

/// A single writer with bounded recent memory and rotated NDJSON history.
///
/// `append` makes records visible only after a complete write. Call `sync` for
/// an explicit local durability boundary. On write failure the handle stops
/// accepting records until reopened, so a partial line cannot hide later data.
pub struct LocalLogStore {
    directory: PathBuf,
    sandbox_id: String,
    epoch: String,
    sequence: u64,
    limits: Limits,
    segments: VecDeque<Segment>,
    active: Option<File>,
    last_integrity_tag: String,
    last_record_bytes: usize,
    importing: bool,
    sender: Option<broadcast::Sender<Arc<Record>>>,
    failed: bool,
    budget: Option<Arc<budget::DiskBudget>>,
    pub(crate) evicted_records: u64,
    reported_evictions: u64,
    integrity_key: Option<integrity::IntegrityKey>,
    _lock: File,
}

impl LocalLogStore {
    /// `root` must be an operator-owned directory outside the workload boundary.
    /// One child directory is used per immutable sandbox ID, never a user path.
    pub fn open(root: &Path, sandbox_id: &str, limits: Limits) -> io::Result<Self> {
        Self::open_with_budget(root, sandbox_id, limits, None)
    }

    pub fn open_with_budget(
        root: &Path,
        sandbox_id: &str,
        limits: Limits,
        budget: Option<Arc<budget::DiskBudget>>,
    ) -> io::Result<Self> {
        limits.validate()?;
        if !root.is_absolute()
            || sandbox_id.is_empty()
            || sandbox_id.len() > 128
            || !sandbox_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid_input(
                "expected an absolute root and a safe sandbox ID",
            ));
        }
        private_directory(root)?;
        let directory = root.join(sandbox_id);
        private_directory(&directory)?;
        let lock = private_file(&directory.join("writer.lock"), false)?;
        lock.try_lock().map_err(io::Error::other)?;
        let owned = check_store_identity(&directory, sandbox_id)?;
        if owned && let Err(error) = restore::repair(&directory, budget.as_ref()) {
            mark_unavailable(&directory);
            return Err(error);
        }
        let mut store = Self {
            directory,
            sandbox_id: sandbox_id.to_owned(),
            epoch: Uuid::new_v4().simple().to_string(),
            sequence: 0,
            limits,
            segments: VecDeque::new(),
            active: None,
            last_integrity_tag: String::new(),
            last_record_bytes: 0,
            importing: false,
            sender: None,
            failed: false,
            budget,
            evicted_records: 0,
            reported_evictions: 0,
            integrity_key: None,
            _lock: lock,
        };
        if let Err(error) = store.recover().and_then(|()| store.trim_disk()) {
            if owned {
                mark_unavailable(&store.directory);
            }
            return Err(error);
        }
        // Only remove a marker we own after successfully reopening history.
        if let Ok(marker) = private_read(&store.directory.join(UNAVAILABLE_MARKER)) {
            let mut contents = Vec::new();
            marker.take(128).read_to_end(&mut contents)?;
            if contents == UNAVAILABLE_CONTENT {
                fs::remove_file(store.directory.join(UNAVAILABLE_MARKER))?;
            }
        }
        if !owned {
            let mut marker = private_file(&store.directory.join("store.identity"), true)?;
            marker.write_all(store_identity(sandbox_id).as_bytes())?;
            marker.sync_all()?;
            store.sync()?;
        }
        Ok(store)
    }

    /// Account a process-owned root's retained segments before accepting writes.
    pub fn set_budget(&mut self, budget: Arc<budget::DiskBudget>) {
        self.budget = Some(budget);
    }

    pub fn install_integrity(&mut self, private_identity: &str) -> io::Result<()> {
        self.integrity_key = Some(integrity::IntegrityKey::derive(
            &self.sandbox_id,
            private_identity,
        )?);
        Ok(())
    }

    pub fn mirror(&self) -> io::Result<Vec<u8>> {
        self.integrity_key
            .as_ref()
            .ok_or_else(|| invalid_input("log integrity identity unavailable"))?
            .snapshot(self.tail(integrity::MAX_MIRROR_RECORDS)?)
    }

    pub fn import_mirror(&mut self, data: &[u8]) -> io::Result<usize> {
        let records = self
            .integrity_key
            .as_ref()
            .ok_or_else(|| invalid_input("log integrity identity unavailable"))?
            .recover(data)?;
        let count = records.len();
        if !records.is_empty() {
            self.restore_records(records)?;
        }
        Ok(count)
    }

    pub fn report_retention_evictions(&mut self) -> io::Result<()> {
        let count = self.evicted_records.saturating_sub(self.reported_evictions);
        if count == 0 {
            return Ok(());
        }
        self.reported_evictions = self.evicted_records;
        metrics::counter!("openshell_supervisor_log_evicted_records_total").increment(count);
        let message = format!("Local retention evicted {count} log/event records");
        let event_time =
            openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms()).ok();
        self.append_log(
            SandboxLogLine {
                sandbox_id: self.sandbox_id.clone(),
                source: "sandbox".into(),
                level: "WARN".into(),
                target: "log_history".into(),
                message: format!("LogRetentionEviction: {message}"),
                event_time,
                ..Default::default()
            },
            None,
        )?;
        self.append_platform(PlatformEvent {
            source: "supervisor".into(),
            r#type: "Warning".into(),
            reason: "LogRetentionEviction".into(),
            message,
            event_time,
            ..Default::default()
        })?;
        Ok(())
    }

    pub fn append_log(
        &mut self,
        line: SandboxLogLine,
        ocsf: Option<serde_json::Value>,
    ) -> io::Result<Arc<Record>> {
        if line.sandbox_id != self.sandbox_id {
            return Err(invalid_input(
                "log identity does not match its supervisor store",
            ));
        }
        if let Some(time) = &line.event_time {
            openshell_core::time::validate_timestamp(time)
                .map_err(|_| invalid_input("invalid log timestamp"))?;
        }
        self.append(Entry::Log {
            event_time: line.event_time.map(|t| EventTime {
                seconds: t.seconds,
                nanos: t.nanos,
            }),
            source: line.source,
            level: line.level,
            target: line.target,
            message: line.message,
            fields: line.fields,
            ocsf,
        })
    }

    pub fn append_platform(&mut self, event: PlatformEvent) -> io::Result<Arc<Record>> {
        if let Some(time) = &event.event_time {
            openshell_core::time::validate_timestamp(time)
                .map_err(|_| invalid_input("invalid platform event timestamp"))?;
        }
        self.append(Entry::Platform {
            event_time: event.event_time.map(|t| EventTime {
                seconds: t.seconds,
                nanos: t.nanos,
            }),
            source: event.source,
            event_type: event.r#type,
            reason: event.reason,
            message: event.message,
            metadata: event.metadata,
        })
    }

    /// Retry-safe import of a bounded gateway provisioning outbox. Inspect only
    /// retained platform IDs, so restart/retry cannot duplicate retained data.
    fn import_provisioning_events(&mut self, events: Vec<PlatformEvent>) -> io::Result<()> {
        const KEY: &str = "openshell.provisioning_event_id";
        let mut ids = std::collections::HashSet::new();
        // Scan with bounded memory; ordinary log volume need not fit in RAM.
        self.visit_reverse(|record, _| {
            if let Entry::Platform { metadata, .. } = record.entry
                && let Some(id) = metadata.get(KEY)
            {
                ids.insert(id.clone());
            }
            ids.len() < 50
        })?;
        for event in events {
            let id = event
                .metadata
                .get(KEY)
                .filter(|id| id.len() <= 20 && id.parse::<i64>().is_ok_and(|n| n > 0))
                .ok_or_else(|| invalid_input("missing provisioning event identity"))?
                .clone();
            if ids.insert(id) {
                self.append_platform(event)?;
                metrics::counter!("openshell_supervisor_log_provisioning_import_total", "outcome" => "appended").increment(1);
            } else {
                metrics::counter!("openshell_supervisor_log_provisioning_import_total", "outcome" => "duplicate").increment(1);
            }
        }
        self.sync()
    }

    fn append(&mut self, entry: Entry) -> io::Result<Arc<Record>> {
        if self.failed {
            return Err(io::Error::other(
                "log store requires recovery after an I/O failure",
            ));
        }
        let record = Record {
            schema_version: SCHEMA_VERSION,
            sandbox_id: self.sandbox_id.clone(),
            epoch: self.epoch.clone(),
            sequence: self
                .sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("log sequence exhausted"))?,
            ingested_at_ms: openshell_core::time::now_ms(),
            entry,
            recovered: false,
            integrity: None,
        };
        let started = std::time::Instant::now();
        let kind = match &record.entry {
            Entry::Log { .. } => "log",
            Entry::Platform { .. } => "event",
        };
        let result = self.append_record(record);
        metrics::histogram!("openshell_supervisor_log_append_duration_seconds", "kind" => kind, "outcome" => if result.is_ok() { "written" } else { "failed" }).record(started.elapsed().as_secs_f64());
        if result.is_ok() && !self.importing {
            metrics::counter!("openshell_supervisor_log_written_records_total", "kind" => kind)
                .increment(1);
            // The record envelope, integrity seal and newline are included.
            let bytes = self.last_record_bytes;
            metrics::counter!("openshell_supervisor_log_written_bytes_total", "kind" => kind)
                .increment(bytes as u64);
        }
        if let Err(error) = &result {
            metrics::counter!("openshell_supervisor_log_write_failures_total", "kind" => kind, "reason" => format!("{:?}", error.kind())).increment(1);
        }
        result
    }

    fn append_record(&mut self, mut record: Record) -> io::Result<Arc<Record>> {
        if let Some(key) = &self.integrity_key {
            key.sign(&mut record, self.last_integrity_tag.clone())?;
        }
        let record = Arc::new(record);
        let mut encoded = serde_json::to_vec(record.as_ref())?;
        encoded.push(b'\n');
        if encoded.len() > self.limits.max_record_bytes {
            return Err(invalid_input("log record exceeds the byte limit"));
        }
        if let Err(error) = self.write_record(&record, &encoded) {
            self.failed |= error.kind() != io::ErrorKind::StorageFull;
            return Err(error);
        }
        self.sequence = record.sequence;
        self.last_record_bytes = encoded.len();
        self.last_integrity_tag = record
            .integrity
            .as_ref()
            .map_or_else(String::new, |seal| seal.tag.clone());
        if let Some(sender) = &self.sender {
            let _ = sender.send(Arc::clone(&record));
        }
        Ok(record)
    }

    fn write_record(&mut self, record: &Record, encoded: &[u8]) -> io::Result<()> {
        if let Some(budget) = self.budget.clone() {
            loop {
                // A retained segment can exceed a newly lowered quota. Rotate
                // and reclaim it before reserving, otherwise a sole segment
                // can prevent all future writes from reaching normal rotation.
                if self.segments.len() == 1
                    && self.segments.front().is_some_and(|segment| {
                        segment.bytes > self.limits.disk_bytes || segment.bytes > budget.limit()
                    })
                {
                    self.rotate_segment(record)?;
                    self.evict_front_segment()?;
                    self.trim_disk()?;
                }
                match budget.reserve(encoded.len() as u64) {
                    Ok(()) => break,
                    Err(error) if self.segments.len() <= 1 => return Err(error),
                    Err(_) => {
                        self.evict_front_segment()?;
                    }
                }
            }
        }
        // Keep a failed write's reservation conservatively until root recovery;
        // partial writes must never cause aggregate accounting to undercount.
        let result = self.write_reserved_record(record, encoded);
        if result.is_err() {
            // Physical ENOSPC may leave a partial record. Only a quota refusal
            // before writing is safe to retry without reopening the store.
            self.failed = true;
        }
        result
    }

    fn write_reserved_record(&mut self, record: &Record, encoded: &[u8]) -> io::Result<()> {
        let rotate = self.segments.back().is_none_or(|s| {
            s.bytes + encoded.len() as u64 > self.limits.segment_bytes
                || (u128::try_from(record.ingested_at_ms.saturating_sub(s.opened_at_ms))
                    .unwrap_or(0)
                    >= self.limits.segment_age.as_millis())
        });
        if rotate {
            self.rotate_segment(record)?;
        }
        self.active
            .as_mut()
            .expect("active segment exists")
            .write_all(encoded)?;
        self.segments
            .back_mut()
            .expect("active segment exists")
            .bytes += encoded.len() as u64;
        self.trim_disk()
    }

    fn rotate_segment(&mut self, record: &Record) -> io::Result<()> {
        self.sync()?;
        let path = self
            .directory
            .join(format!("segment-{:020}.jsonl", record.sequence));
        self.active = Some(private_file(&path, true)?);
        self.segments.push_back(Segment {
            path,
            first: record.sequence,
            bytes: 0,
            opened_at_ms: record.ingested_at_ms,
        });
        Ok(())
    }

    /// Sync the active file. A surviving filesystem is still required for recovery.
    pub fn sync(&self) -> io::Result<()> {
        if let Some(file) = &self.active {
            file.sync_all()?;
        }
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }

    /// Read retained disk history in pages bounded by `memory_bytes` and `limit`.
    /// Invalid/foreign/future/evicted cursors fail explicitly.
    pub fn read_after(&self, after: Option<&str>, limit: usize) -> io::Result<Page> {
        if limit == 0 {
            return Err(invalid_input("history page limit must be positive"));
        }
        let sequence = after.map(|cursor| self.parse_cursor(cursor)).transpose()?;
        if let Some(seq) = sequence {
            self.check_disk_position(seq)?;
        }
        let mut records = Vec::new();
        let mut bytes = 0;
        for (index, segment) in self.segments.iter().enumerate() {
            if sequence.is_some_and(|seq| {
                self.segments
                    .get(index + 1)
                    .is_some_and(|next| seq >= next.first - 1)
            }) {
                continue;
            }
            let mut reader = BufReader::new(private_read(&segment.path)?);
            while let Some((record, size)) = read_record(&mut reader, MAX_RECORD_BYTES)? {
                if sequence.is_some_and(|seq| record.sequence <= seq) {
                    continue;
                }
                if records.len() == limit
                    || (!records.is_empty() && bytes + size > self.limits.memory_bytes)
                {
                    return Ok(Page {
                        records,
                        has_more: true,
                    });
                }
                bytes += size;
                records.push(Arc::new(record));
            }
        }
        Ok(Page {
            records,
            has_more: false,
        })
    }

    /// Subscribe atomically with bounded disk replay. Larger replays use
    /// `read_after` pages while retaining this receiver and a sequence watermark.
    pub fn subscribe(&mut self, after: Option<&str>, tail: usize) -> io::Result<Subscription> {
        let sequence = after.map(|cursor| self.parse_cursor(cursor)).transpose()?;
        if let Some(seq) = sequence {
            self.check_disk_position(seq)?;
        }
        let receiver = self
            .sender
            .get_or_insert_with(|| broadcast::channel(self.limits.broadcast_capacity).0)
            .subscribe();
        let replay = if sequence.is_some() {
            let page = self.read_after(after, usize::MAX)?;
            if page.has_more {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "resume requires paginated disk history",
                ));
            }
            page.records
        } else {
            self.tail(tail)?
        };
        Ok(Subscription { replay, receiver })
    }

    fn parse_cursor(&self, cursor: &str) -> io::Result<u64> {
        let mut parts = cursor.split(':');
        if parts.next() != Some("sl1") {
            return Err(invalid_input("invalid log cursor"));
        }
        let epoch = parts
            .next()
            .ok_or_else(|| invalid_input("invalid log cursor"))?;
        let raw = parts
            .next()
            .ok_or_else(|| invalid_input("invalid log cursor"))?;
        if parts.next().is_some() || raw.len() != 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_input("invalid log cursor"));
        }
        let sequence = raw
            .parse()
            .map_err(|_| invalid_input("invalid log cursor"))?;
        if epoch != self.epoch {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "foreign log cursor space",
            ));
        }
        Ok(sequence)
    }

    fn check_disk_position(&self, sequence: u64) -> io::Result<()> {
        let oldest = self.segments.front().map_or(1, |s| s.first);
        if sequence > self.sequence || sequence < oldest - 1 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "log cursor is outside retained history",
            ));
        }
        Ok(())
    }

    fn trim_disk(&mut self) -> io::Result<()> {
        let mut bytes: u64 = self.segments.iter().map(|s| s.bytes).sum();
        while self.segments.len() > 1
            && (bytes > self.limits.disk_bytes || self.segments.len() > self.limits.max_segments)
        {
            bytes -= self.evict_front_segment()?;
        }
        Ok(())
    }

    fn evict_front_segment(&mut self) -> io::Result<u64> {
        let segment = self.segments.front().expect("segments are nonempty");
        fs::remove_file(&segment.path)?;
        let next_first = self.segments.get(1).expect("more than one segment").first;
        self.evicted_records += next_first.saturating_sub(segment.first);
        if let Some(budget) = &self.budget {
            budget.release(segment.bytes);
        }
        Ok(self
            .segments
            .pop_front()
            .expect("segments are nonempty")
            .bytes)
    }

    fn recover(&mut self) -> io::Result<()> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("segment-") && name.ends_with(".jsonl") {
                paths.push(entry.path());
            }
        }
        paths.sort();
        for (index, path) in paths.iter().enumerate() {
            let last = index + 1 == paths.len();
            let file = private_file(path, false)?;
            // A reduced rotation ceiling applies to subsequent writes. Read old
            // segments incrementally with the format's fixed record-size bound.
            let mut reader = BufReader::new(&file);
            let mut valid_bytes = 0;
            let mut first = None;
            let mut opened_at_ms = 0;
            loop {
                let mut encoded = Vec::new();
                let size = (&mut reader)
                    .take(MAX_RECORD_BYTES as u64 + 1)
                    .read_until(b'\n', &mut encoded)?;
                if size == 0 {
                    break;
                }
                if size > MAX_RECORD_BYTES {
                    return Err(invalid_data("existing log record exceeds format limit"));
                }
                if !encoded.ends_with(b"\n") {
                    if !last {
                        return Err(invalid_data("incomplete non-final log segment"));
                    }
                    file.set_len(valid_bytes)?;
                    file.sync_all()?;
                    break;
                }
                let record: Record = serde_json::from_slice(&encoded)?;
                if first.is_none() {
                    first = Some(record.sequence);
                    opened_at_ms = record.ingested_at_ms;
                }
                if record.schema_version != SCHEMA_VERSION
                    || record.sandbox_id != self.sandbox_id
                    || record.sequence == 0
                    || (self.sequence != 0
                        && (Some(record.sequence) != self.sequence.checked_add(1)
                            || record.epoch != self.epoch))
                    || Uuid::parse_str(&record.epoch).is_err()
                {
                    return Err(invalid_data("invalid log identity, version or sequence"));
                }
                self.epoch.clone_from(&record.epoch);
                self.sequence = record.sequence;
                self.last_record_bytes = size;
                self.last_integrity_tag = record
                    .integrity
                    .as_ref()
                    .map_or_else(String::new, |seal| seal.tag.clone());
                valid_bytes += size as u64;
            }
            if let Some(first) = first {
                if path.file_name().and_then(|n| n.to_str())
                    != Some(format!("segment-{first:020}.jsonl").as_str())
                {
                    return Err(invalid_data("log segment name does not match its contents"));
                }
                self.segments.push_back(Segment {
                    path: path.clone(),
                    first,
                    bytes: valid_bytes,
                    opened_at_ms,
                });
            } else {
                if !last {
                    return Err(invalid_data("empty non-final log segment"));
                }
                fs::remove_file(path)?;
            }
        }
        if let Some(segment) = self.segments.back() {
            self.active = Some(private_append(&segment.path)?);
        }
        Ok(())
    }
}

fn read_record(reader: &mut BufReader<File>, max: usize) -> io::Result<Option<(Record, usize)>> {
    let mut bytes = Vec::new();
    let size = reader.take(max as u64 + 1).read_until(b'\n', &mut bytes)?;
    if size == 0 {
        return Ok(None);
    }
    if size > max || !bytes.ends_with(b"\n") {
        return Err(invalid_data("incomplete or oversized log record"));
    }
    Ok(Some((serde_json::from_slice(&bytes)?, size)))
}

fn mark_unavailable(directory: &Path) {
    // The collector preserves unexpected files, retaining failed stores for
    // operator recovery instead of collecting them as expired inactive history.
    if let Ok(mut marker) = private_file(&directory.join(UNAVAILABLE_MARKER), true) {
        let _ = marker.write_all(UNAVAILABLE_CONTENT);
        let _ = marker.sync_all();
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    if !fs::symlink_metadata(path)?.file_type().is_dir() {
        return Err(invalid_input("log directory must not be a symlink"));
    }
    Ok(())
}

fn store_identity(sandbox_id: &str) -> String {
    format!("openshell-sandbox-log-store-v1\n{sandbox_id}\n")
}

fn segment_name(name: &str) -> bool {
    name.strip_prefix("segment-")
        .and_then(|s| s.strip_suffix(".jsonl"))
        .is_some_and(|s| s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
}

fn check_store_identity(directory: &Path, sandbox_id: &str) -> io::Result<bool> {
    match private_read(&directory.join("store.identity")) {
        Ok(file) => {
            let mut identity = String::new();
            file.take(256).read_to_string(&mut identity)?;
            if identity != store_identity(sandbox_id) {
                return Err(invalid_data("foreign supervisor log directory identity"));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Legacy local stores may be adopted only after their record identities
            // pass recovery; arbitrary pre-existing directories are never adopted.
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name != "writer.lock" && !segment_name(&name) {
                    return Err(invalid_data("unowned supervisor log directory"));
                }
            }
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options
}

fn private_file(path: &Path, create_new: bool) -> io::Result<File> {
    options()
        .read(true)
        .write(true)
        .create(!create_new)
        .create_new(create_new)
        .truncate(false)
        .open(path)
}

fn private_append(path: &Path) -> io::Result<File> {
    options().append(true).read(true).open(path)
}

fn private_read(path: &Path) -> io::Result<File> {
    options().read(true).open(path)
}

fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn metrics_include_platform_events_and_exact_ndjson_bytes() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let root = tempfile::tempdir().unwrap();
            let mut store = open(root.path(), Limits::default());
            let first = store.append_log(line("hello"), None).unwrap();
            let bytes = serde_json::to_vec(first.as_ref()).unwrap().len() + 1;
            store.append_platform(PlatformEvent::default()).unwrap();
            let text = handle.render();
            assert!(
                text.contains("openshell_supervisor_log_written_records_total{kind=\"log\"} 1")
            );
            assert!(
                text.contains("openshell_supervisor_log_written_records_total{kind=\"event\"} 1")
            );
            assert!(text.contains(&format!(
                "openshell_supervisor_log_written_bytes_total{{kind=\"log\"}} {bytes}\n"
            )));
        });
    }

    fn line(message: &str) -> SandboxLogLine {
        SandboxLogLine {
            sandbox_id: "sb-a".into(),
            source: "sandbox".into(),
            level: "INFO".into(),
            message: message.into(),
            fields: HashMap::from([("request_id".into(), "request-1".into())]),
            ..Default::default()
        }
    }

    #[test]
    fn reopening_with_smaller_write_limits_reads_and_rotates_previous_history() {
        let root = tempfile::tempdir().unwrap();
        let mut store = LocalLogStore::open(root.path(), "sb-a", Limits::default()).unwrap();
        let historical = store.append_log(line(&"x".repeat(4096)), None).unwrap();
        store.sync().unwrap();
        drop(store);
        let limits = Limits {
            max_record_bytes: 1024,
            memory_bytes: 2048,
            segment_bytes: 2048,
            disk_bytes: 4096,
            ..Limits::default()
        };
        let mut store = LocalLogStore::open(root.path(), "sb-a", limits).unwrap();
        let page = store.read_after(None, 1).unwrap();
        assert_eq!(page.records[0].cursor(), historical.cursor());
        assert_eq!(page.records[0].entry, historical.entry);
        let next = store
            .append_log(line("new write under reduced limits"), None)
            .unwrap();
        assert_eq!(next.epoch, historical.epoch);
        assert_eq!(next.sequence, historical.sequence + 1);
        assert_eq!(store.segments.len(), 1);
        assert!(store.segments[0].bytes <= store.limits.segment_bytes);
        assert_eq!(store.evicted_records, 1);
    }

    #[test]
    fn reduced_root_quota_reclaims_an_oversized_sole_segment_before_live_writes() {
        const ROOT_BYTES: u64 = 1024 * 1024;
        for reduce_sandbox_limits in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut original = open(root.path(), Limits::default());
            let first = original.append_log(line(&"x".repeat(4096)), None).unwrap();
            for _ in 1..320 {
                original.append_log(line(&"x".repeat(4096)), None).unwrap();
            }
            let last = original.tail(1).unwrap()[0].clone();
            assert_eq!(original.segments.len(), 1);
            assert!(original.segments[0].bytes > ROOT_BYTES);
            original.sync().unwrap();
            drop(original);

            let limits = if reduce_sandbox_limits {
                Limits {
                    segment_bytes: 128 * 1024,
                    disk_bytes: ROOT_BYTES,
                    ..Limits::default()
                }
            } else {
                Limits::default()
            };
            let budget = budget::DiskBudget::for_root(root.path(), ROOT_BYTES).unwrap();
            let mut store =
                LocalLogStore::open_with_budget(root.path(), "sb-a", limits, Some(budget.clone()))
                    .unwrap();
            assert!(budget.used() > ROOT_BYTES);
            let next = store
                .append_log(line("live after quota reduction"), None)
                .unwrap();
            assert_eq!(next.epoch, last.epoch);
            assert_eq!(next.sequence, last.sequence + 1);
            assert_eq!(store.segments.len(), 1);
            assert!(budget.used() <= ROOT_BYTES);
            assert_eq!(
                store.read_after(None, 10).unwrap().records[0].cursor(),
                next.cursor()
            );
            assert_eq!(
                store
                    .read_after(Some(&first.cursor()), 10)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(store.evicted_records, last.sequence);
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            metrics::with_local_recorder(&recorder, || {
                store.report_retention_evictions().unwrap();
                assert!(handle.render().contains(&format!(
                    "openshell_supervisor_log_evicted_records_total {}",
                    last.sequence
                )));
            });
            let mut other = LocalLogStore::open_with_budget(
                root.path(),
                "sb-b",
                Limits::default(),
                Some(budget.clone()),
            )
            .unwrap();
            other.append_platform(PlatformEvent::default()).unwrap();
            assert!(budget.used() <= ROOT_BYTES);
            drop(other);
            drop(store);
            let reopened = open(root.path(), Limits::default());
            assert!(
                reopened
                    .tail(10)
                    .unwrap()
                    .iter()
                    .any(|record| record.cursor() == next.cursor())
            );
        }
    }

    fn open(root: &Path, limits: Limits) -> LocalLogStore {
        LocalLogStore::open(root, "sb-a", limits).unwrap()
    }

    fn small_limits() -> Limits {
        Limits {
            max_record_bytes: 1024,
            memory_bytes: 1024,
            segment_bytes: 1024,
            disk_bytes: 2048,
            max_segments: 2,
            broadcast_capacity: 2,
            ..Limits::default()
        }
    }

    #[test]
    fn mixed_records_survive_restart_with_cursor_and_native_ocsf() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        let ocsf = json!({"class_uid": 4001, "unmapped": {"test": true}});
        let mut log = line("first\nsecond\u{1b}[31m");
        log.event_time = Some(openshell_core::time::timestamp_from_millis(1234).unwrap());
        log.event_time.as_mut().unwrap().nanos = 234_000_123;
        let first = store.append_log(log, Some(ocsf.clone())).unwrap();
        let second = store
            .append_platform(PlatformEvent {
                source: "docker".into(),
                reason: "Started".into(),
                message: "agent started".into(),
                ..Default::default()
            })
            .unwrap();
        store.sync().unwrap();
        let cursor = first.cursor();
        assert!(cursor < second.cursor());
        drop(store);

        let mut store = open(root.path(), Limits::default());
        let history = store.read_after(None, 10).unwrap();
        assert_eq!(history.records, vec![first, second]);
        assert!(!history.has_more);
        let Entry::Log {
            ocsf: actual,
            event_time,
            message,
            ..
        } = &history.records[0].entry
        else {
            panic!("expected log")
        };
        assert_eq!(actual.as_ref(), Some(&ocsf));
        assert_eq!(event_time.as_ref().unwrap().nanos, 234_000_123);
        assert_eq!(message, "first\nsecond\u{1b}[31m");
        assert_eq!(
            store.read_after(Some(&cursor), 10).unwrap().records[0].sequence,
            2
        );
        let third = store.append_log(line("after restart"), None).unwrap();
        assert_eq!(third.sequence, 3);
        assert_eq!(third.epoch, history.records[0].epoch);
        assert_eq!(store.tail(2).unwrap().len(), 2);
    }

    #[test]
    fn byte_budgets_rotate_evict_and_report_resume_gaps() {
        let root = tempfile::tempdir().unwrap();
        let limits = small_limits();
        let mut store = open(root.path(), limits.clone());
        let first = store.append_log(line(&"x".repeat(250)), None).unwrap();
        for i in 0..10 {
            store
                .append_log(line(&format!("{i}:{}", "y".repeat(250))), None)
                .unwrap();
        }
        assert!(store.segments.len() <= limits.max_segments);
        assert!(store.segments.iter().map(|s| s.bytes).sum::<u64>() <= limits.disk_bytes);
        assert!(
            store
                .segments
                .iter()
                .all(|s| s.bytes <= limits.segment_bytes)
        );
        assert_eq!(
            store
                .read_after(Some(&first.cursor()), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            store
                .subscribe(Some(&first.cursor()), 10)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotFound
        );
        let retained = store.read_after(None, 100).unwrap();
        assert!(retained.records[0].sequence > 1);
        drop(store);
        let store = open(root.path(), limits);
        assert_eq!(store.tail(1).unwrap()[0].sequence, 11);
    }

    #[test]
    fn disk_pages_cover_history_beyond_one_read_budget() {
        let root = tempfile::tempdir().unwrap();
        let mut limits = small_limits();
        limits.disk_bytes = 32 * 1024;
        limits.max_segments = 32;
        let mut store = open(root.path(), limits);
        for i in 0..10 {
            store
                .append_log(line(&format!("message-{i}")), None)
                .unwrap();
        }
        assert!(store.tail(100).unwrap().len() < 10);
        let mut cursor = None;
        let mut sequences = Vec::new();
        loop {
            let page = store.read_after(cursor.as_deref(), 2).unwrap();
            assert!(!page.records.is_empty());
            sequences.extend(page.records.iter().map(|r| r.sequence));
            cursor = page.records.last().map(|r| r.cursor());
            if !page.has_more {
                break;
            }
        }
        assert_eq!(sequences, (1..=10).collect::<Vec<_>>());
        assert!(
            store
                .read_after(cursor.as_deref(), 2)
                .unwrap()
                .records
                .is_empty()
        );
    }

    #[test]
    fn follow_handoff_is_exact_and_lag_is_visible() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), small_limits());
        let first = store.append_log(line("one"), None).unwrap();
        store.append_log(line("two"), None).unwrap();
        let mut watch = store.subscribe(Some(&first.cursor()), 0).unwrap();
        assert_eq!(watch.replay.len(), 1);
        assert_eq!(watch.replay[0].sequence, 2);
        store.append_log(line("three"), None).unwrap();
        assert_eq!(watch.receiver.try_recv().unwrap().sequence, 3);
        for _ in 0..4 {
            store.append_log(line("later"), None).unwrap();
        }
        assert!(matches!(
            watch.receiver.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ));
        drop(store);
        // Buffered records are drained before closure.
        while watch.receiver.try_recv().is_ok() {}
        assert!(matches!(
            watch.receiver.try_recv(),
            Err(broadcast::error::TryRecvError::Closed)
        ));
    }

    #[test]
    fn partial_final_write_is_repaired_before_append() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        let first = store.append_log(line("complete"), None).unwrap();
        let path = store.segments.back().unwrap().path.clone();
        drop(store);
        private_append(&path)
            .unwrap()
            .write_all(b"{\"partial\":")
            .unwrap();
        let mut store = open(root.path(), Limits::default());
        assert_eq!(store.tail(10).unwrap(), vec![first]);
        store.append_log(line("after repair"), None).unwrap();
        drop(store);
        assert_eq!(
            open(root.path(), Limits::default())
                .read_after(None, 10)
                .unwrap()
                .records
                .len(),
            2
        );
    }

    #[test]
    fn empty_rotated_segment_after_crash_does_not_break_append() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        store.append_log(line("before rotation"), None).unwrap();
        let empty_path = store.directory.join("segment-00000000000000000002.jsonl");
        drop(store);
        private_file(&empty_path, true).unwrap();
        let mut store = open(root.path(), Limits::default());
        assert!(!empty_path.exists());
        assert_eq!(
            store
                .append_log(line("after recovery"), None)
                .unwrap()
                .sequence,
            2
        );
        drop(store);
        assert_eq!(
            open(root.path(), Limits::default())
                .read_after(None, 10)
                .unwrap()
                .records
                .len(),
            2
        );
    }

    #[test]
    fn failed_write_publishes_nothing_and_requires_recovery() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        store.append_log(line("before failure"), None).unwrap();
        let mut watch = store.subscribe(None, 0).unwrap();
        store.active = Some(File::open(&store.segments.back().unwrap().path).unwrap());
        assert!(store.append_log(line("cannot write"), None).is_err());
        assert!(store.append_log(line("still cannot write"), None).is_err());
        assert_eq!(store.tail(10).unwrap().len(), 1);
        assert!(matches!(
            watch.receiver.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        drop(store);
        let mut store = open(root.path(), Limits::default());
        assert_eq!(
            store
                .append_log(line("after recovery"), None)
                .unwrap()
                .sequence,
            2
        );
    }

    #[test]
    fn a_quota_refusal_can_be_retried_after_other_storage_is_released() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        let budget = budget::DiskBudget::for_root(root.path(), 1024).unwrap();
        budget.reserve(1024).unwrap();
        store.set_budget(budget.clone());
        assert_eq!(
            store
                .append_log(line("quota refusal"), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert!(!store.failed);
        budget.release(1024);
        assert_eq!(store.append_log(line("retried"), None).unwrap().sequence, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn physical_disk_full_requires_recovery_before_any_further_append() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        store.append_log(line("before full disk"), None).unwrap();
        store.active = Some(OpenOptions::new().write(true).open("/dev/full").unwrap());
        assert_eq!(
            store.append_log(line("failed"), None).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        assert!(store.failed);
        assert_eq!(store.sequence, 1);
        assert!(
            store
                .append_log(line("must reopen"), None)
                .unwrap_err()
                .to_string()
                .contains("requires recovery")
        );
    }

    #[test]
    fn age_rotation_and_disk_byte_cap_are_independent_of_segment_count() {
        let root = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_segments: 100,
            disk_bytes: 1024,
            ..small_limits()
        };
        let mut store = open(root.path(), limits);
        store.append_log(line("old"), None).unwrap();
        store.segments.back_mut().unwrap().opened_at_ms = 0;
        store.append_log(line("new"), None).unwrap();
        assert_eq!(store.segments.len(), 2);
        for _ in 0..10 {
            store.append_log(line(&"x".repeat(250)), None).unwrap();
        }
        assert_eq!(store.segments.len(), 1);
        assert!(store.segments.iter().map(|s| s.bytes).sum::<u64>() <= 1024);
    }

    #[test]
    fn corrupt_complete_record_is_not_silently_discarded() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), Limits::default());
        store.append_log(line("complete"), None).unwrap();
        let path = store.segments.back().unwrap().path.clone();
        drop(store);
        private_append(&path)
            .unwrap()
            .write_all(b"not json\n")
            .unwrap();
        assert!(LocalLogStore::open(root.path(), "sb-a", Limits::default()).is_err());
    }

    #[test]
    fn rejects_oversized_foreign_and_malformed_input_without_consuming_sequence() {
        let root = tempfile::tempdir().unwrap();
        let mut store = open(root.path(), small_limits());
        assert_eq!(
            store
                .append_log(line(&"x".repeat(1024)), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let mut wrong = line("wrong sandbox");
        wrong.sandbox_id = "sb-b".into();
        assert!(store.append_log(wrong, None).is_err());
        let first = store.append_log(line("valid"), None).unwrap();
        assert_eq!(first.sequence, 1);
        for cursor in ["bad", "sl1:nope:1", "sl1:nope:00000000000000000001:extra"] {
            assert_eq!(
                store.read_after(Some(cursor), 10).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mut future = (*first).clone();
        future.sequence += 1;
        assert_eq!(
            store
                .read_after(Some(&future.cursor()), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        future.epoch = Uuid::new_v4().simple().to_string();
        assert_eq!(
            store
                .read_after(Some(&future.cursor()), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn exclusive_writer_and_safe_namespace_are_required() {
        let root = tempfile::tempdir().unwrap();
        let store = open(root.path(), Limits::default());
        assert!(LocalLogStore::open(root.path(), "sb-a", Limits::default()).is_err());
        for id in ["", "..", "../escape", "/absolute", "a/b", "a\\b"] {
            assert!(LocalLogStore::open(root.path(), id, Limits::default()).is_err());
        }
        assert!(LocalLogStore::open(Path::new("relative"), "sb-b", Limits::default()).is_err());
        let mut other = LocalLogStore::open(root.path(), "sb-b", Limits::default()).unwrap();
        other.append_platform(PlatformEvent::default()).unwrap();
        assert!(store.tail(10).unwrap().is_empty());
        drop(store);
        assert!(LocalLogStore::open(root.path(), "sb-a", Limits::default()).is_ok());
    }

    #[test]
    fn invalid_limits_do_not_create_storage() {
        let root = tempfile::tempdir().unwrap();
        let limits = Limits {
            memory_bytes: 0,
            ..Limits::default()
        };
        assert!(LocalLogStore::open(root.path(), "sb-a", limits).is_err());
        assert!(!root.path().join("sb-a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_creates_private_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), root.path().join("sb-a")).unwrap();
        assert!(LocalLogStore::open(root.path(), "sb-a", Limits::default()).is_err());
        fs::remove_file(root.path().join("sb-a")).unwrap();
        let mut store = open(root.path(), Limits::default());
        store.append_log(line("private"), None).unwrap();
        let path = store.segments.back().unwrap().path.clone();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(root.path().join("sb-a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        drop(store);
        fs::remove_file(&path).unwrap();
        symlink(outside.path().join("target"), &path).unwrap();
        assert!(LocalLogStore::open(root.path(), "sb-a", Limits::default()).is_err());
        assert!(!outside.path().join("target").exists());
    }
}
