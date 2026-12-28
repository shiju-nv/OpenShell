// SPDX-License-Identifier: Apache-2.0

//! Nonblocking capture, blocking-pool storage, and bounded reverse-relay reads.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use openshell_core::proto::{
    SandboxStreamEvent, SupervisorLogReply, SupervisorLogRequest, sandbox_stream_event::Payload,
    supervisor_log_request::Operation,
};
use openshell_core::supervisor_logs::write_reply;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, mpsc};
use tonic::Status;

use super::{Entry, Limits, LocalLogStore, Record};
use crate::log_capture::LogSink;

#[cfg(test)]
mod tests;

pub const LATENCY_METRICS: [&str; 3] = [
    "openshell_supervisor_log_append_duration_seconds",
    "openshell_supervisor_log_storage_wait_seconds",
    "openshell_supervisor_log_request_duration_seconds",
];

pub fn describe_metrics() {
    metrics::describe_counter!(
        "openshell_supervisor_log_provisioning_import_total",
        "Provisioning journal records appended or deduplicated; relay completion confirms batch sync."
    );
    metrics::describe_counter!(
        "openshell_supervisor_log_startup_failures_total",
        metrics::Unit::Count,
        "History stores that could not be opened; supervision continues without structured history."
    );
    for name in LATENCY_METRICS {
        metrics::describe_histogram!(
            name,
            metrics::Unit::Seconds,
            "Supervisor log append, storage-slot wait, or request/stream lifetime."
        );
    }
    metrics::describe_counter!(
        "openshell_supervisor_log_forward_received_total",
        metrics::Unit::Count,
        "Gateway records received on the control stream, before validation or queue admission."
    );
    for kind in ["log", "event"] {
        metrics::counter!("openshell_supervisor_log_forward_received_total", "kind" => kind)
            .increment(0);
    }
    metrics::describe_counter!(
        "openshell_supervisor_log_written_records_total",
        metrics::Unit::Count,
        "Successful live log/event appends, excluding recovered history and transactional startup replay."
    );
    metrics::describe_counter!(
        "openshell_supervisor_log_written_bytes_total",
        metrics::Unit::Bytes,
        "NDJSON bytes for successful live appends, including envelope and newline; not an fsync guarantee."
    );
    metrics::describe_counter!(
        "openshell_supervisor_log_write_failures_total",
        metrics::Unit::Count,
        "Append I/O errors by bounded error kind; overlaps dropped counters."
    );
    metrics::describe_counter!(
        "openshell_supervisor_log_requests_total",
        metrics::Unit::Count,
        "Completed or cancelled history/watch requests by gRPC status."
    );
    metrics::describe_gauge!(
        "openshell_supervisor_log_active_requests",
        metrics::Unit::Count,
        "Active history/watch requests."
    );
    metrics::describe_counter!(
        "openshell_supervisor_log_reader_skipped_records_total",
        metrics::Unit::Count,
        "Missed broadcast deliveries summed across watchers; not unique stored records lost."
    );
}

static DIRECTORY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
static SETTINGS: std::sync::OnceLock<Settings> = std::sync::OnceLock::new();
static STORAGE_OPERATIONS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub limits: Limits,
    pub total_disk_bytes: u64,
    pub inactive_retention_secs: u64,
    pub mirror_interval_secs: u64,
    pub mirror_bytes: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            total_disk_bytes: 1024 * 1024 * 1024,
            inactive_retention_secs: 86400,
            mirror_interval_secs: 5,
            mirror_bytes: 128 * 1024,
        }
    }
}

pub fn configure(json: &str) -> io::Result<()> {
    let settings = parse_settings(json)?;
    SETTINGS
        .set(settings)
        .map_err(|_| io::Error::other("supervisor log settings already configured"))
}

fn parse_settings(json: &str) -> io::Result<Settings> {
    if json.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log settings exceed limit",
        ));
    }
    let settings: Settings = serde_json::from_str(json)?;
    settings.limits.validate()?;
    if settings.total_disk_bytes < settings.limits.disk_bytes
        || settings.inactive_retention_secs == 0
        || settings.mirror_interval_secs == 0
        || !(4096..=super::integrity::MAX_MIRROR_BYTES).contains(&settings.mirror_bytes)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid supervisor log root settings",
        ));
    }
    Ok(settings)
}

/// Process startup config shared by dedicated and hosted supervisor instances.
pub fn set_directory(directory: std::path::PathBuf) -> io::Result<()> {
    if !directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supervisor log directory must be absolute",
        ));
    }
    DIRECTORY
        .set(directory)
        .map_err(|_| io::Error::other("supervisor log directory already configured"))
}

/// API history shares the supervisor's log root with its native file outputs.
pub fn history_directory(log_directory: &Path) -> std::path::PathBuf {
    log_directory.join("history")
}

pub fn directory() -> std::path::PathBuf {
    DIRECTORY.get().cloned().unwrap_or_else(|| {
        let root = std::env::var_os(openshell_core::sandbox_env::LOG_DIR).map_or_else(
            || std::path::PathBuf::from(openshell_core::sandbox_env::DEFAULT_LOG_DIR),
            std::path::PathBuf::from,
        );
        history_directory(&root)
    })
}

/// Start the root collector on the owning process runtime, before launching
/// hosted instances. It must not belong to an individual sandbox's runtime.
pub fn start_collection() -> io::Result<()> {
    let root = directory();
    super::private_directory(&root)?;
    let settings = SETTINGS.get_or_init(Settings::default);
    let budget = super::budget::DiskBudget::for_root(&root, settings.total_disk_bytes)?;
    budget.start_collection(
        root,
        std::time::Duration::from_secs(settings.inactive_retention_secs),
    );
    Ok(())
}

/// History is optional operational telemetry; opening it must not gate a
/// sandbox's supervision. Keep unreadable files in place for operator recovery.
pub fn prepare_or_degrade(root: &Path, sandbox_id: &str) -> Option<(LogSink, LogWorker)> {
    match LogRuntime::prepare(root, sandbox_id) {
        Ok(logging) => Some(logging),
        Err(error) => {
            metrics::counter!("openshell_supervisor_log_startup_failures_total").increment(1);
            // Dedicated startup prepares history before installing tracing.
            eprintln!(
                "Supervisor log history unavailable for {sandbox_id}: {error}; continuing supervision without structured history"
            );
            None
        }
    }
}

#[derive(Clone)]
pub struct LogRuntime {
    sandbox_id: Arc<str>,
    input: mpsc::WeakSender<crate::log_capture::CapturedLine>,
    store: Arc<Mutex<LocalLogStore>>,
    pub(crate) submitted: Arc<AtomicU64>,
    processed: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
    progress: Arc<Notify>,
    readers: Arc<Semaphore>,
    recovery_attempted: Arc<AtomicBool>,
}

pub struct LogWorker {
    runtime: LogRuntime,
    input: mpsc::Receiver<crate::log_capture::CapturedLine>,
}

struct RequestMetrics {
    operation: &'static str,
    started: std::time::Instant,
    code: tonic::Code,
}
impl RequestMetrics {
    fn new(operation: &'static str) -> Self {
        metrics::gauge!("openshell_supervisor_log_active_requests", "operation" => operation)
            .increment(1.0);
        Self {
            operation,
            started: std::time::Instant::now(),
            code: tonic::Code::Cancelled,
        }
    }
}
impl Drop for RequestMetrics {
    fn drop(&mut self) {
        let operation = self.operation;
        let code = format!("{:?}", self.code);
        metrics::gauge!("openshell_supervisor_log_active_requests", "operation" => operation)
            .decrement(1.0);
        metrics::counter!("openshell_supervisor_log_requests_total", "operation" => operation, "code" => code.clone()).increment(1);
        metrics::histogram!("openshell_supervisor_log_request_duration_seconds", "operation" => operation, "code" => code).record(self.started.elapsed().as_secs_f64());
    }
}

impl LogRuntime {
    pub fn prepare(root: &Path, sandbox_id: &str) -> io::Result<(LogSink, LogWorker)> {
        super::private_directory(root)?;
        let settings = SETTINGS.get_or_init(Settings::default);
        let budget = super::budget::DiskBudget::for_root(root, settings.total_disk_bytes)?;
        let store = LocalLogStore::open_with_budget(
            root,
            sandbox_id,
            settings.limits.clone(),
            Some(budget),
        )?;
        let had_history = store.sequence != 0;
        let (tx, input) = mpsc::channel(crate::log_capture::LOG_QUEUE_LINES);
        let runtime = Self {
            sandbox_id: Arc::from(sandbox_id),
            input: tx.downgrade(),
            store: Arc::new(Mutex::new(store)),
            submitted: Arc::new(AtomicU64::new(0)),
            processed: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            stopped: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(Notify::new()),
            readers: Arc::new(Semaphore::new(16)),
            recovery_attempted: Arc::new(AtomicBool::new(had_history)),
        };
        let mut sink = LogSink::new(sandbox_id, tx);
        sink.runtime = Some(runtime.clone());
        Ok((sink, LogWorker { runtime, input }))
    }

    /// Receive a one-way record without blocking the control stream on disk I/O.
    pub fn forward_record(&self, mut event: SandboxStreamEvent) -> bool {
        use prost::Message as _;
        let kind = match event.payload.as_ref() {
            Some(Payload::Log(_)) => "log",
            Some(Payload::Event(_)) => "event",
            _ => "other",
        };
        metrics::counter!("openshell_supervisor_log_forward_received_total", "kind" => kind)
            .increment(1);
        let valid = match event.payload.as_ref() {
            Some(Payload::Log(line)) => line.sandbox_id == self.sandbox_id.as_ref(),
            Some(Payload::Event(_)) => true,
            _ => false,
        };
        if !valid || event.encoded_len() > 64 * 1024 {
            self.record_drop_reason("forward_invalid");
            return false;
        }
        event.cursor.clear();
        let Some(input) = self.input.upgrade() else {
            self.record_drop_reason("forward_queue_closed");
            return false;
        };
        match input.try_reserve() {
            Ok(permit) => {
                self.submitted.fetch_add(1, Ordering::Release);
                permit.send(crate::log_capture::CapturedLine::Forwarded(Box::new(event)));
                true
            }
            Err(error) => {
                self.record_drop_reason(if matches!(error, mpsc::error::TrySendError::Full(())) {
                    "forward_queue_full"
                } else {
                    "forward_queue_closed"
                });
                false
            }
        }
    }

    pub fn install_integrity(&self, private_identity: &str) -> io::Result<()> {
        self.store
            .lock()
            .map_err(|_| io::Error::other("log store lock poisoned"))?
            .install_integrity(private_identity)
    }

    pub async fn start_mirroring(
        &self,
        mirror: Arc<openshell_sandbox_backend::BoundaryLoopbackConnector>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !self
            .access(|store| Ok(store.integrity_key.is_some()))
            .await
            .ok()?
        {
            self.notice(
                "LogMirrorIdentityUnavailable",
                "Log integrity identity is unavailable; using supervisor-local history".into(),
            )
            .await;
            metrics::counter!("openshell_supervisor_log_recovery_total", "outcome" => "missing_identity").increment(1);
            return None;
        }
        if !mirror.supports_log_mirror() {
            self.notice("LogMirrorUnsupported", "Sandbox runtime does not advertise log-mirror support; using supervisor-local history".into()).await;
            return None;
        }
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(2), mirror.read_log_mirror()).await;
        if let Ok(Ok(data)) = read {
            if !self.recovery_attempted.load(Ordering::Acquire) && !data.is_empty() {
                let _ = self.checkpoint().await;
                let rejected_bytes = data.len();
                let candidates = super::integrity::candidate_count(&data)
                    .map_or_else(|| "unknown count of".into(), |count| count.to_string());
                let attempted = self.recovery_attempted.clone();
                let result = self
                    .access(move |store| {
                        // Check under the store mutex so an API read cannot
                        // observe the startup cursor space before replacement.
                        if attempted.swap(true, Ordering::AcqRel) {
                            return Ok(None);
                        }
                        store.import_mirror(&data).map(Some)
                    })
                    .await;
                match result {
                    Ok(Some(count)) => {
                        self.notice("LogHistoryRecovered", format!("Recovered {count} authenticated records from the sandbox; freshness and completeness are unverified")).await;
                        metrics::counter!("openshell_supervisor_log_recovered_records_total")
                            .increment(count as u64);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let reason = if error.code() == tonic::Code::DataLoss {
                            "authentication or format validation failed"
                        } else {
                            "supervisor storage or integrity backend unavailable"
                        };
                        self.notice("LogHistoryRejected", format!("Rejected entire sandbox log mirror ({candidates} candidate records, {rejected_bytes} bytes): {reason}; retained supervisor startup history")).await;
                        metrics::counter!("openshell_supervisor_log_recovery_total", "outcome" => "rejected").increment(1);
                    }
                }
            } else if data.is_empty() {
                self.notice(
                    "LogHistoryUnavailable",
                    "Sandbox log mirror is empty; using supervisor-local history".into(),
                )
                .await;
            }
        } else {
            self.notice(
                "LogMirrorUnavailable",
                "Sandbox log mirror unavailable; using supervisor-local history".into(),
            )
            .await;
            metrics::counter!("openshell_supervisor_log_recovery_total", "outcome" => "unavailable").increment(1);
        }
        let runtime = self.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                SETTINGS.get_or_init(Settings::default).mirror_interval_secs,
            ));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut previous = None;
            loop {
                interval.tick().await;
                if runtime.stopped.load(Ordering::Acquire) {
                    break;
                }
                let snapshot = runtime
                    .access(move |store| {
                        if previous == Some(store.sequence) {
                            return Ok(None);
                        }
                        let key = store.integrity_key.as_ref().ok_or_else(|| {
                            io::Error::other("log integrity identity unavailable")
                        })?;
                        Ok(Some((
                            store.sequence,
                            key.snapshot_with_limit(
                                store.tail_with_bytes(
                                    super::integrity::MAX_MIRROR_RECORDS,
                                    SETTINGS.get_or_init(Settings::default).mirror_bytes,
                                )?,
                                SETTINGS.get_or_init(Settings::default).mirror_bytes,
                            )?,
                        )))
                    })
                    .await;
                if let Ok(Some((sequence, data))) = snapshot {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        mirror.write_log_mirror(data),
                    )
                    .await
                    {
                        Ok(Ok(())) => {
                            previous = Some(sequence);
                            metrics::counter!("openshell_supervisor_log_mirror_total", "outcome" => "written").increment(1);
                        }
                        _ => {
                            metrics::counter!("openshell_supervisor_log_mirror_total", "outcome" => "failed").increment(1);
                        }
                    }
                }
            }
        }))
    }

    async fn notice(&self, reason: &'static str, message: String) {
        let _ = self
            .access(move |store| {
                store.append_log(
                    openshell_core::proto::SandboxLogLine {
                        sandbox_id: store.sandbox_id.clone(),
                        source: "sandbox".into(),
                        level: "WARN".into(),
                        target: "log_history".into(),
                        message: format!("{reason}: {message}"),
                        event_time: openshell_core::time::timestamp_from_millis(
                            openshell_core::time::now_ms(),
                        )
                        .ok(),
                        ..Default::default()
                    },
                    None,
                )?;
                store
                    .append_platform(openshell_core::proto::PlatformEvent {
                        source: "supervisor".into(),
                        r#type: "Warning".into(),
                        reason: reason.into(),
                        message,
                        event_time: openshell_core::time::timestamp_from_millis(
                            openshell_core::time::now_ms(),
                        )
                        .ok(),
                        ..Default::default()
                    })
                    .map(|_| ())
            })
            .await;
    }

    pub fn record_drop(&self) {
        self.record_drop_reason("capture_or_storage");
    }

    pub(crate) fn record_drop_reason(&self, reason: &'static str) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("openshell_supervisor_log_dropped_total", "reason" => reason)
            .increment(1);
    }

    async fn checkpoint(&self) -> Result<(), Status> {
        let target = self.submitted.load(Ordering::Acquire);
        loop {
            let progress = self.progress.notified();
            tokio::pin!(progress);
            progress.as_mut().enable();
            if self.processed.load(Ordering::Acquire) >= target {
                return Ok(());
            }
            if self.stopped.load(Ordering::Acquire) {
                return Err(Status::unavailable("supervisor log writer stopped"));
            }
            progress.await;
        }
    }

    async fn access<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut LocalLogStore) -> io::Result<T> + Send + 'static,
    ) -> Result<T, Status> {
        // Bound blocking-pool submissions across all hosted sandboxes, including
        // readers that are waiting on an instance's store mutex.
        let waiting = std::time::Instant::now();
        let permit = STORAGE_OPERATIONS
            .get_or_init(|| Arc::new(Semaphore::new(32)))
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("supervisor log storage stopped"))?;
        metrics::histogram!("openshell_supervisor_log_storage_wait_seconds")
            .record(waiting.elapsed().as_secs_f64());
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut guard = store
                .lock()
                .map_err(|_| io::Error::other("log store lock poisoned"))?;
            action(&mut guard)
        })
        .await
        .map_err(|_| Status::internal("supervisor log task failed"))?
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => Status::invalid_argument(error.to_string()),
            io::ErrorKind::InvalidData => {
                Status::data_loss("sandbox log history validation failed")
            }
            io::ErrorKind::NotFound => Status::out_of_range(error.to_string()),
            io::ErrorKind::StorageFull => {
                Status::resource_exhausted("supervisor log disk budget reached")
            }
            _ => Status::unavailable("supervisor log storage unavailable"),
        })
    }

    pub async fn serve(&self, request: SupervisorLogRequest, mut stream: tokio::io::DuplexStream) {
        let operation = match request.operation.as_ref() {
            Some(Operation::History(_)) => "history",
            Some(Operation::Watch(_)) => "watch",
            Some(Operation::ProvisioningEvents(_)) => "provisioning_events",
            None => "invalid",
        };
        let mut observation = RequestMetrics::new(operation);
        let result = Box::pin(self.serve_inner(request, &mut stream)).await;
        observation.code = result.as_ref().err().map_or(tonic::Code::Ok, Status::code);
        if let Err(error) = result {
            let _ = write_reply(
                &mut stream,
                SupervisorLogReply {
                    error_code: error.code() as i32,
                    error: error.message().to_owned(),
                    end: true,
                    ..Default::default()
                },
            )
            .await;
        }
        let _ = stream.shutdown().await;
    }

    async fn serve_inner(
        &self,
        request: SupervisorLogRequest,
        stream: &mut tokio::io::DuplexStream,
    ) -> Result<(), Status> {
        // Once any gateway request can observe or append a cursor, local history
        // is authoritative and a late sandbox mirror must never replace it.
        self.recovery_attempted.store(true, Ordering::Release);
        let _permit = self
            .readers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("supervisor log reader limit reached"))?;
        self.checkpoint().await?;
        match request
            .operation
            .ok_or_else(|| Status::invalid_argument("missing log operation"))?
        {
            Operation::ProvisioningEvents(batch) => {
                use prost::Message as _;
                if batch.events.len() > 50 || batch.encoded_len() > 512 * 1024 {
                    return Err(Status::resource_exhausted(
                        "provisioning batch exceeds limit",
                    ));
                }
                self.access(move |store| store.import_provisioning_events(batch.events))
                    .await?;
            }
            Operation::History(req) => {
                validate_time(req.since_time.as_ref())?;
                let limit = if req.lines == 0 {
                    2000
                } else {
                    req.lines.min(2000)
                };
                let (selection, mut page, watermark) = self
                    .access(move |store| {
                        let selection = store.select_tail(limit as usize, 0)?;
                        let page = selection
                            .after(&store.epoch)
                            .map(|cursor| store.read_after(Some(&cursor), 256))
                            .transpose()?;
                        Ok((selection, page, store.sequence))
                    })
                    .await?;
                write_reply(
                    stream,
                    SupervisorLogReply {
                        buffer_total: u32::try_from(selection.log_count).unwrap_or(u32::MAX),
                        ..Default::default()
                    },
                )
                .await?;
                while let Some(current) = page {
                    let cursor = current.records.last().map(|r| r.cursor());
                    for record in &current.records {
                        if record.sequence > watermark || !selection.contains(record) {
                            continue;
                        }
                        let event = wire_record(record);
                        if let Some(Payload::Log(ref line)) = event.payload
                            && matches_log(
                                line,
                                &req.sources,
                                &req.min_level,
                                req.since_time.as_ref(),
                            )
                        {
                            write_reply(
                                stream,
                                SupervisorLogReply {
                                    event: Some(event),
                                    ..Default::default()
                                },
                            )
                            .await?;
                        }
                    }
                    if !current.has_more
                        || current
                            .records
                            .last()
                            .is_some_and(|r| r.sequence >= watermark)
                    {
                        break;
                    }
                    page = Some(
                        self.access(move |store| store.read_after(cursor.as_deref(), 256))
                            .await?,
                    );
                }
            }
            Operation::Watch(req) => {
                validate_time(req.since_time.as_ref())?;
                let log_tail = if req.log_tail_lines == 0 {
                    200
                } else {
                    req.log_tail_lines.min(2000)
                };
                let cursor = openshell_core::supervisor_logs::ProvisioningCursor::parse(
                    &req.resume_after_cursor,
                )?;
                let journal_resume =
                    req.resume_after_cursor.starts_with("pj1:") && cursor.supervisor.is_empty();
                let resume = cursor.supervisor;
                let logs = if req.follow_logs {
                    log_tail as usize
                } else {
                    0
                };
                let events = if req.follow_events {
                    req.event_tail as usize
                } else {
                    0
                };
                let (mut subscription, mut page, watermark, selection, trimmed) = self
                    .access(move |store| {
                        let subscription = store.subscribe(None, 0)?;
                        let (resume, trimmed) = if journal_resume {
                            store.provisioning_replay_start(cursor.journal)?
                        } else {
                            (resume, false)
                        };
                        let (selection, cursor) = if resume.is_empty() {
                            let selection = store.select_tail(logs, events)?;
                            let cursor = selection.after(&store.epoch);
                            (Some(selection), cursor)
                        } else {
                            (None, Some(resume))
                        };
                        let page = cursor
                            .map(|cursor| store.read_after(Some(&cursor), 256))
                            .transpose()?;
                        Ok((subscription, page, store.sequence, selection, trimmed))
                    })
                    .await?;
                if trimmed {
                    send_warning(stream, "Supervisor history before journal handoff was trimmed; some records may be missing").await?;
                }
                while let Some(current) = page {
                    let cursor = current.records.last().map(|r| r.cursor());
                    for record in &current.records {
                        if record.sequence <= watermark
                            && selection.as_ref().is_none_or(|tail| tail.contains(record))
                        {
                            send_filtered(stream, record, &req).await?;
                        }
                    }
                    if !current.has_more
                        || current
                            .records
                            .last()
                            .is_some_and(|r| r.sequence >= watermark)
                    {
                        break;
                    }
                    page = Some(
                        self.access(move |store| store.read_after(cursor.as_deref(), 256))
                            .await?,
                    );
                }
                let mut dropped = self.dropped.load(Ordering::Relaxed);
                let mut health = tokio::time::interval(std::time::Duration::from_secs(1));
                health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                if dropped > 0 {
                    send_warning(
                        stream,
                        &format!("supervisor dropped {dropped} log records before this read"),
                    )
                    .await?;
                }
                loop {
                    tokio::select! {
                        _ = health.tick() => {
                            let current = self.dropped.load(Ordering::Relaxed);
                            if current > dropped {
                                send_warning(stream, &format!("supervisor dropped {} log records", current - dropped)).await?;
                                dropped = current;
                            }
                            if self.stopped.load(Ordering::Acquire) { return Err(Status::unavailable("supervisor log writer stopped")); }
                        }
                        closed = stream.read_u8() => {
                            let _ = closed;
                            return Ok(());
                        }
                        next = subscription.receiver.recv() => match next {
                            Ok(record) => {
                                let current = self.dropped.load(Ordering::Relaxed);
                                if current > dropped {
                                    send_warning(stream, &format!("supervisor dropped {} log records", current - dropped)).await?;
                                    dropped = current;
                                }
                                if record.sequence > watermark { send_filtered(stream, &record, &req).await?; }
                            },
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                                metrics::counter!("openshell_supervisor_log_reader_skipped_records_total").increment(count);
                                send_warning(stream, &format!("log reader skipped {count} records")).await?;
                            },
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return Err(Status::unavailable("supervisor log store closed")),
                        }
                    }
                }
            }
        }
        write_reply(
            stream,
            SupervisorLogReply {
                end: true,
                ..Default::default()
            },
        )
        .await
    }
}

impl LogWorker {
    pub async fn run(mut self) {
        let mut batch = Vec::with_capacity(64);
        while self.input.recv_many(&mut batch, 64).await != 0 {
            let count = batch.len() as u64;
            let lines = std::mem::take(&mut batch);
            let runtime = self.runtime.clone();
            let result = self
                .runtime
                .access(move |store| {
                    for record in lines {
                        let (result, origin) = match record {
                            crate::log_capture::CapturedLine::Native { line } =>
                                (store.append_log(line, None).map(|_| ()), "capture"),
                            crate::log_capture::CapturedLine::Forwarded(event) => {
                                let result = match event.payload {
                                    Some(Payload::Log(line)) => store.append_log(line, None).map(|_| ()),
                                    Some(Payload::Event(event)) => store.append_platform(event).map(|_| ()),
                                    _ => unreachable!("forwarded records are validated before enqueue"),
                                };
                                (result, "forwarded")
                            }
                        };
                        if result.is_err() {
                            runtime.record_drop_reason("storage_write");
                        } else {
                            metrics::counter!("openshell_supervisor_log_records_total", "origin" => origin).increment(1);
                        }
                    }
                    if store.report_retention_evictions().is_err() { runtime.record_drop(); }
                    if let Some(budget) = &store.budget {
                        #[allow(clippy::cast_precision_loss)]
                        let bytes = budget.used() as f64;
                        metrics::gauge!("openshell_supervisor_log_disk_bytes").set(bytes);
                    }
                    Ok(())
                })
                .await;
            if result.is_err() {
                self.runtime.dropped.fetch_add(count, Ordering::Relaxed);
                metrics::counter!("openshell_supervisor_log_dropped_total", "reason" => "storage_access").increment(count);
            }
            self.runtime.processed.fetch_add(count, Ordering::Release);
            self.runtime.progress.notify_waiters();
        }
        let _ = self.runtime.access(|store| store.sync()).await;
    }
}

impl Drop for LogWorker {
    fn drop(&mut self) {
        self.runtime.stopped.store(true, Ordering::Release);
        self.runtime.progress.notify_waiters();
    }
}

fn wire_record(record: &Record) -> SandboxStreamEvent {
    let payload = match &record.entry {
        Entry::Log {
            event_time,
            source,
            level,
            target,
            message,
            fields,
            ..
        } => Payload::Log(openshell_core::proto::SandboxLogLine {
            provenance: if record.recovered {
                openshell_core::proto::SandboxLogProvenance::RecoveredUnverified as i32
            } else {
                openshell_core::proto::SandboxLogProvenance::Live as i32
            },
            sandbox_id: record.sandbox_id.clone(),
            event_time: event_time.as_ref().map(|t| prost_types::Timestamp {
                seconds: t.seconds,
                nanos: t.nanos,
            }),
            source: source.clone(),
            level: level.clone(),
            target: target.clone(),
            message: message.clone(),
            fields: fields.clone(),
        }),
        Entry::Platform {
            event_time,
            source,
            event_type,
            reason,
            message,
            metadata,
        } => Payload::Event(openshell_core::proto::PlatformEvent {
            provenance: if record.recovered {
                openshell_core::proto::SandboxLogProvenance::RecoveredUnverified as i32
            } else {
                openshell_core::proto::SandboxLogProvenance::Live as i32
            },
            event_time: event_time.as_ref().map(|t| prost_types::Timestamp {
                seconds: t.seconds,
                nanos: t.nanos,
            }),
            source: source.clone(),
            r#type: event_type.clone(),
            reason: reason.clone(),
            message: message.clone(),
            metadata: metadata.clone(),
        }),
    };
    SandboxStreamEvent {
        payload: Some(payload),
        cursor: record.cursor(),
    }
}

fn validate_time(time: Option<&prost_types::Timestamp>) -> Result<(), Status> {
    if let Some(time) = time {
        openshell_core::time::validate_timestamp(time)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
    }
    Ok(())
}

fn matches_log(
    line: &openshell_core::proto::SandboxLogLine,
    sources: &[String],
    level: &str,
    since: Option<&prost_types::Timestamp>,
) -> bool {
    (sources.is_empty() || openshell_core::supervisor_logs::source_matches(&line.source, sources))
        && openshell_core::supervisor_logs::level_matches(&line.level, level)
        && since.is_none_or(|since| {
            line.event_time
                .as_ref()
                .is_some_and(|t| (t.seconds, t.nanos) >= (since.seconds, since.nanos))
        })
}

async fn send_filtered(
    stream: &mut tokio::io::DuplexStream,
    record: &Record,
    req: &openshell_core::proto::WatchSandboxRequest,
) -> Result<(), Status> {
    let event = wire_record(record);
    let include = match &event.payload {
        Some(Payload::Log(line)) => {
            req.follow_logs
                && matches_log(
                    line,
                    &req.log_sources,
                    &req.log_min_level,
                    req.since_time.as_ref(),
                )
        }
        Some(Payload::Event(_)) => req.follow_events,
        _ => false,
    };
    if include {
        write_reply(
            stream,
            SupervisorLogReply {
                event: Some(event),
                ..Default::default()
            },
        )
        .await?;
    }
    Ok(())
}

async fn send_warning(stream: &mut tokio::io::DuplexStream, message: &str) -> Result<(), Status> {
    write_reply(
        stream,
        SupervisorLogReply {
            event: Some(SandboxStreamEvent {
                payload: Some(Payload::Warning(
                    openshell_core::proto::SandboxStreamWarning {
                        message: message.to_owned(),
                    },
                )),
                cursor: String::new(),
            }),
            ..Default::default()
        },
    )
    .await
}
