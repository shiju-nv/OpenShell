// SPDX-License-Identifier: Apache-2.0

//! Deprecated gateway history for accepted legacy supervisors and log ingestion.
//! Current supervisors keep their history on the data plane.
//! TODO(#6503): Remove this compatibility path in version 0.2.0.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openshell_core::proto::{
    GetSandboxLogsRequest, GetSandboxLogsResponse, SandboxLogLine, SandboxStreamEvent,
    SupervisorLogReply, SupervisorLogRequest, WatchSandboxRequest, sandbox_stream_event::Payload,
    supervisor_log_request::Operation,
};
use openshell_core::supervisor_logs::{level_matches, source_matches, write_reply};
use prost::Message as _;
use tokio::io::AsyncReadExt as _;
use tokio::sync::{Semaphore, broadcast};
use tonic::Status;
use uuid::Uuid;

use crate::watch_cursor::WatchCursor;

const MAX_RECORD_BYTES: usize = 32 * 1024;
const MAX_SANDBOX_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_HISTORIES: usize = 4096;
const MAX_LOGS: usize = 2000;
const MAX_EVENTS: usize = 50;

#[derive(Clone)]
struct Buffered {
    event: Arc<SandboxStreamEvent>,
    seq: u64,
    bytes: usize,
}

struct History {
    epoch: Uuid,
    sequence: u64,
    records: VecDeque<Buffered>,
    logs: usize,
    events: usize,
    bytes: usize,
    trimmed_logs: u64,
    trimmed_events: u64,
    sender: Option<broadcast::Sender<Arc<SandboxStreamEvent>>>,
    active: Instant,
}

impl History {
    fn new() -> Self {
        Self {
            epoch: Uuid::new_v4(),
            sequence: 0,
            records: VecDeque::new(),
            logs: 0,
            events: 0,
            bytes: 0,
            trimmed_logs: 0,
            trimmed_events: 0,
            sender: None,
            active: Instant::now(),
        }
    }

    fn trim(&mut self, index: usize) {
        let record = self.records.remove(index).expect("retained record");
        self.bytes -= record.bytes;
        if matches!(record.event.payload, Some(Payload::Log(_))) {
            self.logs -= 1;
            self.trimmed_logs = self.trimmed_logs.max(record.seq);
        } else {
            self.events -= 1;
            self.trimmed_events = self.trimmed_events.max(record.seq);
        }
    }
}

#[derive(Default)]
struct Inner {
    histories: HashMap<String, History>,
    bytes: usize,
    closed: HashSet<String>,
    retired: HashSet<String>,
}

impl Inner {
    fn enforce_limits(&mut self) {
        while self.bytes > MAX_TOTAL_BYTES || self.histories.len() > MAX_HISTORIES {
            let oldest = self
                .histories
                .iter()
                .min_by_key(|(_, history)| history.active)
                .map(|(id, _)| id.clone())
                .unwrap();
            let removed = self.histories.remove(&oldest).unwrap();
            self.bytes -= removed.bytes;
            metrics::counter!("openshell_gateway_legacy_log_evictions_total", "reason" => "capacity").increment(1);
        }
    }
}

/// Record retention and readers are bounded across legacy sandboxes on this replica.
#[derive(Clone)]
pub struct LegacyLogs {
    inner: Arc<Mutex<Inner>>,
    readers: Arc<Semaphore>,
}

impl Default for LegacyLogs {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            readers: Arc::new(Semaphore::new(64)),
        }
    }
}

impl LegacyLogs {
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.inner.lock().unwrap().histories.contains_key(id)
    }

    /// Authenticated `PushSandboxLogs` ingestion may create a history before a
    /// legacy supervisor reconnects. Gateway-origin records join histories
    /// established by ingestion or an accepted legacy supervisor.
    pub(crate) fn append(
        &self,
        id: &str,
        mut event: SandboxStreamEvent,
        create: bool,
    ) -> Result<bool, Status> {
        event.cursor.clear();
        if id.is_empty() || event.encoded_len() > MAX_RECORD_BYTES {
            metrics::counter!("openshell_gateway_legacy_log_dropped_total", "reason" => "oversize")
                .increment(1);
            return Err(Status::resource_exhausted(
                "legacy log record exceeds limit",
            ));
        }
        let is_log = match &event.payload {
            Some(Payload::Log(line)) if line.sandbox_id == id => true,
            Some(Payload::Event(_)) => false,
            _ => return Err(Status::invalid_argument("invalid legacy record")),
        };
        let mut inner = self.inner.lock().unwrap();
        if inner.closed.contains(id) {
            return Err(Status::not_found("sandbox log history is closed"));
        }
        if inner.retired.contains(id) {
            return Err(Status::failed_precondition(
                "legacy history retired; supervisor owns logs",
            ));
        }
        if !create && !inner.histories.contains_key(id) {
            return Ok(false);
        }
        let history = inner
            .histories
            .entry(id.into())
            .or_insert_with(History::new);
        let old_bytes = history.bytes;
        history.sequence = history
            .sequence
            .checked_add(1)
            .ok_or_else(|| Status::out_of_range("legacy cursor exhausted"))?;
        history.active = Instant::now();
        event.cursor = WatchCursor::new(history.epoch, history.sequence).encode();
        let event = Arc::new(event);
        let bytes = event.encoded_len();
        history.records.push_back(Buffered {
            event: event.clone(),
            seq: history.sequence,
            bytes,
        });
        history.bytes += bytes;
        if is_log {
            history.logs += 1;
        } else {
            history.events += 1;
        }
        while history.logs > MAX_LOGS || history.events > MAX_EVENTS {
            let trim_logs = history.logs > MAX_LOGS;
            let index = history
                .records
                .iter()
                .position(|record| {
                    matches!(record.event.payload, Some(Payload::Log(_))) == trim_logs
                })
                .unwrap();
            history.trim(index);
        }
        while history.bytes > MAX_SANDBOX_BYTES {
            history.trim(0);
        }
        if let Some(sender) = &history.sender {
            let _ = sender.send(event);
        }
        let new_bytes = history.bytes;
        inner.bytes = inner.bytes - old_bytes + new_bytes;
        inner.enforce_limits();
        metrics::gauge!("openshell_gateway_legacy_log_buffer_bytes").set(f64::from(
            u32::try_from(inner.bytes).expect("bounded legacy bytes"),
        ));
        metrics::gauge!("openshell_gateway_legacy_log_sandboxes").set(f64::from(
            u32::try_from(inner.histories.len()).expect("bounded legacy histories"),
        ));
        metrics::counter!("openshell_gateway_legacy_log_records_total", "kind" => if is_log { "log" } else { "event" }).increment(1);
        Ok(true)
    }

    /// Retire a migrated buffer and fence its late writers. A later accepted
    /// legacy supervisor explicitly reopens ingestion for rollback.
    pub(crate) fn set_supervisor_owned(&self, id: &str, enabled: bool) {
        let mut inner = self.inner.lock().unwrap();
        if enabled {
            if let Some(history) = inner.histories.remove(id) {
                inner.bytes -= history.bytes;
                inner.retired.insert(id.into());
                metrics::counter!("openshell_gateway_legacy_log_evictions_total", "reason" => "upgrade").increment(1);
            }
        } else {
            inner.retired.remove(id);
            // A watch may arrive before the first legacy push after gateway
            // restart or rollback. Establish its cursor space now so it can
            // subscribe and receive that first record, including gateway events.
            if !inner.closed.contains(id) {
                inner
                    .histories
                    .entry(id.into())
                    .or_insert_with(History::new);
                inner.enforce_limits();
            }
        }
        metrics::gauge!("openshell_gateway_legacy_log_buffer_bytes").set(f64::from(
            u32::try_from(inner.bytes).expect("bounded legacy bytes"),
        ));
        metrics::gauge!("openshell_gateway_legacy_log_sandboxes").set(f64::from(
            u32::try_from(inner.histories.len()).expect("bounded legacy histories"),
        ));
    }

    pub(crate) fn close(&self, id: &str) {
        // Only remember IDs that actually used deprecated ingestion.
        let mut inner = self.inner.lock().unwrap();
        if let Some(history) = inner.histories.remove(id) {
            inner.bytes -= history.bytes;
            inner.closed.insert(id.into());
        }
        metrics::gauge!("openshell_gateway_legacy_log_buffer_bytes").set(f64::from(
            u32::try_from(inner.bytes).expect("bounded legacy bytes"),
        ));
        metrics::gauge!("openshell_gateway_legacy_log_sandboxes").set(f64::from(
            u32::try_from(inner.histories.len()).expect("bounded legacy histories"),
        ));
    }

    #[cfg(test)]
    pub(crate) fn remove(&self, id: &str) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(history) = inner.histories.remove(id) {
            inner.bytes -= history.bytes;
        }
        metrics::gauge!("openshell_gateway_legacy_log_buffer_bytes").set(f64::from(
            u32::try_from(inner.bytes).expect("bounded legacy bytes"),
        ));
        metrics::gauge!("openshell_gateway_legacy_log_sandboxes").set(f64::from(
            u32::try_from(inner.histories.len()).expect("bounded legacy histories"),
        ));
    }

    /// No database polling for current supervisors. Check only idle legacy histories.
    pub(crate) fn idle_ids(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .histories
            .iter()
            .filter(|(_, history)| history.active.elapsed() >= Duration::from_mins(1))
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub(crate) fn history(
        &self,
        id: &str,
        req: &GetSandboxLogsRequest,
    ) -> Option<GetSandboxLogsResponse> {
        let inner = self.inner.lock().unwrap();
        let history = inner.histories.get(id)?;
        let limit = if req.lines == 0 {
            MAX_LOGS
        } else {
            (req.lines as usize).min(MAX_LOGS)
        };
        let tail: Vec<_> = history
            .records
            .iter()
            .rev()
            .filter_map(|record| match &record.event.payload {
                Some(Payload::Log(log)) => Some(log),
                _ => None,
            })
            .take(limit)
            .collect();
        let buffer_total = u32::try_from(tail.len()).expect("bounded log tail");
        let logs = tail
            .into_iter()
            .rev()
            .filter(|line| matches_log(line, &req.sources, &req.min_level, req.since_time.as_ref()))
            .cloned()
            .collect();
        metrics::counter!("openshell_gateway_legacy_log_reads_total", "operation" => "history")
            .increment(1);
        Some(GetSandboxLogsResponse { logs, buffer_total })
    }

    /// Subscribe and snapshot under one lock: replay/live cannot lose a record.
    pub(crate) fn open(
        &self,
        id: &str,
        request: SupervisorLogRequest,
    ) -> Result<Option<tokio::io::DuplexStream>, Status> {
        let Some(operation) = request.operation else {
            return Err(Status::invalid_argument("missing log operation"));
        };
        if let Operation::History(req) = operation {
            let Some(history) = self.history(id, &req) else {
                return Ok(None);
            };
            let permit = self
                .readers
                .clone()
                .try_acquire_owned()
                .map_err(|_| Status::resource_exhausted("legacy log reader limit"))?;
            let (read, mut write) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let _permit = permit;
                let send = async {
                    for log in history.logs {
                        write_reply(
                            &mut write,
                            SupervisorLogReply {
                                event: Some(SandboxStreamEvent {
                                    payload: Some(Payload::Log(log)),
                                    cursor: String::new(),
                                }),
                                buffer_total: history.buffer_total,
                                ..Default::default()
                            },
                        )
                        .await?;
                    }
                    write_reply(
                        &mut write,
                        SupervisorLogReply {
                            buffer_total: history.buffer_total,
                            end: true,
                            ..Default::default()
                        },
                    )
                    .await
                };
                let _ = send.await;
            });
            return Ok(Some(read));
        }
        let Operation::Watch(req) = operation else {
            // Durable provisioning handoff belongs to modern supervisors.
            return Ok(None);
        };
        if !self.contains(id) {
            return Ok(None);
        }
        if let Some(position) = req.resume_after_cursor.strip_prefix("sl1:") {
            let (_, sequence) = position
                .split_once(':')
                .ok_or_else(|| Status::invalid_argument("invalid supervisor log cursor"))?;
            if sequence.len() != 20
                || !sequence.bytes().all(|byte| byte.is_ascii_digit())
                || sequence.parse::<u64>().is_err()
            {
                return Err(Status::invalid_argument("invalid supervisor log cursor"));
            }
            return Err(Status::out_of_range(
                "cursor belongs to supervisor history; restart with an empty cursor",
            ));
        }
        let resume = if req.resume_after_cursor.is_empty() {
            None
        } else {
            Some(
                WatchCursor::parse(&req.resume_after_cursor)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?,
            )
        };
        let (replay, mut rx) = {
            let mut inner = self.inner.lock().unwrap();
            let Some(history) = inner.histories.get_mut(id) else {
                return Ok(None);
            };
            let highest_seq = history.sequence;
            if let Some(cursor) = resume
                && (cursor.epoch != history.epoch
                    || cursor.seq > highest_seq
                    || (req.follow_logs && cursor.seq < history.trimmed_logs)
                    || (req.follow_events && cursor.seq < history.trimmed_events))
            {
                return Err(Status::out_of_range(
                    "legacy log cursor is no longer available; restart with an empty cursor",
                ));
            }
            let mut logs_left = if req.log_tail_lines == 0 {
                200
            } else {
                (req.log_tail_lines as usize).min(MAX_LOGS)
            };
            let mut events_left = (req.event_tail as usize).min(MAX_EVENTS);
            let mut replay = Vec::new();
            for record in history.records.iter().rev() {
                if let Some(cursor) = resume {
                    if record.seq > cursor.seq {
                        replay.push(record.event.clone());
                    }
                } else {
                    match &record.event.payload {
                        Some(Payload::Log(_)) if req.follow_logs && logs_left > 0 => {
                            logs_left -= 1;
                            replay.push(record.event.clone());
                        }
                        Some(Payload::Event(_)) if req.follow_events && events_left > 0 => {
                            events_left -= 1;
                            replay.push(record.event.clone());
                        }
                        _ => {}
                    }
                }
            }
            replay.reverse();
            history.active = Instant::now();
            let rx = history
                .sender
                .get_or_insert_with(|| broadcast::channel(64).0)
                .subscribe();
            (replay, rx)
        };
        let permit = self
            .readers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("legacy log reader limit"))?;
        let (read, stream) = tokio::io::duplex(64 * 1024);
        metrics::counter!("openshell_gateway_legacy_log_reads_total", "operation" => "watch")
            .increment(1);
        tokio::spawn(async move {
            let _permit = permit;
            let (mut closed, mut write) = tokio::io::split(stream);
            let send = async {
                for event in replay {
                    send_filtered(&mut write, &event, &req).await?;
                }
                loop {
                    match rx.recv().await {
                        Ok(event) => send_filtered(&mut write, &event, &req).await?,
                        Err(broadcast::error::RecvError::Lagged(count)) => {
                            write_reply(
                                &mut write,
                                SupervisorLogReply {
                                    event: Some(crate::sandbox_watch::lag_warning_event(count)),
                                    ..Default::default()
                                },
                            )
                            .await?;
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            return Err(Status::out_of_range(
                                "legacy history retired; restart with an empty cursor",
                            ));
                        }
                    }
                }
            };
            let result: Result<(), Status> =
                tokio::select! { result = send => result, _ = closed.read_u8() => return };
            if let Err(error) = result {
                let _ = write_reply(
                    &mut write,
                    SupervisorLogReply {
                        error_code: error.code() as i32,
                        error: error.message().into(),
                        end: true,
                        ..Default::default()
                    },
                )
                .await;
            }
        });
        Ok(Some(read))
    }
}

fn matches_log(
    line: &SandboxLogLine,
    sources: &[String],
    level: &str,
    since: Option<&prost_types::Timestamp>,
) -> bool {
    (sources.is_empty() || source_matches(&line.source, sources))
        && level_matches(&line.level, level)
        && since.is_none_or(|since| {
            line.event_time.as_ref().is_some_and(|time| {
                openshell_core::time::compare_timestamps(time, since)
                    .is_ok_and(|ordering| !ordering.is_lt())
            })
        })
}

async fn send_filtered(
    write: &mut (impl tokio::io::AsyncWrite + Unpin),
    event: &SandboxStreamEvent,
    req: &WatchSandboxRequest,
) -> Result<(), Status> {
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
            write,
            SupervisorLogReply {
                event: Some(event.clone()),
                ..Default::default()
            },
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// Compatibility ingestion retains the original sandbox-bound wire contract.
/// Existence checks are cached per stream, never performed per log line.
#[allow(deprecated)]
pub async fn ingest(
    state: &Arc<crate::ServerState>,
    principal: crate::auth::principal::Principal,
    mut stream: impl futures::Stream<
        Item = Result<openshell_core::proto::PushSandboxLogsRequest, Status>,
    > + Unpin,
) -> Result<(), Status> {
    use futures::StreamExt as _;
    use openshell_core::{
        ObjectWorkspace as _,
        proto::{PeerForwardSandboxRecordRequest, Sandbox},
    };
    let mut checked = None::<Instant>;
    let mut validated_id = None::<String>;
    metrics::counter!("openshell_gateway_legacy_log_push_streams_total").increment(1);
    while let Some(batch) = stream.next().await {
        let batch = batch?;
        crate::auth::guard::ensure_sandbox_scope(&principal, &batch.sandbox_id)?;
        if validated_id
            .as_ref()
            .is_some_and(|id| id != &batch.sandbox_id)
        {
            return Err(Status::permission_denied("log stream sandbox changed"));
        }
        validated_id.get_or_insert_with(|| batch.sandbox_id.clone());
        if checked.is_none_or(|checked| checked.elapsed() >= Duration::from_secs(1)) {
            let sandbox = state
                .store
                .get_message::<Sandbox>(&batch.sandbox_id)
                .await
                .map_err(|_| Status::unavailable("sandbox existence check failed"))?
                .ok_or_else(|| Status::not_found("sandbox not found"))?;
            if !matches!(principal, crate::auth::principal::Principal::Sandbox(_)) {
                crate::auth::workspace_authz::authorize_sandbox_workspace(
                    &state.store,
                    &state.admin_role,
                    &principal,
                    sandbox.object_workspace(),
                    crate::auth::workspace_authz::MinWorkspaceRole::User,
                )
                .await?;
            }
            checked = Some(Instant::now());
        }
        if batch.logs.len() > 100 {
            metrics::counter!("openshell_gateway_legacy_log_dropped_total", "reason" => "batch_limit").increment((batch.logs.len() - 100) as u64);
        }
        let logs: Vec<_> = batch.logs.into_iter().take(100).collect();
        for line in &logs {
            if let Some(time) = &line.event_time {
                openshell_core::time::validate_timestamp(time)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
            }
            if line.encoded_len() > MAX_RECORD_BYTES {
                metrics::counter!("openshell_gateway_legacy_log_dropped_total", "reason" => "oversize").increment(1);
                return Err(Status::resource_exhausted(
                    "legacy log record exceeds limit",
                ));
            }
        }
        let owner = crate::supervisor_session::remote_log_owner(state, &batch.sandbox_id).await?;
        for mut line in logs {
            line.sandbox_id.clone_from(&batch.sandbox_id);
            line.source = "sandbox".into();
            line.provenance = openshell_core::proto::SandboxLogProvenance::Live as i32;
            let event = SandboxStreamEvent {
                payload: Some(Payload::Log(line)),
                cursor: String::new(),
            };
            if let Some(owner) = &owner {
                crate::supervisor_session::forward_record_to_peer(
                    state,
                    &owner.owner_peer_endpoint,
                    PeerForwardSandboxRecordRequest {
                        sandbox_id: batch.sandbox_id.clone(),
                        record: Some(event),
                        legacy_ingestion: true,
                    },
                )
                .await?;
            } else {
                state
                    .supervisor_sessions
                    .legacy_logs
                    .append(&batch.sandbox_id, event, true)?;
            }
        }
    }
    Ok(())
}

/// Idle legacy histories are the only buffers requiring deletion reconciliation.
pub fn spawn_cleanup(state: &Arc<crate::ServerState>) {
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_mins(1));
        loop {
            interval.tick().await;
            let Some(state) = weak.upgrade() else {
                return;
            };
            for id in state.supervisor_sessions.legacy_logs.idle_ids() {
                if matches!(
                    state
                        .store
                        .get_message::<openshell_core::proto::Sandbox>(&id)
                        .await,
                    Ok(None)
                ) {
                    state.supervisor_sessions.legacy_logs.close(&id);
                }
            }
        }
    });
}
