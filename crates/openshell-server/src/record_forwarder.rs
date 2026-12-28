// SPDX-License-Identifier: Apache-2.0

//! Bounded forwarding of gateway records, with deprecated ingestion compatibility.

use openshell_core::proto::{SandboxLogLine, SandboxStreamEvent};
use openshell_ocsf::OCSF_TARGET;
use prost::Message as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{Event, Subscriber};
use tracing_subscriber::{Layer, layer::Context};

pub(crate) fn describe_metrics() {
    metrics::describe_counter!(
        "openshell_log_forward_submitted_total",
        metrics::Unit::Count,
        "Gateway-origin records offered to the forwarding pipeline, including enqueue rejections."
    );
    metrics::describe_counter!(
        "openshell_log_forward_records_total",
        metrics::Unit::Count,
        "Records handed to a control stream, retained in legacy history or the provisioning journal, or rejected; ordinary sent outcomes do not confirm supervisor storage."
    );
    metrics::describe_counter!(
        "openshell_provisioning_journal_events_total",
        "Pre-session driver events committed to the shared journal or deduplicated."
    );
    metrics::describe_counter!(
        "openshell_provisioning_journal_trimmed_total",
        "Journal entries removed by append-time count or age retention."
    );
    metrics::describe_counter!(
        "openshell_provisioning_journal_handoffs_total",
        "Provisioning journal handoff batches by synced, retry, or database_error outcome."
    );
    metrics::describe_counter!(
        "openshell_log_forward_submitted_bytes_total",
        metrics::Unit::Bytes,
        "Encoded protobuf event bytes offered for forwarding."
    );
    metrics::describe_counter!(
        "openshell_log_forward_sent_bytes_total",
        metrics::Unit::Bytes,
        "Encoded event bytes handed to the owning supervisor control stream; not a receipt or storage guarantee."
    );
    for name in [
        "openshell_log_forward_queue_wait_seconds",
        "openshell_log_forward_duration_seconds",
    ] {
        metrics::describe_histogram!(
            name,
            metrics::Unit::Seconds,
            "Gateway forwarding queue wait or enqueue-to-terminal-outcome duration."
        );
    }
    for (name, value) in [
        ("openshell_log_forward_queue_depth", 0.0),
        ("openshell_log_forward_in_flight", 0.0),
        ("openshell_log_forward_queue_capacity", 64.0),
        ("openshell_log_forward_concurrency_limit", 8.0),
    ] {
        metrics::describe_gauge!(
            name,
            metrics::Unit::Count,
            "Gateway forwarding transport occupancy or configured capacity, shared across sandboxes."
        );
        metrics::gauge!(name).set(value);
    }
}

#[derive(Debug)]
struct GaugeGuard(metrics::Gauge);
impl GaugeGuard {
    fn new(name: &'static str) -> Self {
        let gauge = metrics::gauge!(name);
        gauge.increment(1.0);
        Self(gauge)
    }
}
impl Drop for GaugeGuard {
    fn drop(&mut self) {
        self.0.decrement(1.0);
    }
}
#[derive(Debug)]
struct Delivery {
    id: String,
    event: SandboxStreamEvent,
    queued_at: std::time::Instant,
    kind: &'static str,
    bytes: u64,
    queued: GaugeGuard,
}

fn terminal(kind: &'static str, outcome: &'static str, stage: &'static str, code: tonic::Code) {
    metrics::counter!("openshell_log_forward_records_total", "kind" => kind, "outcome" => outcome, "stage" => stage, "code" => format!("{code:?}")).increment(1);
    if outcome != "sent" {
        metrics::counter!("openshell_log_forward_dropped_total", "reason" => stage).increment(1);
    }
}

#[derive(Debug)]
pub(crate) struct ForwardError {
    stage: &'static str,
    status: tonic::Status,
}

fn validate_record(id: &str, event: &SandboxStreamEvent) -> Result<(), tonic::Status> {
    use openshell_core::proto::sandbox_stream_event::Payload;
    if id.is_empty() || event.encoded_len() > 64 * 1024 {
        return Err(tonic::Status::invalid_argument(
            "invalid forwarded record size or sandbox",
        ));
    }
    match &event.payload {
        Some(Payload::Log(line)) if line.sandbox_id == id => Ok(()),
        Some(Payload::Event(_)) => Ok(()),
        _ => Err(tonic::Status::invalid_argument(
            "forwarded record does not match its sandbox",
        )),
    }
}

pub(crate) async fn forward_record(
    state: &Arc<crate::ServerState>,
    id: &str,
    mut event: SandboxStreamEvent,
) -> Result<&'static str, ForwardError> {
    validate_record(id, &event).map_err(|status| ForwardError {
        stage: "invalid_record",
        status,
    })?;
    event.cursor.clear();
    if let Some(owner) = crate::supervisor_session::remote_log_owner(state, id)
        .await
        .map_err(|status| ForwardError {
            stage: "owner_lookup",
            status,
        })?
    {
        let result = Box::pin(crate::supervisor_session::forward_record_to_peer(
            state,
            &owner.owner_peer_endpoint,
            openshell_core::proto::PeerForwardSandboxRecordRequest {
                sandbox_id: id.into(),
                record: Some(event),
                legacy_ingestion: false,
            },
        ))
        .await
        .map_err(|status| ForwardError {
            stage: "peer",
            status,
        });
        if result.is_err() {
            // Rediscover on the next record. Retrying this record could duplicate
            // a delivery whose peer response was lost.
            state.peer_routes.evict_owner(id);
        }
        return result.map(|()| "peer");
    }
    if state.supervisor_sessions.legacy_logs.contains(id)
        && state
            .supervisor_sessions
            .legacy_logs
            .append(id, event.clone(), false)
            .map_err(|status| ForwardError {
                stage: "legacy_buffer",
                status,
            })?
    {
        return Ok("legacy_buffer");
    }
    if !state.supervisor_sessions.has_session(id)
        && let Some(openshell_core::proto::sandbox_stream_event::Payload::Event(event)) =
            &event.payload
    {
        let retained = Box::pin(state.store.journal_provisioning_event(id, event))
            .await
            .map_err(|error| ForwardError {
                stage: "journal",
                status: tonic::Status::internal(error.to_string()),
            })?;
        return if retained {
            Ok("provisioning_journal")
        } else {
            Err(ForwardError {
                stage: "sandbox_deleted",
                status: tonic::Status::not_found("sandbox deleted"),
            })
        };
    }
    state
        .supervisor_sessions
        .try_forward_record(id, event)
        .map(|()| "control_stream")
        .map_err(|status| ForwardError {
            stage: if state.supervisor_sessions.has_session(id) {
                "control_stream"
            } else {
                "no_owner"
            },
            status,
        })
}

pub(crate) fn handle_peer_record(
    state: &Arc<crate::ServerState>,
    request: tonic::Request<openshell_core::proto::PeerForwardSandboxRecordRequest>,
) -> Result<tonic::Response<openshell_core::proto::PeerForwardSandboxRecordResponse>, tonic::Status>
{
    if !matches!(
        request
            .extensions()
            .get::<crate::auth::principal::Principal>(),
        Some(crate::auth::principal::Principal::Peer(_))
    ) {
        return Err(tonic::Status::permission_denied(
            "gateway peer principal required",
        ));
    }
    let request = request.into_inner();
    let mut record = request
        .record
        .ok_or_else(|| tonic::Status::invalid_argument("missing forwarded record"))?;
    validate_record(&request.sandbox_id, &record)?;
    record.cursor.clear();
    let legacy = &state.supervisor_sessions.legacy_logs;
    if request.legacy_ingestion {
        legacy.append(&request.sandbox_id, record, true)?;
        return Ok(tonic::Response::new(
            openshell_core::proto::PeerForwardSandboxRecordResponse {},
        ));
    }
    if legacy.contains(&request.sandbox_id)
        && legacy.append(&request.sandbox_id, record.clone(), false)?
    {
        return Ok(tonic::Response::new(
            openshell_core::proto::PeerForwardSandboxRecordResponse {},
        ));
    }
    // The authenticated peer may have used a stale route. A missing, closed or
    // superseded local session rejects delivery without another database read.
    state
        .supervisor_sessions
        .try_forward_record(&request.sandbox_id, record)?;
    Ok(tonic::Response::new(
        openshell_core::proto::PeerForwardSandboxRecordResponse {},
    ))
}

type Destination = Arc<Mutex<Option<mpsc::Sender<Delivery>>>>;

struct ForwardAttempt {
    kind: &'static str,
    queued_at: std::time::Instant,
    finished: bool,
    _inflight: GaugeGuard,
}
impl ForwardAttempt {
    fn finish(&mut self, outcome: &'static str, stage: &'static str, code: tonic::Code) {
        self.finished = true;
        terminal(self.kind, outcome, stage, code);
        metrics::histogram!("openshell_log_forward_duration_seconds", "kind" => self.kind, "outcome" => outcome).record(self.queued_at.elapsed().as_secs_f64());
    }
}
impl Drop for ForwardAttempt {
    fn drop(&mut self) {
        if !self.finished {
            self.finish("unconfirmed", "cancelled", tonic::Code::Cancelled);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxRecordForwarder {
    destination: Destination,
    pub(crate) platform_event_bus: PlatformEventForwarder,
}

#[derive(Debug, Clone)]
pub(crate) struct PlatformEventForwarder {
    destination: Destination,
}

impl Default for SandboxRecordForwarder {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxRecordForwarder {
    pub fn new() -> Self {
        let destination = Arc::new(Mutex::new(None));
        Self {
            platform_event_bus: PlatformEventForwarder {
                destination: destination.clone(),
            },
            destination,
        }
    }

    pub(crate) fn start(&self, state: &Arc<crate::ServerState>) {
        let mut destination = self.destination.lock().expect("record destination lock");
        if destination.is_some() {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<Delivery>(64);
        *destination = Some(tx);
        crate::legacy_logs::spawn_cleanup(state);
        crate::provisioning_journal::spawn_handoff(state);
        let state = Arc::downgrade(state);
        tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    delivery = rx.recv(), if tasks.len() < 8 => {
                        let Some(delivery) = delivery else { break; };
                        let Delivery { id, event, queued_at, kind, bytes, queued } = delivery;
                        drop(queued);
                        metrics::histogram!("openshell_log_forward_queue_wait_seconds", "kind" => kind).record(queued_at.elapsed().as_secs_f64());
                        let Some(state) = state.upgrade() else {
                            terminal(kind, "rejected", "shutdown", tonic::Code::Cancelled);
                            break;
                        };
                        let mut attempt = ForwardAttempt { kind, queued_at, finished: false, _inflight: GaugeGuard::new("openshell_log_forward_in_flight") };
                        tasks.spawn(async move {
                            let outcome = tokio::time::timeout(std::time::Duration::from_secs(6), forward_record(&state, &id, event)).await;
                            let (outcome, failure_stage, code) = match outcome {
                                Ok(Ok(destination_kind)) => ("sent", destination_kind, tonic::Code::Ok),
                                Ok(Err(error)) => (if error.stage == "peer" { "unconfirmed" } else { "rejected" }, error.stage, error.status.code()),
                                Err(_) => ("unconfirmed", "forward_timeout", tonic::Code::DeadlineExceeded),
                            };
                            attempt.finish(outcome, failure_stage, code);
                            if outcome == "sent" && !matches!(failure_stage, "legacy_buffer" | "provisioning_journal") {
                                metrics::counter!("openshell_log_forward_sent_bytes_total", "kind" => kind).increment(bytes);
                            }
                        });
                    }
                }
            }
            rx.close();
            while let Ok(delivery) = rx.try_recv() {
                terminal(
                    delivery.kind,
                    "rejected",
                    "shutdown",
                    tonic::Code::Cancelled,
                );
            }
        });
    }

    pub(crate) fn layer<S: Subscriber>(&self) -> impl Layer<S> {
        SandboxLogLayer { bus: self.clone() }
    }

    pub fn publish_external(&self, log: SandboxLogLine) {
        let id = log.sandbox_id.clone();
        self.forward(
            &id,
            SandboxStreamEvent {
                payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                    log,
                )),
                cursor: String::new(),
            },
        );
    }

    fn forward(&self, id: &str, event: SandboxStreamEvent) {
        deliver(&self.destination, id, event);
    }
}

impl PlatformEventForwarder {
    pub(crate) fn publish(&self, id: &str, event: SandboxStreamEvent) {
        deliver(&self.destination, id, event);
    }
}

fn deliver(destination: &Destination, id: &str, mut event: SandboxStreamEvent) {
    event.cursor.clear();
    let kind = match event.payload.as_ref() {
        Some(openshell_core::proto::sandbox_stream_event::Payload::Log(_)) => "log",
        Some(openshell_core::proto::sandbox_stream_event::Payload::Event(_)) => "event",
        _ => "other",
    };
    let bytes = event.encoded_len() as u64;
    metrics::counter!("openshell_log_forward_submitted_total", "kind" => kind).increment(1);
    metrics::counter!("openshell_log_forward_submitted_bytes_total", "kind" => kind)
        .increment(bytes);
    if bytes > 64 * 1024 {
        terminal(kind, "rejected", "oversize", tonic::Code::ResourceExhausted);
        return;
    }
    let destination = destination.lock().expect("record destination lock");
    let Some(tx) = destination.as_ref() else {
        terminal(kind, "rejected", "not_started", tonic::Code::Unavailable);
        return;
    };
    let delivery = Delivery {
        id: id.to_owned(),
        event,
        queued_at: std::time::Instant::now(),
        kind,
        bytes,
        queued: GaugeGuard::new("openshell_log_forward_queue_depth"),
    };
    if let Err(error) = tx.try_send(delivery) {
        let reason = if matches!(error, mpsc::error::TrySendError::Full(_)) {
            "queue_full"
        } else {
            "queue_closed"
        };
        terminal(kind, "rejected", reason, tonic::Code::ResourceExhausted);
    }
}

#[derive(Debug, Clone)]
struct SandboxLogLayer {
    bus: SandboxRecordForwarder,
}

impl<S> Layer<S> for SandboxLogLayer
where
    S: Subscriber,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if meta
            .target()
            .starts_with("openshell_server::supervisor_session")
            || meta.target().starts_with("openshell_server::log_proxy")
        {
            return;
        }
        let mut visitor = LogVisitor::default();
        event.record(&mut visitor);

        if meta.target() == OCSF_TARGET
            && let Some(ocsf) = openshell_ocsf::clone_current_event()
        {
            // The structured bridge carries no tracing fields. Route by the
            // trusted context identity, never by request-supplied resources.
            visitor.sandbox_id = ocsf.sandbox_id().map(str::to_string);
            visitor.message = Some(ocsf.format_shorthand());
        }

        let Some(sandbox_id) = visitor.sandbox_id else {
            return;
        };

        let msg = visitor.message.unwrap_or_else(|| meta.name().to_string());
        let level = display_level(meta.target(), &meta.level().to_string());

        let ts = openshell_core::time::now_ms();
        let log = SandboxLogLine {
            provenance: openshell_core::proto::SandboxLogProvenance::Live as i32,
            sandbox_id: sandbox_id.clone(),
            event_time: openshell_core::time::timestamp_from_millis(ts).ok(),
            level,
            target: meta.target().to_string(),
            message: msg,
            source: "gateway".to_string(),
            fields: HashMap::new(),
        };
        let evt = SandboxStreamEvent {
            payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                log,
            )),
            // The supervisor stamps the cursor after storing this record.
            cursor: String::new(),
        };
        self.bus.forward(&sandbox_id, evt);
    }
}

#[derive(Debug, Default)]
struct LogVisitor {
    sandbox_id: Option<String>,
    message: Option<String>,
}

impl tracing::field::Visit for LogVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "sandbox_id" => self.sandbox_id = Some(value.to_string()),
            "message" => self.message = Some(value.to_string()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "sandbox_id" => self.sandbox_id = Some(format!("{value:?}")),
            "message" => self.message = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

fn display_level(target: &str, level: &str) -> String {
    if target == OCSF_TARGET {
        "OCSF".to_string()
    } else {
        level.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn forwarding_metrics_distinguish_queue_rejection_and_cancelled_delivery() {
        let metrics = crate::gateway_metrics::MetricsCapture::install();
        let forwarder = SandboxRecordForwarder::new();
        let line = || SandboxLogLine {
            sandbox_id: "sb-a".into(),
            message: "hello".into(),
            ..Default::default()
        };
        forwarder.publish_external(line());
        let (tx, mut rx) = mpsc::channel(1);
        *forwarder.destination.lock().unwrap() = Some(tx);
        forwarder.publish_external(line());
        forwarder.publish_external(line());
        assert_eq!(metrics.value("openshell_log_forward_queue_depth"), Some(1));
        drop(rx.try_recv().unwrap());
        assert_eq!(metrics.value("openshell_log_forward_queue_depth"), Some(0));
        drop(rx);
        forwarder.publish_external(line());
        let attempt = ForwardAttempt {
            kind: "log",
            queued_at: std::time::Instant::now(),
            finished: false,
            _inflight: GaugeGuard::new("openshell_log_forward_in_flight"),
        };
        drop(attempt);
        assert_eq!(metrics.value("openshell_log_forward_in_flight"), Some(0));
        let text = metrics.render();
        for reason in ["not_started", "queue_full", "queue_closed", "cancelled"] {
            assert!(
                text.contains(&format!(
                    "openshell_log_forward_dropped_total{{reason=\"{reason}\"}} 1"
                )),
                "{reason}: {text}"
            );
        }
        assert!(text.contains("outcome=\"unconfirmed\""));
        assert!(text.contains("code=\"Cancelled\""));
    }

    #[test]
    fn missing_owner_is_a_confirmed_rejection_not_a_reply_timeout() {
        let metrics = crate::gateway_metrics::MetricsCapture::install();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let state = crate::grpc::test_support::test_server_state().await;
                let error = forward_record(
                    &state,
                    "absent-sandbox",
                    SandboxStreamEvent {
                        payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                            SandboxLogLine {
                                sandbox_id: "absent-sandbox".into(),
                                ..Default::default()
                            },
                        )),
                        cursor: String::new(),
                    },
                )
                .await
                .err()
                .unwrap();
                assert_eq!(error.stage, "no_owner");
                assert_eq!(error.status.code(), tonic::Code::Unavailable);
                let forwarder = SandboxRecordForwarder::new();
                forwarder.start(&state);
                forwarder.publish_external(SandboxLogLine {
                    sandbox_id: "absent-sandbox".into(),
                    ..Default::default()
                });
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while !metrics.render().contains("stage=\"no_owner\"") {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                assert!(metrics.render().contains("outcome=\"rejected\""));
                assert_eq!(metrics.value("openshell_log_forward_in_flight"), Some(0));
            });
    }

    #[test]
    fn forwarding_has_one_bounded_transport_queue_and_no_cursor_state() {
        let forwarder = SandboxRecordForwarder::new();
        let (tx, mut rx) = mpsc::channel(1);
        *forwarder.destination.lock().unwrap() = Some(tx);
        for id in ["sb-a", "sb-b", "sb-c"] {
            forwarder.publish_external(SandboxLogLine {
                sandbox_id: id.into(),
                message: "record".into(),
                ..Default::default()
            });
        }
        let Delivery { id, event, .. } = rx.try_recv().unwrap();
        assert_eq!(id, "sb-a");
        assert!(event.cursor.is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn gateway_capture_excludes_its_own_log_transport() {
        let forwarder = SandboxRecordForwarder::new();
        let (tx, mut rx) = mpsc::channel(4);
        *forwarder.destination.lock().unwrap() = Some(tx);
        let subscriber = tracing_subscriber::registry().with(forwarder.layer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "openshell_server::supervisor_session", sandbox_id = "sb-a", "relay opened");
            tracing::info!(target: "openshell_server::grpc::policy", sandbox_id = "sb-a", "policy changed");
        });
        let record = rx.try_recv().unwrap().event;
        let Some(openshell_core::proto::sandbox_stream_event::Payload::Log(line)) = record.payload
        else {
            panic!("expected log")
        };
        assert_eq!(line.source, "gateway");
        assert_eq!(line.message, "policy changed");
        assert!(rx.try_recv().is_err());
    }
    #[tokio::test]
    async fn control_stream_delivery_needs_no_reverse_relay_or_acknowledgment() {
        let state = crate::grpc::test_support::test_server_state().await;
        let (tx, mut rx) = mpsc::channel(1);
        state.supervisor_sessions.register(
            "sb-a".into(),
            "session-a".into(),
            tx,
            tokio::sync::oneshot::channel().0,
        );
        state
            .supervisor_sessions
            .set_log_retrieval("sb-a", "session-a", true);
        // Local delivery must work even when persistence is unavailable.
        state.store.close_for_test().await;
        let record = || SandboxStreamEvent {
            payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                SandboxLogLine {
                    sandbox_id: "sb-a".into(),
                    message: "renewed gateway sandbox JWT".into(),
                    ..Default::default()
                },
            )),
            cursor: "gateway-must-not-assign-cursors".into(),
        };
        // The receiver remains unread and sends no acknowledgment. No sandbox
        // bearer or reverse relay is involved in completing this operation.
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            forward_record(&state, "sb-a", record()),
        )
        .await
        .unwrap()
        .unwrap();
        let error = forward_record(&state, "sb-a", record()).await.unwrap_err();
        assert_eq!(error.status.code(), tonic::Code::ResourceExhausted);
        let Some(openshell_core::proto::gateway_message::Payload::ForwardedRecord(event)) =
            rx.try_recv().unwrap().payload
        else {
            panic!("expected a one-way control message, not a relay open");
        };
        assert!(event.cursor.is_empty());
        drop(rx);
        assert_eq!(
            forward_record(&state, "sb-a", record())
                .await
                .unwrap_err()
                .status
                .code(),
            tonic::Code::Unavailable
        );
    }

    #[tokio::test]
    async fn peer_delivery_uses_only_the_live_session_and_rejects_a_closed_session() {
        let state = crate::grpc::test_support::test_server_state().await;
        let (tx, mut rx) = mpsc::channel(1);
        state.supervisor_sessions.register(
            "sb-a".into(),
            "session-a".into(),
            tx,
            tokio::sync::oneshot::channel().0,
        );
        state
            .supervisor_sessions
            .set_log_retrieval("sb-a", "session-a", true);
        state.store.close_for_test().await;
        let request = || {
            let mut request =
                tonic::Request::new(openshell_core::proto::PeerForwardSandboxRecordRequest {
                    sandbox_id: "sb-a".into(),
                    record: Some(SandboxStreamEvent {
                        payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                            SandboxLogLine {
                                sandbox_id: "sb-a".into(),
                                ..Default::default()
                            },
                        )),
                        cursor: "untrusted-cursor".into(),
                    }),
                    legacy_ingestion: false,
                });
            request
                .extensions_mut()
                .insert(crate::auth::principal::Principal::Peer(
                    crate::auth::principal::PeerPrincipal {
                        replica_id: "peer".into(),
                        pod_uid: "peer-pod".into(),
                    },
                ));
            request
        };
        handle_peer_record(&state, request()).unwrap();
        let Some(openshell_core::proto::gateway_message::Payload::ForwardedRecord(record)) =
            rx.try_recv().unwrap().payload
        else {
            panic!("expected forwarded record")
        };
        assert!(record.cursor.is_empty());
        drop(rx);
        assert_eq!(
            handle_peer_record(&state, request()).unwrap_err().code(),
            tonic::Code::Unavailable
        );
    }

    #[tokio::test]
    async fn legacy_peer_ingestion_and_read_relay_work_without_a_supervisor_session() {
        use openshell_core::proto::{
            PeerForwardSandboxRecordRequest, SupervisorLogRequest,
            supervisor_log_request::Operation,
        };
        let state = crate::grpc::test_support::test_server_state().await;
        let mut request = tonic::Request::new(PeerForwardSandboxRecordRequest {
            sandbox_id: "legacy-sandbox".into(),
            record: Some(SandboxStreamEvent {
                payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                    SandboxLogLine {
                        sandbox_id: "legacy-sandbox".into(),
                        message: "from a legacy peer".into(),
                        ..Default::default()
                    },
                )),
                cursor: "untrusted".into(),
            }),
            legacy_ingestion: true,
        });
        request
            .extensions_mut()
            .insert(crate::auth::principal::Principal::Peer(
                crate::auth::principal::PeerPrincipal {
                    replica_id: "peer".into(),
                    pod_uid: "peer-pod".into(),
                },
            ));
        handle_peer_record(&state, request).unwrap();
        let (_, ready) = state
            .supervisor_sessions
            .open_relay_with_target(
                "legacy-sandbox",
                openshell_core::proto::relay_open::Target::Logs(SupervisorLogRequest {
                    operation: Some(Operation::History(
                        openshell_core::proto::GetSandboxLogsRequest::default(),
                    )),
                }),
                String::new(),
                std::time::Duration::from_secs(1),
            )
            .await
            .unwrap();
        let mut stream = ready.await.unwrap().unwrap();
        let record = openshell_core::supervisor_logs::read_reply(&mut stream)
            .await
            .unwrap()
            .event
            .unwrap();
        assert!(
            matches!(record.payload, Some(openshell_core::proto::sandbox_stream_event::Payload::Log(line)) if line.message == "from a legacy peer")
        );
        assert!(
            openshell_core::supervisor_logs::read_reply(&mut stream)
                .await
                .unwrap()
                .end
        );
        assert!(!state.supervisor_sessions.has_session("legacy-sandbox"));
    }

    #[tokio::test]
    async fn peer_forwarding_requires_peer_identity_and_matching_sandbox() {
        use openshell_core::proto::PeerForwardSandboxRecordRequest;
        let state = crate::grpc::test_support::test_server_state().await;
        let body = PeerForwardSandboxRecordRequest {
            sandbox_id: "sb-a".into(),
            record: Some(SandboxStreamEvent {
                payload: Some(openshell_core::proto::sandbox_stream_event::Payload::Log(
                    SandboxLogLine {
                        sandbox_id: "sb-b".into(),
                        ..Default::default()
                    },
                )),
                cursor: String::new(),
            }),
            legacy_ingestion: false,
        };
        assert_eq!(
            handle_peer_record(&state, tonic::Request::new(body.clone()))
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        let mut request = tonic::Request::new(body);
        request
            .extensions_mut()
            .insert(crate::auth::principal::Principal::Peer(
                crate::auth::principal::PeerPrincipal {
                    replica_id: "peer".into(),
                    pod_uid: "peer-pod".into(),
                },
            ));
        assert_eq!(
            handle_peer_record(&state, request).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
}
