// SPDX-License-Identifier: Apache-2.0

//! Capture supervisor tracing events into its bounded local log queue.

use openshell_core::proto::SandboxLogLine;
use std::cell::RefCell;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

// Keep native capture inline without an allocation per line; box the much larger
// forwarded event so it does not inflate every slot in the bounded queue.
#[allow(clippy::large_enum_variant)]
pub enum CapturedLine {
    Native { line: SandboxLogLine },
    Forwarded(Box<openshell_core::proto::SandboxStreamEvent>),
}

/// One sandbox's bounded local capture queue.
#[derive(Clone)]
pub struct LogSink {
    sandbox_id: Arc<str>,
    tx: mpsc::Sender<CapturedLine>,
    pub runtime: Option<crate::log_store::runtime::LogRuntime>,
}

impl LogSink {
    #[must_use]
    pub fn new(sandbox_id: impl Into<Arc<str>>, tx: mpsc::Sender<CapturedLine>) -> Self {
        Self {
            sandbox_id: sandbox_id.into(),
            tx,
            runtime: None,
        }
    }

    pub fn capture(&self, log: SandboxLogLine) {
        use prost::Message as _;
        if log.encoded_len() > 32 * 1024 {
            if let Some(runtime) = &self.runtime {
                runtime.record_drop_reason("oversize");
            }
            return;
        }
        match self.tx.try_reserve() {
            Ok(permit) => {
                if let Some(runtime) = &self.runtime {
                    runtime
                        .submitted
                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                }
                permit.send(CapturedLine::Native { line: log });
            }
            Err(error) => {
                if let Some(runtime) = &self.runtime {
                    runtime.record_drop_reason(
                        if matches!(error, mpsc::error::TrySendError::Full(())) {
                            "capture_queue_full"
                        } else {
                            "capture_queue_closed"
                        },
                    );
                }
            }
        }
    }
}

std::thread_local! {
    /// Sink of the hosted sandbox instance whose runtime owns this thread.
    static THREAD_SINK: RefCell<Option<LogSink>> = const { RefCell::new(None) };
}

/// Route events emitted on the calling thread to a hosted sandbox instance's
/// sink.
///
/// Hosted instances bind every thread of their runtime. Unbound threads push
/// nothing, so an event cannot reach another sandbox's log stream.
pub fn bind_thread_sink(sink: Option<LogSink>) {
    THREAD_SINK.with(|current| *current.borrow_mut() = sink);
}

#[derive(Clone)]
enum Route {
    /// The process supervises one sandbox; every event belongs to it.
    Fixed(LogSink),
    /// Events belong to the sandbox instance bound to the emitting thread, if any.
    ThreadBound,
}

/// Tracing layer that captures events for supervisor-owned storage.
///
/// Events are sent best-effort via `try_send` — if the channel is full the
/// event is dropped. Logging must never block the sandbox.
#[derive(Clone)]
pub struct LogLayer {
    route: Route,
    max_level: tracing::Level,
}

impl LogLayer {
    pub fn from_sink(sink: LogSink) -> Self {
        Self::with_route(Route::Fixed(sink))
    }
    pub fn new(sandbox_id: String, tx: mpsc::Sender<CapturedLine>) -> Self {
        Self::with_route(Route::Fixed(LogSink::new(sandbox_id, tx)))
    }

    /// Push each event to the sink bound to its emitting thread.
    #[must_use]
    pub fn thread_bound() -> Self {
        Self::with_route(Route::ThreadBound)
    }

    fn with_route(route: Route) -> Self {
        let max_level =
            parse_max_level(std::env::var("OPENSHELL_LOG_CAPTURE_LEVEL").ok().as_deref());
        Self { route, max_level }
    }
}

/// Resolve the capture level filter, defaulting to `INFO` when unset or unparseable.
fn parse_max_level(raw: Option<&str>) -> tracing::Level {
    raw.and_then(|s| s.parse().ok())
        .unwrap_or(tracing::Level::INFO)
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();

        // Filter by configured max level (default: info).
        if *meta.level() > self.max_level {
            return;
        }
        match &self.route {
            Route::Fixed(sink) => push_event(sink, event),
            Route::ThreadBound => THREAD_SINK.with(|sink| {
                if let Some(sink) = sink.borrow().as_ref() {
                    push_event(sink, event);
                }
            }),
        }
    }
}

fn push_event(sink: &LogSink, event: &Event<'_>) {
    let meta = event.metadata();
    // OCSF events carry their payload in a thread-local; extract the
    // shorthand representation for the log record. Non-OCSF events
    // use the original visitor-based extraction.
    let (msg, fields) = if meta.target() == openshell_ocsf::OCSF_TARGET {
        if let Some(ocsf_event) = openshell_ocsf::clone_current_event() {
            (
                ocsf_event.format_shorthand(),
                std::collections::HashMap::new(),
            )
        } else {
            return;
        }
    } else {
        let mut visitor = LogVisitor::default();
        event.record(&mut visitor);
        visitor.into_parts(meta.name())
    };

    let ts = openshell_core::time::now_ms();

    let is_ocsf = meta.target() == openshell_ocsf::OCSF_TARGET;

    let log = SandboxLogLine {
        provenance: openshell_core::proto::SandboxLogProvenance::Live as i32,
        sandbox_id: sink.sandbox_id.to_string(),
        event_time: openshell_core::time::timestamp_from_millis(ts).ok(),
        level: if is_ocsf {
            "OCSF".to_string()
        } else {
            meta.level().to_string()
        },
        target: meta.target().to_string(),
        message: msg,
        source: "sandbox".to_string(),
        fields,
    };

    // Best-effort: drop if the channel is full (don't block tracing).
    sink.capture(log);
}

/// Lines a sandbox's capture queue holds before the layer starts dropping them.
pub const LOG_QUEUE_LINES: usize = 64;

#[derive(Debug, Default)]
struct LogVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl LogVisitor {
    /// Split into message and structured fields map.
    fn into_parts(self, fallback: &str) -> (String, std::collections::HashMap<String, String>) {
        let msg = self.message.unwrap_or_else(|| fallback.to_string());
        let fields = self.fields.into_iter().collect();
        (msg, fields)
    }
}

impl tracing::field::Visit for LogVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields
                .push((field.name().to_string(), value.to_string()));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields
                .push((field.name().to_string(), format!("{value:?}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_ocsf::{
        ActionId, ActivityId, DispositionId, Endpoint, EventContext, EventOrigin,
        NetworkActivityBuilder, SeverityId, StatusId, ocsf_emit,
    };
    use tracing_subscriber::layer::SubscriberExt;

    fn ocsf_ctx() -> EventContext {
        EventContext {
            sandbox_id: "sb-test".to_string(),
            sandbox_name: "test-sandbox".to_string(),
            origin: EventOrigin::Supervisor,
            container_image: "openshell/sandbox:test".to_string(),
            container_image_uid: None,
            hostname: "test-host".to_string(),
            product_version: "0.0.0".to_string(),
            proxy_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            proxy_port: 8888,
            workload_user: Arc::default(),
            container_tags: openshell_ocsf::SandboxTags::default(),
        }
    }

    /// Capture lines emitted by `f` with an `INFO` level filter.
    fn capture(capacity: usize, f: impl FnOnce()) -> Vec<SandboxLogLine> {
        let (tx, mut rx) = mpsc::channel::<CapturedLine>(capacity);
        let layer = LogLayer {
            route: Route::Fixed(LogSink::new("sb-test", tx)),
            max_level: tracing::Level::INFO,
        };
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, f);

        let mut out = Vec::new();
        while let Ok(line) = rx.try_recv() {
            let CapturedLine::Native { line, .. } = line else {
                panic!("expected capture")
            };
            out.push(line);
        }
        out
    }

    #[test]
    fn ocsf_events_push_shorthand_with_ocsf_level_and_no_fields() {
        let event = NetworkActivityBuilder::new(&ocsf_ctx())
            .activity(ActivityId::Open)
            .action(ActionId::Denied)
            .disposition(DispositionId::Blocked)
            .severity(SeverityId::Medium)
            .status(StatusId::Failure)
            .dst_endpoint(Endpoint::from_domain("blocked.example.com", 443))
            .message("CONNECT denied blocked.example.com:443".to_string())
            .build();
        let expected_shorthand = event.format_shorthand();

        let lines = capture(16, || ocsf_emit!(event));

        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert_eq!(line.level, "OCSF");
        assert_eq!(line.target, openshell_ocsf::OCSF_TARGET);
        assert_eq!(line.source, "sandbox");
        assert_eq!(line.sandbox_id, "sb-test");
        assert_eq!(line.message, expected_shorthand);
        assert!(line.fields.is_empty());
        assert!(line.event_time.is_some());
    }

    #[test]
    fn compact_capture_preserves_independent_native_json_output() {
        #[derive(Clone, Default)]
        struct JsonWriter(Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for JsonWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let event = NetworkActivityBuilder::new(&ocsf_ctx())
            .activity(ActivityId::Open)
            .dst_endpoint(Endpoint::from_domain("blocked.example.com", 443))
            .message("native structured record".to_string())
            .build();
        let expected = event.to_json().unwrap();
        let shorthand = event.format_shorthand();
        let writer = JsonWriter::default();
        let (tx, mut rx) = mpsc::channel(1);
        let layer = LogLayer {
            route: Route::Fixed(LogSink::new("sb-test", tx)),
            max_level: tracing::Level::INFO,
        };
        let subscriber = tracing_subscriber::registry()
            .with(layer)
            .with(openshell_ocsf::OcsfJsonlLayer::new(writer.clone()));
        tracing::subscriber::with_default(subscriber, || ocsf_emit!(event));
        let CapturedLine::Native { line } = rx.try_recv().unwrap() else {
            panic!("expected capture")
        };
        assert_eq!(line.message, shorthand);
        assert_eq!(line.level, "OCSF");
        assert!(line.fields.is_empty());
        assert!(rx.try_recv().is_err(), "one API record per event");
        let json: serde_json::Value = serde_json::from_slice(&writer.0.lock().unwrap()).unwrap();
        assert_eq!(json, expected);
    }

    #[test]
    fn non_ocsf_events_use_visitor_extraction() {
        let lines = capture(16, || {
            tracing::info!(target: "test_target", answer = 42, name = "widget", "hello");
        });

        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert_eq!(line.level, "INFO");
        assert_eq!(line.target, "test_target");
        assert_eq!(line.source, "sandbox");
        assert_eq!(line.message, "hello");
        assert_eq!(line.fields.get("name").map(String::as_str), Some("widget"));
        assert_eq!(line.fields.get("answer").map(String::as_str), Some("42"));
        assert!(!line.fields.contains_key("message"));
    }

    #[test]
    fn events_without_a_message_field_fall_back_to_the_event_name() {
        let lines = capture(16, || {
            tracing::info!(target: "test_target", answer = 1);
        });

        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].message.starts_with("event "),
            "expected event-name fallback, got {:?}",
            lines[0].message
        );
    }

    #[test]
    fn events_below_the_max_level_are_filtered() {
        let lines = capture(16, || {
            tracing::debug!(target: "test_target", "debug line");
            tracing::trace!(target: "test_target", "trace line");
            tracing::info!(target: "test_target", "info line");
            tracing::warn!(target: "test_target", "warn line");
        });

        let messages: Vec<_> = lines.iter().map(|l| l.message.as_str()).collect();
        assert_eq!(messages, vec!["info line", "warn line"]);
    }

    #[test]
    fn lines_are_dropped_when_the_channel_is_full() {
        let lines = capture(2, || {
            for i in 0..3 {
                tracing::info!(target: "test_target", "line {i}");
            }
        });

        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].message, "line 0");
        assert_eq!(lines[1].message, "line 1");
    }

    #[test]
    fn parse_max_level_defaults_to_info() {
        assert_eq!(parse_max_level(None), tracing::Level::INFO);
        assert_eq!(parse_max_level(Some("not-a-level")), tracing::Level::INFO);
        assert_eq!(parse_max_level(Some("debug")), tracing::Level::DEBUG);
        assert_eq!(parse_max_level(Some("TRACE")), tracing::Level::TRACE);
        assert_eq!(parse_max_level(Some("warn")), tracing::Level::WARN);
    }

    #[test]
    fn log_visitor_into_parts_uses_the_fallback_only_without_a_message() {
        let visitor = LogVisitor {
            message: Some("explicit".to_string()),
            fields: vec![("k".to_string(), "v".to_string())],
        };
        let (msg, fields) = visitor.into_parts("fallback");
        assert_eq!(msg, "explicit");
        assert_eq!(fields.get("k").map(String::as_str), Some("v"));

        let (msg, fields) = LogVisitor::default().into_parts("fallback");
        assert_eq!(msg, "fallback");
        assert!(fields.is_empty());
    }
}
