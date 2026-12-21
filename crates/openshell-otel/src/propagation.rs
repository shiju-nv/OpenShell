// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! W3C trace-context propagation for HTTP and tonic transports.

use std::collections::BTreeMap;

use http::HeaderMap;
use opentelemetry::Context;
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

/// Reads OpenTelemetry propagation fields from HTTP headers.
#[derive(Debug, Clone, Copy)]
pub struct HeaderMapExtractor<'a>(&'a HeaderMap);

impl<'a> HeaderMapExtractor<'a> {
    #[must_use]
    pub fn new(headers: &'a HeaderMap) -> Self {
        Self(headers)
    }
}

impl Extractor for HeaderMapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(http::HeaderName::as_str).collect()
    }
}

/// Writes OpenTelemetry propagation fields to tonic metadata.
#[derive(Debug)]
pub struct MetadataMapInjector<'a>(&'a mut tonic::metadata::MetadataMap);

impl<'a> MetadataMapInjector<'a> {
    #[must_use]
    pub fn new(metadata: &'a mut tonic::metadata::MetadataMap) -> Self {
        Self(metadata)
    }
}

impl Injector for MetadataMapInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        let Ok(key) = key.parse::<tonic::metadata::MetadataKey<tonic::metadata::Ascii>>() else {
            return;
        };
        let Ok(value) = value.parse() else {
            return;
        };
        self.0.insert(key, value);
    }
}

#[derive(Debug)]
struct TraceContextMapInjector<'a>(&'a mut BTreeMap<String, String>);

impl Injector for TraceContextMapInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        self.0.insert(key.to_string(), value);
    }
}

/// Serialize the active span's W3C propagation fields into a string map.
///
/// Returns `None` when the current span has no valid OpenTelemetry context.
#[must_use]
pub fn current_trace_context_carrier() -> Option<BTreeMap<String, String>> {
    let context = tracing::Span::current().context();
    let mut carrier = BTreeMap::new();
    TraceContextPropagator::new()
        .inject_context(&context, &mut TraceContextMapInjector(&mut carrier));
    carrier.contains_key("traceparent").then_some(carrier)
}

/// Environment variable carrying a W3C `traceparent` into a child process.
pub const TRACEPARENT_ENV: &str = "TRACEPARENT";

/// Environment variable carrying a W3C `tracestate` into a child process.
pub const TRACESTATE_ENV: &str = "TRACESTATE";

/// Map W3C propagation fields to child-process environment variables.
#[must_use]
pub fn trace_context_environment(
    carrier: &BTreeMap<String, String>,
) -> Vec<(&'static str, String)> {
    [
        ("traceparent", TRACEPARENT_ENV),
        ("tracestate", TRACESTATE_ENV),
    ]
    .into_iter()
    .filter_map(|(field, name)| {
        carrier
            .get(field)
            .filter(|value| !value.is_empty())
            .map(|value| (name, value.clone()))
    })
    .collect()
}

/// Environment carrying the active span's trace context to a child process.
///
/// Empty when the current span has no valid OpenTelemetry context.
#[must_use]
pub fn current_trace_context_environment() -> Vec<(&'static str, String)> {
    current_trace_context_carrier()
        .map(|carrier| trace_context_environment(&carrier))
        .unwrap_or_default()
}

/// Parent `span` under the trace context in `TRACEPARENT` and `TRACESTATE`.
///
/// Reads the environment the same way [`EnvTraceContextInterceptor`] does:
/// both spellings are accepted, whitespace is trimmed, and blank values are
/// treated as unset.
///
/// Leaves `span` unchanged when the environment carries no valid context.
pub fn set_parent_from_environment(span: &tracing::Span) {
    set_parent_from_trace_context(
        span,
        read_env(TRACEPARENT_ENV).as_deref(),
        read_env(TRACESTATE_ENV).as_deref(),
    );
}

/// Parent `span` under the W3C trace context in HTTP headers, if valid.
pub fn set_parent_from_headers(span: &tracing::Span, headers: &HeaderMap) {
    set_parent_if_valid(span, context_from(&HeaderMapExtractor::new(headers)));
}

/// Parent `span` under an explicit W3C `traceparent` and `tracestate`.
///
/// A process supervising several sandboxes receives each launch's context
/// with its sandbox instance instead of through process environment. Leaves
/// `span` unchanged when the values carry no valid context.
pub fn set_parent_from_trace_context(
    span: &tracing::Span,
    traceparent: Option<&str>,
    tracestate: Option<&str>,
) {
    let fields = TraceContextFields {
        traceparent,
        tracestate,
    };
    set_parent_if_valid(span, TraceContextPropagator::new().extract(&fields));
}

fn set_parent_if_valid(span: &tracing::Span, parent: Context) {
    if span_context_is_valid(&parent) {
        let _ = span.set_parent(parent);
    }
}

/// Writes `span`'s W3C trace context into outbound tonic metadata.
pub fn inject_span_context(span: &tracing::Span, metadata: &mut tonic::metadata::MetadataMap) {
    TraceContextPropagator::new()
        .inject_context(&span.context(), &mut MetadataMapInjector::new(metadata));
}

/// Injects the active W3C trace context into an outbound tonic request.
#[derive(Debug, Clone, Copy)]
pub struct TraceContextInterceptor;

impl tonic::service::Interceptor for TraceContextInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        inject_span_context(&tracing::Span::current(), request.metadata_mut());
        Ok(request)
    }
}

#[derive(Default)]
struct TraceContextFields<T> {
    traceparent: Option<T>,
    tracestate: Option<T>,
}

type EnvTraceContext = TraceContextFields<String>;

impl EnvTraceContext {
    fn from_env() -> Self {
        Self {
            traceparent: read_env(TRACEPARENT_ENV),
            tracestate: read_env(TRACESTATE_ENV),
        }
    }
}

/// Read one environment variable, trimming whitespace and discarding blanks.
fn read_one(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Read an environment variable by its upper-case name, falling back to the
/// lower-case spelling, trimming whitespace and discarding blank values.
///
/// Each spelling is normalized before the fallback, so a blank upper-case
/// value never shadows a valid lower-case one.
fn read_env(upper: &str) -> Option<String> {
    read_one(upper).or_else(|| read_one(&upper.to_ascii_lowercase()))
}

impl<T: AsRef<str>> Extractor for TraceContextFields<T> {
    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "traceparent" => self.traceparent.as_ref().map(AsRef::as_ref),
            "tracestate" => self.tracestate.as_ref().map(AsRef::as_ref),
            _ => None,
        }
    }

    fn keys(&self) -> Vec<&str> {
        let mut keys = Vec::new();
        if self.traceparent.is_some() {
            keys.push("traceparent");
        }
        if self.tracestate.is_some() {
            keys.push("tracestate");
        }
        keys
    }
}

/// Passively forwards a W3C trace context captured from the process
/// environment onto outbound tonic requests.
///
/// Unlike [`TraceContextInterceptor`], this does not require an active
/// OpenTelemetry span or an `SdkTracerProvider`; it reads `TRACEPARENT`
/// (and optionally `TRACESTATE`) once at construction and injects them as
/// gRPC metadata. This lets short-lived clients (e.g. the CLI on a CI runner)
/// extend a pipeline trace to the gateway without any collector configuration.
///
/// When `TRACEPARENT` is unset or invalid the captured context carries no
/// valid span, so injection is a no-op.
#[derive(Debug, Clone)]
pub struct EnvTraceContextInterceptor {
    context: Context,
}

impl EnvTraceContextInterceptor {
    /// Capture the W3C trace context from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        let env = EnvTraceContext::from_env();
        let context = context_from(&env);
        if env.traceparent.is_some() && !span_context_is_valid(&context) {
            tracing::debug!("TRACEPARENT is set but invalid; not forwarding trace context");
        }
        Self { context }
    }
}

/// Extract a [`Context`] from an [`Extractor`] using a fresh base context, so
/// the result depends only on the extractor and not on any ambient context.
fn context_from(extractor: &impl Extractor) -> Context {
    TraceContextPropagator::new().extract_with_context(&Context::new(), extractor)
}

fn span_context_is_valid(context: &Context) -> bool {
    use opentelemetry::trace::TraceContextExt as _;

    context.span().span_context().is_valid()
}

impl tonic::service::Interceptor for EnvTraceContextInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        TraceContextPropagator::new().inject_context(
            &self.context,
            &mut MetadataMapInjector::new(request.metadata_mut()),
        );
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_environment::Environment;
    use openshell_otel_test_support::InMemorySpans;
    use tonic::service::Interceptor as _;

    fn env_test_exporter() -> (InMemorySpans, impl tracing::Subscriber + Send + Sync) {
        use opentelemetry::trace::TracerProvider as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        let spans = InMemorySpans::default();
        // Built directly from `tracing_opentelemetry` so the test runs even
        // without the `export` feature.
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(spans.provider().tracer("env-test")));
        (spans, subscriber)
    }

    #[test]
    fn environment_carrier_parents_a_span_in_the_same_trace() {
        use opentelemetry::trace::TraceContextExt as _;

        let _tracing_lock = crate::test_lock();
        let (spans, subscriber) = env_test_exporter();

        let parent = tracing::subscriber::with_default(subscriber, || {
            let parent = tracing::info_span!("parent");
            let environment = parent.in_scope(current_trace_context_environment);
            assert_eq!(environment.len(), 1, "empty tracestate is omitted");
            let (name, traceparent) = &environment[0];
            assert_eq!(*name, TRACEPARENT_ENV);
            let child = tracing::info_span!("child");
            set_parent_from_trace_context(&child, Some(traceparent), None);
            parent.context().span().span_context().clone()
        });

        let spans = spans.finished();
        let child = spans.iter().find(|span| span.name == "child").unwrap();
        assert_eq!(child.span_context.trace_id(), parent.trace_id());
        assert_eq!(child.parent_span_id, parent.span_id());
    }

    #[test]
    fn environment_traceparent_parents_a_span() {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let span_id = "00f067aa0ba902b7";
        Environment::new()
            .set(TRACEPARENT_ENV, format!("00-{trace_id}-{span_id}-01"))
            .run(|| {
                let (spans, subscriber) = env_test_exporter();
                tracing::subscriber::with_default(subscriber, || {
                    let span = tracing::info_span!("child");
                    set_parent_from_environment(&span);
                });

                let child = spans.only_finished();
                assert_eq!(child.name, "child");
                assert_eq!(child.span_context.trace_id().to_string(), trace_id);
                assert_eq!(child.parent_span_id.to_string(), span_id);
            });
    }

    #[test]
    fn invalid_environment_carrier_leaves_the_span_unparented() {
        let _tracing_lock = crate::test_lock();
        let (spans, subscriber) = env_test_exporter();

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("orphan");
            set_parent_from_trace_context(&span, Some("invalid"), None);
        });

        let orphan = spans.only_finished();
        assert_eq!(orphan.name, "orphan");
        assert_eq!(orphan.parent_span_id, opentelemetry::trace::SpanId::INVALID);
    }

    #[test]
    fn interceptor_adds_traceparent_only_inside_an_exported_span() {
        use opentelemetry::trace::TracerProvider as _;
        use tonic::service::Interceptor as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = crate::test_lock();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("rpc-test")));

        let (outside, inside) = tracing::subscriber::with_default(subscriber, || {
            let outside = TraceContextInterceptor
                .call(tonic::Request::new(()))
                .unwrap();
            let span = tracing::info_span!("client");
            let _entered = span.enter();
            let inside = TraceContextInterceptor
                .call(tonic::Request::new(()))
                .unwrap();
            (outside, inside)
        });

        assert!(outside.metadata().get("traceparent").is_none());
        assert!(inside.metadata().get("traceparent").is_some());
    }

    #[test]
    fn header_map_extractor_reads_valid_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", "00-abc-def-01".parse().unwrap());
        let extractor = HeaderMapExtractor::new(&headers);

        assert_eq!(extractor.get("traceparent"), Some("00-abc-def-01"));
        assert_eq!(extractor.keys(), ["traceparent"]);
    }

    #[test]
    fn metadata_map_injector_writes_ascii_metadata() {
        let mut metadata = tonic::metadata::MetadataMap::new();
        MetadataMapInjector::new(&mut metadata).set("traceparent", "value".to_string());

        assert_eq!(
            metadata
                .get("traceparent")
                .and_then(|value| value.to_str().ok()),
            Some("value")
        );
    }

    fn interceptor_with(extractor: EnvTraceContext) -> EnvTraceContextInterceptor {
        EnvTraceContextInterceptor {
            context: context_from(&extractor),
        }
    }

    #[test]
    fn env_trace_context_from_env_trims_and_skips_blanks() {
        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        Environment::new()
            .set(TRACEPARENT_ENV, format!("  {traceparent}  "))
            .set(TRACESTATE_ENV, " vendor=value ")
            .run(|| {
                let padded = EnvTraceContext::from_env();
                assert_eq!(padded.traceparent.as_deref(), Some(traceparent));
                assert_eq!(padded.tracestate.as_deref(), Some("vendor=value"));
            });
        Environment::new()
            .remove("traceparent")
            .remove("tracestate")
            .set(TRACEPARENT_ENV, "   ")
            .set(TRACESTATE_ENV, "")
            .run(|| {
                let blank = EnvTraceContext::from_env();
                assert_eq!(blank.traceparent, None);
                assert_eq!(blank.tracestate, None);
            });
    }

    /// Windows treats environment names case-insensitively, so the lower-case
    /// fallback cannot be exercised there: `TRACEPARENT` and `traceparent`
    /// are the same variable.
    #[test]
    #[cfg(not(windows))]
    fn env_trace_context_from_env_reads_lower_case_spelling() {
        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let lower_case = || {
            Environment::new()
                .remove(TRACEPARENT_ENV)
                .remove(TRACESTATE_ENV)
                .set("traceparent", traceparent)
        };
        lower_case().set("tracestate", "vendor=value").run(|| {
            let lower = EnvTraceContext::from_env();
            assert_eq!(lower.traceparent.as_deref(), Some(traceparent));
            assert_eq!(lower.tracestate.as_deref(), Some("vendor=value"));
        });
        lower_case()
            .set(TRACEPARENT_ENV, "   ")
            .remove("tracestate")
            .run(|| {
                let shadowed = EnvTraceContext::from_env();
                assert_eq!(shadowed.traceparent.as_deref(), Some(traceparent));
                assert_eq!(shadowed.tracestate, None);
            });
    }

    #[test]
    fn env_interceptor_forwards_valid_traceparent() {
        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut interceptor = interceptor_with(EnvTraceContext {
            traceparent: Some(traceparent.to_string()),
            tracestate: Some("vendor=value".to_string()),
        });

        let request = interceptor.call(tonic::Request::new(())).unwrap();

        assert_eq!(
            request
                .metadata()
                .get("traceparent")
                .and_then(|value| value.to_str().ok()),
            Some(traceparent)
        );
        assert_eq!(
            request
                .metadata()
                .get("tracestate")
                .and_then(|value| value.to_str().ok()),
            Some("vendor=value")
        );
    }

    #[test]
    fn env_interceptor_is_noop_without_traceparent() {
        let mut interceptor = interceptor_with(EnvTraceContext::default());

        let request = interceptor.call(tonic::Request::new(())).unwrap();

        assert!(request.metadata().get("traceparent").is_none());
        assert!(request.metadata().get("tracestate").is_none());
    }

    #[test]
    fn env_interceptor_is_noop_for_invalid_traceparent() {
        let mut interceptor = interceptor_with(EnvTraceContext {
            traceparent: Some("not-a-valid-traceparent".to_string()),
            tracestate: Some("vendor=value".to_string()),
        });

        let request = interceptor.call(tonic::Request::new(())).unwrap();

        assert!(request.metadata().get("traceparent").is_none());
        assert!(request.metadata().get("tracestate").is_none());
    }
}
