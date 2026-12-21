// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared gRPC tracing adapters.

use std::future::Future;
use std::pin::Pin;

use futures::{FutureExt as _, Stream};
use http::Request;
use tower_http::classify::GrpcFailureClass;
use tower_http::trace::{GrpcMakeClassifier, MakeSpan, OnEos, OnFailure, OnResponse, TraceLayer};
use tracing::{Instrument as _, Span};

/// A boxed gRPC response stream.
pub type BoxGrpcStream<T> = Pin<Box<dyn Stream<Item = Result<T, tonic::Status>> + Send + 'static>>;

/// Keeps a gRPC server span alive for a response stream and records its outcome.
pub struct TracedGrpcStream<S> {
    inner: S,
    span: Span,
    finished: bool,
}

impl<S> TracedGrpcStream<S> {
    #[must_use]
    pub fn new(inner: S, span: Span) -> Self {
        Self {
            inner,
            span,
            finished: false,
        }
    }
}

impl<S, T> Stream for TracedGrpcStream<S>
where
    S: Stream<Item = Result<T, tonic::Status>> + Unpin,
{
    type Item = Result<T, tonic::Status>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        let result = Pin::new(&mut this.inner).poll_next(cx);
        if !this.finished {
            match &result {
                std::task::Poll::Ready(Some(Err(status))) => {
                    record_grpc_status(&this.span, status.code());
                    this.finished = true;
                }
                std::task::Poll::Ready(None) => {
                    record_grpc_status(&this.span, tonic::Code::Ok);
                    this.finished = true;
                }
                std::task::Poll::Pending | std::task::Poll::Ready(Some(Ok(_))) => {}
            }
        }
        result
    }
}

/// Opens a client span for one outbound gRPC call named `operation`.
///
/// The span declares the status fields [`record_grpc_status`] fills in.
#[must_use]
pub fn client_rpc_span(operation: &'static str) -> Span {
    tracing::info_span!(
        "grpc_client_rpc",
        otel.name = operation,
        otel.kind = "client",
        otel.status_code = tracing::field::Empty,
        rpc.system.name = "grpc",
        rpc.method = operation,
        rpc.response.status_code = tracing::field::Empty,
        error.type = tracing::field::Empty,
    )
}

/// Runs a unary call inside `span` and records its gRPC status.
///
/// The span's trace context is written into the request metadata, so the
/// callee's server span is a child of `span`. Use a span from
/// [`client_rpc_span`], or one with the same declared fields.
pub async fn trace_client_unary<Req, Res, Fut>(
    span: Span,
    mut request: tonic::Request<Req>,
    call: impl FnOnce(tonic::Request<Req>) -> Fut,
) -> Result<tonic::Response<Res>, tonic::Status>
where
    Fut: Future<Output = Result<tonic::Response<Res>, tonic::Status>>,
{
    crate::propagation::inject_span_context(&span, request.metadata_mut());
    trace_rpc(span, call(request)).await
}

/// Starts a streaming call inside `span` and keeps the span open until the
/// response stream ends, fails, or is dropped.
///
/// Propagates trace context like [`trace_client_unary`].
pub async fn trace_client_stream<Req, Res, S, Fut>(
    span: Span,
    mut request: tonic::Request<Req>,
    call: impl FnOnce(tonic::Request<Req>) -> Fut,
) -> Result<BoxGrpcStream<Res>, tonic::Status>
where
    Res: 'static,
    S: Stream<Item = Result<Res, tonic::Status>> + Unpin + Send + 'static,
    Fut: Future<Output = Result<tonic::Response<S>, tonic::Status>>,
{
    crate::propagation::inject_span_context(&span, request.metadata_mut());
    trace_rpc_stream(span, async {
        call(request).await.map(tonic::Response::into_inner)
    })
    .await
}

/// Runs `future` inside `span` and records its gRPC status.
///
/// For callers that build the span and the call themselves, such as ones that
/// add attributes or have no [`tonic::Request`] to carry trace context.
pub fn trace_rpc<T>(
    span: Span,
    future: impl Future<Output = Result<T, tonic::Status>>,
) -> impl Future<Output = Result<T, tonic::Status>> {
    let recorded = span.clone();
    future.instrument(span).inspect(move |result| {
        record_grpc_status(
            &recorded,
            result
                .as_ref()
                .map_or_else(tonic::Status::code, |_| tonic::Code::Ok),
        );
    })
}

/// Starts a streaming call inside `span` and keeps the span open until the
/// response stream ends, fails, or is dropped. A failure to start the stream
/// is recorded on `span` at once.
pub fn trace_rpc_stream<S, T>(
    span: Span,
    future: impl Future<Output = Result<S, tonic::Status>>,
) -> impl Future<Output = Result<BoxGrpcStream<T>, tonic::Status>>
where
    S: Stream<Item = Result<T, tonic::Status>> + Unpin + Send + 'static,
    T: 'static,
{
    let recorded = span.clone();
    future.instrument(span).map(move |result| match result {
        Ok(stream) => {
            let stream: BoxGrpcStream<T> = Box::pin(TracedGrpcStream::new(stream, recorded));
            Ok(stream)
        }
        Err(status) => {
            record_grpc_status(&recorded, status.code());
            Err(status)
        }
    })
}

/// Low-cardinality semantic-convention identity for a compute-driver RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputeDriverRpc {
    pub service: &'static str,
    pub method: &'static str,
    pub operation: &'static str,
}

// Keep the exported RPC identities and the span-name lookup in sync.
macro_rules! compute_driver_rpcs {
    ($($vis:vis const $name:ident = $service:literal {
        $($rpc:ident => $method:literal),+ $(,)?
    })+) => {
        $($vis const $name: &str = $service;)+

        /// Typed identities for every RPC in the generated compute-driver service.
        pub mod rpc {
            use super::ComputeDriverRpc;

            $($(pub const $rpc: ComputeDriverRpc = ComputeDriverRpc {
                service: super::$name,
                method: $method,
                operation: concat!($service, "/", $method),
            };)+)+
        }

        /// Maps the generated compute-driver RPC schema to low-cardinality span names.
        pub fn compute_driver_rpc_operation(path: &str) -> Option<ComputeDriverRpc> {
            match path.rsplit('/').next()? {
                $($($method => Some(rpc::$rpc),)+)+
                _ => None,
            }
        }
    };
}

compute_driver_rpcs! {
    pub const COMPUTE_DRIVER_RPC_SERVICE = "openshell.compute.v1.ComputeDriver" {
        AUTHENTICATE_SANDBOX => "AuthenticateSandbox",
        GET_CAPABILITIES => "GetCapabilities",
        VALIDATE_SANDBOX_CREATE => "ValidateSandboxCreate",
        CREATE_SANDBOX => "CreateSandbox",
        GET_SANDBOX => "GetSandbox",
        LIST_SANDBOXES => "ListSandboxes",
        STOP_SANDBOX => "StopSandbox",
        START_SANDBOX => "StartSandbox",
        SUSPEND_SANDBOX => "SuspendSandbox",
        DELETE_SANDBOX => "DeleteSandbox",
        WATCH_SANDBOXES => "WatchSandboxes",
        ENSURE_WORKSPACE => "EnsureWorkspace",
        DELETE_WORKSPACE => "DeleteWorkspace",
    }
    const CONFIGURATION_UPDATES_SERVICE = "openshell.compute.v1.ComputeDriverConfigurationUpdates" {
        UPDATE_SANDBOX_CONFIGURATION => "UpdateSandboxConfiguration",
    }
}

/// Trace every inbound compute-driver RPC at the tonic service boundary.
pub fn compute_driver_rpc_layer() -> TraceLayer<
    GrpcMakeClassifier,
    ComputeDriverRpcSpan,
    (),
    RecordGrpcStatus,
    (),
    RecordGrpcStatus,
    RecordGrpcFailure,
> {
    TraceLayer::new_for_grpc()
        .make_span_with(ComputeDriverRpcSpan)
        .on_request(())
        .on_response(RecordGrpcStatus)
        .on_body_chunk(())
        .on_eos(RecordGrpcStatus)
        .on_failure(RecordGrpcFailure)
}

/// Creates a bounded server span for an inbound compute-driver request.
#[derive(Debug, Clone, Copy)]
pub struct ComputeDriverRpcSpan;

impl<B> MakeSpan<B> for ComputeDriverRpcSpan {
    fn make_span(&mut self, request: &Request<B>) -> Span {
        let rpc = compute_driver_rpc_operation(request.uri().path());
        let span = tracing::info_span!(
            "driver_rpc",
            otel.name = rpc.map_or("grpc", |rpc| rpc.operation),
            otel.kind = "server",
            otel.status_code = tracing::field::Empty,
            rpc.system.name = "grpc",
            rpc.method = rpc.map_or("_OTHER", |rpc| rpc.operation),
            rpc.response.status_code = tracing::field::Empty,
            error.type = tracing::field::Empty,
        );
        crate::set_parent_from_headers(&span, request.headers());
        span
    }
}

/// Return the stable OpenTelemetry spelling for a gRPC response status.
#[must_use]
pub const fn grpc_status_code_name(code: tonic::Code) -> &'static str {
    match code {
        tonic::Code::Ok => "OK",
        tonic::Code::Cancelled => "CANCELLED",
        tonic::Code::Unknown => "UNKNOWN",
        tonic::Code::InvalidArgument => "INVALID_ARGUMENT",
        tonic::Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        tonic::Code::NotFound => "NOT_FOUND",
        tonic::Code::AlreadyExists => "ALREADY_EXISTS",
        tonic::Code::PermissionDenied => "PERMISSION_DENIED",
        tonic::Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        tonic::Code::FailedPrecondition => "FAILED_PRECONDITION",
        tonic::Code::Aborted => "ABORTED",
        tonic::Code::OutOfRange => "OUT_OF_RANGE",
        tonic::Code::Unimplemented => "UNIMPLEMENTED",
        tonic::Code::Internal => "INTERNAL",
        tonic::Code::Unavailable => "UNAVAILABLE",
        tonic::Code::DataLoss => "DATA_LOSS",
        tonic::Code::Unauthenticated => "UNAUTHENTICATED",
    }
}

/// Records a complete gRPC outcome on `span`.
///
/// Non-OK codes also set `otel.status_code` to `ERROR` and record the code as
/// `error.type`. OK codes leave the OpenTelemetry span status unset.
///
/// The span must declare `otel.status_code`, `rpc.response.status_code`, and
/// `error.type` when it is created because `tracing` ignores undeclared fields.
pub fn record_grpc_status(span: &Span, code: tonic::Code) {
    let code_name = grpc_status_code_name(code);
    span.record("rpc.response.status_code", code_name);
    if code != tonic::Code::Ok {
        crate::mark_error(span);
        span.record("error.type", code_name);
    }
}

/// Records a non-OK gRPC outcome on the request span.
#[derive(Debug, Clone, Copy)]
pub struct RecordGrpcFailure;

impl OnFailure<GrpcFailureClass> for RecordGrpcFailure {
    fn on_failure(
        &mut self,
        failure: GrpcFailureClass,
        _latency: std::time::Duration,
        span: &Span,
    ) {
        if let GrpcFailureClass::Code(code) = failure {
            let code = tonic::Code::from_i32(code.get());
            record_grpc_status(span, code);
        } else {
            crate::mark_error(span);
        }
    }
}

/// Records a gRPC status from response headers or trailers.
#[derive(Debug, Clone, Copy)]
pub struct RecordGrpcStatus;

impl RecordGrpcStatus {
    fn record(headers: &http::HeaderMap, span: &Span) {
        let Some(code) = headers
            .get("grpc-status")
            .and_then(|status| status.to_str().ok())
            .and_then(|status| status.parse::<i32>().ok())
        else {
            return;
        };
        let code = tonic::Code::from_i32(code);
        record_grpc_status(span, code);
    }
}

impl<B> OnResponse<B> for RecordGrpcStatus {
    fn on_response(self, response: &http::Response<B>, _latency: std::time::Duration, span: &Span) {
        Self::record(response.headers(), span);
    }
}

impl OnEos for RecordGrpcStatus {
    fn on_eos(
        self,
        trailers: Option<&http::HeaderMap>,
        _stream_duration: std::time::Duration,
        span: &Span,
    ) {
        if let Some(trailers) = trailers {
            Self::record(trailers, span);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_otel_test_support::{InMemorySpans, span_attribute};
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn compute_driver_rpc_names_are_explicitly_mapped_and_schema_bounded() {
        for rpc in [
            rpc::AUTHENTICATE_SANDBOX,
            rpc::GET_CAPABILITIES,
            rpc::VALIDATE_SANDBOX_CREATE,
            rpc::CREATE_SANDBOX,
            rpc::UPDATE_SANDBOX_CONFIGURATION,
            rpc::GET_SANDBOX,
            rpc::LIST_SANDBOXES,
            rpc::STOP_SANDBOX,
            rpc::START_SANDBOX,
            rpc::SUSPEND_SANDBOX,
            rpc::DELETE_SANDBOX,
            rpc::WATCH_SANDBOXES,
            rpc::ENSURE_WORKSPACE,
            rpc::DELETE_WORKSPACE,
        ] {
            assert_eq!(rpc.operation, format!("{}/{}", rpc.service, rpc.method));
            assert_eq!(
                compute_driver_rpc_operation(&format!("/{}/{}", rpc.service, rpc.method)),
                Some(rpc)
            );
        }
        assert_eq!(
            compute_driver_rpc_operation(
                "/openshell.compute.v1.ComputeDriver/AttackerControlled12345"
            ),
            None
        );
    }

    #[test]
    fn traced_stream_records_an_observed_cancelled_status() {
        let _tracing_lock = crate::test_lock();
        let spans = InMemorySpans::default();
        let subscriber =
            tracing_subscriber::registry().with(crate::layer(spans.provider(), "test"));

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "watch",
                otel.status_code = tracing::field::Empty,
                rpc.response.status_code = tracing::field::Empty,
                error.type = tracing::field::Empty,
            );
            let inner =
                futures::stream::iter([Err::<(), _>(tonic::Status::cancelled("peer cancelled"))]);
            let mut stream = TracedGrpcStream::new(inner, span);
            let mut cx = std::task::Context::from_waker(futures::task::noop_waker_ref());
            let result = Pin::new(&mut stream).poll_next(&mut cx);
            assert!(matches!(
                result,
                std::task::Poll::Ready(Some(Err(status)))
                    if status.code() == tonic::Code::Cancelled
            ));
        });
        let span = spans.only_finished();
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert_eq!(
            span_attribute(&span, "rpc.response.status_code").as_deref(),
            Some("CANCELLED")
        );
    }

    #[test]
    fn grpc_status_records_and_marks_non_ok_trailer_status() {
        let _tracing_lock = crate::test_lock();
        let spans = InMemorySpans::default();
        let subscriber =
            tracing_subscriber::registry().with(crate::layer(spans.provider(), "test"));
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("13"));

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "rpc",
                otel.status_code = tracing::field::Empty,
                rpc.response.status_code = tracing::field::Empty,
                error.type = tracing::field::Empty,
            );
            RecordGrpcStatus.on_eos(Some(&trailers), std::time::Duration::ZERO, &span);
        });
        let span = spans.only_finished();
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert_eq!(
            span_attribute(&span, "rpc.response.status_code").as_deref(),
            Some("INTERNAL")
        );
        assert_eq!(
            span_attribute(&span, "error.type").as_deref(),
            Some("INTERNAL")
        );
    }

    #[test]
    fn grpc_status_records_ok_without_marking_an_error() {
        let _tracing_lock = crate::test_lock();
        let spans = InMemorySpans::default();
        let subscriber =
            tracing_subscriber::registry().with(crate::layer(spans.provider(), "test"));

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "rpc",
                otel.status_code = tracing::field::Empty,
                rpc.response.status_code = tracing::field::Empty,
                error.type = tracing::field::Empty,
            );
            record_grpc_status(&span, tonic::Code::Ok);
        });
        let span = spans.only_finished();
        assert_eq!(span.status, opentelemetry::trace::Status::Unset);
        assert_eq!(
            span_attribute(&span, "rpc.response.status_code").as_deref(),
            Some("OK")
        );
        assert_eq!(span_attribute(&span, "error.type"), None);
    }

    #[test]
    fn grpc_status_records_header_status_without_eos_overwrite() {
        let _tracing_lock = crate::test_lock();
        let spans = InMemorySpans::default();
        let subscriber =
            tracing_subscriber::registry().with(crate::layer(spans.provider(), "test"));
        let response = http::Response::builder()
            .header("grpc-status", "13")
            .body(())
            .unwrap();

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "rpc",
                otel.status_code = tracing::field::Empty,
                rpc.response.status_code = tracing::field::Empty,
            );
            RecordGrpcStatus.on_response(&response, std::time::Duration::ZERO, &span);
            RecordGrpcStatus.on_eos(None, std::time::Duration::ZERO, &span);
        });
        let span = spans.only_finished();
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert_eq!(
            span_attribute(&span, "rpc.response.status_code").as_deref(),
            Some("INTERNAL")
        );
    }
}
