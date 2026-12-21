// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OTLP receiver served on supervisor-mediated streams.
//!
//! The agent exports to the reserved relay address. The sandbox's seccomp
//! broker stages that connect for the supervisor, whose proxy hands the
//! resulting duplex stream to [`OtlpConnectionServer::serve`] instead of
//! dialing upstream. The server detects HTTP/1.1 or HTTP/2 on that stream and
//! accepts OTLP/HTTP `POST /v1/traces` and OTLP/gRPC `TraceService/Export`,
//! both with uncompressed protobuf. No socket is ever bound.

use std::convert::Infallible;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::buffer::{BatchSender, SendError};
use prost::Message as _;
use tonic_types::{ErrorDetails, Status as RpcStatus, StatusExt as _};

use super::{
    BODY_READ_TIMEOUT, ENRICHMENT_CONCURRENCY, HEADER_READ_TIMEOUT, IDLE_TIMEOUT, MAX_BODY_BYTES,
    MAX_CONCURRENT_CONNECTIONS, MAX_ENRICHED_BYTES, RECEIVER_SHUTDOWN_TIMEOUT, RETRY_AFTER_SECS,
    RelayCounters, enrichment,
};

const GRPC_TRACE_EXPORT: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";
/// A gRPC message prefix: the compressed flag and a big-endian `u32` length.
const GRPC_PREFIX_LEN: usize = 5;
/// An empty export response, framed as one gRPC message.
const GRPC_EMPTY_RESPONSE: [u8; GRPC_PREFIX_LEN] = [0; GRPC_PREFIX_LEN];
/// Bound on the header block of one HTTP/2 request.
const MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;
const COMPRESSION_REFUSED: &str =
    "compression is not supported; send uncompressed messages with grpc-encoding identity";

type ResponseBody = BoxBody<Bytes, Infallible>;

/// Reservation for one relay connection.
///
/// Taken before the sandbox commits the workload socket, so an exhausted
/// server can refuse the open instead of resetting it after `RelayReady`.
pub struct ConnectionPermit {
    _permit: OwnedSemaphorePermit,
}

/// Serves OTLP on streams handed over by the mediation path.
///
/// One instance lives for the sandbox lifetime. Each stream is served on the
/// caller's task through [`OtlpConnectionServer::serve`]; the paired
/// [`ReceiverHandle`] owns shutdown.
pub struct OtlpConnectionServer {
    /// `None` once the buffer was closed at shutdown.
    buffer_tx: Mutex<Option<BatchSender>>,
    sandbox_id: String,
    counters: Arc<RelayCounters>,
    connections: Arc<Semaphore>,
    /// Bounds how many bodies are being enriched at once.
    enrichment_slots: Semaphore,
    accepting: AtomicBool,
    /// Set once shutdown starts; every connection then closes gracefully.
    shutdown_tx: watch::Sender<bool>,
    /// Number of streams inside [`Self::serve`].
    serving: Arc<watch::Sender<usize>>,
    abort_rx: watch::Receiver<bool>,
}

/// Owns receiver shutdown.
pub struct ReceiverHandle {
    server: Arc<OtlpConnectionServer>,
    abort_tx: watch::Sender<bool>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts one unit of `count` until dropped.
struct Counted(Arc<watch::Sender<usize>>);

impl Counted {
    fn enter(count: &Arc<watch::Sender<usize>>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(Arc::clone(count))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// A stream being served: releases its slot before it stops counting, so
/// a finished shutdown never sees a slot still held.
struct Serving {
    permit: Option<ConnectionPermit>,
    _counted: Counted,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.permit.take();
    }
}

/// Why an export body was refused after it was read.
enum Refusal {
    Malformed(String),
    TooLarge(String),
    BufferFull,
    Closed,
}

impl OtlpConnectionServer {
    /// Creates a server and its shutdown handle.
    pub fn new(
        buffer_tx: BatchSender,
        sandbox_id: String,
        counters: Arc<RelayCounters>,
    ) -> (Arc<Self>, ReceiverHandle) {
        let (abort_tx, abort_rx) = watch::channel(false);
        let server = Arc::new(Self {
            buffer_tx: Mutex::new(Some(buffer_tx)),
            sandbox_id,
            counters,
            connections: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            enrichment_slots: Semaphore::new(ENRICHMENT_CONCURRENCY),
            accepting: AtomicBool::new(true),
            shutdown_tx: watch::Sender::new(false),
            serving: Arc::new(watch::Sender::new(0)),
            abort_rx,
        });
        let handle = ReceiverHandle {
            server: Arc::clone(&server),
            abort_tx,
        };
        (server, handle)
    }

    /// Reserves a connection slot. `None` once [`Self::stop_accepting`] was
    /// called or while [`MAX_CONCURRENT_CONNECTIONS`] streams are served.
    pub fn try_reserve(&self) -> Option<ConnectionPermit> {
        if !self.accepting.load(Ordering::SeqCst) {
            return None;
        }
        let permit = Arc::clone(&self.connections).try_acquire_owned().ok()?;
        Some(ConnectionPermit { _permit: permit })
    }

    /// Makes every later [`Self::try_reserve`] return `None`.
    pub fn stop_accepting(&self) {
        self.accepting.store(false, Ordering::SeqCst);
    }

    /// Drops the buffer sender so the export task observes end of input once
    /// the buffer drains. Requests still in flight answer 503.
    pub fn close_buffer(&self) {
        lock(&self.buffer_tx).take();
    }

    /// Number of connection slots currently in use.
    fn open_connections(&self) -> usize {
        MAX_CONCURRENT_CONNECTIONS - self.connections.available_permits()
    }

    /// Number of enrichment slots currently free.
    #[cfg(test)]
    pub(crate) fn available_enrichment_slots(&self) -> usize {
        self.enrichment_slots.available_permits()
    }

    /// Serves one HTTP/1.1 or HTTP/2 connection on `stream` until the peer
    /// closes it, it idles for [`IDLE_TIMEOUT`], graceful shutdown drains
    /// it, or the abort deadline cuts it. A connection that has not closed
    /// [`RECEIVER_SHUTDOWN_TIMEOUT`] after it was asked to is dropped. HTTP/2
    /// serves one request at a time, so each connection holds at most one
    /// body. Runs on the caller's task and releases `permit` when it returns.
    pub async fn serve<S>(self: &Arc<Self>, permit: ConnectionPermit, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _serving = Serving {
            permit: Some(permit),
            _counted: Counted::enter(&self.serving),
        };
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if *shutdown_rx.borrow_and_update() {
            debug!("OTLP relay: stream arrived during shutdown, dropping");
            return;
        }

        let in_flight = Arc::new(watch::Sender::new(0usize));
        let mut in_flight_rx = in_flight.subscribe();
        let server = Arc::clone(self);
        let service = service_fn(move |request| {
            let server = Arc::clone(&server);
            let active = Counted::enter(&in_flight);
            async move {
                let response = server.handle_request(request).await;
                drop(active);
                response
            }
        });

        let mut builder = auto::Builder::new(TokioExecutor::new());
        // A timer is mandatory once any timeout is configured; hyper panics in
        // `serve_connection` otherwise.
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(1)
            .max_header_list_size(MAX_HEADER_LIST_BYTES);
        let connection = builder.serve_connection(TokioIo::new(stream), service);
        tokio::pin!(connection);

        let mut abort_rx = self.abort_rx.clone();
        // A graceful HTTP/2 close waits for the peer to acknowledge it, so
        // each close is bounded.
        let mut close_by: Option<Instant> = None;
        loop {
            tokio::select! {
                result = connection.as_mut() => {
                    if let Err(error) = result {
                        debug!(%error, "OTLP relay connection ended with an error");
                    }
                    break;
                }
                _ = shutdown_rx.wait_for(|stopping| *stopping), if close_by.is_none() => {
                    close_by = Some(Instant::now() + RECEIVER_SHUTDOWN_TIMEOUT);
                    connection.as_mut().graceful_shutdown();
                }
                () = idle(&mut in_flight_rx), if close_by.is_none() => {
                    debug!("OTLP relay: closing idle connection");
                    close_by = Some(Instant::now() + RECEIVER_SHUTDOWN_TIMEOUT);
                    connection.as_mut().graceful_shutdown();
                }
                () = tokio::time::sleep_until(close_by.unwrap_or_else(Instant::now)),
                    if close_by.is_some() =>
                {
                    debug!("OTLP relay: dropping connection that did not close in time");
                    break;
                }
                _ = abort_rx.wait_for(|aborted| *aborted) => {
                    debug!("OTLP relay: aborting connection after graceful timeout");
                    break;
                }
            }
        }
    }

    async fn handle_request(
        &self,
        request: Request<Incoming>,
    ) -> Result<Response<ResponseBody>, Infallible> {
        if is_grpc(&request) {
            return Ok(self.handle_grpc(request).await);
        }
        Ok(self.handle_http(request).await.map(BodyExt::boxed))
    }

    async fn handle_http(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        // The relay forwards traces only. Agents whose SDK also exports
        // metrics or logs to the generic endpoint get an OTLP success, so they
        // do not retry forever, and the body is drained without being kept.
        if request.method() == Method::POST
            && let Some(signal) = discarded_signal(request.uri().path())
        {
            // A body that is not delivered in time is abandoned; hyper closes
            // the connection because the request was not consumed.
            let _ = tokio::time::timeout(BODY_READ_TIMEOUT, drain_body(request.into_body())).await;
            self.counters.record_discarded_signal(signal);
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::new()))
                .expect("static response builds");
        }
        if request.method() != Method::POST || request.uri().path() != "/v1/traces" {
            return rejected(
                StatusCode::NOT_FOUND,
                "not found",
                "not found; the relay serves POST /v1/traces only",
            );
        }
        // `identity` declares an uncompressed body; every other coding is
        // refused rather than decoded.
        if !is_identity(request.headers().get(CONTENT_ENCODING)) {
            return rejected(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "compressed body",
                "compression is not supported; send an uncompressed application/x-protobuf body",
            );
        }
        // Media types are case-insensitive and may carry parameters.
        if !media_type(&request).eq_ignore_ascii_case("application/x-protobuf") {
            return rejected(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported content type",
                "unsupported content type; send application/x-protobuf",
            );
        }
        let declared_length = request
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());

        let body = match tokio::time::timeout(
            BODY_READ_TIMEOUT,
            read_body(request.into_body(), declared_length, MAX_BODY_BYTES),
        )
        .await
        {
            Ok(BodyRead::Complete(body)) => body,
            Ok(BodyRead::TooLarge) => {
                return rejected(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body exceeds limit",
                    "request body exceeds the 2 MiB limit",
                );
            }
            Ok(BodyRead::Failed(error)) => {
                debug!(%error, "OTLP relay failed to read a request body");
                return rejected(
                    StatusCode::BAD_REQUEST,
                    "unreadable body",
                    "failed to read request body",
                );
            }
            // Returning drops the half-read body; hyper closes the connection
            // because the request was not consumed, which frees the slot.
            Err(_) => {
                return rejected(
                    StatusCode::REQUEST_TIMEOUT,
                    "body read timed out",
                    "request body was not received in time",
                );
            }
        };

        match self.accept(body).await {
            Ok(()) => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::new()))
                .expect("static response builds"),
            Err(Refusal::Malformed(message)) => {
                rejected(StatusCode::BAD_REQUEST, "protobuf decode failed", &message)
            }
            Err(Refusal::TooLarge(message)) => rejected(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request exceeds limits",
                &message,
            ),
            Err(Refusal::BufferFull) => {
                unavailable("relay buffer is full; retry after the Retry-After interval")
            }
            Err(Refusal::Closed) => unavailable("relay is shutting down"),
        }
    }

    async fn handle_grpc(&self, request: Request<Incoming>) -> Response<ResponseBody> {
        let path = request.uri().path();
        if request.method() == Method::POST
            && let Some(signal) = discarded_grpc_signal(path)
        {
            let _ = tokio::time::timeout(BODY_READ_TIMEOUT, drain_body(request.into_body())).await;
            self.counters.record_discarded_signal(signal);
            return grpc_ok();
        }
        if request.method() != Method::POST || path != GRPC_TRACE_EXPORT {
            return grpc_error(tonic::Status::unimplemented(
                "the relay serves TraceService/Export only",
            ));
        }
        if !is_identity(request.headers().get("grpc-encoding")) {
            return grpc_error(tonic::Status::unimplemented(COMPRESSION_REFUSED));
        }

        let body = match tokio::time::timeout(
            BODY_READ_TIMEOUT,
            read_body(request.into_body(), None, GRPC_PREFIX_LEN + MAX_BODY_BYTES),
        )
        .await
        {
            Ok(BodyRead::Complete(body)) => body,
            Ok(BodyRead::TooLarge) => {
                return grpc_error(tonic::Status::resource_exhausted(
                    "request message exceeds the 2 MiB limit",
                ));
            }
            Ok(BodyRead::Failed(error)) => {
                debug!(%error, "OTLP relay failed to read a gRPC request body");
                return grpc_error(tonic::Status::invalid_argument(
                    "failed to read request body",
                ));
            }
            Err(_) => {
                return grpc_error(tonic::Status::deadline_exceeded(
                    "request body was not received in time",
                ));
            }
        };
        let message = match grpc_message(&body) {
            Ok(range) => body.slice(range),
            Err(status) => return grpc_error(status),
        };
        drop(body);

        match self.accept(message).await {
            Ok(()) => grpc_ok(),
            Err(Refusal::Malformed(message)) => {
                grpc_error(tonic::Status::invalid_argument(message))
            }
            Err(Refusal::TooLarge(message)) => {
                grpc_error(tonic::Status::resource_exhausted(message))
            }
            // OTLP exporters retry UNAVAILABLE, after the RetryInfo delay.
            Err(Refusal::BufferFull) => grpc_error(tonic::Status::with_error_details(
                tonic::Code::Unavailable,
                "relay buffer is full; retry after the RetryInfo delay",
                ErrorDetails::with_retry_info(Some(Duration::from_secs(RETRY_AFTER_SECS))),
            )),
            Err(Refusal::Closed) => {
                grpc_error(tonic::Status::unavailable("relay is shutting down"))
            }
        }
    }

    /// Enriches one export body and hands it to the buffer.
    async fn accept(&self, body: Bytes) -> Result<(), Refusal> {
        let enriched = {
            let _slot = self
                .enrichment_slots
                .acquire()
                .await
                .expect("the enrichment semaphore is never closed");
            enrichment::enrich(&body, &self.sandbox_id)
        };
        // The raw body is no longer needed once the enriched copy exists.
        drop(body);
        let enriched = enriched.map_err(|error| match error {
            enrichment::EnrichError::Malformed(_) => Refusal::Malformed(error.to_string()),
            enrichment::EnrichError::TooManyResourceSpans
            | enrichment::EnrichError::TooManyResourceAttributes
            | enrichment::EnrichError::ResourceTooLarge => Refusal::TooLarge(error.to_string()),
        })?;
        // The buffer bound is sized for MAX_ENRICHED_BYTES per batch. The
        // structural limits above keep every request under it for the sandbox
        // id lengths the attribution budget assumes; this guards that
        // assumption.
        if enriched.len() > MAX_ENRICHED_BYTES {
            return Err(Refusal::TooLarge(
                "request exceeds the relay's batch limit after attribution".to_string(),
            ));
        }

        let sent = lock(&self.buffer_tx)
            .as_ref()
            .map_or(Err(SendError::BufferClosed), |tx| tx.try_send(enriched));
        match sent {
            Ok(()) => {
                self.counters.record_accepted();
                Ok(())
            }
            Err(SendError::BufferFull) => {
                self.counters.record_rejection();
                Err(Refusal::BufferFull)
            }
            Err(SendError::BufferClosed) => {
                debug!("OTLP relay refused an export: relay is shutting down");
                Err(Refusal::Closed)
            }
        }
    }
}

/// Completes once no request has been in progress for [`IDLE_TIMEOUT`].
async fn idle(in_flight: &mut watch::Receiver<usize>) {
    loop {
        if in_flight.wait_for(|count| *count == 0).await.is_err() {
            return std::future::pending().await;
        }
        if tokio::time::timeout(IDLE_TIMEOUT, in_flight.changed())
            .await
            .is_err()
        {
            return;
        }
    }
}

/// The request's media type, without parameters.
fn media_type(request: &Request<Incoming>) -> &str {
    request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map_or("", str::trim)
}

/// A gRPC call: HTTP/2 with an `application/grpc` media type, optionally
/// with a `+format` suffix.
fn is_grpc(request: &Request<Incoming>) -> bool {
    if request.version() != Version::HTTP_2 {
        return false;
    }
    let media_type = media_type(request).to_ascii_lowercase();
    media_type == "application/grpc" || media_type.starts_with("application/grpc+")
}

/// Whether an encoding header is absent or names `identity`.
fn is_identity(value: Option<&HeaderValue>) -> bool {
    value.is_none_or(|value| {
        value
            .to_str()
            .is_ok_and(|coding| coding.trim().eq_ignore_ascii_case("identity"))
    })
}

/// The range of the one uncompressed message a gRPC request body holds.
fn grpc_message(body: &[u8]) -> Result<Range<usize>, tonic::Status> {
    let Some((prefix, message)) = body.split_first_chunk::<GRPC_PREFIX_LEN>() else {
        return Err(tonic::Status::invalid_argument(
            "request body is not a gRPC message",
        ));
    };
    match prefix[0] {
        0 => {}
        1 => return Err(tonic::Status::unimplemented(COMPRESSION_REFUSED)),
        _ => {
            return Err(tonic::Status::invalid_argument("invalid gRPC message flag"));
        }
    }
    let length = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
    if usize::try_from(length).ok() != Some(message.len()) {
        return Err(tonic::Status::invalid_argument(
            "request body must hold exactly one complete gRPC message",
        ));
    }
    Ok(GRPC_PREFIX_LEN..body.len())
}

/// The OTLP signal a gRPC method exports when the relay accepts and
/// discards it.
fn discarded_grpc_signal(path: &str) -> Option<&'static str> {
    match path {
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export" => Some("metrics"),
        "/opentelemetry.proto.collector.logs.v1.LogsService/Export" => Some("logs"),
        _ => None,
    }
}

/// A successful export: an empty response message, then `grpc-status: 0`.
///
/// The body has no exact size, so hyper adds no `content-length`; gRPC
/// servers don't send one. Clients such as curl 8.5 stop reading at
/// `content-length` bytes and miss the trailers.
fn grpc_ok() -> Response<ResponseBody> {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    let body = StreamBody::new(futures::stream::iter([
        Ok(Frame::data(Bytes::from_static(&GRPC_EMPTY_RESPONSE))),
        Ok(Frame::trailers(trailers)),
    ]));
    let mut response = Response::new(body.boxed());
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    headers.insert("grpc-accept-encoding", HeaderValue::from_static("identity"));
    response
}

/// A trailers-only error reply.
fn grpc_error(status: tonic::Status) -> Response<ResponseBody> {
    debug!(code = ?status.code(), message = status.message(), "OTLP relay rejected gRPC request");
    let mut response = status.into_http::<Full<Bytes>>().map(BodyExt::boxed);
    response
        .headers_mut()
        .insert("grpc-accept-encoding", HeaderValue::from_static("identity"));
    response
}

/// Bytes of an oversize body the receiver reads and discards so the 413
/// reaches a client that is still sending. Beyond this the connection is
/// closed and the client sees a reset instead.
const OVERSIZE_DRAIN_CAP: usize = 8 * MAX_BODY_BYTES;

enum BodyRead {
    Complete(Bytes),
    TooLarge,
    Failed(hyper::Error),
}

/// The OTLP signal a path exports when the relay accepts and discards it.
fn discarded_signal(path: &str) -> Option<&'static str> {
    match path {
        "/v1/metrics" => Some("metrics"),
        "/v1/logs" => Some("logs"),
        _ => None,
    }
}

/// Reads and drops a discarded export body, up to [`OVERSIZE_DRAIN_CAP`], so
/// the response is delivered on a connection the client has finished writing
/// to. Nothing is buffered.
async fn drain_body(mut body: Incoming) {
    let mut total = 0usize;
    while let Some(Ok(frame)) = body.frame().await {
        if let Some(data) = frame.data_ref() {
            total += data.len();
            if total > OVERSIZE_DRAIN_CAP {
                break;
            }
        }
    }
}

/// Reads the body up to `limit` bytes. Once the limit is crossed, or when
/// the declared length already exceeds it, the rest is discarded up to
/// [`OVERSIZE_DRAIN_CAP`] so the response can be delivered on a connection
/// the client has finished writing to.
async fn read_body(mut body: Incoming, declared_length: Option<usize>, limit: usize) -> BodyRead {
    let mut too_large = declared_length.is_some_and(|length| length > limit);
    // Size the buffer once from the declared length when the first bytes
    // arrive, so growth never leaves a body-sized slack behind and a client
    // that declares a length but sends nothing reserves nothing; chunked
    // bodies are shrunk at the end instead.
    let reserve = if too_large {
        0
    } else {
        declared_length.unwrap_or(0)
    };
    let mut buffered = Vec::new();
    let mut total = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(_) if too_large => break,
            Err(error) => return BodyRead::Failed(error),
        };
        let Some(data) = frame.data_ref() else {
            continue;
        };
        total += data.len();
        if too_large {
            if total > OVERSIZE_DRAIN_CAP {
                break;
            }
            continue;
        }
        if total > limit {
            too_large = true;
            buffered = Vec::new();
            continue;
        }
        // Grow in doubling steps capped at the limit, so a chunked body that
        // stalls mid-way never holds more than `limit` bytes of capacity;
        // declared lengths are reserved exactly on the first frame.
        let needed = buffered.len() + data.len();
        if needed > buffered.capacity() {
            let target = if buffered.capacity() == 0 {
                reserve.max(data.len())
            } else {
                (buffered.capacity() * 2).min(limit).max(needed)
            };
            buffered.reserve_exact(target - buffered.len());
        }
        buffered.extend_from_slice(data);
    }
    if too_large {
        BodyRead::TooLarge
    } else {
        buffered.shrink_to_fit();
        BodyRead::Complete(Bytes::from(buffered))
    }
}

/// Builds an error response the way OTLP/HTTP specifies: a protobuf-encoded
/// `google.rpc.Status` in the request's content type, so collectors and SDKs
/// that decode it surface `message` instead of a bare status code.
fn rejected(status: StatusCode, reason: &str, message: &str) -> Response<Full<Bytes>> {
    debug!(
        status = status.as_u16(),
        reason, "OTLP relay rejected request"
    );
    let code = match status {
        StatusCode::NOT_FOUND => tonic::Code::NotFound,
        StatusCode::PAYLOAD_TOO_LARGE => tonic::Code::ResourceExhausted,
        StatusCode::REQUEST_TIMEOUT => tonic::Code::DeadlineExceeded,
        _ => tonic::Code::InvalidArgument,
    };
    status_response(status, code, message)
}

fn unavailable(message: &str) -> Response<Full<Bytes>> {
    let mut response = status_response(
        StatusCode::SERVICE_UNAVAILABLE,
        tonic::Code::Unavailable,
        message,
    );
    response.headers_mut().insert(
        RETRY_AFTER,
        RETRY_AFTER_SECS.to_string().parse().expect("ascii"),
    );
    response
}

fn status_response(status: StatusCode, code: tonic::Code, message: &str) -> Response<Full<Bytes>> {
    let body = RpcStatus {
        code: code as i32,
        message: message.to_string(),
        details: Vec::new(),
    }
    .encode_to_vec();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(body)))
        .expect("static response builds")
}

impl ReceiverHandle {
    /// Stops accepting new streams, asks every open connection to close once
    /// its in-flight requests finish, waits up to
    /// [`RECEIVER_SHUTDOWN_TIMEOUT`] for them, then cuts stragglers. Always
    /// returns within roughly the timeout. Consumes the handle, so it runs
    /// exactly once.
    pub async fn shutdown(self) {
        self.server.stop_accepting();
        self.server.shutdown_tx.send_replace(true);
        let mut serving = self.server.serving.subscribe();
        let drained = tokio::time::timeout(
            RECEIVER_SHUTDOWN_TIMEOUT,
            serving.wait_for(|count| *count == 0),
        )
        .await
        .is_ok();
        if !drained {
            warn!(
                open_connections = self.server.open_connections(),
                "OTLP relay: aborting connections still open after graceful timeout"
            );
            self.abort_tx.send_replace(true);
        }
    }
}

/// In-memory HTTP helpers shared by the receiver and lifecycle tests. They
/// stand in for the boundary duplex stream the proxy hands over in
/// production.
#[cfg(test)]
pub mod test_util {
    use std::convert::Infallible;
    use std::fmt::Write as _;
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use http::HeaderMap;
    use http_body_util::combinators::BoxBody;
    use http_body_util::{BodyExt as _, Full};
    use hyper::client::conn::http2::{self, SendRequest};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

    use super::OtlpConnectionServer;

    /// A complete HTTP/1.1 request with a `Content-Length` body.
    pub fn request(method: &str, path: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
        request_with_headers(method, path, &[("Content-Type", content_type)], body)
    }

    pub fn request_with_headers(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: relay\r\n");
        for (name, value) in headers {
            let _ = write!(req, "{name}: {value}\r\n");
        }
        let _ = write!(req, "Content-Length: {}\r\n\r\n", body.len());
        let mut req = req.into_bytes();
        req.extend_from_slice(body);
        req
    }

    /// Opens a client stream whose server half is served on a spawned task,
    /// the way the proxy hook serves a staged boundary stream.
    pub fn connect(server: &Arc<OtlpConnectionServer>) -> DuplexStream {
        let (client, server_half) = tokio::io::duplex(64 * 1024);
        let permit = server.try_reserve().expect("connection slot");
        let server = Arc::clone(server);
        tokio::spawn(async move { server.serve(permit, server_half).await });
        client
    }

    /// Request body of the HTTP/2 test client.
    pub type GrpcRequestBody = BoxBody<Bytes, Infallible>;

    /// An HTTP/2 client on a fresh relay stream, dialing with prior
    /// knowledge the way a gRPC exporter does.
    pub async fn connect_h2(server: &Arc<OtlpConnectionServer>) -> SendRequest<GrpcRequestBody> {
        let io = TokioIo::new(connect(server));
        let (sender, connection) = http2::handshake(TokioExecutor::new(), io)
            .await
            .expect("HTTP/2 handshake");
        tokio::spawn(connection);
        sender
    }

    /// `message` as one uncompressed gRPC length-prefixed message.
    pub fn grpc_frame(message: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8];
        frame.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(message);
        frame
    }

    pub fn grpc_body(bytes: Vec<u8>) -> GrpcRequestBody {
        Full::new(Bytes::from(bytes)).boxed()
    }

    /// A gRPC reply: headers, the response message bytes, and trailers.
    pub struct GrpcReply {
        pub headers: HeaderMap,
        pub message: Bytes,
        pub trailers: Option<HeaderMap>,
    }

    impl GrpcReply {
        /// The call's status, from the trailers or, in a trailers-only
        /// reply, from the headers.
        pub fn status(&self) -> tonic::Status {
            let map = self.trailers.as_ref().unwrap_or(&self.headers);
            tonic::Status::from_header_map(map).expect("reply carries grpc-status")
        }
    }

    /// Sends one gRPC call with `body` as the request body and collects the
    /// reply.
    pub async fn grpc_call(
        sender: &mut SendRequest<GrpcRequestBody>,
        path: &str,
        headers: &[(&str, &str)],
        body: GrpcRequestBody,
    ) -> GrpcReply {
        let mut request = http::Request::post(format!("http://relay{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(body).expect("request builds");
        sender.ready().await.expect("HTTP/2 connection ready");
        let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
            .await
            .expect("reply within 5s")
            .expect("reply");
        assert_eq!(response.status(), 200, "gRPC replies use HTTP 200");
        let (parts, body) = response.into_parts();
        let collected = body.collect().await.expect("reply body");
        let trailers = collected.trailers().cloned();
        GrpcReply {
            headers: parts.headers,
            message: collected.to_bytes(),
            trailers,
        }
    }

    /// Parsed response head: status code and headers.
    pub struct Head {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        /// The response body, which every relay response declares with a
        /// `Content-Length`.
        pub body: Vec<u8>,
    }

    impl Head {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }

        /// Decodes the `google.rpc.Status` body every error response carries.
        pub fn rpc_status(&self) -> tonic_types::Status {
            assert_eq!(
                self.header("content-type"),
                Some("application/x-protobuf"),
                "error bodies use the request's content type"
            );
            prost::Message::decode(self.body.as_slice()).expect("google.rpc.Status body")
        }
    }

    /// Writes `req` and reads until the response head is complete. Returns
    /// the parsed head; the stream stays open.
    pub async fn send<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, req: &[u8]) -> Head {
        stream.write_all(req).await.expect("write request");
        read_head(stream).await
    }

    pub async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Head {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let head_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("response within 5s")
                .expect("read response");
            assert!(n > 0, "connection closed before response head");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("status line: {status_line}"));
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
            .collect();
        // Read the body so a keep-alive connection is ready for the next
        // request. Every relay response is either empty or has a declared
        // Content-Length.
        let body_len: usize = headers
            .iter()
            .find(|(name, _): &&(String, String)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.parse().ok())
            .unwrap_or(0);
        let mut body = buf[head_end + 4..].to_vec();
        while body.len() < body_len {
            let n = stream.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "connection closed inside the body");
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(body_len);
        Head {
            status,
            headers,
            body,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::super::buffer::{BatchReceiver, new_buffer};
    use super::super::enrichment::test_util::{
        encoded_request, encoded_request_with_large_span, resource_attributes,
    };
    use futures::StreamExt as _;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::Frame;

    use super::super::{BUFFER_CAPACITY, IDLE_TIMEOUT, enrichment};
    use super::test_util::{
        connect, connect_h2, grpc_body, grpc_call, grpc_frame, read_head, request,
        request_with_headers, send,
    };
    use super::*;

    const PROTOBUF: &str = "application/x-protobuf";

    fn start(capacity: usize) -> (Arc<OtlpConnectionServer>, ReceiverHandle, BatchReceiver) {
        let (tx, rx) = new_buffer(capacity);
        let counters = Arc::new(RelayCounters::default());
        let (server, handle) = OtlpConnectionServer::new(tx, "sb-test".into(), counters);
        (server, handle, rx)
    }

    fn body() -> Vec<u8> {
        encoded_request("test-span", &[("service.name", "unit-agent")])
    }

    #[tokio::test]
    async fn valid_request_is_accepted_and_enriched() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(head.status, 200);
        assert_eq!(head.header("content-type"), Some(PROTOBUF));

        let buffered = rx.recv().await.expect("one batch buffered");
        let attributes = resource_attributes(&buffered);
        assert!(attributes.contains(&("service.name".to_string(), "unit-agent".to_string())));
        assert!(attributes.contains(&(
            enrichment::SANDBOX_ID_KEY.to_string(),
            "sb-test".to_string()
        )));
        assert!(attributes.contains(&(
            enrichment::SOURCE_KEY.to_string(),
            enrichment::SOURCE_VALUE.to_string()
        )));
    }

    #[tokio::test]
    async fn other_paths_and_methods_are_not_found() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(&mut client, &request("POST", "/v1/profiles", PROTOBUF, b"")).await;
        assert_eq!(head.status, 404);
        let head = send(&mut client, &request("GET", "/v1/traces", PROTOBUF, b"")).await;
        assert_eq!(head.status, 404);
        let head = send(&mut client, &request("GET", "/v1/metrics", PROTOBUF, b"")).await;
        assert_eq!(head.status, 404);
    }

    #[tokio::test]
    async fn metrics_and_logs_are_acknowledged_and_discarded() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        for path in ["/v1/metrics", "/v1/logs"] {
            let head = send(&mut client, &request("POST", path, PROTOBUF, &[1, 2, 3])).await;
            assert_eq!(head.status, 200, "{path}");
            assert_eq!(head.header("content-type"), Some(PROTOBUF));
        }
        // The same connection still serves a trace export afterwards, so the
        // discarded bodies were consumed.
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(head.status, 200);
        assert!(rx.recv().await.is_some(), "the trace batch is buffered");
        assert_eq!(
            server.counters.accepted.load(Ordering::Relaxed),
            1,
            "metrics and logs are not buffered"
        );
        assert_eq!(server.counters.discarded_signals(), 2);
    }

    #[tokio::test]
    async fn json_body_is_unsupported() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", "application/json", b"{}"),
        )
        .await;
        assert_eq!(head.status, 415);
        // The spec requires the body to state the supported content type, as
        // a google.rpc.Status in the request's content type.
        let status = head.rpc_status();
        assert_eq!(status.code, tonic::Code::InvalidArgument as i32);
        assert!(
            status.message.contains("application/x-protobuf"),
            "415 body must name the supported content type: {}",
            status.message
        );
    }

    #[tokio::test]
    async fn mixed_case_protobuf_content_type_with_parameters_is_accepted() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request(
                "POST",
                "/v1/traces",
                "Application/X-Protobuf; charset=binary",
                &body(),
            ),
        )
        .await;
        assert_eq!(head.status, 200);
        assert!(rx.recv().await.is_some());
    }

    #[tokio::test]
    async fn compressed_body_is_unsupported() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request_with_headers(
                "POST",
                "/v1/traces",
                &[("Content-Type", PROTOBUF), ("Content-Encoding", "gzip")],
                &body(),
            ),
        )
        .await;
        assert_eq!(head.status, 415);
        // The spec requires the body to state that compression is unsupported.
        let status = head.rpc_status();
        assert!(
            status.message.contains("compression is not supported"),
            "415 body must say compression is unsupported: {}",
            status.message
        );
    }

    #[tokio::test]
    async fn identity_content_encoding_is_accepted() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request_with_headers(
                "POST",
                "/v1/traces",
                &[("Content-Type", PROTOBUF), ("Content-Encoding", "Identity")],
                &body(),
            ),
        )
        .await;
        assert_eq!(head.status, 200);
        assert!(rx.recv().await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_body_is_timed_out_and_frees_its_slot() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        // Complete headers, then only a fraction of the declared body.
        let req = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: relay\r\nContent-Type: {PROTOBUF}\r\nContent-Length: 4096\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.write_all(&[0u8; 16]).await.unwrap();
        // Let the server parse the headers and start its body timer.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(server.open_connections(), 1);

        // Jump past the body deadline (the read helper's own 5 s timer would
        // otherwise fire first under paused time); the server answers 408 and
        // closes the connection.
        tokio::time::advance(BODY_READ_TIMEOUT + Duration::from_secs(1)).await;
        let head = read_head(&mut client).await;
        assert_eq!(head.status, 408);
        assert_eq!(head.rpc_status().code, tonic::Code::DeadlineExceeded as i32);
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(BODY_READ_TIMEOUT, client.read(&mut buf))
            .await
            .expect("server closes the stalled connection")
            .unwrap_or(0);
        assert_eq!(n, 0, "expected EOF after the body timeout");
        tokio::task::yield_now().await;
        assert_eq!(server.open_connections(), 0);
    }

    #[tokio::test]
    async fn structurally_abusive_bodies_are_too_large_and_never_buffered() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);

        // One more empty `ResourceSpans` entry than the cap: far under the
        // wire limit, so the 413 can only come from the structural check.
        let many_entries: Vec<u8> = [0x0a, 0x00].repeat(enrichment::MAX_RESOURCE_SPANS + 1);
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &many_entries),
        )
        .await;
        assert_eq!(head.status, 413);

        // One resource larger than the decode bound.
        let huge_resource = encoded_request(
            "r",
            &[("blob", &"x".repeat(enrichment::MAX_RESOURCE_BYTES))],
        );
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &huge_resource),
        )
        .await;
        assert_eq!(head.status, 413);

        // The connection still serves, and the first buffered batch is the
        // valid one: neither refused body was buffered ahead of it.
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(head.status, 200);
        let buffered = rx.recv().await.expect("the valid batch is buffered");
        let attributes = resource_attributes(&buffered);
        assert!(attributes.contains(&("service.name".to_string(), "unit-agent".to_string())));
        let rejections = server.counters.snapshot().rejected;
        assert_eq!(rejections, 0, "limit refusals are not back-pressure");
    }

    #[tokio::test]
    async fn sixteen_simultaneous_requests_are_all_served() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let valid = Arc::new(request(
            "POST",
            "/v1/traces",
            PROTOBUF,
            &encoded_request_with_large_span("burst", 256 * 1024),
        ));
        let garbage = Arc::new(request("POST", "/v1/traces", PROTOBUF, &[0xff, 0xfe, 0xfd]));
        // Every connection writes its whole request before any response is
        // read. Enrichment is synchronous, so on the test runtime the two
        // enrichment slots never actually queue a request; this pins that
        // sixteen concurrent requests are all answered, that malformed
        // bodies release their slot on the error path, and that none of them
        // is buffered.
        let mut tasks = Vec::new();
        for i in 0..MAX_CONCURRENT_CONNECTIONS {
            let mut client = connect(&server);
            let req = if i % 5 == 0 {
                Arc::clone(&garbage)
            } else {
                Arc::clone(&valid)
            };
            tasks.push(tokio::spawn(
                async move { send(&mut client, &req).await.status },
            ));
        }
        let statuses =
            tokio::time::timeout(Duration::from_secs(10), futures::future::join_all(tasks))
                .await
                .expect("all sixteen requests answered");
        let mut accepted = 0;
        let mut malformed = 0;
        for status in statuses {
            match status.expect("request task completes") {
                200 => accepted += 1,
                400 => malformed += 1,
                other => panic!("unexpected status {other}"),
            }
        }
        assert_eq!(malformed, 4);
        assert_eq!(accepted, MAX_CONCURRENT_CONNECTIONS - 4);
        for _ in 0..accepted {
            let batch = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("accepted batch is buffered within 5s");
            assert!(batch.is_some());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "malformed bodies were buffered"
        );
        assert_eq!(
            server.available_enrichment_slots(),
            ENRICHMENT_CONCURRENCY,
            "every enrichment permit is released"
        );
    }

    #[tokio::test]
    async fn enriched_body_over_the_bound_is_too_large_and_never_buffered() {
        // A sandbox id far longer than ATTRIBUTION_BYTES_PER_ENTRY accounts
        // for: 512 resource-less entries near the wire limit grow past
        // MAX_ENRICHED_BYTES, and the receiver must refuse rather than buffer
        // an oversize batch.
        let (tx, mut rx) = new_buffer(BUFFER_CAPACITY);
        let counters = Arc::new(RelayCounters::default());
        let (server, _handle) = OtlpConnectionServer::new(tx, "x".repeat(200), counters);
        let mut client = connect(&server);
        let entry = {
            let scope = [0x12u8, 0x00].repeat(2000); // ~4 KiB of empty spans
            let mut scope_field = vec![0x12u8]; // ResourceSpans.scope_spans
            scope_field.extend_from_slice(&encode_len(scope.len()));
            scope_field.extend_from_slice(&scope);
            let mut entry = vec![0x0au8]; // resource_spans
            entry.extend_from_slice(&encode_len(scope_field.len()));
            entry.extend_from_slice(&scope_field);
            entry
        };
        let body: Vec<u8> = entry.repeat(enrichment::MAX_RESOURCE_SPANS);
        assert!(body.len() <= MAX_BODY_BYTES);
        // Positive control: the same body is accepted with an ordinary id,
        // so the 413 below can only come from the attribution bound.
        let (control, _control_handle, mut control_rx) = start(BUFFER_CAPACITY);
        let mut control_client = connect(&control);
        let head = send(
            &mut control_client,
            &request("POST", "/v1/traces", PROTOBUF, &body),
        )
        .await;
        assert_eq!(head.status, 200);
        assert!(control_rx.recv().await.is_some());

        let head = send(&mut client, &request("POST", "/v1/traces", PROTOBUF, &body)).await;
        assert_eq!(head.status, 413);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "an oversize enriched batch was buffered"
        );
        let rejections = server.counters.snapshot().rejected;
        assert_eq!(rejections, 0, "limit refusals are not back-pressure");
    }

    /// Protobuf varint length prefix.
    fn encode_len(len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        prost::encoding::encode_varint(len as u64, &mut out);
        out
    }

    #[tokio::test]
    async fn garbage_body_is_a_bad_request() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &[0xff, 0xfe, 0xfd]),
        )
        .await;
        assert_eq!(head.status, 400);
    }

    #[tokio::test]
    async fn keep_alive_serves_a_second_request_on_the_same_connection() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        for _ in 0..2 {
            let head = send(
                &mut client,
                &request("POST", "/v1/traces", PROTOBUF, &body()),
            )
            .await;
            assert_eq!(head.status, 200);
        }
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_some());
        assert_eq!(server.open_connections(), 1);
    }

    #[tokio::test]
    async fn declared_oversize_body_is_too_large() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let req = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: relay\r\nContent-Type: {PROTOBUF}\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        client.write_all(req.as_bytes()).await.unwrap();
        // The server drains the oversize body so the client, which keeps
        // sending, still receives the 413 on an intact connection.
        client
            .write_all(&vec![b'x'; MAX_BODY_BYTES + 1])
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert_eq!(head.status, 413);
        // The connection stays usable afterwards.
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(head.status, 200);
    }

    #[tokio::test]
    async fn chunked_oversize_body_is_too_large() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let req = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: relay\r\nContent-Type: {PROTOBUF}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let chunk = vec![b'x'; 64 * 1024];
        let chunk_head = format!("{:x}\r\n", chunk.len());
        let mut sent = 0;
        // Write chunks past the limit, then terminate the body. The server
        // discards the excess and answers once the body ends.
        while sent <= MAX_BODY_BYTES + chunk.len() {
            client.write_all(chunk_head.as_bytes()).await.unwrap();
            client.write_all(&chunk).await.unwrap();
            client.write_all(b"\r\n").await.unwrap();
            sent += chunk.len();
        }
        client.write_all(b"0\r\n\r\n").await.unwrap();
        assert_eq!(read_head(&mut client).await.status, 413);
    }

    #[tokio::test]
    async fn oversize_body_beyond_the_drain_cap_closes_the_connection() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let req = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: relay\r\nContent-Type: {PROTOBUF}\r\nContent-Length: {}\r\n\r\n",
            OVERSIZE_DRAIN_CAP * 2
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let chunk = vec![b'x'; 256 * 1024];
        let mut sent = 0;
        // Writes fail once the server stops draining and closes; the receiver
        // never buffers more than the cap.
        while sent <= OVERSIZE_DRAIN_CAP * 2 {
            if client.write_all(&chunk).await.is_err() {
                break;
            }
            sent += chunk.len();
        }
        assert!(sent <= OVERSIZE_DRAIN_CAP * 2, "sent {sent} bytes");
        assert!(server.try_reserve().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connection_is_closed_after_the_header_timeout_and_frees_its_slot() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        tokio::task::yield_now().await;
        assert_eq!(server.open_connections(), 1);

        // Nothing is written. The header-read timeout closes the connection.
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(HEADER_READ_TIMEOUT * 2, client.read(&mut buf))
            .await
            .expect("server closes the idle connection")
            .unwrap_or(0);
        assert_eq!(n, 0, "expected EOF after the header-read timeout");
        tokio::task::yield_now().await;
        assert_eq!(server.open_connections(), 0);
        assert!(server.try_reserve().is_some());
    }

    #[tokio::test]
    async fn connection_cap_refuses_the_seventeenth_and_recovers() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut permits: Vec<ConnectionPermit> = (0..MAX_CONCURRENT_CONNECTIONS)
            .map(|i| server.try_reserve().unwrap_or_else(|| panic!("slot {i}")))
            .collect();
        assert!(server.try_reserve().is_none());
        drop(permits.pop());
        assert!(server.try_reserve().is_some());
    }

    #[tokio::test]
    async fn try_reserve_refuses_after_stop_accepting() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        assert!(server.try_reserve().is_some());
        server.stop_accepting();
        assert!(server.try_reserve().is_none());
    }

    #[tokio::test]
    async fn two_connections_are_served_concurrently() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut first = connect(&server);
        let mut second = connect(&server);
        let first_req = request("POST", "/v1/traces", PROTOBUF, &encoded_request("one", &[]));
        let second_req = request("POST", "/v1/traces", PROTOBUF, &encoded_request("two", &[]));
        // Interleave: write the first request's head only, then the whole
        // second request, then finish the first.
        let split = first_req.len() / 2;
        first.write_all(&first_req[..split]).await.unwrap();
        let second_head = send(&mut second, &second_req).await;
        assert_eq!(second_head.status, 200);
        first.write_all(&first_req[split..]).await.unwrap();
        let first_head = read_head(&mut first).await;
        assert_eq!(first_head.status, 200);

        let a = resource_attributes(&rx.recv().await.unwrap());
        let b = resource_attributes(&rx.recv().await.unwrap());
        let id = |attrs: &Vec<(String, String)>| {
            attrs
                .iter()
                .find(|(key, _)| key == enrichment::SANDBOX_ID_KEY)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(id(&a), Some("sb-test".to_string()));
        assert_eq!(id(&a), id(&b));
    }

    #[tokio::test]
    async fn full_buffer_answers_503_with_retry_after_and_counts_the_rejection() {
        let (server, _handle, mut rx) = start(1);
        let mut client = connect(&server);
        let accepted = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(accepted.status, 200);

        let rejected = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(rejected.status, 503);
        assert_eq!(
            rejected.header("retry-after"),
            Some(RETRY_AFTER_SECS.to_string().as_str())
        );
        assert_eq!(
            rejected.rpc_status().code,
            tonic::Code::Unavailable as i32,
            "503 carries a google.rpc.Status so SDKs can surface the reason"
        );
        let rejections = server.counters.snapshot().rejected;
        assert_eq!(rejections, 1);

        // Draining the buffer makes the same connection usable again.
        assert!(rx.recv().await.is_some());
        let again = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(again.status, 200);
    }

    #[tokio::test]
    async fn shutdown_completes_with_idle_keepalive_connection() {
        let (server, handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(head.status, 200);

        let deadline = RECEIVER_SHUTDOWN_TIMEOUT + Duration::from_secs(1);
        tokio::time::timeout(deadline, handle.shutdown())
            .await
            .expect("shutdown completes despite an open keep-alive connection");

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("server close within 2s")
            .unwrap_or(0);
        assert_eq!(n, 0, "expected EOF from server after shutdown");
        assert!(server.try_reserve().is_none());
    }

    #[tokio::test]
    async fn shutdown_completes_with_half_sent_headers() {
        let (server, handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        client
            .write_all(b"POST /v1/traces HTTP/1.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let deadline = RECEIVER_SHUTDOWN_TIMEOUT + Duration::from_secs(1);
        tokio::time::timeout(deadline, handle.shutdown())
            .await
            .expect("shutdown completes with an in-progress request");
    }

    #[tokio::test]
    async fn closed_buffer_answers_503() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        server.close_buffer();
        let mut client = connect(&server);
        let head = send(
            &mut client,
            &request("POST", "/v1/traces", PROTOBUF, &body()),
        )
        .await;
        assert_eq!(head.status, 503);
        assert_eq!(head.rpc_status().message, "relay is shutting down");
        let rejections = server.counters.snapshot().rejected;
        assert_eq!(rejections, 0, "shutdown refusals are not back-pressure");
    }

    const TRACE_EXPORT: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

    fn assert_attributed(batch: &[u8]) {
        let attributes = resource_attributes(batch);
        assert!(attributes.contains(&("service.name".to_string(), "unit-agent".to_string())));
        assert!(attributes.contains(&(
            enrichment::SANDBOX_ID_KEY.to_string(),
            "sb-test".to_string()
        )));
    }

    #[tokio::test]
    async fn grpc_export_is_accepted_and_enriched() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);
        assert_eq!(
            reply.headers.get("content-type").unwrap(),
            "application/grpc"
        );
        assert!(
            reply.headers.get(CONTENT_LENGTH).is_none(),
            "a gRPC reply with content-length hides its trailers from clients such as curl 8.5"
        );
        assert_eq!(
            reply
                .trailers
                .as_ref()
                .and_then(|trailers| trailers.get("grpc-status"))
                .expect("grpc-status trailer"),
            "0",
            "a successful export ends with a grpc-status trailer"
        );
        assert_eq!(
            reply.message.as_ref(),
            grpc_frame(&[]).as_slice(),
            "an empty ExportTraceServiceResponse"
        );
        assert_attributed(&rx.recv().await.expect("one batch buffered"));
        assert_eq!(server.counters.accepted.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn grpc_export_from_a_tonic_client_is_accepted() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let accepting = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                openshell_core::net::set_tcp_nodelay_best_effort(&stream);
                let permit = accepting.try_reserve().expect("connection slot");
                let server = Arc::clone(&accepting);
                tokio::spawn(async move { server.serve(permit, stream).await });
            }
        });
        let exporter = super::super::exporter::Exporter::new(
            &endpoint,
            openshell_core::sandbox_env::OtlpProtocol::Grpc,
            HeaderMap::new(),
            None,
        )
        .unwrap();
        exporter
            .export(Bytes::from(body()))
            .await
            .expect("the relay accepts a tonic gRPC export");
        assert_attributed(&rx.recv().await.expect("one batch buffered"));
    }

    #[tokio::test]
    async fn grpc_metrics_and_logs_are_acknowledged_and_discarded() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        for path in [
            "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
            "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
        ] {
            let reply = grpc_call(&mut sender, path, &[], grpc_body(grpc_frame(&[1, 2, 3]))).await;
            assert_eq!(reply.status().code(), tonic::Code::Ok, "{path}");
            assert_eq!(reply.message.as_ref(), grpc_frame(&[]).as_slice());
        }
        assert_eq!(server.counters.discarded_signals(), 2);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "metrics and logs are not buffered"
        );
    }

    #[tokio::test]
    async fn grpc_unknown_method_is_unimplemented() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            "/opentelemetry.proto.collector.profiles.v1development.ProfilesService/Export",
            &[],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn grpc_compression_is_unimplemented_and_advertises_identity() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[("grpc-encoding", "gzip")],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Unimplemented);
        assert_eq!(
            reply.headers.get("grpc-accept-encoding").unwrap(),
            "identity"
        );

        // A message flagged as compressed is refused the same way.
        let mut flagged = grpc_frame(&body());
        flagged[0] = 1;
        let reply = grpc_call(&mut sender, TRACE_EXPORT, &[], grpc_body(flagged)).await;
        assert_eq!(reply.status().code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn grpc_identity_encoding_is_accepted() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[("grpc-encoding", "identity")],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);
        assert!(rx.recv().await.is_some());
    }

    #[tokio::test]
    async fn grpc_malformed_requests_are_invalid_arguments() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let valid = grpc_frame(&body());
        let mut truncated = valid.clone();
        truncated.pop();
        let mut two_messages = valid.clone();
        two_messages.extend_from_slice(&valid);
        for (case, request) in [
            ("short prefix", vec![0, 0, 0]),
            ("truncated message", truncated),
            ("two messages", two_messages),
            ("garbage protobuf", grpc_frame(&[0xff, 0xfe, 0xfd])),
        ] {
            let reply = grpc_call(&mut sender, TRACE_EXPORT, &[], grpc_body(request)).await;
            assert_eq!(
                reply.status().code(),
                tonic::Code::InvalidArgument,
                "{case}"
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "malformed requests were buffered"
        );
    }

    #[tokio::test]
    async fn grpc_oversize_requests_are_resource_exhausted_without_retry() {
        use tonic_types::StatusExt as _;

        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let oversize = grpc_frame(&vec![0u8; MAX_BODY_BYTES + 1]);
        let many_entries = grpc_frame(&[0x0a, 0x00].repeat(enrichment::MAX_RESOURCE_SPANS + 1));
        for (case, request) in [("wire size", oversize), ("structure", many_entries)] {
            let reply = grpc_call(&mut sender, TRACE_EXPORT, &[], grpc_body(request)).await;
            let status = reply.status();
            assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{case}");
            assert!(
                status.get_details_retry_info().is_none(),
                "{case}: without RetryInfo, OTLP exporters do not retry"
            );
        }
        // A message of exactly the limit is accepted.
        let at_limit = encoded_request_with_large_span("limit", MAX_BODY_BYTES - 1024);
        assert!(at_limit.len() <= MAX_BODY_BYTES);
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[],
            grpc_body(grpc_frame(&at_limit)),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);
        assert!(rx.recv().await.is_some());
        assert_eq!(server.counters.snapshot().rejected, 0);
    }

    #[tokio::test]
    async fn grpc_full_buffer_is_unavailable_with_retry_info() {
        use tonic_types::StatusExt as _;

        let (server, _handle, mut rx) = start(1);
        let mut sender = connect_h2(&server).await;
        let export = || grpc_body(grpc_frame(&body()));
        let reply = grpc_call(&mut sender, TRACE_EXPORT, &[], export()).await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);

        let reply = grpc_call(&mut sender, TRACE_EXPORT, &[], export()).await;
        let status = reply.status();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        let retry = status
            .get_details_retry_info()
            .expect("back-pressure carries RetryInfo");
        assert_eq!(
            retry.retry_delay,
            Some(Duration::from_secs(RETRY_AFTER_SECS))
        );
        assert_eq!(server.counters.snapshot().rejected, 1);

        assert!(rx.recv().await.is_some());
        let reply = grpc_call(&mut sender, TRACE_EXPORT, &[], export()).await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);
    }

    #[tokio::test]
    async fn grpc_closed_buffer_is_unavailable() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        server.close_buffer();
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        let status = reply.status();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), "relay is shutting down");
        assert_eq!(server.counters.snapshot().rejected, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn grpc_stalled_body_is_deadline_exceeded() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        // Part of the message, then nothing more.
        let frame = grpc_frame(&body());
        let stalled = futures::stream::iter([Ok::<_, Infallible>(Frame::data(
            Bytes::copy_from_slice(&frame[..10]),
        ))])
        .chain(futures::stream::pending());
        let request = Request::post(format!("http://relay{TRACE_EXPORT}"))
            .header("content-type", "application/grpc")
            .body(BodyExt::boxed(StreamBody::new(stalled)))
            .unwrap();
        // Paused time advances straight to the body deadline.
        let response = sender.send_request(request).await.expect("reply");
        let status = tonic::Status::from_header_map(response.headers()).expect("trailers-only");
        assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
    }

    #[tokio::test]
    async fn http2_connection_serves_one_export_at_a_time() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let sender = connect_h2(&server).await;
        let frame = grpc_frame(&body());
        let (first_tx, first_rx) =
            futures::channel::mpsc::unbounded::<Result<Frame<Bytes>, Infallible>>();
        first_tx
            .unbounded_send(Ok(Frame::data(Bytes::copy_from_slice(&frame[..10]))))
            .unwrap();
        let mut first_sender = sender.clone();
        let first = tokio::spawn(async move {
            grpc_call(
                &mut first_sender,
                TRACE_EXPORT,
                &[],
                BodyExt::boxed(StreamBody::new(first_rx)),
            )
            .await
            .status()
            .code()
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut second_sender = sender.clone();
        let second_frame = frame.clone();
        let second = tokio::spawn(async move {
            grpc_call(
                &mut second_sender,
                TRACE_EXPORT,
                &[],
                grpc_body(second_frame),
            )
            .await
            .status()
            .code()
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !second.is_finished(),
            "a second export is served while the first is still open"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), rx.recv())
                .await
                .is_err()
        );

        first_tx
            .unbounded_send(Ok(Frame::data(Bytes::copy_from_slice(&frame[10..]))))
            .unwrap();
        drop(first_tx);
        assert_eq!(first.await.unwrap(), tonic::Code::Ok);
        assert_eq!(second.await.unwrap(), tonic::Code::Ok);
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_http2_connection_is_closed_and_frees_its_slot() {
        let (server, _handle, mut rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);
        assert!(rx.recv().await.is_some());
        assert_eq!(server.open_connections(), 1);

        tokio::time::sleep(IDLE_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(sender.is_closed(), "the client sees the connection close");
        assert_eq!(server.open_connections(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_http2_peer_that_never_acknowledges_close_frees_its_slot() {
        let (server, _handle, _rx) = start(BUFFER_CAPACITY);
        let mut client = connect(&server);
        // The connection preface and an empty SETTINGS frame, then silence:
        // the peer never reads the server's frames or acknowledges its PING.
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        assert_eq!(server.open_connections(), 1);

        tokio::time::sleep(IDLE_TIMEOUT + RECEIVER_SHUTDOWN_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(server.open_connections(), 0);
        drop(client);
    }

    #[tokio::test]
    async fn shutdown_completes_with_open_http2_connection() {
        let (server, handle, _rx) = start(BUFFER_CAPACITY);
        let mut sender = connect_h2(&server).await;
        let reply = grpc_call(
            &mut sender,
            TRACE_EXPORT,
            &[],
            grpc_body(grpc_frame(&body())),
        )
        .await;
        assert_eq!(reply.status().code(), tonic::Code::Ok);

        let deadline = RECEIVER_SHUTDOWN_TIMEOUT + Duration::from_secs(1);
        tokio::time::timeout(deadline, handle.shutdown())
            .await
            .expect("shutdown completes despite an open HTTP/2 connection");
        assert_eq!(server.open_connections(), 0);
    }
}
