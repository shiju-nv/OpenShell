// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared OpenTelemetry export support for `OpenShell` services.
//!
//! The crate has two tiers:
//!
//! - Trace-context propagation and span status, always compiled in: W3C
//!   `traceparent` / `tracestate` extraction and injection for HTTP headers,
//!   tonic metadata, and process environments, and marking failed spans.
//! - The `export` feature (on by default): OTLP tracer and meter providers, tracing
//!   layers, compute-driver and gRPC tracing machinery, and the OCSF log
//!   bridge. Services that report to a collector keep the default; clients
//!   that only forward trace context (e.g. the CLI) opt out with
//!   `default-features = false` to keep the exporter stack out of their
//!   binaries.

mod propagation;
mod span_status;

pub use span_status::{ErrorStatusGuard, mark_error, record_error_result};

pub use propagation::{
    EnvTraceContextInterceptor, HeaderMapExtractor, MetadataMapInjector, TRACEPARENT_ENV,
    TRACESTATE_ENV, TraceContextInterceptor, current_trace_context_carrier,
    current_trace_context_environment, set_parent_from_environment, set_parent_from_headers,
    set_parent_from_trace_context, trace_context_environment,
};

#[cfg(feature = "export")]
mod correlation;
#[cfg(feature = "export")]
mod driver;
#[cfg(feature = "export")]
mod grpc;
#[cfg(feature = "export")]
mod headers;
#[cfg(feature = "export")]
mod logs;
#[cfg(feature = "export")]
mod metrics;
#[cfg(feature = "export")]
mod ocsf;
#[cfg(feature = "export")]
mod otlp_recorder;
#[cfg(feature = "export")]
mod reload;
#[cfg(feature = "export")]
mod setup;
#[cfg(feature = "export")]
mod tls;
#[cfg(feature = "export")]
mod transport;

#[cfg(test)]
#[path = "../../../tests/support/environment.rs"]
mod test_environment;

#[cfg(feature = "export")]
pub use correlation::current_ocsf_trace_correlation;

#[cfg(feature = "export")]
pub use driver::{
    ComputeDriverTracing, DeferredDriverTracing, DeferredExportConfig, DriverProviderConfig,
    DriverTracingConfig, DriverTracingHandle, IN_PROCESS_COMPUTE_DRIVER_TARGET, InProcessRpcTracer,
    install_deferred_driver_tracing, install_driver_tracing,
};
#[cfg(feature = "export")]
pub use grpc::{
    BoxGrpcStream, COMPUTE_DRIVER_RPC_SERVICE, ComputeDriverRpc, ComputeDriverRpcSpan,
    RecordGrpcFailure, RecordGrpcStatus, TracedGrpcStream, client_rpc_span,
    compute_driver_rpc_layer, compute_driver_rpc_operation, grpc_status_code_name,
    record_grpc_status, rpc, trace_client_stream, trace_client_unary, trace_rpc,
};
#[cfg(feature = "export")]
pub use headers::{encode_otlp_headers, merge_otlp_headers, parse_otlp_headers};
#[cfg(feature = "export")]
pub use ocsf::{OcsfOtlp, OcsfOtlpLayer};
#[cfg(feature = "export")]
pub use opentelemetry_sdk::metrics::SdkMeterProvider;
#[cfg(feature = "export")]
pub use otlp_recorder::{HistogramBuckets, OtlpRecorder};
#[cfg(feature = "export")]
pub use reload::{ReloadableTls, TlsFiles, TlsReload};
#[cfg(feature = "export")]
pub use tls::{MAX_TLS_FILE_BYTES, OtlpTls, TlsError, TlsFileError};
#[cfg(feature = "export")]
pub use transport::{OtlpHttpClient, grpc_channel, signal_url};

#[cfg(feature = "export")]
pub use setup::*;

#[cfg(feature = "export")]
fn is_exportable_span(metadata: &tracing::Metadata<'_>) -> bool {
    metadata.is_span() && !metadata.target().starts_with("opentelemetry")
}

#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
