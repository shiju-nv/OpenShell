// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OTLP export setup: resources, providers, and tracing layers.
//!
//! Compiled only with the `export` feature; see the crate-level documentation.

use crate::is_exportable_span;
use crate::reload::ReloadableTls;
use crate::tls::{TlsError, TlsFileError};
use crate::transport::{self, OtlpHttpClient, signal_url};
use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
pub use opentelemetry_otlp::LogExporter;
use opentelemetry_otlp::tonic_types::metadata::MetadataMap;
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracer;
pub use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing::Subscriber;
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::{Context, Filter};
use tracing_subscriber::registry::LookupSpan;

/// Export supervisor spans at INFO by default, or DEBUG and TRACE when enabled.
/// Dependency spans remain at INFO.
#[must_use]
pub fn supervisor_span_filter(log_level: &str) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::filter::LevelFilter;
    let level = log_level
        .parse::<LevelFilter>()
        .unwrap_or(LevelFilter::INFO)
        .max(LevelFilter::INFO);
    tracing_subscriber::EnvFilter::new(format!("info,openshell={level}"))
}

const SDK_UNKNOWN_SERVICE_PREFIX: &str = "unknown_service";

/// Build the resource attributes shared by gateway and compute-driver providers.
pub fn gateway_resource_attributes(
    gateway_name: Option<&str>,
    compute_driver: Option<&str>,
) -> Vec<KeyValue> {
    let mut attributes = Vec::new();
    if let Some(name) = gateway_name.map(str::trim).filter(|name| !name.is_empty()) {
        attributes.push(KeyValue::new("openshell.gateway.name", name.to_string()));
    }
    if let Some(driver) = compute_driver
        .map(str::trim)
        .filter(|driver| !driver.is_empty())
    {
        attributes.push(KeyValue::new(
            "openshell.gateway.compute_driver",
            driver.to_string(),
        ));
    }
    attributes
}

/// How a process chooses its OpenTelemetry `service.name`.
#[derive(Debug, Clone, Copy)]
pub enum ServiceName<'a> {
    /// Always use this name, overriding `OTEL_SERVICE_NAME`.
    Fixed(&'a str),
    /// Use `OTEL_SERVICE_NAME` when set, otherwise use this default.
    EnvironmentOr(&'a str),
}

/// OTLP transport to a collector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Protocol {
    #[default]
    Grpc,
    HttpProtobuf,
}

/// Inputs for OTLP export.
#[derive(Debug, Clone)]
pub struct OtlpExportConfig<'a> {
    pub endpoint: &'a str,
    pub service_name: ServiceName<'a>,
    pub service_version: Option<&'a str>,
    pub resource_attributes: Vec<KeyValue>,
}

/// How exports reach a collector: the transport, request headers, and TLS.
#[derive(Clone, Default)]
pub struct CollectorTransport {
    pub protocol: Protocol,
    pub headers: http::HeaderMap,
    pub tls: ReloadableTls,
}

impl std::fmt::Debug for CollectorTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CollectorTransport")
            .field("protocol", &self.protocol)
            .field("header_names", &self.headers.keys().collect::<Vec<_>>())
            .field("tls", &self.tls)
            .finish()
    }
}

/// Failure to set up OTLP export.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("OTLP endpoint is empty")]
    EmptyEndpoint,

    #[error("invalid OTLP endpoint {endpoint:?}: {source}")]
    InvalidEndpoint {
        endpoint: String,
        source: http::uri::InvalidUri,
    },

    #[error("OTLP endpoint {endpoint:?} needs an http:// or https:// scheme")]
    EndpointScheme { endpoint: String },

    #[error("OTLP endpoint has a user name or password; send credentials with headers")]
    EndpointUserinfo,

    #[error("failed to build the OTLP exporter: {0}")]
    Exporter(#[from] opentelemetry_otlp::ExporterBuildError),

    #[error("invalid OTLP endpoint {endpoint:?}: {source}")]
    InvalidSignalUrl {
        endpoint: String,
        source: http::Error,
    },

    #[error("OTLP TLS settings need an https:// endpoint, not {endpoint:?}")]
    TlsWithoutHttps { endpoint: String },

    #[error("invalid OTLP TLS settings: {0}")]
    Tls(#[from] TlsError),

    #[error("invalid OTLP TLS files: {0}")]
    TlsFiles(#[from] TlsFileError),

    #[error("OTLP export needs a tokio runtime")]
    NoRuntime,
}

fn resource_attributes(config: &OtlpExportConfig<'_>) -> Vec<KeyValue> {
    let mut attributes = config.resource_attributes.clone();
    if let Some(version) = config
        .service_version
        .map(str::trim)
        .filter(|version| !version.is_empty())
    {
        attributes.push(KeyValue::new("service.version", version.to_string()));
    }
    attributes
}

/// Build the OpenTelemetry resource for an export configuration.
#[must_use]
pub fn resource_for(config: &OtlpExportConfig<'_>) -> Resource {
    let attributes = resource_attributes(config);
    match config.service_name {
        ServiceName::Fixed(name) => Resource::builder()
            .with_service_name(name.trim().to_string())
            .with_attributes(attributes)
            .build(),
        ServiceName::EnvironmentOr(default) => {
            let detected = Resource::builder()
                .with_attributes(attributes.clone())
                .build();
            if detected
                .get(&opentelemetry::Key::from_static_str("service.name"))
                .is_some_and(|value| !value.to_string().starts_with(SDK_UNKNOWN_SERVICE_PREFIX))
            {
                detected
            } else {
                Resource::builder()
                    .with_service_name(default.trim().to_string())
                    .with_attributes(attributes)
                    .build()
            }
        }
    }
}

/// Trim and validate an OTLP endpoint before handing it to an exporter.
///
/// Every exporter that reads an operator-supplied endpoint uses this, so a
/// value accepted for one signal is accepted for all of them.
pub fn validated_endpoint(endpoint: &str) -> Result<(&str, http::Uri), SetupError> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err(SetupError::EmptyEndpoint);
    }
    let uri = endpoint
        .parse::<http::Uri>()
        .map_err(|source| SetupError::InvalidEndpoint {
            endpoint: endpoint.to_string(),
            source,
        })?;
    if uri.scheme() != Some(&http::uri::Scheme::HTTP)
        && uri.scheme() != Some(&http::uri::Scheme::HTTPS)
    {
        return Err(SetupError::EndpointScheme {
            endpoint: endpoint.to_string(),
        });
    }
    if uri
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'))
    {
        return Err(SetupError::EndpointUserinfo);
    }
    Ok((endpoint, uri))
}

/// A validated OTLP collector endpoint and the resource that every signal
/// exported to it describes.
#[derive(Clone)]
pub struct OtlpTarget {
    endpoint: String,
    https: bool,
    transport: CollectorTransport,
    resource: Resource,
}

impl std::fmt::Debug for OtlpTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OtlpTarget")
            .field("endpoint", &self.endpoint)
            .field("tls", &self.https)
            .field("protocol", &self.transport.protocol)
            .field(
                "header_names",
                &self.transport.headers.keys().collect::<Vec<_>>(),
            )
            .field("tls_settings", &self.transport.tls)
            .field("resource", &self.resource)
            .finish()
    }
}

impl OtlpTarget {
    /// Validate the endpoint and build the resource.
    pub fn new(config: &OtlpExportConfig<'_>) -> Result<Self, SetupError> {
        let (endpoint, uri) = validated_endpoint(config.endpoint)?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            https: uri.scheme() == Some(&http::uri::Scheme::HTTPS),
            transport: CollectorTransport::default(),
            resource: resource_for(config),
        })
    }

    /// Export over `protocol` instead of gRPC.
    #[must_use]
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.transport.protocol = protocol;
        self
    }

    /// Send `headers` with every export request. Headers from the process
    /// environment (`OTEL_EXPORTER_OTLP_*HEADERS`) still apply and replace
    /// any of the same name.
    #[must_use]
    pub fn with_headers(mut self, headers: http::HeaderMap) -> Self {
        self.transport.headers = headers;
        self
    }

    /// Reach the collector the way `transport` describes.
    #[must_use]
    pub fn with_transport(mut self, transport: &CollectorTransport) -> Self {
        self.transport = transport.clone();
        self
    }

    /// Verify an `https://` collector and authenticate to it with `tls`.
    #[must_use]
    pub fn with_tls(mut self, tls: impl Into<ReloadableTls>) -> Self {
        self.transport.tls = tls.into();
        self
    }

    /// The URL of `signal_path` under the endpoint, for OTLP/HTTP export.
    pub(crate) fn http_signal_url(&self, signal_path: &str) -> Result<String, SetupError> {
        signal_url(&self.endpoint, signal_path)
            .map(|url| url.to_string())
            .map_err(|source| SetupError::InvalidSignalUrl {
                endpoint: self.endpoint.clone(),
                source,
            })
    }

    /// Point an exporter builder at this target, over TLS for `https://`.
    /// Each RPC ends after the timeout `timeout_var` resolves to, since the
    /// SDK applies it only to channels it builds itself.
    pub(crate) fn configure<B>(&self, builder: B, timeout_var: &str) -> Result<B, SetupError>
    where
        B: WithTonicConfig,
    {
        let timeout = transport::export_timeout(timeout_var);
        Ok(builder
            .with_channel(transport::grpc_channel(
                &self.endpoint,
                Some(&self.transport.tls),
                |endpoint| endpoint.timeout(timeout),
            )?)
            .with_metadata(MetadataMap::from_headers(self.transport.headers.clone())))
    }

    /// Point an OTLP/HTTP exporter builder at `signal_path` under this
    /// target.
    pub(crate) fn configure_http<B>(
        &self,
        builder: B,
        signal_path: &str,
        timeout_var: &str,
    ) -> Result<B, SetupError>
    where
        B: WithExportConfig + WithHttpConfig,
    {
        // The SDK percent-decodes these values again.
        let headers = self
            .transport
            .headers
            .iter()
            .filter_map(|(name, value)| {
                Some((name.to_string(), value.to_str().ok()?.replace('%', "%25")))
            })
            .collect();
        Ok(builder
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .with_endpoint(self.http_signal_url(signal_path)?)
            .with_http_client(OtlpHttpClient::new(
                self.https.then_some(&self.transport.tls),
                transport::export_timeout(timeout_var),
            )?)
            .with_headers(headers))
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    #[must_use]
    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    pub(crate) fn protocol(&self) -> Protocol {
        self.transport.protocol
    }

    /// Fails when TLS settings are given for a plaintext endpoint.
    pub(crate) fn check_tls(&self) -> Result<(), SetupError> {
        if self.https || self.transport.tls.current().is_default() {
            Ok(())
        } else {
            Err(SetupError::TlsWithoutHttps {
                endpoint: self.endpoint.clone(),
            })
        }
    }

    /// Build a trace provider that exports spans to this target in batches.
    pub fn tracer_provider(&self) -> Result<SdkTracerProvider, SetupError> {
        self.check_tls()?;
        let exporter = match self.protocol() {
            Protocol::Grpc => self
                .configure(
                    SpanExporter::builder().with_tonic(),
                    "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
                )?
                .build()?,
            Protocol::HttpProtobuf => self
                .configure_http(
                    SpanExporter::builder().with_http(),
                    "v1/traces",
                    "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
                )?
                .build()?,
        };
        Ok(SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(self.resource.clone())
            .build())
    }
}

/// Build an OTLP trace provider.
pub fn build_provider(config: &OtlpExportConfig<'_>) -> Result<SdkTracerProvider, SetupError> {
    OtlpTarget::new(config)?.tracer_provider()
}

/// Build the provider for an optional OTLP configuration.
///
/// Telemetry setup failures disable export and remain available for the caller
/// to report after its tracing subscriber is installed.
#[must_use]
pub fn provider_for(
    config: Option<OtlpExportConfig<'_>>,
) -> (Option<SdkTracerProvider>, Option<SetupError>) {
    provider_for_target(config.as_ref().map(OtlpTarget::new))
}

/// Build a trace provider for an optional collector, keeping setup errors
/// available to report after the tracing subscriber is installed.
#[must_use]
pub fn provider_for_target(
    target: Option<Result<OtlpTarget, SetupError>>,
) -> (Option<SdkTracerProvider>, Option<SetupError>) {
    match target.map(|target| target?.tracer_provider()) {
        None => (None, None),
        Some(Ok(provider)) => (Some(provider), None),
        Some(Err(error)) => (None, Some(error)),
    }
}

/// Filtered OpenTelemetry layer returned by [`layer`].
pub type OtlpLayer<S> = tracing_subscriber::filter::Filtered<
    OpenTelemetryLayer<S, SdkTracer>,
    tracing_subscriber::filter::FilterFn,
    S,
>;

pub type TargetOtlpLayer<S> =
    tracing_subscriber::filter::Filtered<OpenTelemetryLayer<S, SdkTracer>, TargetPrefixFilter, S>;

#[derive(Debug, Clone)]
pub struct TargetPrefixFilter {
    prefixes: Vec<&'static str>,
    include: bool,
}

impl<S> Filter<S> for TargetPrefixFilter {
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _ctx: &Context<'_, S>) -> bool {
        let matches_prefix = self
            .prefixes
            .iter()
            .any(|prefix| metadata.target().starts_with(prefix));
        is_exportable_span(metadata) && (matches_prefix == self.include)
    }
}

/// Build a tracing layer that exports spans and excludes exporter callsites.
pub fn layer<S>(provider: &SdkTracerProvider, instrumentation_scope: &'static str) -> OtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    tracing_opentelemetry::layer()
        .with_tracer(provider.tracer(instrumentation_scope))
        .with_filter(tracing_subscriber::filter::filter_fn(is_exportable_span))
}

/// Build a tracing layer that exports only spans from `target_prefix`.
pub fn layer_for_target_prefix<S>(
    provider: &SdkTracerProvider,
    instrumentation_scope: &'static str,
    target_prefix: &'static str,
) -> TargetOtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    layer_for_target_prefixes(provider, instrumentation_scope, [target_prefix])
}

/// Build a tracing layer that exports only spans from `target_prefixes`.
pub fn layer_for_target_prefixes<S>(
    provider: &SdkTracerProvider,
    instrumentation_scope: &'static str,
    target_prefixes: impl IntoIterator<Item = &'static str>,
) -> TargetOtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    layer_with_prefix_filter(provider, instrumentation_scope, target_prefixes, true)
}

/// Build a tracing layer that excludes spans from `target_prefix`.
///
/// `None` excludes no application spans.
pub fn layer_excluding_target_prefix<S>(
    provider: &SdkTracerProvider,
    instrumentation_scope: &'static str,
    target_prefix: Option<&'static str>,
) -> TargetOtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    layer_excluding_target_prefixes(provider, instrumentation_scope, target_prefix)
}

/// Build a tracing layer that excludes spans from `target_prefixes`.
///
/// An empty iterator excludes no application spans.
pub fn layer_excluding_target_prefixes<S>(
    provider: &SdkTracerProvider,
    instrumentation_scope: &'static str,
    target_prefixes: impl IntoIterator<Item = &'static str>,
) -> TargetOtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    layer_with_prefix_filter(provider, instrumentation_scope, target_prefixes, false)
}

fn layer_with_prefix_filter<S>(
    provider: &SdkTracerProvider,
    instrumentation_scope: &'static str,
    target_prefixes: impl IntoIterator<Item = &'static str>,
    include: bool,
) -> TargetOtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    tracing_opentelemetry::layer()
        .with_tracer(provider.tracer(instrumentation_scope))
        .with_filter(TargetPrefixFilter {
            prefixes: target_prefixes.into_iter().collect(),
            include,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_otlp_headers;
    use openshell_otel_test_support::{InMemorySpans, spawn_trace_export};

    fn config(endpoint: &str) -> OtlpExportConfig<'_> {
        OtlpExportConfig {
            endpoint,
            service_name: ServiceName::Fixed("test-service"),
            service_version: None,
            resource_attributes: Vec::new(),
        }
    }

    #[test]
    fn supervisor_span_filter_raises_only_openshell_targets() {
        let directives = |log_level: &str| supervisor_span_filter(log_level).to_string();
        assert_eq!(directives("warn"), "openshell=info,info");
        assert_eq!(directives("info"), "openshell=info,info");
        assert_eq!(directives("debug"), "openshell=debug,info");
        assert_eq!(directives("info,h2=debug"), "openshell=info,info");
    }

    #[test]
    fn target_scoped_layers_partition_in_process_driver_spans() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = crate::test_lock();
        let gateway_spans = InMemorySpans::default();
        let driver_spans = InMemorySpans::default();
        let subscriber = tracing_subscriber::registry()
            .with(layer_excluding_target_prefix(
                gateway_spans.provider(),
                "gateway",
                Some("driver_target"),
            ))
            .with(layer_for_target_prefix(
                driver_spans.provider(),
                "driver",
                "driver_target",
            ));

        tracing::subscriber::with_default(subscriber, || {
            let gateway = tracing::info_span!(target: "gateway_target", "gateway.span");
            let _entered = gateway.enter();
            drop(tracing::info_span!(target: "driver_target::operation", "driver.span"));
        });

        let gateway = gateway_spans.only_finished();
        let driver = driver_spans.only_finished();
        assert_eq!(gateway.name, "gateway.span");
        assert_eq!(driver.name, "driver.span");
        assert_eq!(
            driver.span_context.trace_id(),
            gateway.span_context.trace_id()
        );
        assert_eq!(driver.parent_span_id, gateway.span_context.span_id());
    }

    #[test]
    fn excluding_no_target_prefix_exports_all_application_spans() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = crate::test_lock();
        let spans = InMemorySpans::default();
        let subscriber = tracing_subscriber::registry().with(layer_excluding_target_prefix(
            spans.provider(),
            "gateway",
            None,
        ));

        tracing::subscriber::with_default(subscriber, || {
            drop(tracing::info_span!(target: "\0driver_target", "nul-prefixed.span"));
            drop(tracing::info_span!(target: "gateway_target", "gateway.span"));
        });

        let spans = spans.finished();
        assert_eq!(spans.len(), 2);
        assert!(spans.iter().any(|span| span.name == "nul-prefixed.span"));
        assert!(spans.iter().any(|span| span.name == "gateway.span"));
    }

    #[test]
    fn resource_uses_fixed_service_identity_and_custom_attributes() {
        let resource = resource_for(&OtlpExportConfig {
            endpoint: "http://127.0.0.1:4317",
            service_name: ServiceName::Fixed("openshell-driver-vm"),
            service_version: Some("1.2.3"),
            resource_attributes: vec![KeyValue::new("openshell.gateway.name", "vm-dev")],
        });

        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str("service.name"))
                .map(|value| value.to_string()),
            Some("openshell-driver-vm".to_string())
        );
        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str("service.version"))
                .map(|value| value.to_string()),
            Some("1.2.3".to_string())
        );
        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str(
                    "openshell.gateway.name",
                ))
                .map(|value| value.to_string()),
            Some("vm-dev".to_string())
        );
    }

    #[tokio::test]
    async fn tls_settings_need_an_https_endpoint() {
        let pki = openshell_otel_test_support::TestPki::generate();
        let tls = crate::OtlpTls::from_pem(Some(pki.ca_pem.as_bytes()), None).unwrap();
        for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
            let target = |endpoint| {
                OtlpTarget::new(&config(endpoint))
                    .unwrap()
                    .with_protocol(protocol)
                    .with_tls(tls.clone())
            };
            assert!(matches!(
                target("http://collector:4317").tracer_provider(),
                Err(SetupError::TlsWithoutHttps { .. })
            ));
            assert!(matches!(
                target("http://collector:4317").log_exporter(),
                Err(SetupError::TlsWithoutHttps { .. })
            ));
            assert!(target("https://collector:4317").tracer_provider().is_ok());
        }
    }

    #[test]
    fn debug_output_names_headers_without_their_values() {
        let target = OtlpTarget::new(&config("http://collector:4317"))
            .unwrap()
            .with_headers(parse_otlp_headers("authorization=Bearer%20secret-token"));

        let debug = format!("{target:?}");
        assert!(debug.contains("authorization"), "{debug}");
        assert!(!debug.contains("secret-token"), "{debug}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn trace_provider_sends_headers_as_grpc_metadata() {
        crate::test_environment::Environment::new()
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_TRACES_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
            .run_async(async {
                let collector = openshell_otel_test_support::OtlpTestServer::start().await;
                let provider = OtlpTarget::new(&config(collector.endpoint()))
                    .unwrap()
                    .with_headers(parse_otlp_headers("authorization=Bearer%20token"))
                    .tracer_provider()
                    .unwrap();
                let flush = spawn_trace_export(provider, "grpc-span");

                collector.wait_for_export().await;
                flush.await.unwrap().expect("flush succeeds");
                assert_eq!(collector.received().trace_authorizations, ["Bearer token"]);
            })
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_grpc_export_the_collector_never_answers_ends_at_the_signal_timeout() {
        crate::test_environment::Environment::new()
            .set("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "200")
            .remove("OTEL_EXPORTER_OTLP_TIMEOUT")
            .run_async(async {
                let collector = openshell_otel_test_support::UnansweringCollector::start().await;
                let provider = OtlpTarget::new(&config(collector.endpoint()))
                    .unwrap()
                    .tracer_provider()
                    .unwrap();
                let flush = spawn_trace_export(provider, "pending-span");

                let flushed = tokio::time::timeout(std::time::Duration::from_secs(5), flush)
                    .await
                    .expect("the export ends at its timeout");
                assert!(flushed.unwrap().is_err(), "the export failed");
            })
            .await;
    }

    #[test]
    fn endpoint_validation_accepts_only_http_urls_without_credentials() {
        assert!(matches!(
            OtlpTarget::new(&config("  ")),
            Err(SetupError::EmptyEndpoint)
        ));
        assert!(matches!(
            OtlpTarget::new(&config("not a uri")),
            Err(SetupError::InvalidEndpoint { .. })
        ));
        for endpoint in ["http://collector:4317", "https://collector:4318/otlp"] {
            assert!(validated_endpoint(endpoint).is_ok(), "{endpoint}");
        }
        for endpoint in ["collector:4317", "grpc://collector:4317"] {
            assert!(
                matches!(
                    validated_endpoint(endpoint),
                    Err(SetupError::EndpointScheme { .. })
                ),
                "{endpoint}"
            );
        }
        let error = validated_endpoint("https://user:secret@collector:4318").unwrap_err();
        assert!(matches!(error, SetupError::EndpointUserinfo));
        assert!(!error.to_string().contains("secret"));
    }

    #[tokio::test]
    async fn malformed_endpoint_disables_export_with_a_reportable_error() {
        let (provider, error) = provider_for(Some(config("definitely not a url")));

        assert!(provider.is_none());
        assert!(matches!(error, Some(SetupError::InvalidEndpoint { .. })));
    }
}
