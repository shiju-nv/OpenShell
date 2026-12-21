// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OpenTelemetry export for the gateway.
//!
//! Converts selected Rust `tracing` spans into OpenTelemetry traces and
//! gateway OCSF events into log records, and exports each over OTLP, gRPC or
//! HTTP/protobuf per collector, when configured.
//!
//! # Configuration split
//!
//! `[openshell.gateway.otlp]` decides **whether and where** to export each
//! signal: a shared `endpoint` enables traces, `[otlp.traces]` overrides
//! their endpoint, `[otlp.metrics]` with `enabled = true` exports gateway
//! metrics, and `[otlp.ocsf]` with `enabled = true` exports OCSF records.
//! Each signal can use its own endpoint. `OTEL_EXPORTER_OTLP_*ENDPOINT` is
//! deliberately not read, so enablement has one source.
//!
//! **How** to export — sampling, batching, span limits, transport headers —
//! is the SDK's `OTEL_*` environment surface, read as the provider is built
//! and mirrored nowhere here. `docs/how-it-works/gateways/configuration.mdx` documents
//! the variables operators are likely to want.
//!
//! Gateway metrics are exported when `[otlp.metrics]` sets `enabled = true`.
//! Diagnostic logs remain in the gateway log stream.

use openshell_core::jwt::{OtlpTlsMaterial, SecretOtlpHeaders};
use openshell_core::sandbox_env::OtlpProtocol;
use openshell_ocsf::{ConfigStateChangeBuilder, SeverityId, StateId, StatusId};
use openshell_otel::{OcsfOtlp, OtlpExportConfig, OtlpTarget, ServiceName};
pub use openshell_otel::{SetupError, TraceContextInterceptor, mark_error};
use opentelemetry::metrics::MeterProvider as _;
#[cfg(test)]
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing::{Subscriber, info, warn};
use tracing_subscriber::registry::LookupSpan;

use crate::config_file::{OtlpCollectorConfig, OtlpConfig};
use crate::gateway_metrics::{OTLP_HISTOGRAM_BUCKETS, OtlpRecorder};

/// `service.name` reported when the config file does not override it.
const DEFAULT_SERVICE_NAME: &str = "openshell-gateway";

/// Instrumentation scope recorded on spans this gateway emits.
const INSTRUMENTATION_SCOPE: &str = "openshell-gateway";

/// Gateway identity recorded on every exported span.
#[derive(Debug, Clone, Copy, Default)]
pub struct GatewayResourceAttributes<'a> {
    name: Option<&'a str>,
    compute_driver: Option<&'a str>,
}

impl<'a> GatewayResourceAttributes<'a> {
    pub fn new(name: Option<&'a str>, compute_driver: Option<&'a str>) -> Self {
        Self {
            name,
            compute_driver,
        }
    }
    /// The configured gateway installation name, if any.
    pub fn name(&self) -> Option<&'a str> {
        self.name
    }

    /// The configured compute-driver name, if any.
    pub fn compute_driver(&self) -> Option<&'a str> {
        self.compute_driver
    }
}

fn export_config<'cfg>(
    cfg: &'cfg OtlpConfig,
    endpoint: &'cfg str,
    gateway: GatewayResourceAttributes<'_>,
) -> OtlpExportConfig<'cfg> {
    let service_name = cfg
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or(
            ServiceName::EnvironmentOr(DEFAULT_SERVICE_NAME),
            ServiceName::Fixed,
        );

    OtlpExportConfig {
        endpoint,
        service_name,
        service_version: Some(openshell_core::VERSION),
        resource_attributes: openshell_otel::gateway_resource_attributes(
            gateway.name(),
            gateway.compute_driver(),
        ),
    }
}

#[cfg(test)]
fn build_resource(cfg: &OtlpConfig, gateway: GatewayResourceAttributes<'_>) -> Resource {
    openshell_otel::resource_for(&export_config(cfg, "", gateway))
}

/// Build a tracer provider exporting over OTLP/gRPC to the configured endpoint.
///
/// Must be called from within a Tokio runtime — the tonic exporter binds to
/// the current reactor as it is constructed. It does not connect: an
/// unreachable collector produces export failures, never a startup failure.
///
/// The sampler and span limits are left at the SDK's defaults, which are
/// themselves resolved from `OTEL_*` env vars (see the module docs).
#[cfg(test)]
fn build_provider(
    cfg: &OtlpConfig,
    gateway: GatewayResourceAttributes<'_>,
) -> Result<SdkTracerProvider, SetupError> {
    let endpoint = cfg.traces_endpoint().expect("trace export is configured");
    openshell_otel::build_provider(&export_config(cfg, endpoint, gateway))
}

/// OTLP export configured by `[openshell.gateway.otlp]`.
pub struct OtlpExport {
    traces: Option<Signal<SdkTracerProvider>>,
    ocsf: Option<Signal<OcsfOtlp>>,
    metrics: Option<Signal<SdkMeterProvider>>,
    /// Validated collector that supervisors relay workload traces to. The
    /// gateway itself exports nothing for this signal.
    agent: Option<Signal<()>>,
    /// How exports reach the trace collector.
    traces_transport: openshell_otel::CollectorTransport,
}

/// One signal's exporter and the endpoint it sends to.
struct Signal<E> {
    endpoint: String,
    protocol: OtlpProtocol,
    exporter: E,
}

impl<E> Signal<E> {
    fn start(
        collector: &OtlpCollectorConfig,
        config: &OtlpExportConfig<'_>,
        start: impl FnOnce(&OtlpTarget) -> Result<E, SetupError>,
    ) -> Result<Self, SetupError> {
        let target = OtlpTarget::new(config)?.with_transport(&collector.transport());
        Ok(Self {
            endpoint: target.endpoint().to_owned(),
            protocol: collector.protocol,
            exporter: start(&target)?,
        })
    }
}

impl OtlpExport {
    /// Start export for the optional `[openshell.gateway.otlp]` table.
    ///
    /// `None` means export is off — not configured, or configured and unusable.
    /// Telemetry is diagnostic, so a broken exporter never stops the gateway.
    ///
    /// The error is returned rather than logged because export starts before
    /// the subscriber it attaches to, so logging here would go nowhere.
    pub fn start(
        cfg: Option<&OtlpConfig>,
        gateway: GatewayResourceAttributes<'_>,
    ) -> (Option<Self>, Option<SetupError>) {
        match cfg.map(|cfg| Self::try_start(cfg, gateway)) {
            None => (None, None),
            Some(Ok(export)) => (Some(export), None),
            Some(Err(error)) => (None, Some(error)),
        }
    }

    fn try_start(
        cfg: &OtlpConfig,
        gateway: GatewayResourceAttributes<'_>,
    ) -> Result<Self, SetupError> {
        let traces = cfg
            .traces
            .as_ref()
            .map(|traces| {
                Signal::start(
                    &traces.collector,
                    &export_config(cfg, &traces.collector.endpoint, gateway),
                    OtlpTarget::tracer_provider,
                )
            })
            .transpose()?;
        let ocsf = cfg
            .ocsf
            .as_ref()
            .map(|ocsf| {
                Signal::start(
                    &ocsf.collector,
                    &export_config(cfg, &ocsf.collector.endpoint, gateway),
                    OtlpTarget::start_ocsf_export,
                )
            })
            .transpose()?;
        let agent = cfg
            .agent
            .as_ref()
            .map(|agent| {
                Signal::start(
                    &agent.collector,
                    &export_config(cfg, &agent.collector.endpoint, gateway),
                    |_| Ok(()),
                )
            })
            .transpose()?;
        Ok(Self {
            traces,
            ocsf,
            metrics: None,
            agent,
            traces_transport: cfg
                .traces
                .as_ref()
                .map(|traces| traces.collector.transport())
                .unwrap_or_default(),
        })
    }

    /// Start gateway metrics independently so failure leaves other signals enabled.
    pub fn start_metrics(
        &mut self,
        cfg: &OtlpConfig,
        gateway: GatewayResourceAttributes<'_>,
    ) -> Result<Option<OtlpRecorder>, SetupError> {
        let Some(collector) = &cfg.metrics else {
            return Ok(None);
        };
        let mut config = export_config(cfg, &collector.endpoint, gateway);
        if openshell_otel::resource_for(&config)
            .get(&opentelemetry::Key::from_static_str("service.instance.id"))
            .is_none()
        {
            config
                .resource_attributes
                .push(opentelemetry::KeyValue::new(
                    "service.instance.id",
                    uuid::Uuid::new_v4().to_string(),
                ));
        }
        let signal = Signal::start(collector, &config, OtlpTarget::meter_provider)?;
        let recorder = OtlpRecorder::new(
            signal.exporter.meter(INSTRUMENTATION_SCOPE),
            OTLP_HISTOGRAM_BUCKETS,
        );
        self.metrics = Some(signal);
        Ok(Some(recorder))
    }

    pub fn metrics_endpoint(&self) -> Option<&str> {
        self.metrics.as_ref().map(|signal| signal.endpoint.as_str())
    }

    /// The collector that supervisors relay workload traces to, when the
    /// agent trace relay is enabled.
    pub fn agent_endpoint(&self) -> Option<&str> {
        self.agent.as_ref().map(|agent| agent.endpoint.as_str())
    }

    /// The transport to the OCSF collector, when OCSF export is enabled.
    pub fn ocsf_protocol(&self) -> Option<OtlpProtocol> {
        self.ocsf.as_ref().map(|ocsf| ocsf.protocol)
    }

    /// The transport to the agent relay's collector, when the relay is
    /// enabled.
    pub fn agent_protocol(&self) -> Option<OtlpProtocol> {
        self.agent.as_ref().map(|agent| agent.protocol)
    }

    /// The collector receiving traces, when trace export is enabled.
    pub fn traces_endpoint(&self) -> Option<&str> {
        self.traces.as_ref().map(|traces| traces.endpoint.as_str())
    }

    /// The transport to the trace collector.
    pub fn traces_protocol(&self) -> OtlpProtocol {
        self.traces
            .as_ref()
            .map_or(OtlpProtocol::Grpc, |traces| traces.protocol)
    }

    /// How exports reach the trace collector, which in-process compute
    /// drivers also use.
    pub fn traces_transport(&self) -> openshell_otel::CollectorTransport {
        self.traces_transport.clone()
    }

    /// The trace provider, when trace export is enabled.
    pub fn tracer_provider(&self) -> Option<&SdkTracerProvider> {
        self.traces.as_ref().map(|traces| &traces.exporter)
    }

    /// The collector receiving OCSF log records, when OCSF export is enabled.
    pub fn ocsf_endpoint(&self) -> Option<&str> {
        self.ocsf.as_ref().map(|ocsf| ocsf.endpoint.as_str())
    }

    /// OCSF log export, when `[otlp.ocsf]` is configured.
    pub fn ocsf(&self) -> Option<&OcsfOtlp> {
        self.ocsf.as_ref().map(|ocsf| &ocsf.exporter)
    }

    /// Flush gateway metrics, spans, and queued OCSF records.
    pub async fn shutdown(self) {
        if let Some(metrics) = self.metrics {
            match tokio::task::spawn_blocking(move || metrics.exporter.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "OTLP meter provider shutdown failed"),
                Err(error) => tracing::warn!(%error, "OTLP meter provider shutdown task failed"),
            }
        }
        if let Some(traces) = self.traces
            && let Err(err) = traces.exporter.shutdown()
        {
            tracing::warn!(error = %err, "OTLP tracer provider shutdown failed");
        }
        if let Some(ocsf) = self.ocsf {
            ocsf.exporter.shutdown().await;
        }
    }
}

/// Collector headers for each supervisor export, delivered in the launch
/// bundle because supervisors do not inherit the gateway's environment.
#[derive(Clone, Debug, Default)]
pub struct SupervisorOtlpHeaders {
    pub traces: Option<SecretOtlpHeaders>,
    pub ocsf: Option<SecretOtlpHeaders>,
    pub agent: Option<SecretOtlpHeaders>,
}

impl SupervisorOtlpHeaders {
    pub fn apply(&self, bundle: &mut openshell_core::jwt::SupervisorAuthBundle) {
        bundle.traces_otlp_headers.clone_from(&self.traces);
        bundle.ocsf_otlp_headers.clone_from(&self.ocsf);
        bundle.agent_otlp_headers.clone_from(&self.agent);
    }
}

/// The headers each enabled supervisor export sends.
///
/// Traces and the agent relay send their collector's configured headers. OCSF
/// export also sends the headers the gateway's own OCSF exporter reads from
/// its environment, which override configured ones.
pub fn supervisor_otlp_headers(otlp: Option<&OtlpConfig>) -> SupervisorOtlpHeaders {
    supervisor_otlp_headers_from(otlp, |name| std::env::var(name).ok())
}

/// The headers the gateway's own trace exporter sends: the trace collector's
/// configured headers, overridden by the ones it reads from its environment.
pub fn gateway_trace_headers(otlp: Option<&OtlpConfig>) -> Option<SecretOtlpHeaders> {
    let traces = otlp?.traces.as_ref()?;
    secret_headers(with_env_headers(
        &traces.collector,
        "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
        |name| std::env::var(name).ok(),
    ))
}

pub fn secret_headers(headers: http::HeaderMap) -> Option<SecretOtlpHeaders> {
    (!headers.is_empty())
        .then(|| SecretOtlpHeaders::new(openshell_otel::encode_otlp_headers(&headers)))
}

fn with_env_headers(
    collector: &OtlpCollectorConfig,
    signal_var: &str,
    var: impl Fn(&str) -> Option<String>,
) -> http::HeaderMap {
    let env = var(signal_var)
        .or_else(|| var("OTEL_EXPORTER_OTLP_HEADERS"))
        .map(|headers| openshell_otel::parse_otlp_headers(&headers))
        .unwrap_or_default();
    openshell_otel::merge_otlp_headers(collector.headers.header_map(), env)
}

fn supervisor_otlp_headers_from(
    otlp: Option<&OtlpConfig>,
    var: impl Fn(&str) -> Option<String>,
) -> SupervisorOtlpHeaders {
    let Some(otlp) = otlp else {
        return SupervisorOtlpHeaders::default();
    };
    let configured =
        |collector: &OtlpCollectorConfig| secret_headers(collector.headers.header_map());
    SupervisorOtlpHeaders {
        traces: otlp
            .traces
            .as_ref()
            .and_then(|traces| configured(&traces.collector)),
        ocsf: otlp.ocsf.as_ref().and_then(|ocsf| {
            secret_headers(with_env_headers(
                &ocsf.collector,
                "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
                &var,
            ))
        }),
        agent: otlp
            .agent
            .as_ref()
            .and_then(|agent| configured(&agent.collector)),
    }
}

/// TLS material for the supervisor exports, delivered in the launch bundle
/// like [`SupervisorOtlpHeaders`]. Each export names its collector's
/// material by position in `materials`.
#[derive(Clone, Debug, Default)]
pub struct SupervisorOtlpTls {
    pub materials: Vec<OtlpTlsMaterial>,
    pub traces: Option<usize>,
    pub ocsf: Option<usize>,
    pub agent: Option<usize>,
}

impl SupervisorOtlpTls {
    pub fn apply(&self, bundle: &mut openshell_core::jwt::SupervisorAuthBundle) {
        bundle.otlp_tls.clone_from(&self.materials);
        bundle.traces_otlp_tls = self.traces;
        bundle.ocsf_otlp_tls = self.ocsf;
        bundle.agent_otlp_tls = self.agent;
    }
}

pub fn collector_tls_material(tls: &openshell_otel::OtlpTls) -> Option<OtlpTlsMaterial> {
    let pem = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (!tls.is_default()).then(|| OtlpTlsMaterial {
        ca_pem: tls.ca_pem().map(pem),
        client: tls
            .client_identity()
            .map(|(cert, key)| openshell_core::jwt::OtlpClientIdentity {
                cert_pem: pem(cert),
                key_pem: openshell_core::jwt::SecretPrivateKeyPem::new(pem(key)),
            }),
    })
}

/// The TLS material each enabled supervisor export uses: its collector's,
/// with each distinct material sent once.
pub fn supervisor_otlp_tls(otlp: Option<&OtlpConfig>) -> SupervisorOtlpTls {
    let Some(otlp) = otlp else {
        return SupervisorOtlpTls::default();
    };
    let lanes = [
        otlp.traces.as_ref().map(|traces| &traces.collector),
        otlp.ocsf.as_ref().map(|ocsf| &ocsf.collector),
        otlp.agent.as_ref().map(|agent| &agent.collector),
    ];
    let mut seen = Vec::new();
    let [traces, ocsf, agent] = lanes.map(|collector| {
        let tls = collector?.tls().current();
        if let Some(index) = seen.iter().position(|(settings, _)| *settings == tls) {
            return Some(index);
        }
        let material = collector_tls_material(&tls)?;
        let index = seen.len();
        seen.push((tls, material));
        Some(index)
    });
    SupervisorOtlpTls {
        materials: seen.into_iter().map(|(_, material)| material).collect(),
        traces,
        ocsf,
        agent,
    }
}

/// Read the TLS files of each collector the gateway dials again every
/// `tls_reload_interval_seconds` while it runs. Only supervisors dial the
/// agent collector.
pub fn reload_collector_tls(otlp: &OtlpConfig) -> Result<(), SetupError> {
    let collectors = [
        otlp.metrics.as_ref(),
        otlp.traces.as_ref().map(|traces| &traces.collector),
        otlp.ocsf.as_ref().map(|ocsf| &ocsf.collector),
    ];
    for collector in collectors.into_iter().flatten() {
        if let Some(interval) = collector.tls_reload_interval() {
            let endpoint = collector.endpoint.clone();
            collector
                .tls()
                .reload_every(interval, move |reload| report_tls_reload(&endpoint, reload))?;
        }
    }
    Ok(())
}

fn report_tls_reload(endpoint: &str, reload: openshell_otel::TlsReload) {
    let context = crate::gateway_ocsf::context("", "");
    let event = ConfigStateChangeBuilder::new(&context);
    let event = match reload {
        openshell_otel::TlsReload::Applied => {
            info!(endpoint, "OTLP collector TLS files reloaded");
            event
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .state(StateId::Enabled, "reloaded")
                .message(format!("OTLP collector {endpoint} TLS files reloaded"))
        }
        openshell_otel::TlsReload::Failed(error) => {
            warn!(
                endpoint,
                error = %error,
                "OTLP collector TLS files could not be reloaded; keeping the last valid settings"
            );
            event
                .severity(SeverityId::Medium)
                .status(StatusId::Failure)
                .state(StateId::Enabled, "reload_failed")
                .message(format!(
                    "OTLP collector {endpoint} TLS files could not be reloaded; \
                     keeping the last valid settings: {error}"
                ))
        }
        openshell_otel::TlsReload::Recovered => {
            info!(endpoint, "OTLP collector TLS files can be reloaded again");
            event
                .severity(SeverityId::Informational)
                .status(StatusId::Success)
                .state(StateId::Enabled, "reload_recovered")
                .message(format!(
                    "OTLP collector {endpoint} TLS files can be reloaded again"
                ))
        }
    };
    openshell_ocsf::ocsf_emit!(event.build());
}

/// Build the `tracing` layer that forwards spans to `provider`.
///
/// Events stay on the gateway's logging layers. Spans emitted by the
/// OpenTelemetry crates are excluded to prevent recursive export traffic.
pub fn layer<S>(
    provider: &SdkTracerProvider,
    driver: Option<openshell_otel::ComputeDriverTracing>,
) -> openshell_otel::TargetOtlpLayer<S>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    openshell_otel::layer_excluding_target_prefixes(
        provider,
        INSTRUMENTATION_SCOPE,
        driver
            .into_iter()
            .flat_map(openshell_otel::ComputeDriverTracing::in_process_targets),
    )
}

/// In-memory span capture for gateway tracing tests.
#[cfg(test)]
pub mod test_exporter {
    use openshell_otel_test_support::{BlockingSpanCapture, ScopedSubscriber};

    /// Captures spans through the gateway's tracing layer.
    #[must_use]
    pub fn install_traced() -> BlockingSpanCapture {
        BlockingSpanCapture::install(|provider| super::layer(provider, None))
    }

    #[must_use]
    pub fn install_scoped(subscriber: impl Into<tracing::Dispatch>) -> ScopedSubscriber {
        ScopedSubscriber::install(subscriber)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_file::{AgentOtlpConfig, OcsfOtlpConfig, OtlpTracesConfig};
    use crate::test_environment::Environment;
    use openshell_core::sandbox_env::OtlpProtocol;

    fn config() -> OtlpConfig {
        with_traces_endpoint("http://127.0.0.1:4317")
    }

    fn with_traces_endpoint(endpoint: &str) -> OtlpConfig {
        OtlpConfig {
            metrics: None,
            service_name: None,
            traces: Some(OtlpTracesConfig {
                collector: OtlpCollectorConfig::new(endpoint, OtlpProtocol::Grpc),
            }),
            ocsf: None,
            agent: None,
        }
    }

    fn ocsf_config(endpoint: &str) -> OcsfOtlpConfig {
        OcsfOtlpConfig {
            collector: OtlpCollectorConfig::new(endpoint, OtlpProtocol::Grpc),
            schema_version: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_gateway_reloads_the_tls_files_of_collectors_it_dials_at_their_interval() {
        let (old, new) = (
            openshell_otel_test_support::TestPki::generate(),
            openshell_otel_test_support::TestPki::generate(),
        );
        let dir = tempfile::tempdir().unwrap();
        let every_minute = std::num::NonZeroU64::new(60).unwrap();
        let collector = |name: &str, interval: Option<std::num::NonZeroU64>| {
            let ca = dir.path().join(format!("{name}.crt"));
            std::fs::write(&ca, &old.ca_pem).unwrap();
            let collector =
                OtlpCollectorConfig::new(format!("https://{name}:4317"), OtlpProtocol::Grpc)
                    .with_tls_files(Some(ca), None, None)
                    .unwrap();
            match interval {
                Some(interval) => collector.with_tls_reload_interval(interval),
                None => collector,
            }
        };
        let otlp = OtlpConfig {
            metrics: Some(collector("metrics", Some(every_minute))),
            service_name: None,
            traces: Some(OtlpTracesConfig {
                collector: collector("traces", None),
            }),
            ocsf: Some(OcsfOtlpConfig {
                collector: collector("ocsf", Some(every_minute)),
                schema_version: None,
            }),
            agent: Some(AgentOtlpConfig {
                collector: collector("agent", Some(every_minute)),
            }),
        };
        let held = [
            otlp.metrics.as_ref().unwrap(),
            &otlp.traces.as_ref().unwrap().collector,
            &otlp.ocsf.as_ref().unwrap().collector,
            &otlp.agent.as_ref().unwrap().collector,
        ]
        .map(|collector| collector.tls().clone());

        reload_collector_tls(&otlp).unwrap();
        for name in ["metrics", "traces", "ocsf", "agent"] {
            std::fs::write(dir.path().join(format!("{name}.crt")), &new.ca_pem).unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_secs(61)).await;

        let reloaded = held.map(|tls| tls.current().ca_pem() == Some(new.ca_pem.as_bytes()));
        // Only supervisors dial the agent collector, with the files they
        // were launched with.
        assert_eq!(reloaded, [true, false, true, false]);
    }

    fn build_test_resource(cfg: &OtlpConfig) -> Resource {
        build_resource(cfg, GatewayResourceAttributes::default())
    }

    #[test]
    fn supervisors_receive_configured_trace_headers_and_merged_ocsf_headers() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_string())
            }
        };
        let exposed = |headers: Option<SecretOtlpHeaders>| {
            headers.map(|headers| headers.expose_secret().to_string())
        };
        let mut otlp = config();
        otlp.traces.as_mut().unwrap().collector.headers =
            [("authorization", "toml"), ("x-tenant", "blue")].into();
        let mut ocsf = ocsf_config("http://siem:4317");
        ocsf.collector.headers = [("authorization", "toml")].into();
        otlp.ocsf = Some(ocsf);
        otlp.agent = Some(AgentOtlpConfig {
            collector: OtlpCollectorConfig::new("http://mlflow:5000", OtlpProtocol::HttpProtobuf)
                .with_headers([("x-mlflow-experiment-id", "0")].into()),
        });

        let headers = supervisor_otlp_headers_from(
            Some(&otlp),
            env(&[
                (
                    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
                    "authorization=traces%20env",
                ),
                ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-extra=logs"),
                ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=all"),
            ]),
        );
        assert_eq!(
            exposed(headers.traces).as_deref(),
            Some("authorization=toml,x-tenant=blue"),
            "trace headers from the environment stay with the gateway"
        );
        assert_eq!(
            exposed(headers.ocsf).as_deref(),
            Some("authorization=toml,x-extra=logs"),
            "the logs variable replaces the generic one"
        );
        assert_eq!(
            exposed(headers.agent).as_deref(),
            Some("x-mlflow-experiment-id=0"),
            "the agent lane never reads the environment"
        );

        let generic = supervisor_otlp_headers_from(
            Some(&otlp),
            env(&[("OTEL_EXPORTER_OTLP_HEADERS", "authorization=all")]),
        );
        assert_eq!(exposed(generic.ocsf).as_deref(), Some("authorization=all"));

        let unconfigured = supervisor_otlp_headers_from(
            Some(&config()),
            env(&[
                ("OTEL_EXPORTER_OTLP_TRACES_HEADERS", "authorization=traces"),
                ("OTEL_EXPORTER_OTLP_HEADERS", "authorization=all"),
                ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=logs"),
            ]),
        );
        assert!(
            unconfigured.traces.is_none(),
            "environment-only trace headers add nothing to launch credentials"
        );
        assert!(unconfigured.ocsf.is_none(), "OCSF export is not enabled");
        assert!(unconfigured.agent.is_none());
        assert!(
            supervisor_otlp_headers_from(None, env(&[("OTEL_EXPORTER_OTLP_HEADERS", "a=b")]))
                .traces
                .is_none()
        );
    }

    #[test]
    fn gateway_trace_headers_let_the_environment_win() {
        let mut otlp = config();
        otlp.traces.as_mut().unwrap().collector.headers =
            [("authorization", "toml"), ("x-tenant", "blue")].into();
        Environment::new()
            .set("OTEL_EXPORTER_OTLP_TRACES_HEADERS", "authorization=env")
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .run(|| {
                assert_eq!(
                    gateway_trace_headers(Some(&otlp))
                        .map(|headers| headers.expose_secret().to_string())
                        .as_deref(),
                    Some("authorization=env,x-tenant=blue")
                );
            });
    }

    #[test]
    fn supervisors_receive_each_collectors_tls_material() {
        let pki = openshell_otel_test_support::TestPki::generate();
        let mutual = openshell_otel::OtlpTls::from_pem(
            Some(pki.ca_pem.as_bytes()),
            Some((
                pki.client.cert_pem.as_bytes(),
                pki.client.key_pem.as_bytes(),
            )),
        )
        .unwrap();
        let ca_only = openshell_otel::OtlpTls::from_pem(Some(pki.ca_pem.as_bytes()), None).unwrap();
        let mut otlp = with_traces_endpoint("https://traces:4317");
        otlp.traces.as_mut().unwrap().collector.tls = mutual.into();
        otlp.agent = Some(AgentOtlpConfig {
            collector: OtlpCollectorConfig::new("https://agents:4318", OtlpProtocol::Grpc)
                .with_tls(ca_only),
        });
        otlp.ocsf = Some(ocsf_config("https://siem:4317"));

        let tls = supervisor_otlp_tls(Some(&otlp));
        let material = |index: Option<usize>| &tls.materials[index.expect("collector TLS")];
        let traces = material(tls.traces);
        assert_eq!(traces.ca_pem.as_deref(), Some(pki.ca_pem.as_str()));
        let client = traces
            .client
            .as_ref()
            .expect("trace collector client certificate");
        assert_eq!(client.cert_pem, pki.client.cert_pem);
        assert_eq!(client.key_pem.expose_secret(), pki.client.key_pem);
        let agent = material(tls.agent);
        assert_eq!(agent.ca_pem.as_deref(), Some(pki.ca_pem.as_str()));
        assert!(agent.client.is_none());
        assert!(tls.ocsf.is_none(), "the platform roots need no material");
        assert!(supervisor_otlp_tls(None).materials.is_empty());
    }

    #[test]
    fn each_collector_tls_reload_outcome_is_an_ocsf_config_change() {
        let capture = openshell_ocsf::test_support::OcsfCapture::default();
        {
            let _guard = capture.install();
            for reload in [
                openshell_otel::TlsReload::Applied,
                openshell_otel::TlsReload::Failed(openshell_otel::TlsFileError::KeyMismatch {
                    cert: "client.pem".into(),
                    key: "client-key.pem".into(),
                }),
                openshell_otel::TlsReload::Recovered,
            ] {
                report_tls_reload("https://traces:4317", reload);
            }
        }

        let seen: Vec<_> = capture
            .json_events()
            .into_iter()
            .map(|event| {
                (
                    event["class_uid"].as_u64(),
                    event["severity_id"].as_u64(),
                    event["status_id"].as_u64(),
                    event["message"].as_str().map(str::to_owned),
                )
            })
            .collect();
        let message = |text: &str| Some(text.to_owned());
        assert_eq!(
            seen,
            [
                (
                    Some(5019),
                    Some(1),
                    Some(1),
                    message("OTLP collector https://traces:4317 TLS files reloaded"),
                ),
                (
                    Some(5019),
                    Some(3),
                    Some(2),
                    message(
                        "OTLP collector https://traces:4317 TLS files could not be reloaded; \
                         keeping the last valid settings: key_file client-key.pem does not \
                         match cert_file client.pem"
                    ),
                ),
                (
                    Some(5019),
                    Some(1),
                    Some(1),
                    message("OTLP collector https://traces:4317 TLS files can be reloaded again"),
                ),
            ]
        );
    }

    #[test]
    fn supervisor_launch_bytes_count_encoded_headers_and_tls_files() {
        let pki = openshell_otel_test_support::TestPki::generate();
        let padding = 16 * 1024;
        let padded_ca = format!("{}{}", pki.ca_pem, "\n".repeat(padding));
        let tls = openshell_otel::OtlpTls::from_pem(Some(padded_ca.as_bytes()), None).unwrap();
        let token = "t".repeat(24 * 1024);
        let collector = |endpoint: &str| {
            OtlpCollectorConfig::new(endpoint, OtlpProtocol::Grpc)
                .with_headers([("authorization", token.as_str())].into())
        };
        let otlp = OtlpConfig {
            metrics: None,
            service_name: None,
            traces: Some(OtlpTracesConfig {
                collector: collector("https://traces:4317").with_tls(tls),
            }),
            ocsf: Some(OcsfOtlpConfig {
                collector: collector("https://siem:4317"),
                schema_version: None,
            }),
            agent: Some(AgentOtlpConfig {
                collector: collector("https://agents:4318"),
            }),
        };

        // Each padding newline encodes as two bytes.
        assert!(otlp.supervisor_launch_bytes() > padded_ca.len() + padding + 3 * token.len());
        assert_eq!(
            with_traces_endpoint("http://traces:4317").supervisor_launch_bytes(),
            "[]".len()
        );
    }

    #[test]
    fn supervisors_receive_each_distinct_tls_material_once() {
        let pki = openshell_otel_test_support::TestPki::generate();
        let mutual = || {
            openshell_otel::OtlpTls::from_pem(
                Some(pki.ca_pem.as_bytes()),
                Some((
                    pki.client.cert_pem.as_bytes(),
                    pki.client.key_pem.as_bytes(),
                )),
            )
            .unwrap()
        };
        let collector = |endpoint: &str| {
            OtlpCollectorConfig::new(endpoint, OtlpProtocol::Grpc).with_tls(mutual())
        };
        let otlp = OtlpConfig {
            metrics: None,
            service_name: None,
            traces: Some(OtlpTracesConfig {
                collector: collector("https://shared:4317"),
            }),
            ocsf: Some(OcsfOtlpConfig {
                collector: collector("https://shared:4317"),
                schema_version: None,
            }),
            agent: Some(AgentOtlpConfig {
                collector: collector("https://agents:4318"),
            }),
        };

        let tls = supervisor_otlp_tls(Some(&otlp));
        assert_eq!(tls.materials.len(), 1);
        assert_eq!([tls.traces, tls.ocsf, tls.agent], [Some(0); 3]);
    }

    #[tokio::test]
    async fn each_signal_exports_only_when_configured() {
        let (export, error) =
            OtlpExport::start(Some(&config()), GatewayResourceAttributes::default());
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        let export = export.expect("trace export");
        assert_eq!(export.traces_endpoint(), Some("http://127.0.0.1:4317"));
        assert!(export.ocsf().is_none());
        export.shutdown().await;

        let mut cfg = config();
        cfg.ocsf = Some(ocsf_config("http://siem:4317"));
        let (export, error) = OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        let export = export.expect("trace and OCSF log export");
        assert_eq!(export.traces_endpoint(), Some("http://127.0.0.1:4317"));
        assert_eq!(export.ocsf_endpoint(), Some("http://siem:4317"));
        assert!(export.ocsf().is_some());
        export.shutdown().await;

        cfg.traces = None;
        let (export, error) = OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        let export = export.expect("OCSF log export");
        assert!(export.tracer_provider().is_none());
        assert!(export.ocsf().is_some());
        export.shutdown().await;
    }

    #[tokio::test]
    async fn metrics_have_distinct_process_resources_and_flush_on_shutdown() {
        Environment::new()
            .remove("OTEL_RESOURCE_ATTRIBUTES")
            .remove("OTEL_SERVICE_NAME")
            .run_async(async {
                let collector = openshell_otel_test_support::OtlpTestServer::start().await;
                let mut cfg = with_traces_endpoint(collector.endpoint());
                cfg.metrics = Some(OtlpCollectorConfig::new(
                    collector.endpoint(),
                    OtlpProtocol::Grpc,
                ));
                for _ in 0..2 {
                    let (export, error) =
                        OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
                    assert!(error.is_none());
                    let mut export = export.unwrap();
                    let recorder = export
                        .start_metrics(
                            &cfg,
                            GatewayResourceAttributes::new(Some("production"), Some("docker")),
                        )
                        .unwrap()
                        .unwrap();
                    metrics::with_local_recorder(&recorder, || {
                        metrics::counter!("resource_test_total").increment(1);
                    });
                    export.shutdown().await;
                }
                let received = collector.shutdown().await;
                assert_eq!(received.metric_exports.len(), 2);
                let resources = received.resource_attributes;
                assert_eq!(resources[0]["openshell.gateway.name"], "production");
                assert_eq!(resources[0]["openshell.gateway.compute_driver"], "docker");
                assert_eq!(resources[0]["service.name"], "openshell-gateway");
                assert_ne!(
                    resources[0]["service.instance.id"],
                    resources[1]["service.instance.id"]
                );
            })
            .await;
    }

    #[tokio::test]
    async fn metrics_setup_failure_preserves_traces() {
        let mut cfg = config();
        let (export, error) = OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
        assert!(error.is_none());
        let mut export = export.unwrap();
        assert!(
            export
                .start_metrics(&cfg, GatewayResourceAttributes::default())
                .unwrap()
                .is_none()
        );
        cfg.metrics = Some(OtlpCollectorConfig::new(
            "not a valid URI",
            OtlpProtocol::Grpc,
        ));
        assert!(
            export
                .start_metrics(&cfg, GatewayResourceAttributes::default())
                .is_err()
        );
        assert!(export.tracer_provider().is_some());
        assert!(export.metrics_endpoint().is_none());
        export.shutdown().await;
    }

    #[tokio::test]
    async fn ocsf_records_reach_an_otlp_collector_over_grpc() {
        use openshell_ocsf::{ConfigStateChangeBuilder, SeverityId, ocsf_emit};
        use tracing_subscriber::prelude::*;

        let collector = openshell_otel_test_support::OtlpTestServer::start().await;
        let mut cfg = config();
        cfg.traces = None;
        cfg.ocsf = Some(ocsf_config(collector.endpoint()));
        let (export, error) = OtlpExport::start(
            Some(&cfg),
            GatewayResourceAttributes::new(Some("test-gateway"), Some("docker")),
        );
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        let export = export.expect("OTLP export");
        let event =
            ConfigStateChangeBuilder::new(&crate::gateway_ocsf::context("sandbox-1", "sandbox"))
                .severity(SeverityId::Medium)
                .message("policy approved")
                .build();
        let expected = serde_json::to_value(&event).unwrap();
        let subscriber =
            tracing_subscriber::registry().with(export.ocsf().expect("OCSF log export").layer());
        tracing::subscriber::with_default(subscriber, || ocsf_emit!(event));
        export.shutdown().await;
        let received = collector.shutdown().await;

        assert_eq!(received.gateway_names, ["test-gateway"]);
        assert_eq!(received.log_bodies.len(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&received.log_bodies[0]).unwrap(),
            expected
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gateway_signals_export_over_their_configured_protocol() {
        use openshell_ocsf::{ConfigStateChangeBuilder, ocsf_emit};
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};
        use tracing_subscriber::prelude::*;

        let mut collector = openshell_otel_test_support::OtlpHttpTestServer::start().await;
        let http = |endpoint: &str| OtlpCollectorConfig::new(endpoint, OtlpProtocol::HttpProtobuf);
        let mut cfg = config();
        cfg.traces = Some(OtlpTracesConfig {
            collector: http(collector.endpoint()),
        });
        cfg.ocsf = Some(OcsfOtlpConfig {
            collector: http(collector.endpoint()),
            schema_version: None,
        });
        let (export, error) = OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        let export = export.expect("OTLP export");
        assert_eq!(export.traces_protocol(), OtlpProtocol::HttpProtobuf);
        assert_eq!(export.ocsf_protocol(), Some(OtlpProtocol::HttpProtobuf));
        assert_eq!(export.agent_protocol(), None);
        assert_eq!(
            export.traces_transport().protocol,
            openshell_otel::Protocol::HttpProtobuf
        );

        let provider = export.tracer_provider().expect("trace export").clone();
        provider.tracer("test").in_span("gateway-span", |_| {});
        let event =
            ConfigStateChangeBuilder::new(&crate::gateway_ocsf::context("sandbox-1", "sandbox"))
                .message("policy approved")
                .build();
        let subscriber =
            tracing_subscriber::registry().with(export.ocsf().expect("OCSF log export").layer());
        tracing::subscriber::with_default(subscriber, || ocsf_emit!(event));
        export.shutdown().await;

        let mut paths = vec![
            collector.next_export().await.path,
            collector.next_export().await.path,
        ];
        paths.sort();
        assert_eq!(paths, ["/v1/logs", "/v1/traces"]);
    }

    /// Exports one span and one OCSF event through `export`, then shuts it
    /// down.
    async fn export_span_and_event(export: OtlpExport) {
        use openshell_ocsf::{ConfigStateChangeBuilder, ocsf_emit};
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};
        use tracing_subscriber::prelude::*;

        export
            .tracer_provider()
            .expect("trace export")
            .tracer("test")
            .in_span("gateway-span", |_| {});
        let event =
            ConfigStateChangeBuilder::new(&crate::gateway_ocsf::context("sandbox-1", "sandbox"))
                .message("policy approved")
                .build();
        let subscriber =
            tracing_subscriber::registry().with(export.ocsf().expect("OCSF log export").layer());
        tracing::subscriber::with_default(subscriber, || ocsf_emit!(event));
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(export.shutdown());
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gateway_signals_send_their_configured_headers() {
        Environment::new()
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_TRACES_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
            .run_async(async {
                let collector = openshell_otel_test_support::OtlpTestServer::start().await;
                let mut cfg = with_traces_endpoint(collector.endpoint());
                cfg.traces.as_mut().unwrap().collector.headers =
                    [("authorization", "Bearer traces-token")].into();
                let mut ocsf = ocsf_config(collector.endpoint());
                ocsf.collector.headers = [("authorization", "Bearer logs-token")].into();
                cfg.ocsf = Some(ocsf);
                let (export, error) =
                    OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
                assert!(error.is_none(), "unexpected setup error: {error:?}");
                let export = export.expect("OTLP export");
                assert_eq!(
                    export.traces_transport().headers["authorization"],
                    "Bearer traces-token",
                    "in-process compute drivers send the trace collector's headers"
                );

                export_span_and_event(export).await;
                let received = collector.shutdown().await;

                assert_eq!(received.trace_authorizations, ["Bearer traces-token"]);
                assert_eq!(received.log_authorizations, ["Bearer logs-token"]);
            })
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gateway_signals_let_environment_headers_win() {
        Environment::new()
            .set(
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
                "authorization=traces-env",
            )
            .set("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "authorization=logs-env")
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .run_async(async {
                let configured = |endpoint: &str, protocol| {
                    OtlpCollectorConfig::new(endpoint, protocol)
                        .with_headers([("authorization", "toml"), ("x-tenant", "blue")].into())
                };
                let start = |collector: OtlpCollectorConfig| {
                    let mut cfg = config();
                    cfg.traces = Some(OtlpTracesConfig {
                        collector: collector.clone(),
                    });
                    cfg.ocsf = Some(OcsfOtlpConfig {
                        collector,
                        schema_version: None,
                    });
                    let (export, error) =
                        OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
                    assert!(error.is_none(), "unexpected setup error: {error:?}");
                    export.expect("OTLP export")
                };

                let grpc = openshell_otel_test_support::OtlpTestServer::start().await;
                export_span_and_event(start(configured(grpc.endpoint(), OtlpProtocol::Grpc))).await;
                let received = grpc.shutdown().await;
                assert_eq!(received.trace_authorizations, ["traces-env"]);
                assert_eq!(received.log_authorizations, ["logs-env"]);

                let mut http = openshell_otel_test_support::OtlpHttpTestServer::start().await;
                export_span_and_event(start(configured(
                    http.endpoint(),
                    OtlpProtocol::HttpProtobuf,
                )))
                .await;
                for _ in 0..2 {
                    let export = http.next_export().await;
                    let expected = if export.path == "/v1/traces" {
                        "traces-env"
                    } else {
                        "logs-env"
                    };
                    assert_eq!(export.headers["authorization"], expected, "{}", export.path);
                    assert_eq!(export.headers["x-tenant"], "blue", "{}", export.path);
                }
            })
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gateway_signals_verify_their_collectors_with_the_configured_tls() {
        use openshell_ocsf::{ConfigStateChangeBuilder, ocsf_emit};
        use openshell_otel_test_support::{OtlpTestServer, ServerTls, TestPki};
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};
        use tracing_subscriber::prelude::*;

        let pki = TestPki::generate();
        let collector = OtlpTestServer::start_with_tls(&ServerTls::mutual(&pki)).await;
        let tls = openshell_otel::OtlpTls::from_pem(
            Some(pki.ca_pem.as_bytes()),
            Some((
                pki.client.cert_pem.as_bytes(),
                pki.client.key_pem.as_bytes(),
            )),
        )
        .unwrap();
        let collector_config =
            OtlpCollectorConfig::new(collector.endpoint(), OtlpProtocol::Grpc).with_tls(tls);
        let mut cfg = config();
        cfg.traces = Some(OtlpTracesConfig {
            collector: collector_config.clone(),
        });
        cfg.ocsf = Some(OcsfOtlpConfig {
            collector: collector_config,
            schema_version: None,
        });
        let (export, error) = OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        let export = export.expect("OTLP export");

        export
            .tracer_provider()
            .expect("trace export")
            .tracer("test")
            .in_span("gateway-span", |_| {});
        let event =
            ConfigStateChangeBuilder::new(&crate::gateway_ocsf::context("sandbox-1", "sandbox"))
                .message("policy approved")
                .build();
        let subscriber =
            tracing_subscriber::registry().with(export.ocsf().expect("OCSF log export").layer());
        tracing::subscriber::with_default(subscriber, || ocsf_emit!(event));
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(export.shutdown());
        })
        .await
        .unwrap();
        let received = collector.shutdown().await;

        assert_eq!(received.spans.len(), 1);
        assert_eq!(received.log_bodies.len(), 1);
    }

    #[test]
    fn resource_defaults_the_service_name() {
        Environment::new().remove("OTEL_SERVICE_NAME").run(|| {
            assert_eq!(
                service_name_of(&build_test_resource(&config())),
                Some(DEFAULT_SERVICE_NAME.to_string())
            );
        });
    }

    #[test]
    fn resource_honors_configured_service_name_and_carries_version() {
        let mut cfg = config();
        cfg.service_name = Some("gateway-staging".into());
        let resource = build_test_resource(&cfg);

        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str("service.name"))
                .map(|v| v.to_string()),
            Some("gateway-staging".to_string())
        );
        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str("service.version"))
                .map(|v| v.to_string()),
            Some(openshell_core::VERSION.to_string())
        );
    }

    #[test]
    fn resource_carries_gateway_name_and_compute_driver() {
        let resource = build_resource(
            &config(),
            GatewayResourceAttributes::new(Some("vm-dev"), Some("vm")),
        );

        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str(
                    "openshell.gateway.name",
                ))
                .map(|v| v.to_string()),
            Some("vm-dev".to_string())
        );
        assert_eq!(
            resource
                .get(&opentelemetry::Key::from_static_str(
                    "openshell.gateway.compute_driver",
                ))
                .map(|v| v.to_string()),
            Some("vm".to_string())
        );
    }

    fn service_name_of(resource: &Resource) -> Option<String> {
        resource
            .get(&opentelemetry::Key::from_static_str("service.name"))
            .map(|v| v.to_string())
    }

    /// Documented in `docs/how-it-works/gateways/configuration.mdx`: the config file wins
    /// over `OTEL_SERVICE_NAME`, because the gateway owns its own identity
    /// when an operator has stated it explicitly.
    #[test]
    fn configured_service_name_wins_over_the_env_var() {
        Environment::new()
            .set("OTEL_SERVICE_NAME", "from-env")
            .run(|| {
                let mut cfg = config();
                cfg.service_name = Some("from-config".into());

                assert_eq!(
                    service_name_of(&build_test_resource(&cfg)),
                    Some("from-config".to_string())
                );
            });
    }

    /// With no `service_name` in the config file, the SDK's env detector is
    /// the fallback rather than the built-in default.
    #[test]
    fn env_service_name_applies_when_config_omits_it() {
        Environment::new()
            .set("OTEL_SERVICE_NAME", "from-env")
            .run(|| {
                assert_eq!(
                    service_name_of(&build_test_resource(&config())),
                    Some("from-env".to_string())
                );
            });
    }

    #[test]
    fn blank_service_name_falls_back_to_the_default() {
        Environment::new().remove("OTEL_SERVICE_NAME").run(|| {
            let mut cfg = config();
            cfg.service_name = Some("   ".into());
            assert_eq!(
                service_name_of(&build_test_resource(&cfg)),
                Some(DEFAULT_SERVICE_NAME.to_string())
            );
        });
    }

    #[test]
    fn provider_rejects_a_malformed_endpoint() {
        let cfg = with_traces_endpoint("definitely not a url");
        let err = build_provider(&cfg, GatewayResourceAttributes::default())
            .expect_err("malformed endpoint");
        assert!(
            err.to_string().contains("definitely not a url"),
            "error names the offending endpoint: {err}"
        );
    }

    #[test]
    fn provider_rejects_an_empty_endpoint() {
        let cfg = with_traces_endpoint("   ");
        assert!(
            build_provider(&cfg, GatewayResourceAttributes::default()).is_err(),
            "empty endpoint is rejected"
        );
    }

    #[tokio::test]
    async fn provider_builds_without_a_reachable_collector() {
        // The OTLP batch exporter connects lazily, so a valid endpoint must
        // build even when nothing is listening — the gateway must not fail to
        // start because its collector is down.
        let provider = build_provider(&config(), GatewayResourceAttributes::default())
            .expect("provider builds");
        provider.shutdown().ok();
    }

    /// Not configuring export is not a failure, so it produces nothing to
    /// report. This is distinct from a *broken* configuration, which yields an
    /// error for the caller to log — see the misconfigured-endpoint test.
    #[tokio::test]
    async fn absent_otlp_table_disables_export() {
        let (export, err) = OtlpExport::start(None, GatewayResourceAttributes::default());
        assert!(export.is_none(), "export is off");
        assert!(
            err.is_none(),
            "an absent table is a choice, not an error to report"
        );
    }

    #[tokio::test]
    async fn present_otlp_table_enables_export() {
        let (export, err) =
            OtlpExport::start(Some(&config()), GatewayResourceAttributes::default());
        assert!(err.is_none());
        export.expect("export is on").shutdown().await;
    }

    /// Telemetry must never be able to take the gateway down. A bad endpoint
    /// disables export and surfaces an error to report; it does not stop the
    /// gateway from starting.
    #[tokio::test]
    async fn misconfigured_endpoint_disables_export_without_failing_startup() {
        let mut bad_ocsf = config();
        bad_ocsf.ocsf = Some(ocsf_config("definitely not a url"));
        let mut bad_agent = config();
        bad_agent.agent = Some(AgentOtlpConfig {
            collector: OtlpCollectorConfig::new("definitely not a url", OtlpProtocol::Grpc),
        });
        for cfg in [
            with_traces_endpoint("definitely not a url"),
            bad_ocsf,
            bad_agent,
        ] {
            let (export, err) = OtlpExport::start(Some(&cfg), GatewayResourceAttributes::default());
            assert!(
                export.is_none(),
                "a bad endpoint degrades to no export rather than failing startup"
            );
            assert!(err.is_some(), "the failure is reportable, not swallowed");
        }
    }

    #[tokio::test]
    async fn tracing_child_closed_on_worker_keeps_its_parent_and_exporter() {
        use opentelemetry::trace::TraceContextExt as _;
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        let traced = test_exporter::install_traced();
        let parent = tracing::info_span!("worker_parent");
        let child = tracing::info_span!(parent: &parent, "worker_child");
        // Also exercise layer downcasting through the fixture's subscriber.
        let parent_context = parent.context();
        let child_context = child.context();
        drop(parent);

        let (release, released) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            released.recv().expect("test releases the worker's span");
            // Like SQLx, enter the carried span without installing its dispatcher.
            let entered = child.enter();
            drop(entered);
            // This is deliberately the child's last reference. Its parent has
            // no remaining references either, so both must close on this worker.
            drop(child);
            // Closing the carried span must also restore the worker's default,
            // so unrelated work cannot leak into this test's private exporter.
            drop(tracing::info_span!("unrelated_worker_span"));
        });

        assert!(traced.finished_spans().is_empty());
        let waiting = traced.wait_for_span("worker_parent");
        tokio::pin!(waiting);
        assert!(futures::poll!(waiting.as_mut()).is_pending());

        release.send(()).unwrap();
        let parent = waiting.await;
        worker
            .join()
            .expect("worker closes spans without consulting the global registry");
        let child = traced.span_named("worker_child");
        openshell_otel_test_support::assert_is_root(&parent);
        assert_eq!(child.parent_span_id, parent.span_context.span_id());
        assert_eq!(
            child.span_context.trace_id(),
            parent.span_context.trace_id()
        );
        assert_eq!(parent_context.span().span_context(), &parent.span_context);
        assert_eq!(child_context.span().span_context(), &child.span_context);
        assert_eq!(traced.finished_spans().len(), 2);
    }

    #[tokio::test]
    async fn tracing_exporters_isolate_unrelated_threads_and_successive_tests() {
        // Use the same callsite under all dispatchers to exercise the global
        // interest cache without sharing their captured spans.
        fn emit_span() {
            drop(tracing::info_span!("isolated_test_span"));
        }

        let traced = test_exporter::install_traced();
        emit_span();
        std::thread::spawn(emit_span)
            .join()
            .expect("unrelated worker records only into the global registry");
        let first = traced.span_named("isolated_test_span");
        openshell_otel_test_support::assert_is_root(&first);
        assert_eq!(traced.finished_spans().len(), 1);
        drop(traced);

        let traced = test_exporter::install_traced();
        assert!(traced.finished_spans().is_empty());
        emit_span();
        let second = traced.span_named("isolated_test_span");
        openshell_otel_test_support::assert_is_root(&second);
        assert_eq!(traced.finished_spans().len(), 1);
        assert_ne!(
            first.span_context.trace_id(),
            second.span_context.trace_id()
        );
    }

    #[tokio::test]
    async fn tracing_wait_does_not_lose_closure_between_snapshot_and_await() {
        let traced = test_exporter::install_traced();
        let span = std::sync::Mutex::new(Some(tracing::info_span!("close_before_await")));
        let spans = traced
            .wait_for_spans(|spans| {
                // The first snapshot is empty. Close its span before polling
                // the notification future, as a worker could do concurrently.
                drop(span.lock().unwrap().take());
                spans.iter().any(|span| span.name == "close_before_await")
            })
            .await;
        assert_eq!(spans.len(), 1);
        openshell_otel_test_support::assert_is_root(&spans[0]);
    }

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "timed out waiting for expected spans")]
    async fn tracing_wait_times_out_when_a_span_never_closes() {
        let traced = test_exporter::install_traced();
        let _span = tracing::info_span!("still_open");
        traced.wait_for_span("still_open").await;
    }

    #[tokio::test]
    async fn tracing_events_are_not_exported() {
        let traced = test_exporter::install_traced();
        let span = tracing::info_span!("outer");
        let entered = span.enter();
        tracing::warn!(target: "opentelemetry-otlp", "export failed");
        tracing::warn!(target: "openshell_server", "gateway warning");
        drop(entered);
        drop(span);

        let spans = traced.finished_spans();
        let outer = spans
            .iter()
            .find(|s| s.name == "outer")
            .expect("outer span recorded");

        assert!(
            outer.events.is_empty(),
            "structured log events stay on the logging paths"
        );
    }
}
