// SPDX-License-Identifier: Apache-2.0

//! Process metrics for supervisors.

use std::net::SocketAddr;

use axum::{Router, extract::State, routing::get};
use metrics::{Unit, counter, describe_counter, describe_gauge, gauge};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use metrics_util::layers::FanoutBuilder;
use miette::{IntoDiagnostic, Result, WrapErr};
use openshell_otel::{
    CollectorTransport, OtlpExportConfig, OtlpRecorder, OtlpTarget, SdkMeterProvider, ServiceName,
};
use openshell_supervisor_network::metrics::{LATENCY_HISTOGRAMS, describe_latency_histograms};
use openshell_supervisor_process::installation_metrics;
use opentelemetry::{KeyValue, metrics::MeterProvider as _};
use tokio::net::TcpListener;

use crate::app_listener::InstallRejection;

const SERVICE_NAME: &str = "openshell-supervisor";
const REGISTERED: &str = "openshell_supervisor_app_listener_services_registered";
const ADVERTISED: &str = "openshell_supervisor_app_listener_services_advertised";
const ADDITIONS: &str = "openshell_supervisor_app_listener_service_additions_total";
const UPDATES: &str = "openshell_supervisor_app_listener_service_updates_total";
const REMOVALS: &str = "openshell_supervisor_app_listener_service_removals_total";
const FAILURES: &str = "openshell_supervisor_app_listener_service_registration_failures_total";
// Attempts back off to 30 s. Accepted reports include the time across retries.
const DISCOVERY_REPORT_BUCKETS_SECONDS: [f64; 18] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 30.0, 60.0,
    120.0, 300.0,
];
const EGRESS_LATENCY_BUCKETS_SECONDS: [f64; 19] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    5.0, 10.0, 15.0, 30.0, 60.0,
];

const HISTOGRAM_BUCKETS: &[openshell_otel::HistogramBuckets] = &[
    (
        &[installation_metrics::REPORT_DURATION],
        &DISCOVERY_REPORT_BUCKETS_SECONDS,
    ),
    (&LATENCY_HISTOGRAMS, &EGRESS_LATENCY_BUCKETS_SECONDS),
    (
        &openshell_supervisor_process::log_store::runtime::LATENCY_METRICS,
        &EGRESS_LATENCY_BUCKETS_SECONDS,
    ),
];

#[derive(Clone, Copy)]
pub(crate) enum RemovalReason {
    Withdrawn,
    ConfigurationUnavailable,
    InstallationRejected,
    Teardown,
}

impl RemovalReason {
    const ALL: [Self; 4] = [
        Self::Withdrawn,
        Self::ConfigurationUnavailable,
        Self::InstallationRejected,
        Self::Teardown,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Withdrawn => "withdrawn",
            Self::ConfigurationUnavailable => "configuration_unavailable",
            Self::InstallationRejected => "installation_rejected",
            Self::Teardown => "teardown",
        }
    }
}

fn describe_and_initialize() {
    openshell_supervisor_process::log_store::runtime::describe_metrics();
    describe_gauge!(
        "openshell_supervisor_sandboxes_managed",
        Unit::Count,
        "Distinct admitted sandboxes owned by this replica, including starting/removing instances until release; excludes prepared runtimes."
    );
    set_managed_sandboxes(0);

    describe_gauge!(
        REGISTERED,
        Unit::Count,
        "Logical services installed in the supervisor app listener."
    );
    describe_gauge!(
        ADVERTISED,
        Unit::Count,
        "Locally installed services in current gateway-acknowledged reports."
    );
    describe_counter!(ADDITIONS, Unit::Count, "Newly installed logical services.");
    describe_counter!(
        UPDATES,
        Unit::Count,
        "Effective changes to installed logical services."
    );
    describe_counter!(
        REMOVALS,
        Unit::Count,
        "Logical services removed from the app listener."
    );
    describe_counter!(
        FAILURES,
        Unit::Count,
        "Distinct rejected app listener configurations by reason."
    );
    gauge!(REGISTERED).set(0.0);
    gauge!(ADVERTISED).set(0.0);
    counter!(ADDITIONS).increment(0);
    counter!(UPDATES).increment(0);
    for reason in RemovalReason::ALL {
        counter!(REMOVALS, "reason" => reason.label()).increment(0);
    }
    for reason in InstallRejection::RECORDED {
        counter!(FAILURES, "reason" => reason.metric_label()).increment(0);
    }
    installation_metrics::describe_and_initialize();
    describe_latency_histograms();
}

pub(crate) fn record_install(additions: u32, updates: u32) {
    if additions != 0 {
        counter!(ADDITIONS).increment(u64::from(additions));
    }
    if updates != 0 {
        counter!(UPDATES).increment(u64::from(updates));
    }
}

pub(crate) fn record_removal(count: u32, reason: RemovalReason) {
    if count != 0 {
        counter!(REMOVALS, "reason" => reason.label()).increment(u64::from(count));
    }
}

pub(crate) fn record_install_failure(reason: InstallRejection) {
    counter!(FAILURES, "reason" => reason.metric_label()).increment(1);
}

pub fn set_managed_sandboxes(count: usize) {
    #[allow(clippy::cast_precision_loss)]
    let count = count as f64;
    gauge!("openshell_supervisor_sandboxes_managed").set(count);
}

pub(crate) fn change_registered(delta: f64) {
    if delta != 0.0 {
        gauge!(REGISTERED).increment(delta);
    }
}

pub(crate) fn change_advertised(delta: f64) {
    if delta != 0.0 {
        gauge!(ADVERTISED).increment(delta);
    }
}

/// Background exporters owned by one supervisor process.
pub struct Exporters {
    prometheus: Option<tokio::task::JoinHandle<()>>,
    otlp: Option<SdkMeterProvider>,
}

/// Direct OTLP export configuration for a supervisor.
pub struct OtlpMetricsConfig<'a> {
    pub endpoint: &'a str,
    pub transport: CollectorTransport,
    pub gateway_name: Option<&'a str>,
    pub instance_id: String,
}

impl Exporters {
    /// Start the independently configured exporters before launching instances.
    pub async fn start(
        bind_address: Option<SocketAddr>,
        otlp_config: Option<&OtlpMetricsConfig<'_>>,
    ) -> Result<Self> {
        let listener = if let Some(address) = bind_address {
            Some(
                TcpListener::bind(address)
                    .await
                    .into_diagnostic()
                    .wrap_err_with(|| format!("bind supervisor metrics listener at {address}"))?,
            )
        } else {
            None
        };
        Self::start_with_listener(listener, otlp_config)
    }

    fn start_with_listener(
        listener: Option<TcpListener>,
        otlp_config: Option<&OtlpMetricsConfig<'_>>,
    ) -> Result<Self> {
        let prometheus = listener
            .as_ref()
            .map(|_| {
                HISTOGRAM_BUCKETS
                    .iter()
                    .flat_map(|(names, buckets)| names.iter().map(move |name| (name, buckets)))
                    .try_fold(PrometheusBuilder::new(), |builder, (name, buckets)| {
                        builder.set_buckets_for_metric(Matcher::Full((*name).to_owned()), buckets)
                    })
                    .map(PrometheusBuilder::build_recorder)
            })
            .transpose()
            .into_diagnostic()?;
        let otlp = otlp_config
            .map(meter_provider)
            .transpose()
            .into_diagnostic()
            .wrap_err("configure supervisor OTLP metrics exporter")?;
        let otlp_recorder = otlp
            .as_ref()
            .map(|provider| OtlpRecorder::new(provider.meter(SERVICE_NAME), HISTOGRAM_BUCKETS));
        let handle = prometheus
            .as_ref()
            .map(metrics_exporter_prometheus::PrometheusRecorder::handle);
        match (prometheus, otlp_recorder) {
            (Some(prometheus), Some(otlp)) => metrics::set_global_recorder(
                FanoutBuilder::default()
                    .add_recorder(prometheus)
                    .add_recorder(otlp)
                    .build(),
            )
            .map_err(|_| metrics::SetRecorderError(()))
            .into_diagnostic()?,
            (Some(prometheus), None) => {
                metrics::set_global_recorder(prometheus).into_diagnostic()?;
            }
            (None, Some(otlp)) => metrics::set_global_recorder(otlp).into_diagnostic()?,
            (None, None) => {}
        }
        if handle.is_some() || otlp.is_some() {
            describe_and_initialize();
        }
        let prometheus = listener.zip(handle).map(|(listener, handle)| {
            tracing::info!(address = ?listener.local_addr(), "Supervisor metrics listener started");
            tokio::spawn(async move {
                if let Err(error) = axum::serve(listener, metrics_router(handle)).await {
                    tracing::error!(%error, "Supervisor metrics listener failed");
                }
            })
        });
        Ok(Self { prometheus, otlp })
    }

    /// Flush cumulative OTLP metrics before the process exits.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.prometheus.take() {
            task.abort();
        }
        if let Some(provider) = self.otlp.take() {
            match tokio::task::spawn_blocking(move || provider.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "Supervisor OTLP metrics shutdown failed"),
                Err(error) => {
                    tracing::warn!(%error, "Supervisor OTLP metrics shutdown task failed");
                }
            }
        }
    }
}

fn metrics_router(handle: PrometheusHandle) -> Router {
    Router::new()
        .route(
            "/metrics",
            get(|State(handle): State<PrometheusHandle>| async move { handle.render() }),
        )
        .with_state(handle)
}

impl Drop for Exporters {
    fn drop(&mut self) {
        if let Some(task) = self.prometheus.take() {
            task.abort();
        }
    }
}

fn meter_provider(
    config: &OtlpMetricsConfig<'_>,
) -> std::result::Result<SdkMeterProvider, openshell_otel::SetupError> {
    let mut attributes = openshell_otel::gateway_resource_attributes(config.gateway_name, None);
    attributes.push(KeyValue::new(
        "service.instance.id",
        config.instance_id.clone(),
    ));
    OtlpTarget::new(&OtlpExportConfig {
        endpoint: config.endpoint,
        service_name: ServiceName::Fixed(SERVICE_NAME),
        service_version: Some(openshell_core::VERSION),
        resource_attributes: attributes,
    })?
    .with_transport(&config.transport)
    .meter_provider()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt as _, Empty};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;
    use openshell_otel_test_support::{OtlpHttpTestServer, OtlpTestCollector, ServerTls, TestPki};
    use opentelemetry_proto::tonic::{
        collector::metrics::v1::ExportMetricsServiceRequest,
        common::v1::any_value,
        metrics::v1::{metric::Data, number_data_point::Value},
    };
    use prost::Message as _;

    async fn scrape(address: SocketAddr) -> String {
        let stream = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(connection);
        let response = sender
            .send_request(
                http::Request::get("/metrics")
                    .body(Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn metrics_export_authenticates_to_a_private_collector() {
        crate::test_environment::Environment::new()
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_METRICS_HEADERS")
            .set("OTEL_METRIC_EXPORT_INTERVAL", "60000")
            .run_async(async {
                let pki = TestPki::generate();
                let server_tls = ServerTls::mutual(&pki);
                let directory = tempfile::tempdir().unwrap();
                let ca = directory.path().join("ca.crt");
                let cert = directory.path().join("tls.crt");
                let key = directory.path().join("tls.key");
                std::fs::write(&ca, &pki.ca_pem).unwrap();
                std::fs::write(&cert, &pki.client.cert_pem).unwrap();
                std::fs::write(&key, &pki.client.key_pem).unwrap();
                let tls = openshell_otel::OtlpTls::from_files(Some(&ca), Some(&cert), Some(&key))
                    .unwrap();

                for protocol in [
                    openshell_otel::Protocol::Grpc,
                    openshell_otel::Protocol::HttpProtobuf,
                ] {
                    let collector = OtlpTestCollector::start_with_tls(
                        &server_tls,
                        protocol == openshell_otel::Protocol::HttpProtobuf,
                    )
                    .await;
                    let provider = meter_provider(&OtlpMetricsConfig {
                        endpoint: collector.endpoint(),
                        transport: CollectorTransport {
                            protocol,
                            headers: openshell_otel::parse_otlp_headers(
                                "authorization=Bearer%20metrics",
                            ),
                            tls: tls.clone().into(),
                        },
                        gateway_name: None,
                        instance_id: "test-member".to_owned(),
                    })
                    .unwrap();
                    provider
                        .meter(SERVICE_NAME)
                        .u64_counter(ADDITIONS)
                        .build()
                        .add(1, &[]);
                    tokio::task::spawn_blocking(move || {
                        provider.force_flush().unwrap();
                        provider.shutdown().unwrap();
                    })
                    .await
                    .unwrap();
                    match collector {
                        OtlpTestCollector::Grpc(collector) => {
                            let received = collector.shutdown().await;
                            assert_eq!(received.metric_authorizations[0], "Bearer metrics");
                        }
                        OtlpTestCollector::Http(mut collector) => {
                            let request = collector.next_export().await;
                            assert_eq!(request.headers["authorization"], "Bearer metrics");
                            assert_eq!(request.path, "/v1/metrics");
                        }
                    }
                }
            })
            .await;
    }

    #[tokio::test]
    async fn metrics_reach_prometheus_and_otlp_together_or_independently() {
        for (prometheus, otlp) in [(true, false), (false, true), (true, true)] {
            crate::test_environment::Environment::new()
                .set("OTEL_METRIC_EXPORT_INTERVAL", "60000")
                .run_async(async move {
                    let listener = if prometheus {
                        Some(TcpListener::bind("127.0.0.1:0").await.unwrap())
                    } else {
                        None
                    };
                    let address = listener.as_ref().map(|listener| listener.local_addr().unwrap());
                    let mut collector = if otlp { Some(OtlpHttpTestServer::start().await) } else { None };
                    let config = collector.as_ref().map(|collector| OtlpMetricsConfig {
                        endpoint: collector.endpoint(),
                        transport: CollectorTransport {
                            protocol: openshell_otel::Protocol::HttpProtobuf,
                            ..CollectorTransport::default()
                        },
                        gateway_name: Some("metrics-test-gateway"),
                        instance_id: "metrics-test-member".to_owned(),
                    });
                    let exporters = Exporters::start_with_listener(listener, config.as_ref()).unwrap();

                    record_install(3, 1);
                    change_registered(3.0);
                    set_managed_sandboxes(2);
                    let root = tempfile::tempdir().unwrap();
                    let (sink, worker) = openshell_supervisor_process::log_store::runtime::LogRuntime::prepare(root.path(), "metrics-log-sandbox").unwrap();
                    let writer = tokio::spawn(worker.run());
                    sink.capture(openshell_core::proto::SandboxLogLine {
                        sandbox_id: "metrics-log-sandbox".into(),
                        message: "logging uses the supervisor metrics recorder".into(),
                        ..Default::default()
                    });
                    drop(sink);
                    writer.await.unwrap();
                    let duration = installation_metrics::REPORT_DURATION;
                    ::metrics::histogram!(duration, "operation" => "install", "outcome" => "accepted").record(120.5);
                    ::metrics::histogram!(duration, "operation" => "install", "outcome" => "failed").record(30.5);
                    for metric in LATENCY_HISTOGRAMS {
                        ::metrics::histogram!(metric, "result" => "success").record(0.0002);
                    }
                    let connect = "openshell_supervisor_upstream_connect_duration_seconds";
                    ::metrics::histogram!(connect, "route" => "proxy", "result" => "timeout").record(30.5);

                    if let Some(address) = address {
                        let text = scrape(address).await;
                        assert!(text.contains(&format!("{REGISTERED} 3")));
                        assert!(text.contains("openshell_supervisor_sandboxes_managed 2\n"));
                        assert!(text.contains("openshell_supervisor_log_written_records_total{kind=\"log\"} 1"));
                        assert!(text.contains("# TYPE openshell_supervisor_log_append_duration_seconds histogram"));
                        assert!(text.contains(&format!("{ADDITIONS} 3")));
                        assert!(text.contains("openshell_supervisor_log_records_total{origin=\"capture\"} 1"));
                        assert!(text.contains(&format!("{REMOVALS}{{reason=\"teardown\"}} 0\n")));
                        assert!(text.contains(&format!("{FAILURES}{{reason=\"invalid_route\"}} 0\n")));
                        assert!(text.contains(&format!("# TYPE {duration} histogram")));
                        assert!(text.lines().any(|line| line.starts_with(&format!("{duration}_count{{")) && line.ends_with(" 1")));
                        for metric in LATENCY_HISTOGRAMS {
                            assert!(text.lines().any(|line| line.starts_with(&format!("{metric}_bucket{{")) && line.contains("le=\"0.00025\"") && line.ends_with(" 1")));
                        }
                        for (metric, result, lower, upper) in [
                            (connect, "result=\"timeout\"", 30, 60),
                            (duration, "outcome=\"failed\"", 30, 60),
                            (duration, "outcome=\"accepted\"", 120, 300),
                        ] {
                            let buckets = text.lines().filter(|line| {
                                line.starts_with(&format!("{metric}_bucket{{")) && line.contains(result)
                            });
                            assert!(buckets.clone().any(|line| line.contains(&format!("le=\"{lower}\"")) && line.ends_with(" 0")));
                            assert!(buckets.clone().any(|line| line.contains(&format!("le=\"{upper}\"")) && line.ends_with(" 1")));
                        }
                    }
                    if let Some(provider) = &exporters.otlp {
                        let provider = provider.clone();
                        tokio::task::spawn_blocking(move || provider.force_flush().unwrap()).await.unwrap();
                    }
                    if let Some(collector) = &mut collector {
                        let export = collector.next_export().await;
                        assert_eq!(export.path, "/v1/metrics");
                        let request = ExportMetricsServiceRequest::decode(export.body).unwrap();
                        let resource = &request.resource_metrics[0];
                        let attributes = &resource.resource.as_ref().unwrap().attributes;
                        let instance_id = attributes.iter()
                            .find(|kv| kv.key == "service.instance.id")
                            .and_then(|kv| kv.value.as_ref())
                            .and_then(|value| value.value.as_ref());
                        assert_eq!(instance_id, Some(&any_value::Value::StringValue("metrics-test-member".to_owned())));
                        let find = |name| resource.scope_metrics.iter().flat_map(|scope| &scope.metrics)
                            .find(|metric| metric.name == name).unwrap().data.as_ref().unwrap();
                        let Data::Gauge(gauge) = find(REGISTERED) else { panic!("registered gauge") };
                        assert_eq!(gauge.data_points[0].value, Some(Value::AsDouble(3.0)));
                        let Data::Gauge(managed) = find("openshell_supervisor_sandboxes_managed") else { panic!("managed sandbox gauge") };
                        assert_eq!(managed.data_points[0].value, Some(Value::AsDouble(2.0)));
                        let Data::Sum(written) = find("openshell_supervisor_log_written_records_total") else { panic!("live written counter") };
                        assert_eq!(written.data_points[0].value, Some(Value::AsInt(1)));
                        let Data::Histogram(appends) = find("openshell_supervisor_log_append_duration_seconds") else { panic!("log append histogram") };
                        assert_eq!(appends.data_points[0].count, 1);
                        assert_eq!(appends.data_points[0].explicit_bounds, EGRESS_LATENCY_BUCKETS_SECONDS);
                        let Data::Sum(counter) = find(ADDITIONS) else { panic!("additions counter") };
                        assert!(counter.is_monotonic);
                        assert_eq!(counter.data_points[0].value, Some(Value::AsInt(3)));
                        let Data::Sum(logs) = find("openshell_supervisor_log_records_total") else { panic!("logging counter") };
                        assert_eq!(logs.data_points[0].value, Some(Value::AsInt(1)));
                        for (name, series_count) in [(REMOVALS, 4), (FAILURES, 9)] {
                            let Data::Sum(counter) = find(name) else { panic!("{name} counter") };
                            assert_eq!(counter.data_points.len(), series_count);
                            assert!(counter.data_points.iter().all(|point| point.value == Some(Value::AsInt(0))));
                        }
                        for metric in LATENCY_HISTOGRAMS {
                            let Data::Histogram(histogram) = find(metric) else { panic!("{metric} histogram") };
                            let point = histogram.data_points.iter().find(|point| point.sum.is_some_and(|sum| sum < 1.0)).unwrap();
                            assert_eq!(point.count, 1);
                            assert_eq!(point.explicit_bounds, EGRESS_LATENCY_BUCKETS_SECONDS);
                        }
                        for (metric, bounds, elapsed) in [
                            (connect, EGRESS_LATENCY_BUCKETS_SECONDS.as_slice(), 30.5),
                            (duration, DISCOVERY_REPORT_BUCKETS_SECONDS.as_slice(), 30.5),
                            (duration, DISCOVERY_REPORT_BUCKETS_SECONDS.as_slice(), 120.5),
                        ] {
                            let Data::Histogram(histogram) = find(metric) else { panic!("{metric} histogram") };
                            let point = histogram.data_points.iter().find(|point| point.sum == Some(elapsed)).unwrap();
                            assert_eq!(point.count, 1);
                            assert_eq!(point.explicit_bounds, bounds);
                            let bucket = bounds.partition_point(|bound| *bound < elapsed);
                            assert_eq!(point.bucket_counts[bucket], 1);
                        }
                    }
                    exporters.shutdown().await;
                }).await;
        }
    }
}
