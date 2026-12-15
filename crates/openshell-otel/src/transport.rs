// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connections to OTLP collectors: the HTTP client OTLP/HTTP exporters use,
//! the gRPC channel OTLP/gRPC exporters use, and the TCP and TLS settings
//! they share.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::Uri;
use http::uri::{PathAndQuery, Scheme};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use opentelemetry_http::{HttpClient, HttpError};
use tonic::transport::{Channel, Endpoint};

/// TCP connect deadline for a collector, applied per resolved address.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// TCP keepalive idle time, probe interval, and probe count, so a collector
/// that vanished without a FIN is noticed on an idle connection, in about 30
/// seconds on Linux.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const TCP_KEEPALIVE_RETRIES: u32 = 3;
/// Largest collector response body read.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Per-request export deadline when the environment sets none, as for the
/// SDK's own HTTP clients.
const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// The export deadline from `signal_var` (such as
/// `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT`), else `OTEL_EXPORTER_OTLP_TIMEOUT`,
/// in milliseconds.
pub fn export_timeout(signal_var: &str) -> Duration {
    export_timeout_from(signal_var, |name| std::env::var(name).ok())
}

fn export_timeout_from(signal_var: &str, var: impl Fn(&str) -> Option<String>) -> Duration {
    [signal_var, "OTEL_EXPORTER_OTLP_TIMEOUT"]
        .into_iter()
        .find_map(|name| var(name)?.trim().parse().ok())
        .map_or(DEFAULT_EXPORT_TIMEOUT, Duration::from_millis)
}

/// The URL of `signal_path` (such as `v1/traces`) under `endpoint`, treated
/// as a base URL the way SDKs treat `OTEL_EXPORTER_OTLP_ENDPOINT`. A query
/// string is dropped.
pub fn signal_url(endpoint: &str, signal_path: &str) -> Result<Uri, http::Error> {
    let mut parts = endpoint.parse::<Uri>()?.into_parts();
    let base = parts
        .path_and_query
        .as_ref()
        .map_or("", PathAndQuery::path)
        .trim_end_matches('/');
    parts.path_and_query = Some(format!("{base}/{signal_path}").parse()?);
    Ok(Uri::from_parts(parts)?)
}

/// A Rustls configuration and the settings it was built from.
type BuiltConfig = (Option<Arc<crate::OtlpTls>>, Arc<rustls::ClientConfig>);

/// Connects to a collector over TCP, and over TLS for an `https://` one.
/// Each connection uses the collector's current TLS settings.
#[derive(Clone, Debug)]
pub struct CollectorConnector {
    tcp: HttpConnector,
    tls: Option<crate::ReloadableTls>,
    alpn: &'static [u8],
    config: Arc<Mutex<BuiltConfig>>,
    /// Use TLS whatever the scheme of the URI being dialed, which tonic
    /// gives as `http://` so that it does not add TLS of its own.
    always_tls: bool,
}

impl CollectorConnector {
    fn new(
        tls: Option<&crate::ReloadableTls>,
        alpn: &'static [u8],
        always_tls: bool,
    ) -> Result<Self, crate::TlsError> {
        let settings = tls.map(crate::ReloadableTls::current);
        let config = Self::build(settings.as_deref(), alpn)?;
        let mut tcp = HttpConnector::new();
        tcp.set_connect_timeout(Some(CONNECT_TIMEOUT));
        tcp.set_keepalive(Some(TCP_KEEPALIVE_IDLE));
        tcp.set_keepalive_interval(Some(TCP_KEEPALIVE_INTERVAL));
        tcp.set_keepalive_retries(Some(TCP_KEEPALIVE_RETRIES));
        tcp.set_nodelay(true);
        tcp.enforce_http(false);
        Ok(Self {
            tcp,
            tls: tls.cloned(),
            alpn,
            config: Arc::new(Mutex::new((settings, config))),
            always_tls,
        })
    }

    fn build(
        tls: Option<&crate::OtlpTls>,
        alpn: &[u8],
    ) -> Result<Arc<rustls::ClientConfig>, crate::TlsError> {
        let mut config = crate::OtlpTls::http_config_for(tls)?;
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(Arc::new(config))
    }

    /// The Rustls configuration for the current TLS settings.
    fn current_config(&self) -> Result<Arc<rustls::ClientConfig>, crate::TlsError> {
        let mut config = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tls) = &self.tls {
            let settings = tls.current();
            if !config
                .0
                .as_ref()
                .is_some_and(|built| Arc::ptr_eq(built, &settings))
            {
                *config = (
                    Some(Arc::clone(&settings)),
                    Self::build(Some(&settings), self.alpn)?,
                );
            }
        }
        Ok(Arc::clone(&config.1))
    }
}

type Connection = MaybeHttpsStream<TokioIo<tokio::net::TcpStream>>;
type ConnectError = Box<dyn std::error::Error + Send + Sync>;
type ConnectFuture =
    std::pin::Pin<Box<dyn Future<Output = Result<Connection, ConnectError>> + Send>>;

impl tower_service::Service<Uri> for CollectorConnector {
    type Response = Connection;
    type Error = ConnectError;
    type Future = ConnectFuture;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let uri = if self.always_tls {
            let mut parts = uri.into_parts();
            parts.scheme = Some(Scheme::HTTPS);
            match Uri::from_parts(parts) {
                Ok(uri) => uri,
                Err(error) => return Box::pin(async move { Err(error.into()) }),
            }
        } else {
            uri
        };
        let connect = match self.current_config() {
            Ok(config) => HttpsConnector::from((self.tcp.clone(), config)).call(uri),
            Err(error) => return Box::pin(async move { Err(error.into()) }),
        };
        if self.alpn != b"h2" {
            return connect;
        }
        // HTTP/2 needs the collector to select h2 over TLS, as tonic's own
        // TLS connector requires; plaintext gRPC uses prior knowledge.
        Box::pin(async move {
            let connection = connect.await?;
            if let MaybeHttpsStream::Https(tls) = &connection
                && tls.inner().get_ref().1.alpn_protocol() != Some(b"h2")
            {
                return Err("the collector did not select HTTP/2 (ALPN h2) for gRPC".into());
            }
            Ok(connection)
        })
    }
}

/// A gRPC channel to `endpoint` that connects on first use.
///
/// It uses TLS with `tls` for an `https://` endpoint. Connecting, TLS
/// handshake included, gives up after two seconds. `configure` adjusts
/// the channel's HTTP/2 settings; its TCP settings are the ones every
/// collector connection uses. Fails outside a tokio runtime.
pub fn grpc_channel(
    endpoint: &str,
    tls: Option<&crate::ReloadableTls>,
    configure: impl FnOnce(Endpoint) -> Endpoint,
) -> Result<Channel, crate::SetupError> {
    let invalid = |source| crate::SetupError::InvalidEndpoint {
        endpoint: endpoint.to_string(),
        source,
    };
    let origin = endpoint.parse::<Uri>().map_err(invalid)?;
    tokio::runtime::Handle::try_current().map_err(|_| crate::SetupError::NoRuntime)?;
    let https = origin.scheme() == Some(&Scheme::HTTPS);
    let mut dialed = origin.clone().into_parts();
    dialed.scheme = Some(Scheme::HTTP);
    let dialed = Uri::from_parts(dialed).map_err(|error| crate::SetupError::InvalidSignalUrl {
        endpoint: endpoint.to_string(),
        source: error.into(),
    })?;
    let default = crate::ReloadableTls::default();
    let connector = CollectorConnector::new(https.then(|| tls.unwrap_or(&default)), b"h2", https)?;
    let endpoint = Endpoint::from(dialed)
        .origin(origin)
        .connect_timeout(CONNECT_TIMEOUT);
    Ok(configure(endpoint).connect_with_connector_lazy(connector))
}

/// HTTP client for OTLP/HTTP collectors.
///
/// Requests run on the tokio runtime the client was created in, so SDK
/// exporters can use it from their own export threads.
#[derive(Clone, Debug)]
pub struct OtlpHttpClient {
    client: Client<CollectorConnector, Full<Bytes>>,
    runtime: tokio::runtime::Handle,
    timeout: Duration,
}

impl OtlpHttpClient {
    /// Creates a client bound to the current tokio runtime whose requests
    /// fail after `timeout`. It connects to an `https://` collector with
    /// `tls`; without it, only to `http://` ones. Fails outside a runtime.
    pub fn new(
        tls: Option<&crate::ReloadableTls>,
        timeout: Duration,
    ) -> Result<Self, crate::SetupError> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| crate::SetupError::NoRuntime)?;
        let connector = CollectorConnector::new(tls, b"http/1.1", false)?;
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            runtime,
            timeout,
        })
    }

    /// Sends `request` and returns the response with its body, which fails
    /// the request when it is incomplete or larger than 64 KiB. The request
    /// stops when the timeout passes or the returned future is dropped.
    pub async fn send(
        &self,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let (client, timeout) = (self.client.clone(), self.timeout);
        let mut task = AbortOnDrop(self.runtime.spawn(async move {
            tokio::time::timeout(timeout, async move {
                let response = client.request(request.map(Full::new)).await?;
                let (parts, body) = response.into_parts();
                let body = Limited::new(body, MAX_RESPONSE_BYTES)
                    .collect()
                    .await?
                    .to_bytes();
                Ok(http::Response::from_parts(parts, body))
            })
            .await
            .map_err(|_| HttpError::from(format!("no response within {timeout:?}")))?
        }));
        (&mut task.0).await?
    }
}

/// Aborts the task when dropped, unlike a bare `JoinHandle`, which detaches.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[async_trait::async_trait]
impl HttpClient for OtlpHttpClient {
    async fn send_bytes(
        &self,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<Bytes>, HttpError> {
        self.send(request).await
    }
}

#[cfg(test)]
mod tests {
    use openshell_otel_test_support::{
        AlpnRecorder, OtlpHttpTestServer, OtlpTestServer, ServerTls, SilentTlsListener, TestPki,
    };
    use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _};
    use opentelemetry::trace::{Tracer as _, TracerProvider as _};
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use prost::Message as _;

    use super::*;
    use crate::{OtlpExportConfig, OtlpTarget, Protocol, ServiceName};

    /// A loopback listener that accepts connections and never answers.
    async fn silent_collector() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            #[allow(clippy::collection_is_never_read)]
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        (endpoint, task)
    }

    /// A collector that answers each request with `head` and `body`, then
    /// closes the connection.
    async fn answering_collector(
        head: &'static str,
        body: Vec<u8>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });
        (endpoint, task)
    }

    fn post(endpoint: &str) -> http::Request<Bytes> {
        http::Request::post(signal_url(endpoint, "v1/traces").unwrap())
            .body(Bytes::new())
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requests_fail_after_the_timeout() {
        let (endpoint, collector) = silent_collector().await;
        let client = OtlpHttpClient::new(None, Duration::from_millis(200)).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), client.send(post(&endpoint)))
            .await
            .expect("the client gives up on its own");
        assert!(result.is_err());
        collector.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn truncated_responses_fail() {
        let (endpoint, collector) = answering_collector(
            "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n",
            b"partial".to_vec(),
        )
        .await;
        let client = OtlpHttpClient::new(None, Duration::from_secs(5)).unwrap();
        assert!(client.send(post(&endpoint)).await.is_err());
        collector.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversized_responses_fail() {
        let body = vec![b'x'; MAX_RESPONSE_BYTES + 1];
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
        let (endpoint, collector) = answering_collector(head.leak(), body).await;
        let client = OtlpHttpClient::new(None, Duration::from_secs(5)).unwrap();
        assert!(client.send(post(&endpoint)).await.is_err());
        collector.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandoned_requests_stop() {
        let (endpoint, collector) = silent_collector().await;
        let client = OtlpHttpClient::new(None, Duration::from_mins(1)).unwrap();
        let alive = || {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        };
        let before = alive();
        for _ in 0..3 {
            let abandoned =
                tokio::time::timeout(Duration::from_millis(100), client.send(post(&endpoint)))
                    .await;
            assert!(abandoned.is_err(), "the collector never answers");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            alive() <= before,
            "{} tasks outlived their callers",
            alive() - before
        );
        collector.abort();
    }

    fn http_target(endpoint: &str) -> OtlpTarget {
        OtlpTarget::new(&OtlpExportConfig {
            endpoint,
            service_name: ServiceName::Fixed("openshell-test"),
            service_version: None,
            resource_attributes: Vec::new(),
        })
        .unwrap()
        .with_protocol(Protocol::HttpProtobuf)
    }

    fn tls_target(
        endpoint: &str,
        protocol: Protocol,
        tls: impl Into<crate::ReloadableTls>,
    ) -> OtlpTarget {
        OtlpTarget::new(&OtlpExportConfig {
            endpoint,
            service_name: ServiceName::Fixed("openshell-test"),
            service_version: None,
            resource_attributes: Vec::new(),
        })
        .unwrap()
        .with_protocol(protocol)
        .with_tls(tls)
    }

    /// Exports one span through `target` and reports whether it was delivered.
    async fn delivered(target: OtlpTarget) -> bool {
        let provider = target.tracer_provider().expect("tracer provider");
        provider.tracer("test").in_span("tls-span", |_| {});
        tokio::task::spawn_blocking(move || provider.force_flush().is_ok())
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_verify_the_collector_ca_and_present_a_client_certificate() {
        let pki = TestPki::generate();
        let tls = crate::OtlpTls::from_pem(
            Some(pki.ca_pem.as_bytes()),
            Some((
                pki.client.cert_pem.as_bytes(),
                pki.client.key_pem.as_bytes(),
            )),
        )
        .unwrap();

        let grpc = OtlpTestServer::start_with_tls(&ServerTls::mutual(&pki)).await;
        assert!(delivered(tls_target(grpc.endpoint(), Protocol::Grpc, tls.clone())).await);
        assert_eq!(grpc.shutdown().await.spans.len(), 1);

        let mut http = OtlpHttpTestServer::start_with_tls(&ServerTls::mutual(&pki)).await;
        assert!(delivered(tls_target(http.endpoint(), Protocol::HttpProtobuf, tls)).await);
        assert_eq!(http.next_export().await.path, "/v1/traces");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_fail_without_the_collector_ca_or_a_required_client_certificate() {
        let pki = TestPki::generate();
        let ca_only = crate::OtlpTls::from_pem(Some(pki.ca_pem.as_bytes()), None).unwrap();
        for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
            for (tls, server, case) in [
                (
                    crate::OtlpTls::default(),
                    ServerTls::server_only(&pki),
                    "platform roots do not trust the collector",
                ),
                (
                    ca_only.clone(),
                    ServerTls::mutual(&pki),
                    "the collector requires a client certificate",
                ),
            ] {
                let delivered = match protocol {
                    Protocol::Grpc => {
                        let collector = OtlpTestServer::start_with_tls(&server).await;
                        delivered(tls_target(collector.endpoint(), protocol, tls)).await
                    }
                    Protocol::HttpProtobuf => {
                        let collector = OtlpHttpTestServer::start_with_tls(&server).await;
                        delivered(tls_target(collector.endpoint(), protocol, tls)).await
                    }
                };
                assert!(!delivered, "{protocol:?}: {case}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_exporter_connects_with_replaced_tls_settings() {
        let (old, new) = (TestPki::generate(), TestPki::generate());
        let tls_of = |pki: &TestPki| {
            crate::OtlpTls::from_pem(
                Some(pki.ca_pem.as_bytes()),
                Some((
                    pki.client.cert_pem.as_bytes(),
                    pki.client.key_pem.as_bytes(),
                )),
            )
            .unwrap()
        };
        let export = |provider: opentelemetry_sdk::trace::SdkTracerProvider| async move {
            provider.tracer("test").in_span("tls-span", |_| {});
            tokio::task::spawn_blocking(move || provider.force_flush().is_ok())
                .await
                .unwrap()
        };
        for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
            let (tls, replace) = crate::ReloadableTls::replaceable(tls_of(&old));
            let grpc = OtlpTestServer::start_with_tls(&ServerTls::mutual(&new)).await;
            let http = OtlpHttpTestServer::start_with_tls(&ServerTls::mutual(&new)).await;
            let endpoint = match protocol {
                Protocol::Grpc => grpc.endpoint(),
                Protocol::HttpProtobuf => http.endpoint(),
            };
            let provider = tls_target(endpoint, protocol, tls)
                .tracer_provider()
                .unwrap();
            assert!(
                !export(provider.clone()).await,
                "{protocol:?}: old settings"
            );
            replace(tls_of(&new));
            assert!(export(provider).await, "{protocol:?}: replaced settings");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exports_fail_when_the_certificate_does_not_name_the_host() {
        let pki = TestPki::generate();
        let tls = crate::OtlpTls::from_pem(Some(pki.ca_pem.as_bytes()), None).unwrap();
        let by_address = |endpoint: &str| endpoint.replace("localhost", "127.0.0.1");

        let grpc = OtlpTestServer::start_with_tls(&ServerTls::server_only(&pki)).await;
        assert!(delivered(tls_target(grpc.endpoint(), Protocol::Grpc, tls.clone())).await);
        assert!(
            !delivered(tls_target(
                &by_address(grpc.endpoint()),
                Protocol::Grpc,
                tls.clone()
            ))
            .await
        );

        let http = OtlpHttpTestServer::start_with_tls(&ServerTls::server_only(&pki)).await;
        assert!(
            delivered(tls_target(
                http.endpoint(),
                Protocol::HttpProtobuf,
                tls.clone()
            ))
            .await
        );
        let endpoint = by_address(http.endpoint());
        assert!(!delivered(tls_target(&endpoint, Protocol::HttpProtobuf, tls)).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn collector_connections_offer_the_alpn_protocol_of_their_transport() {
        let pki = TestPki::generate();
        let tls = crate::ReloadableTls::fixed(
            crate::OtlpTls::from_pem(Some(pki.ca_pem.as_bytes()), None).unwrap(),
        );
        let mut collector = AlpnRecorder::start().await;

        let next_offer = async |collector: &mut AlpnRecorder| {
            tokio::time::timeout(Duration::from_secs(10), collector.next_offer())
                .await
                .expect("the collector sees a TLS handshake")
        };

        let channel = grpc_channel(collector.endpoint(), Some(&tls), |endpoint| endpoint).unwrap();
        let grpc = tokio::spawn(async move {
            use tower_service::Service as _;
            let mut channel = channel;
            std::future::poll_fn(|cx| channel.poll_ready(cx)).await?;
            channel
                .call(http::Request::new(tonic::body::Body::empty()))
                .await
        });
        assert_eq!(next_offer(&mut collector).await, [b"h2".to_vec()]);
        grpc.abort();

        let client = OtlpHttpClient::new(Some(&tls), Duration::from_secs(5)).unwrap();
        let request = post(collector.endpoint());
        let http = tokio::spawn(async move { client.send(request).await });
        assert_eq!(next_offer(&mut collector).await, [b"http/1.1".to_vec()]);
        http.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grpc_connections_need_the_collector_to_select_h2() {
        let pki = TestPki::generate();
        let tls = crate::ReloadableTls::fixed(
            crate::OtlpTls::from_pem(Some(pki.ca_pem.as_bytes()), None).unwrap(),
        );
        for (transport, alpn, selected, connects) in [
            (b"h2".as_slice(), [b"h2".as_slice()].as_slice(), true, true),
            (b"h2", &[], false, false),
            (b"http/1.1", &[], false, true),
        ] {
            let collector = SilentTlsListener::start(&ServerTls::server_only(&pki), alpn).await;
            let mut connector = CollectorConnector::new(Some(&tls), transport, true).unwrap();
            let dialed = collector.endpoint().replace("https://", "http://");
            let connected = tokio::time::timeout(
                Duration::from_secs(10),
                tower_service::Service::call(&mut connector, dialed.parse().unwrap()),
            )
            .await
            .expect("the handshake completes");
            assert_eq!(
                connected.is_ok(),
                connects,
                "{} with the collector selecting h2: {selected}",
                String::from_utf8_lossy(transport)
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grpc_connections_give_up_on_a_stalled_tls_handshake() {
        let (endpoint, collector) = silent_collector().await;
        let endpoint = endpoint.replace("http://", "https://");
        let channel = grpc_channel(&endpoint, None, |endpoint| endpoint).unwrap();
        let call = tokio::spawn(async move {
            use tower_service::Service as _;
            let mut channel = channel;
            std::future::poll_fn(|cx| channel.poll_ready(cx)).await?;
            channel
                .call(http::Request::new(tonic::body::Body::empty()))
                .await
        });
        let result = tokio::time::timeout(Duration::from_secs(10), call)
            .await
            .expect("the connection attempt gives up on its own");
        assert!(result.unwrap().is_err());
        collector.abort();
    }

    #[test]
    fn export_timeouts_prefer_the_signal_variable() {
        const SIGNAL: &str = "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT";
        const GENERIC: &str = "OTEL_EXPORTER_OTLP_TIMEOUT";
        for (vars, expected) in [
            (vec![(SIGNAL, "30000")], Duration::from_secs(30)),
            (vec![(GENERIC, "20000")], Duration::from_secs(20)),
            (
                vec![(SIGNAL, "30000"), (GENERIC, "20000")],
                Duration::from_secs(30),
            ),
            (
                vec![(SIGNAL, "soon"), (GENERIC, "20000")],
                Duration::from_secs(20),
            ),
            (vec![], DEFAULT_EXPORT_TIMEOUT),
            (vec![(SIGNAL, " 1500 ")], Duration::from_millis(1500)),
        ] {
            let lookup = |name: &str| {
                vars.iter()
                    .find(|(var, _)| *var == name)
                    .map(|(_, value)| (*value).to_string())
            };
            assert_eq!(export_timeout_from(SIGNAL, lookup), expected, "{vars:?}");
        }
    }

    #[test]
    fn signal_urls_extend_the_endpoint_path() {
        for (endpoint, url) in [
            ("http://collector:4318", "http://collector:4318/v1/traces"),
            ("http://collector:4318/", "http://collector:4318/v1/traces"),
            ("https://host/prefix", "https://host/prefix/v1/traces"),
            ("https://host/prefix/", "https://host/prefix/v1/traces"),
            ("http://host:4318/p?key=v", "http://host:4318/p/v1/traces"),
        ] {
            assert_eq!(signal_url(endpoint, "v1/traces").unwrap().to_string(), url);
        }
        assert!(signal_url("not a uri", "v1/traces").is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn trace_provider_exports_over_http_from_the_batch_thread() {
        let mut collector = OtlpHttpTestServer::start().await;
        let provider = http_target(collector.endpoint())
            .with_headers(crate::parse_otlp_headers("x-mlflow-experiment-id=7"))
            .tracer_provider()
            .unwrap();
        provider.tracer("test").in_span("http-span", |_| {});
        let flush = tokio::task::spawn_blocking(move || provider.force_flush());

        let export = collector.next_export().await;
        assert_eq!(export.method, http::Method::POST);
        assert_eq!(export.headers["x-mlflow-experiment-id"], "7");
        assert_eq!(export.path, "/v1/traces");
        assert_eq!(
            export.headers[http::header::CONTENT_TYPE],
            "application/x-protobuf"
        );
        let request = ExportTraceServiceRequest::decode(export.body).unwrap();
        let span = &request.resource_spans[0].scope_spans[0].spans[0];
        assert_eq!(span.name, "http-span");
        flush.await.unwrap().expect("flush succeeds");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn log_exporter_sends_headers_over_http_from_a_blocking_thread() {
        crate::test_environment::Environment::new()
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_TRACES_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
            .run_async(async {
                let mut collector = OtlpHttpTestServer::start().await;
                let exporter = http_target(collector.endpoint())
                    .with_headers(crate::parse_otlp_headers(
                        "authorization=Bearer%20token,x-token=abc%252F",
                    ))
                    .log_exporter()
                    .unwrap();
                let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
                    .with_simple_exporter(exporter)
                    .build();
                let emit = tokio::task::spawn_blocking(move || {
                    let logger = provider.logger("test");
                    let mut record = logger.create_log_record();
                    record.set_body(AnyValue::from("ocsf-event"));
                    logger.emit(record);
                });

                let export = collector.next_export().await;
                assert_eq!(export.path, "/v1/logs");
                assert_eq!(export.headers["authorization"], "Bearer token");
                assert_eq!(export.headers["x-token"], "abc%2F", "decoded exactly once");
                let request = ExportLogsServiceRequest::decode(export.body).unwrap();
                let record = &request.resource_logs[0].scope_logs[0].log_records[0];
                assert!(format!("{:?}", record.body).contains("ocsf-event"));
                emit.await.unwrap();
            })
            .await;
    }
}
