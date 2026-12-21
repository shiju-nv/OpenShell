// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use envoy_proxy_dynamic_modules_rust_sdk::{envoy_log_info, envoy_log_warn};
use openshell_core::proto::WatchServiceRoutesRequest;
use openshell_sdk::{ClientConfig, ClientIdentity, OpenShellClient, SdkError};
use tonic::{Code, Status};

use crate::cache::RouteRegistry;
use crate::config::ProxyConfig;

/// Kept by the filter configuration and its draining connections. The last
/// owner stops subscriptions and releases readiness before a replacement binds.
pub struct DiscoveryWorker {
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for DiscoveryWorker {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Bind readiness before accepting an Envoy configuration.
///
/// A reload sharing
/// a draining configuration's address is rejected rather than reporting the
/// old configuration's readiness for a worker that never subscribed.
pub fn spawn_background(
    cfg: ProxyConfig,
    registry: Arc<RouteRegistry>,
) -> std::io::Result<DiscoveryWorker> {
    let listener = cfg
        .readiness_address
        .map(std::net::TcpListener::bind)
        .transpose()?;
    if let Some(listener) = &listener {
        listener.set_nonblocking(true)?;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    let thread = std::thread::Builder::new()
        .name("openshell-discovery".into())
        .spawn(move || {
            rt.block_on(async move {
                tokio::select! {
                    _ = cancelled => {},
                    () = run_background(cfg, registry, listener) => {},
                }
            });
        })?;
    Ok(DiscoveryWorker {
        cancel: Some(cancel),
        thread: Some(thread),
    })
}

async fn run_background(
    cfg: ProxyConfig,
    registry: Arc<RouteRegistry>,
    listener: Option<std::net::TcpListener>,
) {
    let sweep_registry = registry.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        loop {
            interval.tick().await;
            let revoked = sweep_registry.sweep_expired();
            if revoked > 0 {
                envoy_log_info!(
                    "openshell-service-router-envoy: expired {} active connection(s)",
                    revoked
                );
            }
        }
    });
    if let Some(listener) = listener {
        let listener =
            tokio::net::TcpListener::from_std(listener).expect("nonblocking readiness listener");
        let health_registry = registry.clone();
        tokio::spawn(async move {
            serve_readiness(|| listener.accept(), health_registry).await;
        });
    }
    let mut subscriptions = tokio::task::JoinSet::new();
    for scope in cfg.subscriptions() {
        subscriptions.spawn(run_loop(scope, registry.clone()));
    }
    while let Some(result) = subscriptions.join_next().await {
        if let Err(error) = result {
            envoy_log_warn!(
                "openshell-service-router-envoy: discovery task stopped: {}",
                error
            );
        }
    }
}

async fn serve_readiness<A, F>(mut accept: A, health_registry: Arc<RouteRegistry>)
where
    A: FnMut() -> F,
    F: Future<Output = std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>>,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let (mut stream, _) = match accept().await {
            Ok(connection) => connection,
            Err(error) => {
                envoy_log_warn!(
                    "openshell-service-router-envoy: readiness accept failed: {}",
                    error
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        openshell_core::net::set_tcp_nodelay_best_effort(&stream);
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let registry = health_registry.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut request = [0u8; 1024];
            if !matches!(tokio::time::timeout(Duration::from_secs(2), stream.read(&mut request)).await, Ok(Ok(n)) if n > 0)
            {
                return;
            }
            let response = if registry.is_ready() {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".as_slice()
            } else {
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
            };
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.write_all(response)).await;
        });
    }
}

async fn read_file(path: &Path) -> Result<Vec<u8>, Status> {
    use tokio::io::AsyncReadExt as _;
    const MAX_BYTES: usize = 1024 * 1024;
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if !file
        .metadata()
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?
        .is_file()
    {
        return Err(Status::invalid_argument("credential file must be regular"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| Status::unavailable("credential file unavailable"))?;
    if bytes.len() > MAX_BYTES {
        return Err(Status::invalid_argument("credential file too large"));
    }
    Ok(bytes)
}

async fn client_identity_paths(cert: &Path, key: &Path) -> Result<(PathBuf, PathBuf), Status> {
    if let (Some(parent), Some(cert_name), Some(key_name)) =
        (cert.parent(), cert.file_name(), key.file_name())
        && key.parent() == Some(parent)
    {
        match tokio::fs::read_link(parent.join("..data")).await {
            Ok(generation) => {
                // Kubernetes publishes immutable Secret generations by switching
                // ..data. Resolve it once so both reads use the same generation.
                let directory = parent.join(generation);
                return Ok((directory.join(cert_name), directory.join(key_name)));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Status::unavailable("credential generation unavailable")),
        }
    }
    Ok((cert.to_owned(), key.to_owned()))
}

async fn connect_client(cfg: &ProxyConfig) -> Result<OpenShellClient, Status> {
    let mut client_cfg = ClientConfig::new(&cfg.gateway_endpoint);
    if let Some(path) = &cfg.gateway_ca {
        client_cfg.ca_cert = Some(read_file(path).await?);
    }
    if let (Some(cert), Some(key)) = (&cfg.discovery_client_cert, &cfg.discovery_client_key) {
        let (cert, key) = client_identity_paths(cert, key).await?;
        client_cfg.client_identity = Some(ClientIdentity::new(
            read_file(&cert).await?,
            read_file(&key).await?,
        ));
    }
    OpenShellClient::connect(client_cfg)
        .await
        .map_err(|error| match error {
            SdkError::Tls { .. } => Status::unauthenticated("discovery credential rejected"),
            SdkError::InvalidConfig { .. } => {
                Status::invalid_argument("invalid discovery client configuration")
            }
            _ => Status::unavailable("gateway connection failed"),
        })
}

fn classify_watch_error(error: Status) -> Status {
    if SdkError::from_status(error.clone()).is_definitive_transport_error() {
        Status::data_loss("discovery transport rejected credentials or returned invalid data")
    } else {
        error
    }
}

async fn consume_once(
    cfg: &ProxyConfig,
    registry: &RouteRegistry,
    mut accepted_snapshot: impl FnMut(),
) -> Result<(), Status> {
    let client = connect_client(cfg).await?;
    let mut grpc = client.raw_service_discovery();
    // The watch's first message is a full snapshot. Avoid collecting it twice.
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        grpc.watch_service_routes(WatchServiceRoutesRequest {
            workspace_scope: Some(cfg.selection()),
        }),
    )
    .await
    .map_err(|_| Status::deadline_exceeded("watch initialization timeout"))?
    .map_err(classify_watch_error)?
    .into_inner();

    loop {
        let message = tokio::time::timeout(Duration::from_secs(70), stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("watch stalled"))?
            .map_err(classify_watch_error)?;
        let Some(message) = message else {
            return Ok(());
        };
        let snapshot = message
            .snapshot
            .ok_or_else(|| Status::data_loss("snapshot missing"))?;
        registry
            .replace_snapshot(snapshot, cfg)
            .map_err(Status::data_loss)?;
        accepted_snapshot();
    }
}

/// Hard errors withdraw only this subscription; transient failures keep its view.
pub fn handle_discovery_error(
    cfg: &ProxyConfig,
    registry: &RouteRegistry,
    code: Code,
) -> Option<usize> {
    matches!(
        code,
        Code::NotFound
            | Code::PermissionDenied
            | Code::Unauthenticated
            | Code::InvalidArgument
            | Code::FailedPrecondition
            | Code::DataLoss
    )
    .then(|| registry.clear_and_revoke(cfg))
}

async fn run_loop(cfg: ProxyConfig, registry: Arc<RouteRegistry>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match consume_once(&cfg, &registry, || backoff = Duration::from_secs(1)).await {
            Ok(()) => {}
            Err(err) => {
                if let Some(revoked) = handle_discovery_error(&cfg, &registry, err.code()) {
                    envoy_log_warn!(
                        "openshell-service-router-envoy: hard discovery error ({:?}), cleared subscription and revoked {} connection(s)",
                        err.code(),
                        revoked
                    );
                } else {
                    envoy_log_warn!(
                        "openshell-service-router-envoy: transient discovery error ({:?}): {}",
                        err.code(),
                        err.message()
                    );
                }
            }
        }
        // Empty clean streams also back off. Any accepted snapshot resets the
        // delay, so a healthy long-running watch reconnects promptly.
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use openshell_core::proto::{
        DiscoveredServiceRoute, GetServiceRouteSnapshotRequest, GetServiceRouteSnapshotResponse,
        ServiceRouteEndpoint, ServiceRouteSnapshot, WatchServiceRoutesResponse,
        service_discovery_server::{ServiceDiscovery, ServiceDiscoveryServer},
    };
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa};
    use std::{
        os::unix::fs::symlink,
        pin::Pin,
        sync::{
            Mutex,
            atomic::{AtomicU64, Ordering},
        },
        task::{Context, Poll},
    };
    use tonic::{Request, Response};

    struct Scheduler(Arc<AtomicU64>);

    impl envoy_proxy_dynamic_modules_rust_sdk::EnvoyNetworkFilterScheduler for Scheduler {
        fn commit(&self, _: u64) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn populated_registry(config: &ProxyConfig) -> (Arc<RouteRegistry>, Arc<AtomicU64>) {
        let registry = Arc::new(RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1));
        let expiry = openshell_core::time::timestamp_from_millis(
            i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap()
                + 10_000,
        )
        .unwrap();
        registry
            .replace_snapshot(
                ServiceRouteSnapshot {
                    revision: "initial".into(),
                    routes: vec![DiscoveredServiceRoute {
                        workspace: "default".into(),
                        sandbox: "demo".into(),
                        name: "web".into(),
                        hostname: "demo.example.com".into(),
                        installation_version: "owner".into(),
                        endpoint: Some(ServiceRouteEndpoint {
                            host: "10.0.0.1".into(),
                            port: 9443,
                        }),
                        expires_at: Some(expiry),
                        ..Default::default()
                    }],
                },
                config,
            )
            .unwrap();
        let revoked = Arc::new(AtomicU64::new(0));
        let scheduled = revoked.clone();
        registry
            .checkout_and_register(1, "demo.example.com", || Box::new(Scheduler(scheduled)))
            .unwrap();
        (registry, revoked)
    }

    #[tokio::test]
    async fn network_outages_retain_routes_and_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let pki = crate::test_pki::TestPki::new();
        let config = ProxyConfig::parse_and_validate(
            &serde_json::to_vec(&pki.config(address.port())).unwrap(),
        )
        .unwrap();
        let (registry, revoked) = populated_registry(&config);
        let error = consume_once(&config, &registry, || {}).await.unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(
            handle_discovery_error(&config, &registry, error.code()),
            None
        );
        assert_eq!(revoked.load(Ordering::SeqCst), 0);
        assert!(registry.is_ready());
    }

    struct LifecycleDiscovery(tokio::sync::mpsc::UnboundedSender<&'static str>);
    struct LifecycleStream {
        events: tokio::sync::mpsc::UnboundedSender<&'static str>,
        initial: bool,
    }

    impl tokio_stream::Stream for LifecycleStream {
        type Item = Result<WatchServiceRoutesResponse, Status>;
        fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if std::mem::take(&mut self.initial) {
                Poll::Ready(Some(Ok(WatchServiceRoutesResponse {
                    snapshot: Some(ServiceRouteSnapshot {
                        routes: vec![],
                        revision: "ready".into(),
                    }),
                })))
            } else {
                Poll::Pending
            }
        }
    }
    impl Drop for LifecycleStream {
        fn drop(&mut self) {
            let _ = self.events.send("closed");
        }
    }

    #[tonic::async_trait]
    impl ServiceDiscovery for LifecycleDiscovery {
        async fn get_service_route_snapshot(
            &self,
            _: Request<GetServiceRouteSnapshotRequest>,
        ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
            Err(Status::unimplemented("watch only"))
        }
        type WatchServiceRoutesStream = LifecycleStream;
        async fn watch_service_routes(
            &self,
            _: Request<WatchServiceRoutesRequest>,
        ) -> Result<Response<LifecycleStream>, Status> {
            let _ = self.0.send("opened");
            Ok(Response::new(LifecycleStream {
                events: self.0.clone(),
                initial: true,
            }))
        }
    }

    async fn readiness_status(address: std::net::SocketAddr) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut connection = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        connection
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        connection.read_to_string(&mut response).await.unwrap();
        response
    }

    struct EmptyDiscovery(tokio::sync::mpsc::UnboundedSender<()>);

    #[tonic::async_trait]
    impl ServiceDiscovery for EmptyDiscovery {
        async fn get_service_route_snapshot(
            &self,
            _: Request<GetServiceRouteSnapshotRequest>,
        ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
            Err(Status::unimplemented("watch only"))
        }
        type WatchServiceRoutesStream =
            tokio_stream::Empty<Result<WatchServiceRoutesResponse, Status>>;
        async fn watch_service_routes(
            &self,
            _: Request<WatchServiceRoutesRequest>,
        ) -> Result<Response<Self::WatchServiceRoutesStream>, Status> {
            let _ = self.0.send(());
            Ok(Response::new(tokio_stream::empty()))
        }
    }

    #[tokio::test]
    async fn empty_clean_watch_ends_back_off_before_reconnecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let pki = crate::test_pki::TestPki::new();
        let tls = pki.server_tls();
        let service = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(ServiceDiscoveryServer::new(EmptyDiscovery(events)))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let cfg = ProxyConfig::parse_and_validate(
            serde_json::to_vec(&pki.config(address.port()))
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let registry = Arc::new(RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1));
        let worker = spawn_background(cfg, registry).unwrap();
        tokio::time::timeout(Duration::from_secs(3), observed.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), observed.recv())
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), observed.recv())
            .await
            .unwrap()
            .unwrap();
        drop(worker);
        service.abort();
    }

    #[tokio::test]
    async fn readiness_recovers_after_an_accept_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let pki = crate::test_pki::TestPki::new();
        let cfg =
            ProxyConfig::parse_and_validate(&serde_json::to_vec(&pki.config(1)).unwrap()).unwrap();
        let registry = Arc::new(RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1));
        registry
            .replace_snapshot(
                ServiceRouteSnapshot {
                    revision: "ready".into(),
                    routes: vec![],
                },
                &cfg,
            )
            .unwrap();
        let task = tokio::spawn(async move {
            let fail = std::sync::atomic::AtomicBool::new(true);
            serve_readiness(
                || async {
                    if fail.swap(false, Ordering::SeqCst) {
                        Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
                    } else {
                        listener.accept().await
                    }
                },
                registry,
            )
            .await;
        });
        let response = tokio::time::timeout(Duration::from_secs(3), readiness_status(address))
            .await
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        task.abort();
    }

    #[test]
    fn wrapped_transient_tls_errors_preserve_routes_and_connections() {
        let pki = crate::test_pki::TestPki::new();
        let cfg =
            ProxyConfig::parse_and_validate(&serde_json::to_vec(&pki.config(1)).unwrap()).unwrap();
        for alert in [
            rustls::AlertDescription::InternalError,
            rustls::AlertDescription::HandshakeFailure,
        ] {
            let (registry, revoked) = populated_registry(&cfg);
            let error = std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(alert),
            );
            let status = classify_watch_error(Status::from_error(Box::new(error)));
            assert_eq!(handle_discovery_error(&cfg, &registry, status.code()), None);
            assert_eq!(revoked.load(Ordering::SeqCst), 0);
            assert!(registry.is_ready());
        }
    }

    #[tokio::test]
    async fn draining_filters_keep_the_watch_until_last_owner_and_release_readiness() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let pki = crate::test_pki::TestPki::new();
        let tls = pki.server_tls();
        let service = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(ServiceDiscoveryServer::new(LifecycleDiscovery(events)))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let readiness = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let readiness_address = readiness.local_addr().unwrap();
        drop(readiness);
        let mut config = pki.config(address.port());
        config["readiness_address"] = readiness_address.to_string().into();
        let config =
            ProxyConfig::parse_and_validate(&serde_json::to_vec(&config).unwrap()).unwrap();
        let registry = Arc::new(RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1));
        let owner = Arc::new(spawn_background(config.clone(), registry.clone()).unwrap());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap(),
            Some("opened")
        );
        let draining_filter = owner.clone();
        drop(owner);
        assert!(
            spawn_background(config.clone(), registry.clone()).is_err(),
            "a conflicting readiness bind must reject the replacement configuration"
        );
        assert!(
            observed.try_recv().is_err(),
            "draining filters retain their watch"
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !registry.is_ready() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            readiness_status(readiness_address)
                .await
                .starts_with("HTTP/1.1 200")
        );
        drop(draining_filter);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap(),
            Some("closed")
        );
        let replacement_registry =
            Arc::new(RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1));
        let replacement = spawn_background(config.clone(), replacement_registry.clone()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap(),
            Some("opened")
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !replacement_registry.is_ready() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(replacement_registry.is_ready());
        registry.clear_and_revoke(&config);
        assert!(!registry.is_ready());
        assert!(
            readiness_status(readiness_address)
                .await
                .starts_with("HTTP/1.1 200"),
            "replacement readiness uses its own route view"
        );
        drop(replacement);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap(),
            Some("closed")
        );
        service.abort();
    }

    struct Discovery(Arc<Mutex<Vec<Vec<u8>>>>);

    #[tonic::async_trait]
    impl ServiceDiscovery for Discovery {
        async fn get_service_route_snapshot(
            &self,
            _: Request<GetServiceRouteSnapshotRequest>,
        ) -> Result<Response<GetServiceRouteSnapshotResponse>, Status> {
            Err(Status::unimplemented("watch only"))
        }

        type WatchServiceRoutesStream =
            tokio_stream::Iter<std::array::IntoIter<Result<WatchServiceRoutesResponse, Status>, 1>>;

        async fn watch_service_routes(
            &self,
            request: Request<WatchServiceRoutesRequest>,
        ) -> Result<Response<Self::WatchServiceRoutesStream>, Status> {
            let certificates = request.peer_certs().expect("mTLS client certificate");
            self.0.lock().unwrap().push(certificates[0].to_vec());
            // A normal gateway also ends each bounded watch, causing reconnect.
            Ok(Response::new(tokio_stream::iter([Ok(
                WatchServiceRoutesResponse {
                    snapshot: Some(ServiceRouteSnapshot {
                        routes: vec![],
                        revision: "ready".into(),
                    }),
                },
            )])))
        }
    }

    #[tokio::test]
    async fn secret_rotation_between_reads_keeps_one_identity_generation() {
        let directory = tempfile::tempdir().unwrap();
        for generation in ["v1", "v2"] {
            let path = directory.path().join(generation);
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("tls.crt"), format!("cert-{generation}")).unwrap();
            std::fs::write(path.join("tls.key"), format!("key-{generation}")).unwrap();
        }
        symlink("v1", directory.path().join("..data")).unwrap();
        symlink("..data/tls.crt", directory.path().join("tls.crt")).unwrap();
        symlink("..data/tls.key", directory.path().join("tls.key")).unwrap();

        let public_cert = directory.path().join("tls.crt");
        let public_key = directory.path().join("tls.key");
        let (cert, key) = client_identity_paths(&public_cert, &public_key)
            .await
            .unwrap();
        assert_eq!(read_file(&cert).await.unwrap(), b"cert-v1");
        symlink("v2", directory.path().join("..data-next")).unwrap();
        std::fs::rename(
            directory.path().join("..data-next"),
            directory.path().join("..data"),
        )
        .unwrap();
        assert_eq!(read_file(&key).await.unwrap(), b"key-v1");

        // Removing the old generation during a read is retryable, not an
        // authentication rejection that withdraws routes.
        std::fs::remove_dir_all(directory.path().join("v1")).unwrap();
        assert_eq!(read_file(&key).await.unwrap_err().code(), Code::Unavailable);
        let (cert, key) = client_identity_paths(&public_cert, &public_key)
            .await
            .unwrap();
        assert_eq!(read_file(&cert).await.unwrap(), b"cert-v2");
        assert_eq!(read_file(&key).await.unwrap(), b"key-v2");
    }

    #[tokio::test]
    async fn reconnect_presents_the_renewed_projected_client_certificate() {
        openshell_crypto::tls::ensure_default_provider();
        let directory = tempfile::tempdir().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer_key = openshell_crypto::pki::generate_keypair().unwrap();
        let issuer = openshell_crypto::pki::self_signed(params, &issuer_key).unwrap();
        let server_key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server =
            openshell_crypto::pki::signed_by(params, &server_key, &issuer, &issuer_key).unwrap();
        std::fs::write(directory.path().join("ca.crt"), issuer.pem()).unwrap();

        let mut expected = Vec::new();
        for generation in ["v1", "v2"] {
            let path = directory.path().join(generation);
            std::fs::create_dir(&path).unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name.push(DnType::CommonName, "router");
            params
                .distinguished_name
                .push(DnType::OrganizationalUnitName, "discovery");
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let key = openshell_crypto::pki::generate_keypair().unwrap();
            let cert =
                openshell_crypto::pki::signed_by(params, &key, &issuer, &issuer_key).unwrap();
            expected.push(cert.der().to_vec());
            std::fs::write(path.join("tls.crt"), cert.pem()).unwrap();
            std::fs::write(path.join("tls.key"), key.serialize_pem().unwrap()).unwrap();
        }
        symlink("v1", directory.path().join("..data")).unwrap();
        symlink("..data/tls.crt", directory.path().join("tls.crt")).unwrap();
        symlink("..data/tls.key", directory.path().join("tls.key")).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let tls = tonic::transport::ServerTlsConfig::new()
            .identity(tonic::transport::Identity::from_pem(
                server.pem(),
                server_key.serialize_pem().unwrap(),
            ))
            .client_ca_root(tonic::transport::Certificate::from_pem(issuer.pem()));
        let service = ServiceDiscoveryServer::new(Discovery(observed.clone()));
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(service)
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let config = ProxyConfig::parse_and_validate(
            serde_json::to_string(&serde_json::json!({
                "gateway_endpoint": format!("https://localhost:{}", address.port()),
                "workspaces": ["default"],
                "gateway_ca": directory.path().join("ca.crt"),
                "discovery_client_cert": directory.path().join("tls.crt"),
                "discovery_client_key": directory.path().join("tls.key"),
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let registry = RouteRegistry::new(10, 10, Duration::from_secs(15), true, 1);
        tokio::time::timeout(
            Duration::from_secs(10),
            consume_once(&config, &registry, || {}),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(registry.is_ready());
        // Match cert-manager Secret projection: atomically replace ..data.
        symlink("v2", directory.path().join("..data-next")).unwrap();
        std::fs::rename(
            directory.path().join("..data-next"),
            directory.path().join("..data"),
        )
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(10),
            consume_once(&config, &registry, || {}),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(registry.is_ready());
        assert_eq!(*observed.lock().unwrap(), expected);

        // A projected identity from an untrusted issuer is a definitive
        // rejection, even if the TLS alert arrives with the first RPC.
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let rogue_key = openshell_crypto::pki::generate_keypair().unwrap();
        let rogue_ca = openshell_crypto::pki::self_signed(params, &rogue_key).unwrap();
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let rejected =
            openshell_crypto::pki::signed_by(params, &key, &rogue_ca, &rogue_key).unwrap();
        std::fs::write(directory.path().join("v2/tls.crt"), rejected.pem()).unwrap();
        std::fs::write(
            directory.path().join("v2/tls.key"),
            key.serialize_pem().unwrap(),
        )
        .unwrap();
        let (registry, revoked) = populated_registry(&config);
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            consume_once(&config, &registry, || {}),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            matches!(error.code(), Code::Unauthenticated | Code::DataLoss),
            "{error:?}"
        );
        assert_eq!(
            handle_discovery_error(&config, &registry, error.code()),
            Some(1)
        );
        assert_eq!(revoked.load(Ordering::SeqCst), 1);
        assert!(!registry.is_ready());
    }
}
