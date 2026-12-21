// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod support;

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openshell_core::proto::{
    DiscoveredServiceRoute, GetServiceRouteSnapshotRequest, GetServiceRouteSnapshotResponse,
    ServiceRouteEndpoint, ServiceRouteSnapshot, WatchServiceRoutesRequest,
    WatchServiceRoutesResponse,
    service_discovery_server::{ServiceDiscovery, ServiceDiscoveryServer},
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_stream::{StreamExt as _, wrappers::BroadcastStream};
use tonic::{Request, Response, Status};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn client_hello(host: &str) -> Vec<u8> {
    let config = openshell_crypto::tls::client_builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), host.to_owned().try_into().unwrap())
            .unwrap();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    bytes
}

#[derive(Clone)]
struct Discovery {
    current: Arc<Mutex<ServiceRouteSnapshot>>,
    tx: broadcast::Sender<std::result::Result<ServiceRouteSnapshot, Status>>,
    identities: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Discovery {
    fn publish(&self, snapshot: ServiceRouteSnapshot) {
        *self.current.lock().unwrap() = snapshot.clone();
        let _ = self.tx.send(Ok(snapshot));
    }

    fn reconnect(&self) {
        let _ = self.tx.send(Err(Status::unavailable("fixture reconnect")));
    }
}

#[tonic::async_trait]
impl ServiceDiscovery for Discovery {
    async fn get_service_route_snapshot(
        &self,
        _: Request<GetServiceRouteSnapshotRequest>,
    ) -> std::result::Result<Response<GetServiceRouteSnapshotResponse>, Status> {
        Err(Status::unimplemented("watch only"))
    }

    type WatchServiceRoutesStream = std::pin::Pin<
        Box<
            dyn tokio_stream::Stream<Item = std::result::Result<WatchServiceRoutesResponse, Status>>
                + Send,
        >,
    >;

    async fn watch_service_routes(
        &self,
        request: Request<WatchServiceRoutesRequest>,
    ) -> std::result::Result<Response<Self::WatchServiceRoutesStream>, Status> {
        self.identities
            .lock()
            .unwrap()
            .push(request.peer_certs().expect("mTLS identity")[0].to_vec());
        let receiver = self.tx.subscribe();
        let initial = self.current.lock().unwrap().clone();
        let updates = BroadcastStream::new(receiver).map(|item| match item {
            Ok(Ok(snapshot)) => Ok(WatchServiceRoutesResponse {
                snapshot: Some(snapshot),
            }),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(Status::unavailable("fixture missed update")),
        });
        Ok(Response::new(Box::pin(
            tokio_stream::once(Ok(WatchServiceRoutesResponse {
                snapshot: Some(initial),
            }))
            .chain(updates),
        )))
    }
}

fn snapshot(endpoint: SocketAddr, version: &str, ttl: Duration) -> ServiceRouteSnapshot {
    let expiry = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + ttl;
    ServiceRouteSnapshot {
        revision: format!("{version}-{}", expiry.as_millis()),
        routes: vec![DiscoveredServiceRoute {
            workspace: "default".into(),
            sandbox: "demo".into(),
            name: "web".into(),
            hostname: "demo.example.com".into(),
            installation_version: version.into(),
            endpoint: Some(ServiceRouteEndpoint {
                host: endpoint.ip().to_string(),
                port: u32::from(endpoint.port()),
            }),
            expires_at: openshell_core::time::timestamp_from_millis(
                i64::try_from(expiry.as_millis()).unwrap(),
            )
            .ok(),
            ..Default::default()
        }],
    }
}

struct Image {
    name: String,
    module: Option<std::path::PathBuf>,
}

impl Image {
    fn configured() -> Result<Self> {
        if let Ok(name) = std::env::var("OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_IMAGE") {
            return Ok(Self { name, module: None });
        }
        let module = std::env::var("OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_MODULE")
            .map_err(|_| "set OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_IMAGE or OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_MODULE")?;
        let name = include_str!("../../../deploy/docker/Dockerfile.service-router-envoy")
            .lines()
            .find_map(|line| line.strip_prefix("FROM "))
            .and_then(|line| line.split_whitespace().next())
            .ok_or("Dockerfile has no Envoy base image")?
            .to_string();
        Ok(Self {
            name,
            module: Some(std::fs::canonicalize(module)?),
        })
    }

    fn command(&self, config: &std::path::Path) -> Command {
        let mut command = Command::new("docker");
        command
            .args([
                "run",
                "--rm",
                "--read-only",
                "-e",
                "ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib",
                "-v",
            ])
            .arg(format!("{}:/etc/envoy/envoy.yaml:ro", config.display()));
        if let Some(module) = &self.module {
            command.arg("-v").arg(format!(
                "{}:/usr/local/lib/libopenshell_service_router_envoy.so:ro",
                module.display()
            ));
        }
        command
    }
}

struct Envoy {
    name: String,
    child: Child,
    _directory: tempfile::TempDir,
}

impl Drop for Envoy {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
    }
}

struct Fixture {
    _envoy: Envoy,
    server: tokio::task::JoinHandle<()>,
    pki: support::TestPki,
    credentials: std::path::PathBuf,
    discovery: Discovery,
    backends: [TcpListener; 2],
    endpoints: [SocketAddr; 2],
    address: SocketAddr,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn http_json(address: SocketAddr, path: &str) -> Result<serde_json::Value> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?
        .get(format!("http://{address}{path}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

impl Fixture {
    async fn start(retain_stale_routes: bool) -> Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err("real-Envoy network tests require Linux with Docker host networking; run this suite in a Linux environment".into());
        }
        let image = Image::configured()?;
        let directory = tempfile::tempdir()?;
        let credentials = directory.path().join("discovery");
        let control = directory.path().join("control");
        std::fs::create_dir(&credentials)?;
        std::fs::create_dir(&control)?;
        std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o755))?;
        // The private parent protects this writable mount from other host users.
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o777))?;
        let pki = support::TestPki::new();
        std::fs::copy(
            pki.directory.path().join("ca.crt"),
            credentials.join("ca.crt"),
        )?;
        let (certificate, key) = pki.issue_client("initial");
        support::TestPki::write_identity(&credentials.join("v1"), &certificate, &key);
        symlink("v1", credentials.join("..data"))?;
        symlink("..data/tls.crt", credentials.join("tls.crt"))?;
        symlink("..data/tls.key", credentials.join("tls.key"))?;
        // UDP connect selects an interface without transmitting a packet.
        let probe = UdpSocket::bind("0.0.0.0:0")?;
        probe
            .connect("192.0.2.1:9")
            .map_err(|error| format!("fixture needs a routable Linux host interface: {error}"))?;
        let ip = probe.local_addr()?.ip();
        let backends = [
            TcpListener::bind("0.0.0.0:0").await?,
            TcpListener::bind("0.0.0.0:0").await?,
        ];
        let endpoints = [
            SocketAddr::new(ip, backends[0].local_addr()?.port()),
            SocketAddr::new(ip, backends[1].local_addr()?.port()),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let (tx, _) = broadcast::channel(16);
        let discovery = Discovery {
            current: Arc::new(Mutex::new(snapshot(
                endpoints[0],
                "owner-1",
                Duration::from_secs(15),
            ))),
            tx,
            identities: Arc::default(),
        };
        let service = discovery.clone();
        let tls = pki.server_tls();
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(ServiceDiscoveryServer::new(service))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let mut config = pki.config(port);
        config["gateway_ca"] = "/etc/openshell/discovery/ca.crt".into();
        config["discovery_client_cert"] = "/etc/openshell/discovery/tls.crt".into();
        config["discovery_client_key"] = "/etc/openshell/discovery/tls.key".into();
        config["retain_stale_routes"] = retain_stale_routes.into();
        let mut bootstrap: serde_yml::Value = serde_yml::from_str(include_str!("../envoy.yaml"))?;
        bootstrap["admin"]["address"]["socket_address"]["port_value"] = 0.into();
        let listener_config = &mut bootstrap["static_resources"]["listeners"][0];
        listener_config["address"]["socket_address"]["address"] = "127.0.0.1".into();
        listener_config["address"]["socket_address"]["port_value"] = 0.into();
        listener_config["filter_chains"][0]["filters"][0]["typed_config"]["filter_config"]["value"] =
            serde_json::to_string(&config)?.into();
        let config_path = directory.path().join("envoy.yaml");
        std::fs::write(&config_path, serde_yml::to_string(&bootstrap)?)?;
        let name = format!(
            "openshell-envoy-{}",
            directory.path().file_name().unwrap().to_string_lossy()
        );
        let child = image
            .command(&config_path)
            .args(["--name", &name, "--network=host", "-v"])
            .arg(format!(
                "{}:/etc/openshell/discovery:ro",
                credentials.display()
            ))
            .arg("-v")
            .arg(format!("{}:/control", control.display()))
            .arg(&image.name)
            .args([
                "--disable-hot-restart",
                "--concurrency",
                "2",
                "--admin-address-path",
                "/control/admin",
                "-c",
                "/etc/envoy/envoy.yaml",
            ])
            .spawn()?;
        let envoy = Envoy {
            name,
            child,
            _directory: directory,
        };
        // Let Envoy bind port zero and report the assigned ports. No socket is
        // released for another process to steal between allocation and startup.
        let address = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Ok(admin) = std::fs::read_to_string(control.join("admin"))
                    && let Ok(admin) = admin.trim().parse()
                    && let Ok(listeners) = http_json(admin, "/listeners?format=json").await
                    && let Some(port) = listeners["listener_statuses"][0]["local_address"]["socket_address"]["port_value"].as_u64()
                {
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(SocketAddr::from((Ipv4Addr::LOCALHOST, u16::try_from(port)?)));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await??;
        let fixture = Self {
            _envoy: envoy,
            server,
            pki,
            credentials,
            discovery,
            backends,
            endpoints,
            address,
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if fixture.connect(0).await.is_ok() {
                    break;
                }
            }
        })
        .await?;
        Ok(fixture)
    }

    async fn connect(&self, owner: usize) -> Result<(TcpStream, TcpStream)> {
        let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(self.address).await?;
        let hello = client_hello("demo.example.com");
        client.write_all(&hello).await?;
        let (mut peer, _) =
            tokio::time::timeout(Duration::from_millis(500), self.backends[owner].accept())
                .await??;
        openshell_core::net::set_tcp_nodelay_best_effort(&peer);
        let mut received = vec![0; hello.len()];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut received)).await??;
        assert_eq!(received, hello, "ClientHello must pass through unchanged");
        Ok((client, peer))
    }

    fn rotate(&self, generation: &str, certificate: &str, key: &str) -> Result {
        support::TestPki::write_identity(&self.credentials.join(generation), certificate, key);
        symlink(generation, self.credentials.join("..data-next"))?;
        std::fs::rename(
            self.credentials.join("..data-next"),
            self.credentials.join("..data"),
        )?;
        self.discovery.reconnect();
        Ok(())
    }
}

async fn assert_closed(stream: &mut TcpStream) -> Result {
    let mut buffer = [0; 32];
    match tokio::time::timeout(Duration::from_secs(6), stream.read(&mut buffer)).await? {
        Ok(0) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
        other => Err(format!("expected EOF or connection reset, got {other:?}").into()),
    }
}

async fn roundtrip(client: &mut TcpStream, peer: &mut TcpStream) -> Result {
    peer.write_all(b"still-alive").await?;
    let mut received = [0; 11];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut received)).await??;
    assert_eq!(&received, b"still-alive");
    client.write_all(b"reply").await?;
    let mut received = [0; 5];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut received)).await??;
    assert_eq!(&received, b"reply");
    Ok(())
}

#[test]
#[ignore = "requires Docker and a built Linux Envoy module/image"]
fn shipped_bootstrap_validates() -> Result {
    let image = Image::configured()?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("envoy.yaml");
    std::fs::write(&path, include_str!("../envoy.yaml"))?;
    let status = image
        .command(&path)
        .args(["--network", "none"])
        .arg(&image.name)
        .args([
            "--mode",
            "validate",
            "--disable-hot-restart",
            "--concurrency",
            "2",
            "-c",
            "/etc/envoy/envoy.yaml",
        ])
        .status()?;
    assert!(
        status.success(),
        "shipped Envoy bootstrap failed validation"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Linux and Docker host networking"]
async fn passthrough_and_unknown_sni() -> Result {
    let fixture = Fixture::start(false).await?;
    let mut unknown = openshell_core::net::connect_tcp_nodelay_best_effort(fixture.address).await?;
    unknown
        .write_all(&client_hello("unknown.example.com"))
        .await?;
    assert_closed(&mut unknown).await?;
    let (mut client, mut peer) = fixture.connect(0).await?;
    roundtrip(&mut client, &mut peer).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Linux and Docker host networking"]
async fn renewal_preserves_connection_past_original_expiry() -> Result {
    let fixture = Fixture::start(false).await?;
    let (mut client, mut peer) = fixture.connect(0).await?;
    let original = tokio::time::Instant::now() + Duration::from_secs(3);
    fixture.discovery.publish(snapshot(
        fixture.endpoints[0],
        "owner-1",
        Duration::from_secs(3),
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    fixture.discovery.publish(snapshot(
        fixture.endpoints[0],
        "owner-1",
        Duration::from_secs(10),
    ));
    tokio::time::sleep_until(original + Duration::from_millis(300)).await;
    roundtrip(&mut client, &mut peer).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Linux and Docker host networking"]
async fn expiry_severs_connection_and_rejects_new_connections() -> Result {
    let fixture = Fixture::start(false).await?;
    let (mut client, _peer) = fixture.connect(0).await?;
    fixture.discovery.publish(snapshot(
        fixture.endpoints[0],
        "owner-1",
        Duration::from_secs(2),
    ));
    assert_closed(&mut client).await?;
    let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(fixture.address).await?;
    client.write_all(&client_hello("demo.example.com")).await?;
    assert_closed(&mut client).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Linux and Docker host networking"]
async fn takeover_reroutes_and_withdrawal_severs_connection() -> Result {
    let fixture = Fixture::start(false).await?;
    let (mut old, _peer) = fixture.connect(0).await?;
    fixture.discovery.publish(snapshot(
        fixture.endpoints[1],
        "owner-2",
        Duration::from_secs(15),
    ));
    assert_closed(&mut old).await?;
    let (mut client, mut peer) = fixture.connect(1).await?;
    roundtrip(&mut client, &mut peer).await?;
    fixture.discovery.publish(ServiceRouteSnapshot {
        revision: "withdrawn".into(),
        routes: vec![],
    });
    assert_closed(&mut client).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Linux and Docker host networking"]
async fn projected_certificate_rotation_and_rejection() -> Result {
    let fixture = Fixture::start(true).await?;
    let (mut client, mut peer) = fixture.connect(0).await?;
    let first = fixture
        .discovery
        .identities
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let (certificate, key) = fixture.pki.issue_client("renewed");
    fixture.rotate("v2", &certificate, &key)?;
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if fixture
                .discovery
                .identities
                .lock()
                .unwrap()
                .last()
                .is_some_and(|last| *last != first)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;
    roundtrip(&mut client, &mut peer).await?;
    let rogue = support::TestPki::new();
    let (certificate, key) = rogue.issue_client("untrusted");
    fixture.rotate("v3", &certificate, &key)?;
    assert_closed(&mut client).await
}
