// SPDX-License-Identifier: Apache-2.0

//! A client for a supervisor's application listener.
//!
//! The listener serves exposed sandbox services over TLS on the supervisor
//! Pod's IP, choosing the service by SNI and Host. The client dials a Pod IP
//! directly, names the service host in SNI, verifies the listener's
//! certificate against the application CA, and writes HTTP/1.1 by hand, so a
//! test controls every header, including a Host that differs from the SNI.
//! WebSocket support covers only what the test's echo application speaks:
//! short masked text frames.
//!
//! [`fixture`] holds what the installers publish and the cluster state both
//! app-listener suites check.

pub mod fixture;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use testkit::{Error, Result, ResultExt as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Bound on connecting, the TLS handshake, and one HTTP exchange.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The application token every request carries, which the listener strips
/// unless the service passes bearer credentials through.
pub const APPLICATION_TOKEN: &str = "Bearer application-test-token";
/// A header the listener must never forward from a client.
pub const PRINCIPAL_HEADER: &str = "X-Openshell-Principal";

/// The supervisor's application listener at one Pod IP and port.
#[derive(Clone)]
pub struct Listener {
    ip: IpAddr,
    port: u16,
    connector: TlsConnector,
}

/// An HTTP response from the application.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    /// The application's JSON answer to a successful request.
    pub fn json(&self) -> Result<Value> {
        testkit::ensure!(
            self.status == 200,
            "expected status 200, got {}: {}",
            self.status,
            self.body
        );
        serde_json::from_str(&self.body).context(format!("parse {}", self.body))
    }
}

impl Listener {
    /// A client for the listener at `ip:port` that trusts the CA certificates
    /// in `ca_pem`.
    pub fn new(ip: IpAddr, port: u16, ca_pem: &[u8]) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(ca_pem) {
            let certificate = certificate
                .map_err(|error| Error::msg(error.to_string()))
                .context("parse the application CA")?;
            roots
                .add(certificate)
                .map_err(|error| Error::msg(error.to_string()))
                .context("trust the application CA")?;
        }
        let config = openshell_crypto::tls::client_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            ip,
            port,
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// The same client for the listener of another Pod.
    #[must_use]
    pub fn with_ip(&self, ip: IpAddr) -> Self {
        Self { ip, ..self.clone() }
    }

    async fn connect(&self, sni: &str) -> Result<TlsStream<TcpStream>> {
        let what = format!("connect to {sni} at {}:{}", self.ip, self.port);
        let name = ServerName::try_from(sni.to_string())
            .map_err(|error| Error::msg(error.to_string()))
            .context(&what)?;
        testkit::with_deadline(&what, REQUEST_TIMEOUT, async {
            let tcp = dial(self.ip, self.port).await.context(&what)?;
            self.connector
                .connect(name, tcp)
                .await
                .context(format!("{what}: TLS handshake"))
        })
        .await
    }

    /// `GET /` from the service at `host`, sending `authority` as the Host
    /// header, a public Origin and cookie, [`APPLICATION_TOKEN`], and
    /// [`PRINCIPAL_HEADER`].
    pub async fn get_as(&self, host: &str, authority: &str) -> Result<Response> {
        let mut stream = self.connect(host).await?;
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {authority}\r\nOrigin: https://{host}\r\n\
             Cookie: app_session=fixture\r\nAuthorization: {APPLICATION_TOKEN}\r\n\
             {PRINCIPAL_HEADER}: must-strip\r\nConnection: close\r\n\r\n"
        );
        let what = format!("GET https://{host}/ from {}", self.ip);
        testkit::with_deadline(&what, REQUEST_TIMEOUT, async {
            stream.write_all(request.as_bytes()).await?;
            let mut raw = Vec::new();
            // A server may close without close_notify; what arrived is the
            // response.
            if let Err(error) = stream.read_to_end(&mut raw).await
                && raw.is_empty()
            {
                return Err(error.into());
            }
            parse_response(&raw)
        })
        .await
    }

    /// `GET /` from the service at `host`.
    pub async fn get(&self, host: &str) -> Result<Response> {
        self.get_as(host, host).await
    }

    /// Open a WebSocket to `/echo` on the service at `host`.
    pub async fn websocket(&self, host: &str) -> Result<WebSocket> {
        let mut stream = self.connect(host).await?;
        let what = format!("open a WebSocket to {host} at {}", self.ip);
        testkit::with_deadline(&what, REQUEST_TIMEOUT, async {
            stream
                .write_all(
                    format!(
                        "GET /echo HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                         Sec-WebSocket-Version: 13\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                testkit::ensure!(head.len() < 8192, "oversized WebSocket handshake");
                let byte = stream.read_u8().await?;
                head.push(byte);
            }
            let head = String::from_utf8_lossy(&head);
            testkit::ensure!(
                head.starts_with("HTTP/1.1 101"),
                "the WebSocket upgrade was refused: {head}"
            );
            Ok(())
        })
        .await?;
        Ok(WebSocket {
            stream,
            host: host.to_string(),
        })
    }
}

/// Dial `ip:port` with Nagle disabled.
pub async fn dial(ip: IpAddr, port: u16) -> std::io::Result<TcpStream> {
    #[allow(
        clippy::disallowed_methods,
        reason = "standalone test support has no openshell-core dependency and enables TCP_NODELAY below"
    )]
    let stream = TcpStream::connect((ip, port)).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Fail unless `ip:port` refuses a connection within [`REQUEST_TIMEOUT`].
pub async fn expect_refused(ip: IpAddr, port: u16) -> Result {
    match tokio::time::timeout(REQUEST_TIMEOUT, dial(ip, port)).await {
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
        Ok(Ok(_)) => Err(Error::msg(format!("{ip}:{port} accepted a connection"))),
        Ok(Err(error)) => Err(Error::msg(format!(
            "connecting to {ip}:{port} should be refused, got {error}"
        ))),
        Err(_) => Err(Error::msg(format!(
            "connecting to {ip}:{port} should be refused at once, but timed out"
        ))),
    }
}

fn parse_response(raw: &[u8]) -> Result<Response> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::msg(format!("incomplete HTTP response: {text:?}")))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .ok_or_else(|| Error::msg(format!("no HTTP status in {head:?}")))?;
    Ok(Response {
        status,
        body: body.to_string(),
    })
}

/// An open WebSocket to the echo application.
pub struct WebSocket {
    stream: TlsStream<TcpStream>,
    host: String,
}

impl WebSocket {
    /// Send a masked text frame and expect the application to echo it.
    pub async fn echo(&mut self) -> Result {
        const PAYLOAD: &[u8] = b"echo";
        const MASK: [u8; 4] = *b"abcd";
        let what = format!("echo over the WebSocket to {}", self.host);
        testkit::with_deadline(&what, REQUEST_TIMEOUT, async {
            let mut frame = vec![0x81, 0x80 | 4];
            frame.extend_from_slice(&MASK);
            frame.extend(PAYLOAD.iter().zip(MASK.iter().cycle()).map(|(b, m)| b ^ m));
            self.stream.write_all(&frame).await?;
            let mut reply = [0u8; 6];
            self.stream.read_exact(&mut reply).await?;
            testkit::ensure!(
                reply == *b"\x81\x04echo",
                "unexpected WebSocket reply {reply:?}"
            );
            Ok(())
        })
        .await
        .context(&what)
    }

    /// Wait up to `timeout` for the server to end the connection: a close
    /// frame, end of stream, or a connection error. Fails if the
    /// connection is still open, or the server sends anything else.
    pub async fn expect_closed(&mut self, timeout: Duration) -> Result {
        let mut first = [0u8; 1];
        match tokio::time::timeout(timeout, self.stream.read(&mut first)).await {
            Err(_) => Err(Error::msg(format!(
                "the WebSocket to {} stayed open for {timeout:?}",
                self.host
            ))),
            Ok(Ok(0) | Err(_)) => Ok(()),
            Ok(Ok(_)) if first[0] & 0x0f == 0x8 => Ok(()),
            Ok(Ok(_)) => Err(Error::msg(format!(
                "the WebSocket to {} sent frame {:#04x} instead of closing",
                self.host, first[0]
            ))),
        }
    }
}
