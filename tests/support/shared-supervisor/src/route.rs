// SPDX-License-Identifier: Apache-2.0

//! Probes of the shared supervisor's routed runtime listener: a connection
//! names an instance route in a routing preface, and the supervisor either
//! refuses it or starts the TLS handshake for that instance's pinned
//! identity.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use kube_support::Cluster;
use kube_support::k8s_openapi::api::core::v1::Pod;
use testkit::{Error, Result, with_deadline};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::{only, supervisor_pods};

/// The shared supervisor's routed runtime listener.
pub const RUNTIME_PORT: u16 = 5500;
/// Bound on the shared supervisor answering a routed connection: its own
/// handshake deadline is 5 s.
const PROBE_DEADLINE: Duration = Duration::from_secs(10);
/// A fatal TLS `handshake_failure` alert: a peer without the pinned identity.
const TLS_HANDSHAKE_FAILURE: &[u8] = b"\x15\x03\x03\x00\x02\x02\x28";
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
/// The routing preface: magic, version, then the route's length and bytes.
const PREFACE_MAGIC: &[u8] = b"OSRP\x01";

/// What the shared supervisor did with a connection that named a route.
#[derive(Debug, PartialEq, Eq)]
pub enum RouteAnswer {
    /// Closed or reset the connection before sending anything.
    Refused,
    /// Started the TLS handshake for the route's pinned identity; the first
    /// bytes it sent.
    Challenged(Vec<u8>),
}

/// A live route starts the instance's pinned TLS handshake, then closes the
/// connection when the peer fails it.
pub async fn expect_challenged(cluster: &Cluster, route: &str) -> Result {
    match probe(cluster, route, TLS_HANDSHAKE_FAILURE).await? {
        RouteAnswer::Challenged(answer) => {
            testkit::ensure!(
                answer.first() == Some(&TLS_HANDSHAKE_RECORD),
                "live route {route} answered {answer:?}, not the start of a TLS handshake"
            );
            Ok(())
        }
        RouteAnswer::Refused => Err(Error::msg(format!(
            "live route {route} was refused; it should demand the instance's pinned TLS identity"
        ))),
    }
}

/// `route`, described as `what`, is refused before any handshake.
pub async fn expect_refused(cluster: &Cluster, route: &str, what: &str) -> Result {
    let answer = probe(cluster, route, &[]).await?;
    testkit::ensure!(
        answer == RouteAnswer::Refused,
        "{what} {route} reached a sandbox instance: {answer:?}"
    );
    Ok(())
}

/// Name `route` in a routing preface on a new connection to the shared
/// supervisor's runtime listener and report how it answered. A challenged
/// connection is then sent `reply` in place of the pinned TLS identity and
/// must be closed. Silence fails: a listener that hangs has not rejected
/// anything.
pub async fn probe(cluster: &Cluster, route: &str, reply: &[u8]) -> Result<RouteAnswer> {
    let mut stream = connect(runtime_listener(cluster).await?).await?;
    send_preface(&mut stream, route).await?;
    let mut answer = vec![0_u8; 5];
    let read = within(
        &format!("an answer to route {route}"),
        stream.read(&mut answer),
    )
    .await?;
    if read == 0 {
        return Ok(RouteAnswer::Refused);
    }
    answer.truncate(read);
    if let Err(error) = stream.write_all(reply).await {
        testkit::ensure!(is_closed(&error), "answer route {route}: {error}");
    }
    let mut rest = Vec::new();
    within(
        &format!("route {route} to close without its pinned TLS identity"),
        stream.read_to_end(&mut rest),
    )
    .await?;
    Ok(RouteAnswer::Challenged(answer))
}

/// The shared supervisor Pod's runtime listener. Tests run on the cluster's
/// node, and traffic from a Pod's own node passes its NetworkPolicy, which
/// otherwise admits only workload Pods.
async fn runtime_listener(cluster: &Cluster) -> Result<SocketAddr> {
    let name = only(supervisor_pods(cluster).await?, "shared supervisor Pod")?;
    let pod = cluster.get_in::<Pod>(cluster.namespace(), &name).await?;
    let ip = pod
        .status
        .and_then(|status| status.pod_ip)
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .ok_or_else(|| Error::msg(format!("shared supervisor Pod {name} has no IP")))?;
    Ok(SocketAddr::new(ip, RUNTIME_PORT))
}

async fn connect(listener: SocketAddr) -> Result<TcpStream> {
    let stream = with_deadline(
        &format!("a connection to the runtime listener at {listener}"),
        PROBE_DEADLINE,
        async {
            #[allow(
                clippy::disallowed_methods,
                reason = "standalone test support has no openshell-core dependency and enables TCP_NODELAY below"
            )]
            TcpStream::connect(listener).await.map_err(|error| {
                Error::msg(format!(
                    "connect to the runtime listener at {listener}: {error}"
                ))
            })
        },
    )
    .await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn send_preface(stream: &mut TcpStream, route: &str) -> Result {
    let length = u8::try_from(route.len())
        .map_err(|_| Error::msg(format!("route {route} is too long for a preface")))?;
    let mut preface = PREFACE_MAGIC.to_vec();
    preface.push(length);
    preface.extend_from_slice(route.as_bytes());
    stream
        .write_all(&preface)
        .await
        .map_err(|error| Error::msg(format!("send the preface for {route}: {error}")))
}

/// Await a read within [`PROBE_DEADLINE`], counting a connection the peer
/// closed or reset as the end of the stream.
async fn within<T: Default>(
    what: &str,
    read: impl Future<Output = std::io::Result<T>>,
) -> Result<T> {
    with_deadline(what, PROBE_DEADLINE, async {
        match read.await {
            Ok(value) => Ok(value),
            Err(error) if is_closed(&error) => Ok(T::default()),
            Err(error) => Err(Error::msg(format!("{what}: {error}"))),
        }
    })
    .await
}

/// A connection closed or reset by the peer.
fn is_closed(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
    )
}
