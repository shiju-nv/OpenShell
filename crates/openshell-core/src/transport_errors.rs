// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared classification for transport closes that are expected during shutdown.

use std::io::ErrorKind;

/// Returns `true` when a gRPC status represents the peer closing transport.
///
/// Use this only to quiet logs during shutdown. It matches message text, which
/// a peer can choose, so use [`is_transport_loss_status`] to decide retries.
/// Callers must still decide whether shutdown is already in progress before
/// downgrading the error. Outside shutdown these statuses remain failures.
#[must_use]
pub fn is_expected_transport_close_status(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Cancelled
            | tonic::Code::Unavailable
            | tonic::Code::Unknown
            | tonic::Code::Internal
    ) && is_expected_transport_close_message(&status.to_string())
}

/// Message tonic sets locally when an HTTP 200 gRPC response ends without trailers.
const TONIC_MISSING_TRAILER: &str = "protocol error: missing grpc-status trailer";

/// Returns `true` when an ambiguous status means the call lost its connection.
///
/// Use this to decide whether to retry. Unlike
/// [`is_expected_transport_close_status`], it ignores message text the peer
/// chose: a status counts only when it carries a local transport error as its
/// source, or is tonic's own missing-trailer status. A peer that sends
/// `Unknown "connection reset"` is not a transport loss.
#[must_use]
pub fn is_transport_loss_status(status: &tonic::Status) -> bool {
    match status.code() {
        tonic::Code::Unknown if status.message().starts_with(TONIC_MISSING_TRAILER) => true,
        tonic::Code::Unknown | tonic::Code::Internal | tonic::Code::Cancelled => {
            std::error::Error::source(status).is_some_and(|source| {
                // tonic can hide a socket reset under "transport error" and hyper.
                // Only inspect typed I/O errors deeper in the chain.
                is_expected_transport_close_error(source)
                    || std::iter::successors(source.source(), |err| err.source())
                        .find_map(|err| err.downcast_ref::<std::io::Error>())
                        .is_some_and(is_io_close)
            })
        }
        _ => false,
    }
}

/// Returns `true` when an error looks like an expected transport close.
///
/// This helper intentionally matches only transport-lifecycle failures such as
/// HTTP/2 close races, broken pipes, and reset connections.
#[must_use]
pub fn is_expected_transport_close_error(error: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(status) = error.downcast_ref::<tonic::Status>() {
        return is_expected_transport_close_status(status);
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        return is_io_close(io);
    }
    is_expected_transport_close_message(&error.to_string())
}

fn is_io_close(io: &std::io::Error) -> bool {
    matches!(
        io.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::UnexpectedEof
    )
}

/// Returns `true` for known text fragments emitted by tonic, hyper, h2, and
/// OS I/O errors when the peer closes a stream or connection.
#[must_use]
pub fn is_expected_transport_close_message(message: &str) -> bool {
    let msg = message.to_ascii_lowercase();
    msg.contains("h2 protocol error")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("connection aborted")
        || msg.contains("connection closed")
        || msg.contains("connection error")
        || msg.contains("error reading a body from connection")
        || msg.contains("peer closed connection")
        || msg.contains("unexpected eof")
        || msg.contains("cancelled")
        || msg.contains("canceled")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_expected_transport_close_statuses() {
        for status in [
            tonic::Status::unknown("h2 protocol error: error reading a body from connection"),
            tonic::Status::unavailable("connection reset by peer"),
            tonic::Status::cancelled("operation cancelled"),
            tonic::Status::internal("broken pipe"),
        ] {
            assert!(
                is_expected_transport_close_status(&status),
                "status should be expected during shutdown: {status}"
            );
        }
    }

    #[test]
    fn keeps_unexpected_statuses_out_of_shutdown_filter() {
        for status in [
            tonic::Status::internal("policy evaluation failed"),
            tonic::Status::invalid_argument("bad relay frame"),
            tonic::Status::permission_denied("cross-sandbox relay"),
        ] {
            assert!(
                !is_expected_transport_close_status(&status),
                "status should stay unexpected: {status}"
            );
        }
    }

    #[test]
    fn classifies_io_transport_closes() {
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::UnexpectedEof,
        ] {
            let error = std::io::Error::new(kind, "peer closed");
            assert!(is_expected_transport_close_error(&error));
        }
    }

    const MISSING_TRAILER: &str = "protocol error: missing grpc-status trailer, stream was \
        terminated without a final status (possible truncation by a proxy or load balancer)";

    #[test]
    fn classifies_transport_loss_statuses() {
        let reset = std::io::Error::from(ErrorKind::ConnectionReset);
        for (status, lost) in [
            (tonic::Status::unknown(MISSING_TRAILER), true),
            (tonic::Status::from_error(Box::new(reset)), true),
            (tonic::Status::internal(MISSING_TRAILER), false),
            (tonic::Status::cancelled(MISSING_TRAILER), false),
            (tonic::Status::unknown("connection reset"), false),
            (tonic::Status::internal("connection reset"), false),
            (tonic::Status::cancelled("connection reset"), false),
            (tonic::Status::unavailable(MISSING_TRAILER), false),
            (
                tonic::Status::permission_denied("cross-sandbox relay"),
                false,
            ),
        ] {
            assert_eq!(is_transport_loss_status(&status), lost, "{status:?}");
        }
    }

    /// How the raw h2 server ends a gRPC response after sending its headers.
    #[derive(Clone, Copy, Debug)]
    enum Cutoff {
        EndStreamWithoutTrailers,
        DropConnection,
    }

    /// Calls a raw h2 server that answers `200 application/grpc` and then cuts
    /// the response off without a final status.
    async fn status_after_cutoff(cutoff: Cutoff) -> tonic::Status {
        use crate::proto::{HealthRequest, open_shell_client::OpenShellClient};
        use tonic::codegen::http;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            crate::net::set_tcp_nodelay_best_effort(&stream);
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (_request, mut response) = connection.accept().await.unwrap().unwrap();
            let headers = http::Response::builder()
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut body = response.send_response(headers, false).unwrap();
            match cutoff {
                Cutoff::EndStreamWithoutTrailers => {
                    body.send_data(tonic::codegen::Bytes::new(), true).unwrap();
                    // Drive the connection until the client goes away.
                    while connection.accept().await.is_some() {}
                }
                Cutoff::DropConnection => {
                    // h2 writes pending PINGs before stream frames, so the poll
                    // that sends the first PING writes the headers after it. The
                    // second PING follows the headers, and its PONG proves the
                    // client read them before the socket closes.
                    let mut ping_pong = connection.ping_pong().unwrap();
                    for _ in 0..2 {
                        tokio::select! {
                            pong = ping_pong.ping(h2::Ping::opaque()) => { pong.unwrap(); }
                            _ = connection.accept() => panic!("client left before the cutoff"),
                        }
                    }
                }
            }
        });

        let mut client = OpenShellClient::connect(endpoint).await.unwrap();
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.health(HealthRequest {}),
        )
        .await
        .expect("health call timed out")
        .expect_err("a response without a final status must fail");
        drop(client);
        server.await.unwrap();
        status
    }

    /// Pins tonic's behavior: an upgrade that changes it fails here instead of
    /// silently turning a lost connection back into a refusal.
    #[tokio::test]
    async fn a_grpc_response_cut_off_without_a_final_status_is_a_transport_loss() {
        for cutoff in [Cutoff::EndStreamWithoutTrailers, Cutoff::DropConnection] {
            let status = status_after_cutoff(cutoff).await;
            assert_eq!(
                status.code(),
                tonic::Code::Unknown,
                "{cutoff:?}: {status:?}"
            );
            assert!(is_transport_loss_status(&status), "{cutoff:?}: {status:?}");
            // Each cutoff takes a different path through the classifier.
            let trailer = status.message().starts_with(TONIC_MISSING_TRAILER);
            let source = std::error::Error::source(&status).is_some();
            match cutoff {
                Cutoff::EndStreamWithoutTrailers => assert!(trailer && !source, "{status:?}"),
                Cutoff::DropConnection => assert!(!trailer && source, "{status:?}"),
            }
        }
    }
}
