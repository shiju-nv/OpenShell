// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reload of the `PostgreSQL` `sslrootcert` CA bundle without a restart.
//!
//! sqlx builds its TLS connector, including the root certificates, on the
//! first connection and caches it in the connect options, so every later
//! connection reuses the CA bundle read at that point. Setting the root
//! certificate on the options again clears that cache. When the file changes,
//! [`spawn`] sets the bytes it read on the current options of each pool, so
//! the next new connection uses the new bundle without reading the file again.
//! Open connections keep their TLS session.

use super::azure_workload_identity::CredentialPool;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::MissedTickBehavior;

/// Return the `sslrootcert` file path from a `PostgreSQL` URL, or `None` when
/// the URL has none or carries the certificate inline (as sqlx accepts).
pub(super) fn ssl_root_cert_path(database_url: &str) -> Option<PathBuf> {
    let url = url::Url::parse(database_url).ok()?;
    let (_, value) = url.query_pairs().find(|(key, _)| key == "sslrootcert")?;
    if value.is_empty() || value.trim_start().starts_with("-----BEGIN") {
        return None;
    }
    Some(PathBuf::from(value.into_owned()))
}

/// Re-read `path` every `interval`. When its contents differ from `loaded`,
/// the bytes the pools currently use, install the new bytes in every pool.
/// A read error keeps the current bundle and is retried on the next tick.
pub(super) fn spawn(
    pools: Vec<CredentialPool>,
    path: PathBuf,
    loaded: Vec<u8>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tracing::info!(
            path = %path.display(),
            interval_seconds = interval.as_secs(),
            "watching the database CA bundle for changes"
        );
        let mut loaded = loaded;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match tokio::fs::read(&path).await {
                Ok(bytes) if bytes != loaded => {
                    for pool in &pools {
                        pool.reload_ssl_root_cert(bytes.clone());
                    }
                    loaded = bytes;
                    tracing::info!(
                        path = %path.display(),
                        "database CA bundle changed; new connections use it"
                    );
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(
                    path = %path.display(),
                    %error,
                    "could not read the database CA bundle; keeping the current one"
                ),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_test_utils::generate_test_certs_with_ca;
    use rustls_pki_types::pem::PemObject;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
    use std::path::Path;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Message of the `ErrorResponse` the fake server sends after a TLS
    /// handshake. A client error carrying it got through TLS.
    const MARKER: &str = "fake postgres reached over verified TLS";

    #[test]
    fn ssl_root_cert_path_reads_a_file_path_only() {
        assert_eq!(
            ssl_root_cert_path(
                "postgres://u:p@db:5432/d?sslmode=verify-full&sslrootcert=/etc/db-ca/ca.pem"
            ),
            Some(PathBuf::from("/etc/db-ca/ca.pem"))
        );
        assert_eq!(
            ssl_root_cert_path("postgres://u:p@db:5432/d?sslmode=verify-full"),
            None
        );
        assert_eq!(
            ssl_root_cert_path(
                "postgres://u@db/d?sslrootcert=-----BEGIN%20CERTIFICATE-----%0AMIIB"
            ),
            None
        );
    }

    #[tokio::test]
    async fn reload_without_an_sslrootcert_file_fails_at_startup() {
        let error = super::super::Store::try_connect_with_database_auth(
            "sqlite::memory:",
            None,
            None,
            openshell_core::config::DatabaseAuthMode::Default,
            Some(Duration::from_mins(1)),
        )
        .await
        .expect_err("the reload needs a PostgreSQL sslrootcert file");
        assert!(error.to_string().contains("sslrootcert"), "{error}");
    }

    /// Accept connections forever: answer the `SSLRequest` with `S`, run the
    /// TLS handshake with the `localhost` certificate in `dir`, read the
    /// startup message and reply with a FATAL error carrying [`MARKER`].
    async fn fake_tls_postgres(dir: &Path) -> u16 {
        let cert = rustls_pki_types::CertificateDer::from_pem_file(dir.join("server-cert.pem"))
            .expect("server certificate");
        let key = rustls_pki_types::PrivateKeyDer::from_pem_file(dir.join("server-key.pem"))
            .expect("server key");
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut request = [0_u8; 8];
                    if socket.read_exact(&mut request).await.is_err()
                        || socket.write_all(b"S").await.is_err()
                    {
                        return;
                    }
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut length = [0_u8; 4];
                    if tls.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let mut startup = vec![0_u8; u32::from_be_bytes(length) as usize - 4];
                    if tls.read_exact(&mut startup).await.is_err() {
                        return;
                    }
                    let fields = format!("SFATAL\0VFATAL\0CXX000\0M{MARKER}\0\0");
                    let mut message = vec![b'E'];
                    message.extend_from_slice(
                        &u32::try_from(4 + fields.len())
                            .expect("short message")
                            .to_be_bytes(),
                    );
                    message.extend_from_slice(fields.as_bytes());
                    let _ = tls.write_all(&message).await;
                });
            }
        });
        port
    }

    /// Open a new connection and report whether it got through TLS.
    async fn handshake_succeeds(pool: &CredentialPool) -> bool {
        let error = pool
            .acquire()
            .await
            .expect_err("the fake server always rejects the login");
        let message = error.to_string();
        if message.contains(MARKER) {
            return true;
        }
        // Both test CAs share a subject name, so rustls reports the swapped
        // bundle as a bad signature rather than an unknown issuer.
        assert!(
            message.contains("invalid peer certificate"),
            "expected a TLS verification failure, got: {message}"
        );
        false
    }

    #[tokio::test]
    async fn changed_ca_bundle_reaches_new_connections() {
        let server_ca = tempfile::tempdir().expect("tempdir");
        generate_test_certs_with_ca(server_ca.path());
        let other_ca = tempfile::tempdir().expect("tempdir");
        generate_test_certs_with_ca(other_ca.path());
        let port = fake_tls_postgres(server_ca.path()).await;

        let mounted = tempfile::tempdir().expect("tempdir");
        let bundle = mounted.path().join("ca.pem");
        let install = |source: &Path| {
            let staged = mounted.path().join(".staged");
            std::fs::copy(source.join("ca.pem"), &staged).expect("stage bundle");
            std::fs::rename(&staged, &bundle).expect("swap bundle");
        };
        install(server_ca.path());

        let options = PgConnectOptions::new_without_pgpass()
            .host("localhost")
            .port(port)
            .username("gw")
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert(&bundle);
        let pool = CredentialPool::from(
            PgPoolOptions::new()
                .max_connections(1)
                .connect_lazy_with(options),
        );

        assert!(handshake_succeeds(&pool).await, "the server's CA verifies");

        install(other_ca.path());
        assert!(
            handshake_succeeds(&pool).await,
            "without a reload sqlx keeps the connector it built from the first bundle"
        );

        let loaded = std::fs::read(server_ca.path().join("ca.pem")).expect("read bundle");
        let worker = spawn(
            vec![pool.clone()],
            bundle.clone(),
            loaded,
            Duration::from_millis(50),
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !handshake_succeeds(&pool).await,
            "after the reload a CA that did not sign the server is rejected"
        );

        install(server_ca.path());
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Remove the file before the next connection: the reload installed
        // the bytes it read, so the connection does not read the file again.
        std::fs::remove_file(&bundle).expect("remove bundle");
        assert!(
            handshake_succeeds(&pool).await,
            "restoring the server's CA recovers without a restart, even when \
             the file becomes unreadable after the reload"
        );
        worker.abort();
    }
}
