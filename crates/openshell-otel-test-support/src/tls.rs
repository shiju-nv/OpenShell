// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Throwaway PKI for collector TLS tests.

use openshell_crypto::pki::{self, Certificate, KeyPair};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa};

/// A PEM certificate and its private key.
#[derive(Clone, Debug)]
pub struct PemIdentity {
    pub cert_pem: String,
    pub key_pem: String,
}

impl PemIdentity {
    /// The certificate chain and private key as PEM byte slices.
    #[must_use]
    pub fn as_pem_bytes(&self) -> (&[u8], &[u8]) {
        (self.cert_pem.as_bytes(), self.key_pem.as_bytes())
    }
}

/// A CA with a `localhost` server certificate and a client certificate, all
/// freshly generated.
#[derive(Clone, Debug)]
pub struct TestPki {
    pub ca_pem: String,
    pub server: PemIdentity,
    pub client: PemIdentity,
}

impl TestPki {
    #[must_use]
    pub fn generate() -> Self {
        let ca_key = pki::generate_keypair().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = pki::self_signed(ca_params, &ca_key).unwrap();
        Self {
            ca_pem: ca.pem(),
            server: issue(
                &ca,
                &ca_key,
                vec!["localhost".to_string()],
                ExtendedKeyUsagePurpose::ServerAuth,
            ),
            client: issue(
                &ca,
                &ca_key,
                Vec::new(),
                ExtendedKeyUsagePurpose::ClientAuth,
            ),
        }
    }
}

fn issue(
    ca: &Certificate,
    ca_key: &KeyPair,
    names: Vec<String>,
    usage: ExtendedKeyUsagePurpose,
) -> PemIdentity {
    let key = pki::generate_keypair().unwrap();
    let mut params = CertificateParams::new(names).unwrap();
    params.extended_key_usages = vec![usage];
    let cert = pki::signed_by(params, &key, ca, ca_key).unwrap();
    PemIdentity {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem().unwrap(),
    }
}

/// Server TLS settings for a test collector: its identity and, when set, the
/// CA that client certificates must chain to.
#[derive(Clone, Debug)]
pub struct ServerTls {
    pub identity: PemIdentity,
    pub client_ca_pem: Option<String>,
}

impl ServerTls {
    /// Serve `pki`'s server certificate and require a client certificate
    /// issued by its CA.
    #[must_use]
    pub fn mutual(pki: &TestPki) -> Self {
        Self {
            identity: pki.server.clone(),
            client_ca_pem: Some(pki.ca_pem.clone()),
        }
    }

    /// Serve `pki`'s server certificate without asking for a client one.
    #[must_use]
    pub fn server_only(pki: &TestPki) -> Self {
        Self {
            identity: pki.server.clone(),
            client_ca_pem: None,
        }
    }

    pub(crate) fn rustls_config(&self) -> std::sync::Arc<rustls::ServerConfig> {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let certs = CertificateDer::pem_slice_iter(self.identity.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(self.identity.key_pem.as_bytes()).unwrap();
        let builder = openshell_crypto::tls::server_builder();
        let builder = match &self.client_ca_pem {
            Some(ca_pem) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
                    roots.add(cert.unwrap()).unwrap();
                }
                builder.with_client_cert_verifier(
                    rustls::server::WebPkiClientVerifier::builder_with_provider(
                        std::sync::Arc::new(roots),
                        openshell_crypto::tls::configuration_provider(),
                    )
                    .build()
                    .unwrap(),
                )
            }
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_single_cert(certs, key).unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        std::sync::Arc::new(config)
    }

    pub(crate) fn tonic_config(&self) -> tonic::transport::ServerTlsConfig {
        let config = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(&self.identity.cert_pem, &self.identity.key_pem),
        );
        match &self.client_ca_pem {
            Some(ca_pem) => config.client_ca_root(tonic::transport::Certificate::from_pem(ca_pem)),
            None => config,
        }
    }
}

/// A `localhost` TLS listener that records the ALPN protocols each client
/// offers, then closes the connection.
#[derive(Debug)]
pub struct AlpnRecorder {
    endpoint: String,
    offers: tokio::sync::mpsc::UnboundedReceiver<Vec<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
}

impl AlpnRecorder {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let (tx, offers) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                );
                if let Ok(start) = acceptor.await {
                    let offered = start
                        .client_hello()
                        .alpn()
                        .map(|protocols| protocols.map(<[u8]>::to_vec).collect())
                        .unwrap_or_default();
                    let _ = tx.send(offered);
                }
            }
        });
        Self {
            endpoint,
            offers,
            task,
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn next_offer(&mut self) -> Vec<Vec<u8>> {
        self.offers.recv().await.unwrap()
    }
}

impl Drop for AlpnRecorder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A `localhost` TLS listener that completes handshakes, selecting from
/// `alpn` when the client offers one of them, and then holds each connection
/// without answering.
#[derive(Debug)]
pub struct SilentTlsListener {
    endpoint: String,
    task: tokio::task::JoinHandle<()>,
}

impl SilentTlsListener {
    pub async fn start(tls: &ServerTls, alpn: &[&[u8]]) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let mut config = (*tls.rustls_config()).clone();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let task = tokio::spawn(async move {
            #[allow(clippy::collection_is_never_read)]
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                if let Ok(stream) = acceptor.accept(stream).await {
                    held.push(stream);
                }
            }
        });
        Self { endpoint, task }
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Drop for SilentTlsListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}
