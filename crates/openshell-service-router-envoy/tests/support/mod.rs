// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa};

pub struct TestPki {
    issuer: openshell_crypto::pki::Certificate,
    issuer_key: openshell_crypto::pki::KeyPair,
    server: tonic::transport::Identity,
    pub directory: tempfile::TempDir,
}

impl TestPki {
    pub fn new() -> Self {
        openshell_crypto::tls::ensure_default_provider();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer_key = openshell_crypto::pki::generate_keypair().unwrap();
        let issuer = openshell_crypto::pki::self_signed(params, &issuer_key).unwrap();
        let server_key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate =
            openshell_crypto::pki::signed_by(params, &server_key, &issuer, &issuer_key).unwrap();
        let server = tonic::transport::Identity::from_pem(
            certificate.pem(),
            server_key.serialize_pem().unwrap(),
        );
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("ca.crt"), issuer.pem()).unwrap();
        let pki = Self {
            issuer,
            issuer_key,
            server,
            directory,
        };
        let (certificate, key) = pki.issue_client("router");
        Self::write_identity(pki.directory.path(), &certificate, &key);
        pki
    }

    pub fn issue_client(&self, name: &str) -> (String, String) {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "discovery");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let certificate =
            openshell_crypto::pki::signed_by(params, &key, &self.issuer, &self.issuer_key).unwrap();
        (certificate.pem(), key.serialize_pem().unwrap())
    }

    pub fn write_identity(directory: &Path, certificate: &str, key: &str) {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join("tls.crt"), certificate).unwrap();
        std::fs::write(directory.join("tls.key"), key).unwrap();
        for name in ["tls.crt", "tls.key"] {
            std::fs::set_permissions(directory.join(name), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
    }

    pub fn server_tls(&self) -> tonic::transport::ServerTlsConfig {
        tonic::transport::ServerTlsConfig::new()
            .identity(self.server.clone())
            .client_ca_root(tonic::transport::Certificate::from_pem(self.issuer.pem()))
    }

    pub fn config(&self, port: u16) -> serde_json::Value {
        serde_json::json!({
            "gateway_endpoint": format!("https://localhost:{port}"),
            "workspaces": ["default"],
            "gateway_ca": self.directory.path().join("ca.crt"),
            "discovery_client_cert": self.directory.path().join("tls.crt"),
            "discovery_client_key": self.directory.path().join("tls.key"),
        })
    }
}
