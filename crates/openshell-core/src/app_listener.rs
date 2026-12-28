// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Experimental driver-independent application listener configuration.

use crate::config::ServiceHostnameFormat;
use crate::naming::dns_name_hash;
use serde::{Deserialize, Serialize};

pub const DEFAULT_APP_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_APP_MAX_CONNECTIONS_PER_SANDBOX: usize = 64;

/// Gateway browser credentials are reserved on both application access paths.
pub fn is_gateway_service_auth_cookie(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"__Host-openshell-service-session")
        || name.eq_ignore_ascii_case(b"__Host-openshell-service-login")
}

/// Experimental, explicitly enabled application ingress. Deployment details such as TLS
/// Secret names belong to the driver, not to this common configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppListenerConfig {
    pub enabled: bool,
    pub port: u16,
    /// Public HTTPS origin used to derive service hostnames and URLs.
    pub base_url: Option<String>,
    /// Concurrent accepted TLS connections per supervisor listener.
    pub max_connections: usize,
    /// Concurrent connections and backend relays for each sandbox.
    pub max_connections_per_sandbox: usize,
}

impl Default for AppListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 8443,
            base_url: None,
            max_connections: DEFAULT_APP_MAX_CONNECTIONS,
            max_connections_per_sandbox: DEFAULT_APP_MAX_CONNECTIONS_PER_SANDBOX,
        }
    }
}

/// Whether a string is a lowercase DNS label, without a hostname suffix.
pub fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn validate_listener_endpoint(port: u16, domain: &str) -> Result<(), String> {
    if port < 1024 {
        return Err("supervisor.app_listener.port must be at least 1024".into());
    }
    if domain.is_empty() || domain.len() > 253 || !domain.split('.').all(valid_dns_label) {
        return Err("app listener domain must be a lowercase DNS name".into());
    }
    Ok(())
}

impl AppListenerConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_connections == 0
            || self.max_connections > tokio::sync::Semaphore::MAX_PERMITS
            || self.max_connections_per_sandbox == 0
            || self.max_connections_per_sandbox > self.max_connections
        {
            return Err("app listener requires 1 <= max_connections_per_sandbox <= max_connections <= Semaphore::MAX_PERMITS".into());
        }
        let origin = self.parsed_base_url()?;
        validate_listener_endpoint(self.port, origin.host_str().unwrap_or_default())
    }

    fn parsed_base_url(&self) -> Result<url::Url, String> {
        let base = self.base_url.as_deref().ok_or_else(|| {
            "supervisor.app_listener.base_url is required when enabled".to_string()
        })?;
        let parsed = url::Url::parse(base)
            .map_err(|_| "supervisor.app_listener.base_url must be an HTTPS origin".to_string())?;
        if parsed.scheme() != "https"
            || !matches!(parsed.host(), Some(url::Host::Domain(_)))
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.port() == Some(0)
        {
            return Err("supervisor.app_listener.base_url must be an HTTPS origin with a DNS hostname, without credentials, path, query, or fragment".into());
        }
        validate_listener_endpoint(self.port, parsed.host_str().unwrap_or_default())?;
        Ok(parsed)
    }

    /// Hostname suffix derived from the configured base URL. Unconfigured or
    /// invalid listener settings have no service domain.
    pub fn domain(&self) -> String {
        self.parsed_base_url()
            .ok()
            .and_then(|origin| origin.host_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// Canonical SNI/Host shared by URL publication, configuration and discovery.
    /// Disabled or invalid listener configurations have no service hostname.
    pub fn service_hostname(
        &self,
        workspace: &str,
        sandbox: &str,
        service: &str,
        hostname: ServiceHostname<'_>,
    ) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let origin = self.parsed_base_url().ok()?;
        let label = hostname.label(workspace, sandbox, service);
        Some(format!("{label}.{}", origin.host_str()?))
    }

    /// Configured address only; this does not imply installation or readiness.
    pub fn service_url(
        &self,
        workspace: &str,
        sandbox: &str,
        service: &str,
        hostname: ServiceHostname<'_>,
    ) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let mut origin = self.parsed_base_url().ok()?;
        origin
            .set_host(Some(
                &self.service_hostname(workspace, sandbox, service, hostname)?,
            ))
            .ok()?;
        Some(origin.into())
    }
}

/// Shared naming policy for gateway-mediated and direct application URLs.
/// The ingress implementation does not participate in the public service identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceHostname<'a> {
    pub gateway_name: &'a str,
    pub format: ServiceHostnameFormat,
}

impl ServiceHostname<'_> {
    pub fn label(self, workspace: &str, sandbox: &str, service: &str) -> String {
        self.hash_label(workspace, sandbox, service)
            .unwrap_or_else(|| {
                if service.is_empty() {
                    format!("{workspace}--{sandbox}")
                } else {
                    format!("{workspace}--{sandbox}--{service}")
                }
            })
    }

    /// Returns a hash only when this route uses one as its canonical hostname.
    pub fn hash_label(self, workspace: &str, sandbox: &str, service: &str) -> Option<String> {
        let service_len = if service.is_empty() {
            0
        } else {
            2 + service.len()
        };
        let readable_len = workspace.len() + 2 + sandbox.len() + service_len;
        (self.format == ServiceHostnameFormat::Hashed || readable_len > 63)
            .then(|| service_route_hash_label(self.gateway_name, workspace, sandbox, Some(service)))
    }
}

/// Returns the stable, one-label DNS name for a service route.
///
/// This is a non-security naming digest, not authentication or proof of authority.
/// Preserve the existing SHA-256 input encoding and 80-bit base32 label from #4842.
pub fn service_route_hash_label(
    gateway_name: &str,
    workspace: &str,
    sandbox: &str,
    service: Option<&str>,
) -> String {
    dns_name_hash(&[gateway_name, workspace, sandbox, service.unwrap_or("")])
}

/// Installation identity within one attachment and its wire advertisement.
#[derive(Clone, Default, PartialEq)]
pub struct InstallationSnapshot {
    pub generation: u64,
    pub report: crate::proto::SupervisorServiceAdvertisement,
}

/// Installed ingress on one sandbox attachment, with change notifications.
#[derive(Clone)]
pub struct InstallationSource {
    snapshot: std::sync::Arc<dyn Fn() -> InstallationSnapshot + Send + Sync>,
    updates: tokio::sync::watch::Receiver<()>,
    acknowledged: AcknowledgeInstallation,
}

type AcknowledgeInstallation = std::sync::Arc<dyn Fn(&InstallationSnapshot) + Send + Sync>;

impl InstallationSource {
    pub fn new(
        snapshot: std::sync::Arc<dyn Fn() -> InstallationSnapshot + Send + Sync>,
        updates: tokio::sync::watch::Receiver<()>,
        acknowledged: AcknowledgeInstallation,
    ) -> Self {
        Self {
            snapshot,
            updates,
            acknowledged,
        }
    }

    pub fn snapshot(&self) -> InstallationSnapshot {
        (self.snapshot)()
    }

    pub fn acknowledge(&self, snapshot: &InstallationSnapshot) {
        (self.acknowledged)(snapshot);
    }

    pub async fn changed(&mut self) -> Result<(), tokio::sync::watch::error::RecvError> {
        self.updates.changed().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READABLE: ServiceHostname<'_> = ServiceHostname {
        gateway_name: "gateway-a",
        format: ServiceHostnameFormat::Readable,
    };
    const HASHED: ServiceHostname<'_> = ServiceHostname {
        format: ServiceHostnameFormat::Hashed,
        ..READABLE
    };

    #[test]
    fn readable_hostnames_hash_only_after_the_dns_label_limit() {
        let hostname = READABLE;
        let workspace = "w".repeat(57);
        assert_eq!(
            hostname.label(&workspace, "s", "t"),
            format!("{workspace}--s--t")
        );
        let label = hostname.label(&workspace, "s", "tt");
        assert_eq!(
            label,
            service_route_hash_label("gateway-a", &workspace, "s", Some("tt"))
        );
        assert!(valid_dns_label(&label));
    }

    #[test]
    fn legacy_service_route_wire_payload_keeps_readable_routing_default() {
        use prost::Message as _;
        let legacy = b"\x0a\x08endpoint\x12\x03web\x18\x90\x3f\x20\x01\x28\x02";
        let route = crate::proto::SandboxServiceRoute::decode(legacy.as_slice()).unwrap();
        assert_eq!(route.endpoint_id, "endpoint");
        assert_eq!(route.name, "web");
        assert_eq!(route.target_port, 8080);
        assert!(route.application_hostname.is_empty());
    }

    #[test]
    fn application_urls_share_gateway_hash_labels_and_preserve_public_origin() {
        let config = AppListenerConfig {
            enabled: true,
            base_url: Some("https://apps.example.com:10443".into()),
            ..Default::default()
        };
        assert_eq!(
            config
                .service_url("default", "my-sandbox", "web", HASHED)
                .unwrap(),
            "https://enh47uqyj7bpyttz.apps.example.com:10443/"
        );
        assert_eq!(
            config
                .service_url("default", "my-sandbox", "", HASHED)
                .unwrap(),
            "https://eiud2z5apv3yeucg.apps.example.com:10443/"
        );
        assert_ne!(
            config.service_hostname("default", "my-sandbox", "web", HASHED),
            config.service_hostname(
                "default",
                "my-sandbox",
                "web",
                ServiceHostname {
                    gateway_name: "gateway-b",
                    format: ServiceHostnameFormat::Hashed
                }
            )
        );
    }

    #[test]
    fn base_url_defines_the_service_domain_and_public_port() {
        let mut config = AppListenerConfig {
            enabled: true,
            base_url: Some("https://services.example.com:10443".into()),
            ..Default::default()
        };
        config.validate().unwrap();
        assert_eq!(config.domain(), "services.example.com");
        assert_eq!(
            config
                .service_url("default", "demo", "web", READABLE)
                .as_deref(),
            Some("https://default--demo--web.services.example.com:10443/")
        );
        config.base_url = Some("https://services.example.com:443/".into());
        assert_eq!(
            config
                .service_url("default", "demo", "", READABLE)
                .as_deref(),
            Some("https://default--demo.services.example.com/")
        );
        for bad in [
            "http://services.example.com",
            "https://127.0.0.1",
            "https://[::1]",
            "https://services.example.com.",
            "https://user:password@services.example.com",
            "https://services.example.com/path",
            "https://services.example.com/?query",
            "https://services.example.com/#fragment",
            "https://services.example.com:0",
            "not-a-url",
        ] {
            config.base_url = Some(bad.into());
            assert!(config.validate().is_err(), "{bad}");
        }
        config.base_url = Some("https://services.example.com".into());
        config.enabled = false;
        assert!(config.validate().is_ok());
        assert!(
            config
                .service_url("default", "demo", "web", READABLE)
                .is_none()
        );
    }

    #[test]
    fn listener_connection_budgets_preserve_defaults_and_reject_invalid_bounds() {
        let mut config = AppListenerConfig {
            enabled: true,
            base_url: Some("https://services.example.com".into()),
            ..Default::default()
        };
        assert_eq!(config.max_connections, 1024);
        assert_eq!(config.max_connections_per_sandbox, 64);
        assert!(config.validate().is_ok());
        for (total, per_sandbox) in [(0, 1), (64, 0), (64, 65), (usize::MAX, 1)] {
            config.max_connections = total;
            config.max_connections_per_sandbox = per_sandbox;
            assert!(config.validate().is_err());
        }
        config.max_connections = 16384;
        config.max_connections_per_sandbox = 256;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn base_url_is_the_only_authored_service_domain() {
        let config: AppListenerConfig = serde_json::from_str(
            r#"{"enabled":true,"port":9443,"base_url":"https://services.example.com:10443"}"#,
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.domain(), "services.example.com");
        assert_eq!(config.port, 9443);
        let value = serde_json::json!({"domain": "services.example.com"});
        let error = serde_json::from_value::<AppListenerConfig>(value).unwrap_err();
        assert!(error.to_string().contains("domain"));
    }

    #[test]
    fn service_hostnames_require_an_enabled_valid_origin() {
        let mut config = AppListenerConfig::default();
        for base_url in [
            None,
            Some("not-a-url"),
            Some("http://services.example.com"),
            Some("https://services.example.com"),
        ] {
            config.base_url = base_url.map(str::to_string);
            config.enabled = false;
            assert!(
                config
                    .service_hostname("default", "demo", "web", READABLE)
                    .is_none()
            );
            config.enabled = true;
            let hostname = config.service_hostname("default", "demo", "web", READABLE);
            assert_eq!(
                hostname.as_deref(),
                (base_url == Some("https://services.example.com"))
                    .then_some("default--demo--web.services.example.com")
            );
        }
    }

    #[test]
    fn dns_labels_reject_invalid_characters_and_boundaries() {
        for label in ["", "-web", "web-", "WEB", "web.example", "web_service", "é"] {
            assert!(!valid_dns_label(label), "{label}");
        }
        assert!(valid_dns_label("web-123"));
        assert!(valid_dns_label(&"a".repeat(63)));
        assert!(!valid_dns_label(&"a".repeat(64)));
    }

    #[test]
    fn only_explicit_enablement_requires_a_valid_endpoint() {
        assert!(!AppListenerConfig::default().enabled);
        assert!(AppListenerConfig::default().validate().is_ok());
        let mut config = AppListenerConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        config.base_url = Some("https://services.example.com".into());
        assert!(config.validate().is_ok());
        config.port = 0;
        assert!(config.validate().is_err());
    }
}
