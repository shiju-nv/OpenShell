// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use openshell_core::app_listener::valid_dns_label;
use serde::Deserialize;

pub const DEFAULT_MAX_CONNECTIONS_PER_HOST: usize = 64;
pub const DEFAULT_MAX_ROUTES: usize = 4096;
pub const DEFAULT_MAX_LEASE_SECS: u64 = 15;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub gateway_endpoint: String,
    #[serde(default)]
    pub workspaces: Vec<String>,
    #[serde(default)]
    pub all_workspaces: bool,
    #[serde(default)]
    pub retain_stale_routes: bool,
    #[serde(default)]
    pub readiness_address: Option<std::net::SocketAddr>,
    #[serde(default)]
    pub gateway_ca: Option<PathBuf>,
    #[serde(default)]
    pub discovery_client_cert: Option<PathBuf>,
    #[serde(default)]
    pub discovery_client_key: Option<PathBuf>,
    #[serde(default = "default_max_connections_per_host")]
    pub max_connections_per_host: usize,
    #[serde(default = "default_max_routes")]
    pub max_routes: usize,
    #[serde(default = "default_max_lease_secs")]
    pub max_lease_secs: u64,
}

fn default_max_connections_per_host() -> usize {
    DEFAULT_MAX_CONNECTIONS_PER_HOST
}

fn default_max_routes() -> usize {
    DEFAULT_MAX_ROUTES
}

fn default_max_lease_secs() -> u64 {
    DEFAULT_MAX_LEASE_SECS
}

impl ProxyConfig {
    pub fn subscriptions(&self) -> Vec<Self> {
        if self.workspaces.is_empty() {
            return vec![self.clone()];
        }
        self.workspaces
            .iter()
            .map(|workspace| Self {
                workspaces: vec![workspace.clone()],
                ..self.clone()
            })
            .collect()
    }

    pub fn scope_key(&self) -> &str {
        if self.all_workspaces {
            "*"
        } else {
            &self.workspaces[0]
        }
    }

    pub fn selection(&self) -> openshell_core::proto::WorkspaceSelector {
        use openshell_core::proto::{all_workspaces_selector, workspace_selector};
        if self.all_workspaces {
            all_workspaces_selector()
        } else {
            workspace_selector(&self.workspaces[0])
        }
    }

    pub fn allows_workspace(&self, name: &str) -> bool {
        self.all_workspaces || self.workspaces.iter().any(|w| w == name)
    }

    pub fn parse_and_validate(raw: &[u8]) -> Result<Self, String> {
        let cfg: Self = serde_json::from_slice(raw)
            .map_err(|err| format!("invalid filter_config JSON: {err}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        let gateway = url::Url::parse(&self.gateway_endpoint)
            .map_err(|_| "invalid gateway_endpoint URL".to_string())?;
        if !gateway.username().is_empty()
            || gateway.password().is_some()
            || gateway.query().is_some()
            || gateway.fragment().is_some()
            || gateway.path() != "/"
            || gateway.host_str().is_none()
        {
            return Err("invalid gateway origin or workspace".to_string());
        }
        if self.all_workspaces != self.workspaces.is_empty()
            || self.workspaces.iter().any(|name| !valid_dns_label(name))
        {
            return Err("select workspaces or all_workspaces".to_string());
        }
        if self.workspaces.len() > 64
            || self
                .workspaces
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.workspaces.len()
        {
            return Err("workspaces must contain at most 64 distinct names".to_string());
        }
        if gateway.scheme() != "https" {
            return Err("discovery requires HTTPS".to_string());
        }
        if self.discovery_client_cert.is_some() != self.discovery_client_key.is_some() {
            return Err("client certificate and key must be configured together".to_string());
        }
        if self.discovery_client_cert.is_none() {
            return Err("HTTPS discovery requires a client certificate and key".to_string());
        }
        if self.max_connections_per_host == 0
            || self.max_connections_per_host > tokio::sync::Semaphore::MAX_PERMITS
            || self.max_routes == 0
            || self.max_lease_secs == 0
        {
            return Err("limits must be positive".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_discovery_is_rejected_with_or_without_credentials() {
        for credentials in [false, true] {
            let mut config = serde_json::json!({
                "gateway_endpoint": "http://127.0.0.1:8080",
                "workspaces": ["default"],
            });
            if credentials {
                config["discovery_client_cert"] = "/client/tls.crt".into();
                config["discovery_client_key"] = "/client/tls.key".into();
            }
            assert!(
                ProxyConfig::parse_and_validate(&serde_json::to_vec(&config).unwrap()).is_err()
            );
        }
    }

    #[test]
    fn https_discovery_requires_a_complete_client_identity() {
        for (cert, key, expected) in [
            (None, None, false),
            (Some("/client/tls.crt"), None, false),
            (None, Some("/client/tls.key"), false),
            (Some("/client/tls.crt"), Some("/client/tls.key"), true),
        ] {
            let mut value = serde_json::json!({
                "gateway_endpoint": "https://gateway.example.com",
                "workspaces": ["default"],
            });
            if let Some(cert) = cert {
                value["discovery_client_cert"] = cert.into();
            }
            if let Some(key) = key {
                value["discovery_client_key"] = key.into();
            }
            assert_eq!(
                ProxyConfig::parse_and_validate(&serde_json::to_vec(&value).unwrap()).is_ok(),
                expected,
            );
        }
    }

    #[test]
    fn named_workspace_configuration_accepts_up_to_63_characters() {
        let workspace = "w".repeat(63);
        let mut config = serde_json::json!({
            "gateway_endpoint": "https://gateway.example.com",
            "discovery_client_cert": "/client/tls.crt",
            "discovery_client_key": "/client/tls.key",
            "workspaces": [&workspace],
        });
        let cfg = ProxyConfig::parse_and_validate(&serde_json::to_vec(&config).unwrap()).unwrap();
        assert_eq!(
            cfg.selection(),
            openshell_core::proto::workspace_selector(&workspace)
        );

        config["workspaces"][0] = "w".repeat(64).into();
        assert!(ProxyConfig::parse_and_validate(&serde_json::to_vec(&config).unwrap()).is_err());
    }

    #[test]
    fn workspace_configuration_builds_named_or_platform_subscriptions() {
        let cfg = ProxyConfig::parse_and_validate(br#"{"gateway_endpoint":"https://gateway.example.com","discovery_client_cert":"/client/tls.crt","discovery_client_key":"/client/tls.key","workspaces":["team-a","team-b"]}"#).unwrap();
        let scopes = cfg.subscriptions();
        assert_eq!(scopes.len(), 2);
        for (scope, workspace) in scopes.iter().zip(["team-a", "team-b"]) {
            assert_eq!(
                scope.selection(),
                openshell_core::proto::workspace_selector(workspace)
            );
            assert_eq!(scope.workspaces, [workspace]);
        }
        let all = ProxyConfig::parse_and_validate(
            br#"{"gateway_endpoint":"https://gateway.example.com","discovery_client_cert":"/client/tls.crt","discovery_client_key":"/client/tls.key","all_workspaces":true}"#,
        )
        .unwrap();
        assert_eq!(all.subscriptions().len(), 1);
        assert_eq!(
            all.selection(),
            openshell_core::proto::all_workspaces_selector()
        );
        assert!(ProxyConfig::parse_and_validate(br#"{"gateway_endpoint":"https://gateway.example.com","discovery_client_cert":"/client/tls.crt","discovery_client_key":"/client/tls.key","workspaces":["team-a","team-a"]}"#).is_err());
    }
}
