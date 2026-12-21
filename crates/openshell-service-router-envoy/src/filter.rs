// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::time::Duration;

use envoy_proxy_dynamic_modules_rust_sdk::{
    EnvoyCounterId, EnvoyGaugeId, EnvoyNetworkFilter, EnvoyNetworkFilterConfig, NetworkFilter,
    NetworkFilterConfig,
    abi::{
        envoy_dynamic_module_type_network_connection_close_type,
        envoy_dynamic_module_type_network_connection_event,
        envoy_dynamic_module_type_on_network_filter_data_status,
    },
    envoy_log_debug, envoy_log_error, envoy_log_info,
};
use tokio::sync::OwnedSemaphorePermit;

use crate::cache::{REVOKE_EVENT_ID, RouteRegistry};
use crate::config::ProxyConfig;
use crate::discovery;

/// Dynamic metadata namespace + key consumed by Envoy's `ORIGINAL_DST` cluster.
pub const ORIGINAL_DST_METADATA_NAMESPACE: &str = "openshell.sandbox_proxy";
pub const ORIGINAL_DST_METADATA_KEY: &str = "upstream";

pub fn new_network_filter_config_fn<EC: EnvoyNetworkFilterConfig, ENF: EnvoyNetworkFilter>(
    envoy_filter_config: &mut EC,
    filter_name: &str,
    filter_config: &[u8],
) -> Option<Box<dyn NetworkFilterConfig<ENF>>> {
    let cfg = match ProxyConfig::parse_and_validate(filter_config) {
        Ok(cfg) => cfg,
        Err(err) => {
            envoy_log_error!(
                "openshell-service-router-envoy ({}): invalid config: {}",
                filter_name,
                err
            );
            return None;
        }
    };

    let registry = Arc::new(RouteRegistry::new(
        cfg.max_routes,
        cfg.max_connections_per_host,
        Duration::from_secs(cfg.max_lease_secs),
        cfg.retain_stale_routes,
        cfg.subscriptions().len(),
    ));

    envoy_log_info!(
        "openshell-service-router-envoy ({}): starting ServiceDiscovery against {} (subscriptions={})",
        filter_name,
        cfg.gateway_endpoint,
        cfg.subscriptions().len()
    );
    let discovery = match discovery::spawn_background(cfg, registry.clone()) {
        Ok(worker) => Arc::new(worker),
        Err(error) => {
            envoy_log_error!(
                "openshell-service-router-envoy ({}): cannot start discovery: {}",
                filter_name,
                error
            );
            return None;
        }
    };

    Some(Box::new(SandboxProxyConfig {
        registry,
        discovery,
        accepted: envoy_filter_config
            .define_counter("openshell_proxy.connections_accepted")
            .ok(),
        rejected: envoy_filter_config
            .define_counter("openshell_proxy.connections_rejected")
            .ok(),
        revoked: envoy_filter_config
            .define_counter("openshell_proxy.connections_revoked")
            .ok(),
        active: envoy_filter_config
            .define_gauge("openshell_proxy.connections_active")
            .ok(),
    }))
}

pub struct SandboxProxyConfig {
    registry: Arc<RouteRegistry>,
    discovery: Arc<discovery::DiscoveryWorker>,
    accepted: Option<EnvoyCounterId>,
    rejected: Option<EnvoyCounterId>,
    revoked: Option<EnvoyCounterId>,
    active: Option<EnvoyGaugeId>,
}

impl<ENF: EnvoyNetworkFilter> NetworkFilterConfig<ENF> for SandboxProxyConfig {
    fn new_network_filter(&self, _envoy: &mut ENF) -> Box<dyn NetworkFilter<ENF>> {
        Box::new(SandboxProxyFilter {
            registry: self.registry.clone(),
            _discovery: self.discovery.clone(),
            accepted: self.accepted,
            rejected: self.rejected,
            revoked: self.revoked,
            active: self.active,
            registered_conn_id: None,
            permit: None,
        })
    }
}

pub struct SandboxProxyFilter {
    registry: Arc<RouteRegistry>,
    _discovery: Arc<discovery::DiscoveryWorker>,
    accepted: Option<EnvoyCounterId>,
    rejected: Option<EnvoyCounterId>,
    revoked: Option<EnvoyCounterId>,
    active: Option<EnvoyGaugeId>,
    registered_conn_id: Option<u64>,
    permit: Option<OwnedSemaphorePermit>,
}

impl SandboxProxyFilter {
    fn cleanup<ENF: EnvoyNetworkFilter>(&mut self, envoy_filter: &ENF) {
        if let Some(conn_id) = self.registered_conn_id.take() {
            self.registry.unregister(conn_id);
            if let Some(gauge) = self.active {
                let _ = envoy_filter.decrease_gauge(gauge, 1);
            }
        }
        self.permit = None;
    }

    fn deny<ENF: EnvoyNetworkFilter>(
        &self,
        envoy_filter: &mut ENF,
        reason: &str,
    ) -> envoy_dynamic_module_type_on_network_filter_data_status {
        if let Some(counter) = self.rejected {
            let _ = envoy_filter.increment_counter(counter, 1);
        }
        envoy_log_debug!(
            "openshell-service-router-envoy: denied connection: {}",
            reason
        );
        envoy_filter.close_with_details(
            envoy_dynamic_module_type_network_connection_close_type::NoFlush,
            reason,
        );
        envoy_dynamic_module_type_on_network_filter_data_status::StopIteration
    }
}

impl<ENF: EnvoyNetworkFilter> NetworkFilter<ENF> for SandboxProxyFilter {
    fn on_new_connection(
        &mut self,
        envoy_filter: &mut ENF,
    ) -> envoy_dynamic_module_type_on_network_filter_data_status {
        let Some(sni_buf) = envoy_filter.get_requested_server_name() else {
            return self.deny(envoy_filter, "openshell_sni_required");
        };
        let Ok(sni) = std::str::from_utf8(sni_buf.as_slice()) else {
            return self.deny(envoy_filter, "openshell_sni_invalid_utf8");
        };
        let sni = sni.to_string();
        let conn_id = envoy_filter.get_connection_id();

        let checkout = match self
            .registry
            .checkout_and_register(conn_id, &sni, || Box::new(envoy_filter.new_scheduler()))
        {
            Ok(checkout) => checkout,
            Err(reason) => return self.deny(envoy_filter, reason),
        };

        let upstream = checkout.route.endpoint.to_string();
        envoy_filter.set_dynamic_metadata_string(
            ORIGINAL_DST_METADATA_NAMESPACE,
            ORIGINAL_DST_METADATA_KEY,
            &upstream,
        );

        self.registered_conn_id = Some(conn_id);
        self.permit = Some(checkout.permit);
        if let Some(counter) = self.accepted {
            let _ = envoy_filter.increment_counter(counter, 1);
        }
        if let Some(gauge) = self.active {
            let _ = envoy_filter.increase_gauge(gauge, 1);
        }

        envoy_log_debug!(
            "openshell-service-router-envoy: routing conn={} sni={} -> {}",
            conn_id,
            sni,
            upstream
        );
        envoy_dynamic_module_type_on_network_filter_data_status::Continue
    }

    fn on_scheduled(&mut self, envoy_filter: &mut ENF, event_id: u64) {
        if event_id == REVOKE_EVENT_ID {
            if let Some(counter) = self.revoked {
                let _ = envoy_filter.increment_counter(counter, 1);
            }
            self.cleanup(envoy_filter);
            envoy_filter.close_with_details(
                envoy_dynamic_module_type_network_connection_close_type::NoFlush,
                "openshell_route_revoked",
            );
        }
    }

    fn on_event(
        &mut self,
        envoy_filter: &mut ENF,
        event: envoy_dynamic_module_type_network_connection_event,
    ) {
        if matches!(
            event,
            envoy_dynamic_module_type_network_connection_event::LocalClose
                | envoy_dynamic_module_type_network_connection_event::RemoteClose
        ) {
            self.cleanup(envoy_filter);
        }
    }

    fn on_destroy(&mut self, envoy_filter: &mut ENF) {
        self.cleanup(envoy_filter);
    }
}
