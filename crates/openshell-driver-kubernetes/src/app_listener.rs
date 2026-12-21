// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Reachable supervisor app endpoints. External ingress routes are owned by
//! ingress integrations, not by this compute driver.

use crate::config::KubernetesAppListenerConfig;
use k8s_openapi::api::core::v1::{
    ContainerPort, EnvVar, Pod, SecretVolumeSource, Volume, VolumeMount,
};

const TLS_PATH: &str = "/etc/openshell/app-tls";

/// Read the authenticated Pod's fixed listener configuration, rather than
/// assuming an existing Pod picked up the driver's latest configuration.
pub fn dedicated_endpoint(
    pod: &Pod,
    config: &KubernetesAppListenerConfig,
) -> Option<openshell_core::proto::compute::v1::SupervisorApplicationEndpoint> {
    if !config.common.enabled {
        return None;
    }
    let supervisor = pod
        .spec
        .as_ref()?
        .containers
        .iter()
        .find(|c| c.name == "supervisor")?;
    let env = supervisor.env.as_ref()?;
    let value = |name: &str| env.iter().find(|item| item.name == name)?.value.as_deref();
    if value("OPENSHELL_APP_LISTENER_ENABLED") != Some("true") {
        return None;
    }
    let address = value("OPENSHELL_APP_LISTEN_ADDRESS")?
        .parse::<std::net::SocketAddr>()
        .ok()?;
    if address.port() != config.common.port
        || !supervisor.ports.as_ref()?.iter().any(|port| {
            port.name.as_deref() == Some("app") && port.container_port == i32::from(address.port())
        })
    {
        return None;
    }
    Some(
        openshell_core::proto::compute::v1::SupervisorApplicationEndpoint {
            host: pod.status.as_ref()?.pod_ip.clone()?,
            port: u32::from(address.port()),
        },
    )
}

pub fn configure_supervisor_pod(mut pod: Pod, config: &KubernetesAppListenerConfig) -> Pod {
    if !config.common.enabled {
        return pod;
    }
    let spec = pod.spec.as_mut().expect("supervisor Pod spec");
    let container = spec
        .containers
        .iter_mut()
        .find(|c| c.name == "supervisor")
        .expect("supervisor container");
    let env = container.env.get_or_insert_default();
    for (name, value) in [
        ("OPENSHELL_APP_LISTENER_ENABLED", "true".to_string()),
        (
            "OPENSHELL_APP_MAX_CONNECTIONS",
            config.common.max_connections.to_string(),
        ),
        (
            "OPENSHELL_APP_MAX_CONNECTIONS_PER_SANDBOX",
            config.common.max_connections_per_sandbox.to_string(),
        ),
        (
            "OPENSHELL_APP_LISTEN_ADDRESS",
            format!("0.0.0.0:{}", config.common.port),
        ),
        (
            "OPENSHELL_APP_BASE_URL",
            config.common.base_url.clone().unwrap_or_default(),
        ),
        ("OPENSHELL_APP_TLS_CERT", format!("{TLS_PATH}/tls.crt")),
        ("OPENSHELL_APP_TLS_KEY", format!("{TLS_PATH}/tls.key")),
    ] {
        env.push(EnvVar {
            name: name.into(),
            value: Some(value),
            ..Default::default()
        });
    }
    container.ports.get_or_insert_default().push(ContainerPort {
        name: Some("app".into()),
        container_port: i32::from(config.common.port),
        protocol: Some("TCP".into()),
        ..Default::default()
    });
    container
        .volume_mounts
        .get_or_insert_default()
        .push(VolumeMount {
            name: "app-tls".into(),
            mount_path: TLS_PATH.into(),
            read_only: Some(true),
            ..Default::default()
        });
    spec.volumes.get_or_insert_default().push(Volume {
        name: "app-tls".into(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(config.tls_secret_name.clone()),
            ..Default::default()
        }),
        ..Default::default()
    });
    pod
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint_fixture(config: &KubernetesAppListenerConfig) -> Pod {
        configure_supervisor_pod(
            Pod {
                spec: Some(k8s_openapi::api::core::v1::PodSpec {
                    containers: vec![k8s_openapi::api::core::v1::Container {
                        name: "supervisor".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                status: Some(k8s_openapi::api::core::v1::PodStatus {
                    pod_ip: Some("10.0.0.11".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            config,
        )
    }

    #[test]
    fn dedicated_endpoint_follows_the_pod_listener_across_driver_port_changes() {
        let mut config = KubernetesAppListenerConfig::default();
        config.common.enabled = true;
        config.common.port = 9443;
        let pod = endpoint_fixture(&config);
        assert_eq!(dedicated_endpoint(&pod, &config).unwrap().port, 9443);
        config.common.port = 10443;
        assert!(dedicated_endpoint(&pod, &config).is_none());
        let replacement = endpoint_fixture(&config);
        let endpoint = dedicated_endpoint(&replacement, &config).unwrap();
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            ("10.0.0.11", 10443)
        );
    }

    #[test]
    fn dedicated_endpoint_requires_enabled_listener_and_pod_ip() {
        let mut config = KubernetesAppListenerConfig::default();
        config.common.enabled = true;
        let mut pod = endpoint_fixture(&config);
        pod.status = None;
        assert!(dedicated_endpoint(&pod, &config).is_none());
        config.common.enabled = false;
        assert!(dedicated_endpoint(&endpoint_fixture(&config), &config).is_none());
    }

    #[test]
    fn disabled_listener_does_not_add_ports_or_private_key_mounts() {
        let pod = Pod {
            spec: Some(k8s_openapi::api::core::v1::PodSpec {
                containers: vec![k8s_openapi::api::core::v1::Container {
                    name: "supervisor".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = KubernetesAppListenerConfig {
            tls_secret_name: "app-tls".into(),
            ..Default::default()
        };
        assert_eq!(configure_supervisor_pod(pod.clone(), &config), pod);
    }

    #[test]
    fn supervisor_receives_base_url_separately_from_its_listener_port() {
        let pod = Pod {
            spec: Some(k8s_openapi::api::core::v1::PodSpec {
                containers: vec![k8s_openapi::api::core::v1::Container {
                    name: "supervisor".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = KubernetesAppListenerConfig {
            common: openshell_core::app_listener::AppListenerConfig {
                enabled: true,
                port: 9443,
                base_url: Some("https://services.example.com:10443".into()),
                max_connections: 16384,
                max_connections_per_sandbox: 256,
            },
            tls_secret_name: "app-tls".into(),
        };
        config.common.validate().unwrap();
        let pod = configure_supervisor_pod(pod, &config);
        let env = pod.spec.unwrap().containers.remove(0).env.unwrap();
        let value = |name| {
            env.iter()
                .find(|entry| entry.name == name)
                .unwrap()
                .value
                .as_deref()
        };
        assert_eq!(
            value("OPENSHELL_APP_BASE_URL"),
            Some("https://services.example.com:10443")
        );
        assert_eq!(value("OPENSHELL_APP_LISTEN_ADDRESS"), Some("0.0.0.0:9443"));
        assert_eq!(value("OPENSHELL_APP_MAX_CONNECTIONS"), Some("16384"));
        assert_eq!(
            value("OPENSHELL_APP_MAX_CONNECTIONS_PER_SANDBOX"),
            Some("256")
        );
    }
}
