// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Standard gateway binary composition.
//!
//! The server remains backend-agnostic. This crate is the composition boundary
//! that links first-party compute drivers into the distributed gateway binary.

// `defaults-without-telemetry` is an alias for the default feature set minus
// `telemetry`, not a switch that turns telemetry off. Cargo cannot subtract a
// default feature, so adding it on top of the defaults would otherwise produce
// a telemetry-on build that reads as telemetry-free. Fail the build instead.
#[cfg(all(feature = "telemetry", feature = "defaults-without-telemetry"))]
compile_error!(
    "features `telemetry` and `defaults-without-telemetry` are mutually exclusive; \
     build a telemetry-free gateway with `--no-default-features --features defaults-without-telemetry`"
);

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
mod docker;
#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
mod launcher;
#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
mod local_driver;
#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
mod podman;
#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
mod vm;

#[cfg(any(
    all(target_os = "windows", feature = "compute-driver-mxc"),
    all(
        not(target_os = "windows"),
        any(feature = "driver-launcher", feature = "compute-driver-kubernetes")
    )
))]
use openshell_core::telemetry::TelemetryComputeDriver;
#[cfg(any(
    target_os = "windows",
    feature = "driver-launcher",
    feature = "compute-driver-kubernetes"
))]
use openshell_server::ComputeDriverRegistration;
use openshell_server::ComputeDriverRegistry;
#[cfg(all(not(target_os = "windows"), feature = "compute-driver-kubernetes"))]
use openshell_server::config_file::OtlpConfig;

#[cfg(all(not(target_os = "windows"), feature = "compute-driver-kubernetes"))]
fn prefer_environment<T>(configured: T, environment: Option<T>) -> T {
    environment.unwrap_or(configured)
}

/// Install every first-party compute driver linked into the standard gateway.
#[must_use]
pub fn install_default_compute_drivers() -> ComputeDriverRegistry {
    #[allow(unused_mut)]
    let mut registry = ComputeDriverRegistry::new();
    #[cfg(all(
        not(target_os = "windows"),
        any(feature = "driver-launcher", feature = "compute-driver-kubernetes")
    ))]
    install_in_tree_compute_drivers(&mut registry);
    #[cfg(all(target_os = "windows", feature = "compute-driver-mxc"))]
    install_mxc_compute_driver(&mut registry);
    #[cfg(target_os = "windows")]
    install_unsupported_windows_compute_drivers(&mut registry);
    registry
}

#[cfg(all(target_os = "windows", feature = "compute-driver-mxc"))]
fn install_mxc_compute_driver(registry: &mut ComputeDriverRegistry) {
    let registration = ComputeDriverRegistration::new("mxc", u16::MAX, None, MxcFactory)
        .expect("first-party driver name is valid")
        .with_telemetry_category(TelemetryComputeDriver::anonymous_category("mxc"));
    registry
        .install(registration)
        .expect("first-party driver names are unique");
}

#[cfg(target_os = "windows")]
fn install_unsupported_windows_compute_drivers(registry: &mut ComputeDriverRegistry) {
    let names: &[&str] = &[
        #[cfg(feature = "driver-launcher")]
        "docker",
        #[cfg(feature = "compute-driver-kubernetes")]
        "kubernetes",
        #[cfg(feature = "driver-launcher")]
        "podman",
        #[cfg(feature = "driver-launcher")]
        "vm",
    ];
    for &name in names {
        let registration = ComputeDriverRegistration::new(
            name,
            u16::MAX,
            None,
            UnsupportedWindowsFactory { name },
        )
        .expect("first-party driver name is valid");
        registry
            .install(registration)
            .expect("first-party driver names are unique");
    }
}

#[cfg(target_os = "windows")]
#[derive(Clone, Copy)]
struct UnsupportedWindowsFactory {
    name: &'static str,
}

#[cfg(target_os = "windows")]
#[async_trait::async_trait]
impl openshell_server::ComputeDriverFactory for UnsupportedWindowsFactory {
    fn supports_config_preflight(&self) -> bool {
        true
    }

    fn validate_config(
        &self,
        _context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<()> {
        Err(unsupported_windows_compute_driver(self.name))
    }

    async fn build(
        &self,
        _context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<openshell_server::ComputeDriverInstance> {
        Err(unsupported_windows_compute_driver(self.name))
    }
}

#[cfg(target_os = "windows")]
fn unsupported_windows_compute_driver(name: &str) -> openshell_core::Error {
    openshell_core::Error::config(format!("compute driver '{name}' is unsupported on Windows"))
}

#[cfg(all(target_os = "windows", feature = "compute-driver-mxc"))]
#[derive(Clone, Copy)]
struct MxcFactory;

#[cfg(all(target_os = "windows", feature = "compute-driver-mxc"))]
#[async_trait::async_trait]
impl openshell_server::ComputeDriverFactory for MxcFactory {
    fn supports_config_preflight(&self) -> bool {
        true
    }

    fn validate_config(
        &self,
        context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<()> {
        let _: openshell_driver_mxc::MxcComputeConfig = context.driver_config()?;
        Ok(())
    }

    async fn build(
        &self,
        context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<openshell_server::ComputeDriverInstance> {
        let config: openshell_driver_mxc::MxcComputeConfig = context.driver_config()?;
        let backend = openshell_driver_mxc::MxcComputeBackend::new(context.gateway_name(), config);
        let driver = openshell_driver_mxc::ComputeDriverService::new(backend);
        Ok(openshell_server::ComputeDriverInstance::InProcess(
            std::sync::Arc::new(driver),
        ))
    }
}

#[cfg(all(
    not(target_os = "windows"),
    any(feature = "driver-launcher", feature = "compute-driver-kubernetes")
))]
fn install_in_tree_compute_drivers(registry: &mut ComputeDriverRegistry) {
    let registrations = [
        #[cfg(feature = "compute-driver-kubernetes")]
        ComputeDriverRegistration::new(
            "kubernetes",
            100,
            Some(|| std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()),
            KubernetesFactory,
        )
        .map(|registration| {
            registration
                .with_telemetry_category(TelemetryComputeDriver::anonymous_category("kubernetes"))
                .with_in_process_tracing(openshell_driver_kubernetes::otel_tracing::TRACING)
        }),
        #[cfg(feature = "driver-launcher")]
        ComputeDriverRegistration::new("podman", 200, None, PodmanFactory).map(|registration| {
            registration
                .with_telemetry_category(TelemetryComputeDriver::anonymous_category("podman"))
                // Detection starts the driver with the operator's table, so a
                // configured socket_path is honoured.
                .with_table_detection(podman::detect)
        }),
        #[cfg(feature = "driver-launcher")]
        ComputeDriverRegistration::new("docker", 300, None, DockerFactory).map(|registration| {
            registration
                .with_telemetry_category(TelemetryComputeDriver::anonymous_category("docker"))
                // Detection starts the driver with the operator's table, so a
                // configured socket_path is honoured.
                .with_table_detection(docker::detect)
        }),
        #[cfg(feature = "driver-launcher")]
        ComputeDriverRegistration::new("vm", u16::MAX, None, VmFactory).map(|registration| {
            registration.with_telemetry_category(TelemetryComputeDriver::anonymous_category("vm"))
        }),
    ];
    for registration in registrations {
        registry
            .install(registration.expect("first-party driver name is valid"))
            .expect("first-party driver names are unique");
    }
}

#[cfg(all(not(target_os = "windows"), feature = "compute-driver-kubernetes"))]
#[derive(Clone, Copy)]
struct KubernetesFactory;

#[cfg(all(not(target_os = "windows"), feature = "compute-driver-kubernetes"))]
#[async_trait::async_trait]
impl openshell_server::ComputeDriverFactory for KubernetesFactory {
    fn supports_config_preflight(&self) -> bool {
        true
    }

    fn supports_network_supervisor_trust(&self) -> bool {
        true
    }

    fn validate_config(
        &self,
        context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<()> {
        kubernetes_config(context)?
            .validate_configuration()
            .map_err(openshell_core::Error::config)
    }

    fn uses_shared_supervision(
        &self,
        context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<bool> {
        Ok(kubernetes_config(context)?.shared_supervisor.is_some())
    }

    async fn build(
        &self,
        context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<openshell_server::ComputeDriverInstance> {
        self.build_with_configuration_updates(context)
            .await
            .map(|(instance, _)| instance)
    }

    async fn build_with_configuration_updates(
        &self,
        context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<(
        openshell_server::ComputeDriverInstance,
        Option<openshell_server::SharedComputeDriverConfigurationUpdates>,
    )> {
        let mut config = kubernetes_config(context.config_context())?;
        config.supervisor_otlp = context
            .otlp_config()
            .map(OtlpConfig::supervisor_otlp)
            .unwrap_or_default();
        config.supervisor_gateway_name = Some(context.gateway_name().to_string());
        // With the gateway supervisor topology, the gateway owns the shared
        // supervisor's assignments and token; the driver adapts them to
        // Kubernetes objects. The experimental shared supervisor topology
        // does not support the network supervisor additional destination CA;
        // refuse the combination fail-closed rather than silently
        // supervising generations without the operator's trust bundle.
        let network_trust = context.network_trust_bundle().cloned();
        let driver = if config.shared_supervisor.is_some() {
            if network_trust.is_some() {
                return Err(openshell_core::Error::execution(
                    "the experimental shared supervisor topology does not support the \
                     network supervisor additional destination CA"
                        .to_string(),
                ));
            }
            openshell_driver_kubernetes::KubernetesComputeDriver::with_shared_supervision(
                config,
                context.shutdown_receiver(),
                context.shared_supervision(),
            )
            .await
        } else if context.gateway_tls_enabled() && context.gateway_launch_signing_enabled() {
            openshell_driver_kubernetes::KubernetesComputeDriver::with_dedicated_warm_supervision(
                config,
                context.shutdown_receiver(),
                context.dedicated_warm_supervision(),
                network_trust,
            )
            .await
        } else {
            openshell_driver_kubernetes::KubernetesComputeDriver::new(
                config,
                context.shutdown_receiver(),
                network_trust,
            )
            .await
        }
        .map_err(|error| openshell_core::Error::execution(error.to_string()))?;
        let driver = std::sync::Arc::new(
            openshell_driver_kubernetes::ComputeDriverService::new_in_process(driver),
        );
        Ok((
            openshell_server::ComputeDriverInstance::InProcess(driver.clone()),
            Some(driver),
        ))
    }
}

#[cfg(all(not(target_os = "windows"), feature = "compute-driver-kubernetes"))]
fn kubernetes_config(
    context: openshell_server::ComputeDriverConfigContext<'_>,
) -> openshell_core::Result<openshell_driver_kubernetes::KubernetesComputeConfig> {
    let mut config: openshell_driver_kubernetes::KubernetesComputeConfig =
        context.driver_config()?;
    if config.warm_pool.enabled && !context.gateway_tls_enabled() {
        return Err(openshell_core::Error::config(
            "warm_pool.enabled requires gateway TLS",
        ));
    }
    config.sandbox_runtime.app_listener.common = context.app_listener_config();
    config.sandbox_runtime_image = prefer_environment(
        config.sandbox_runtime_image,
        std::env::var(openshell_core::config::SANDBOX_RUNTIME_IMAGE_ENV).ok(),
    );
    config.supervisor_image = prefer_environment(
        config.supervisor_image,
        std::env::var(openshell_core::config::SUPERVISOR_IMAGE_ENV).ok(),
    );
    if let Some(raw) = std::env::var_os("OPENSHELL_RUNTIME_BOOTSTRAP_GRACE_SECONDS") {
        let raw = raw.to_str().ok_or_else(|| {
            openshell_core::Error::config(
                "OPENSHELL_RUNTIME_BOOTSTRAP_GRACE_SECONDS must be an integer number of seconds",
            )
        })?;
        let grace = raw.parse::<u64>().map_err(|_| {
            openshell_core::Error::config(
                "OPENSHELL_RUNTIME_BOOTSTRAP_GRACE_SECONDS must be an integer number of seconds",
            )
        })?;
        config.runtime_bootstrap_grace_seconds = grace;
    }
    if let Some(raw) = std::env::var_os("OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS") {
        let raw = raw.to_str().ok_or_else(|| {
            openshell_core::Error::config(
                "OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS must be an integer number of seconds",
            )
        })?;
        let timeout = raw.parse::<u64>().map_err(|_| {
            openshell_core::Error::config(
                "OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS must be an integer number of seconds",
            )
        })?;
        config.sandbox_attach_request_timeout_seconds = Some(timeout);
    }
    if let Ok(size) = std::env::var("OPENSHELL_K8S_WORKSPACE_DEFAULT_STORAGE_SIZE") {
        config.workspace_default_storage_size = size;
    }
    if let Ok(storage_class) = std::env::var("OPENSHELL_K8S_WORKSPACE_STORAGE_CLASS") {
        config.workspace_storage_class = storage_class;
    }
    if let Ok(volume) = std::env::var("OPENSHELL_K8S_WORKSPACE_VOLUME") {
        config.workspace_volume = volume.parse().map_err(|err: String| {
            openshell_core::Error::config(format!("invalid OPENSHELL_K8S_WORKSPACE_VOLUME: {err}"))
        })?;
    }
    if let Ok(max_size) = std::env::var("OPENSHELL_K8S_WORKSPACE_MAX_STORAGE_SIZE") {
        config.workspace_max_storage_size = max_size;
    }
    if let Ok(value) = std::env::var("OPENSHELL_K8S_WORKSPACE_REQUEST_EPHEMERAL_STORAGE") {
        config.workspace_request_ephemeral_storage = value == "true";
    }
    Ok(config)
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
#[derive(Clone, Copy)]
struct DockerFactory;

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
#[async_trait::async_trait]
impl openshell_server::ComputeDriverFactory for DockerFactory {
    fn supports_config_preflight(&self) -> bool {
        true
    }

    fn supports_network_supervisor_trust(&self) -> bool {
        true
    }

    fn validate_config(
        &self,
        context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<()> {
        // The gateway owns the admission policy and its own listener, so it
        // validates them here; the driver checks the rest of its table.
        self.admission_policy(context)?;
        if context.gateway_bind_address().port() == 0 {
            return Err(openshell_core::Error::config(
                "docker compute driver requires a fixed non-zero gateway bind port",
            ));
        }
        docker::DOCKER.validate(&docker_launch_plan(context)?)
    }

    async fn build(
        &self,
        context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<openshell_server::ComputeDriverInstance> {
        let plan = docker_launch_plan(context.config_context())?;
        require_guest_tls_for_local_driver(&context, "docker")?;
        let admission = self.admission_policy(context.config_context())?;
        let inputs = launcher::ConfigureInputs::from_environment(
            context.gateway_bind_address(),
            context.guest_tls_ca(),
            context.gateway_name(),
            context.network_trust_bundle(),
            context.otlp_config(),
            Some(&admission),
        )
        .with_configure_timeout(context.image_preparation_timeout());
        // Auto-detection already started the driver; configure that process.
        let detected = context.take_detected_driver::<launcher::Started>();
        let endpoint = docker::DOCKER
            .spawn(
                &plan,
                detected,
                &docker::DOCKER.socket_dir(),
                context.gateway_log_level(),
                &inputs,
            )
            .await?;
        Ok(openshell_server::ComputeDriverInstance::ManagedRemote(
            endpoint,
        ))
    }
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
fn docker_launch_plan(
    context: openshell_server::ComputeDriverConfigContext<'_>,
) -> openshell_core::Result<local_driver::LaunchPlan> {
    docker::DOCKER.plan(context.driver_table()?, context.driver_dir())
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
#[derive(Clone, Copy)]
struct PodmanFactory;

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
#[async_trait::async_trait]
impl openshell_server::ComputeDriverFactory for PodmanFactory {
    fn supports_config_preflight(&self) -> bool {
        true
    }

    fn supports_network_supervisor_trust(&self) -> bool {
        true
    }

    fn validate_config(
        &self,
        context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<()> {
        self.admission_policy(context)?;
        podman::PODMAN.validate(&podman_launch_plan(context)?)
    }

    async fn build(
        &self,
        context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<openshell_server::ComputeDriverInstance> {
        let plan = podman_launch_plan(context.config_context())?;
        require_guest_tls_for_local_driver(&context, "podman")?;
        let admission = self.admission_policy(context.config_context())?;
        // Auto-detection already started the driver; configure that process.
        let detected = context.take_detected_driver::<launcher::Started>();
        let inputs = launcher::ConfigureInputs::from_environment(
            context.gateway_bind_address(),
            context.guest_tls_ca(),
            context.gateway_name(),
            context.network_trust_bundle(),
            context.otlp_config(),
            Some(&admission),
        )
        .with_configure_timeout(context.image_preparation_timeout());
        let endpoint = podman::PODMAN
            .spawn(
                &plan,
                detected,
                &podman::PODMAN.socket_dir(),
                context.gateway_log_level(),
                &inputs,
            )
            .await?;
        Ok(openshell_server::ComputeDriverInstance::ManagedRemote(
            endpoint,
        ))
    }
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
fn podman_launch_plan(
    context: openshell_server::ComputeDriverConfigContext<'_>,
) -> openshell_core::Result<local_driver::LaunchPlan> {
    podman::PODMAN.plan(context.driver_table()?, context.driver_dir())
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
#[derive(Clone, Copy)]
struct VmFactory;

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
#[async_trait::async_trait]
impl openshell_server::ComputeDriverFactory for VmFactory {
    fn supports_config_preflight(&self) -> bool {
        true
    }

    async fn preflight_host_tools(
        &self,
        cancellation: tokio::sync::watch::Receiver<bool>,
    ) -> openshell_core::Result<Vec<String>> {
        openshell_core::e2fsprogs::preflight(cancellation)
            .await
            .map_err(openshell_core::Error::config)
    }

    fn supports_network_supervisor_trust(&self) -> bool {
        true
    }

    fn validate_config(
        &self,
        context: openshell_server::ComputeDriverConfigContext<'_>,
    ) -> openshell_core::Result<()> {
        // The gateway owns the admission policy, so it validates it here.
        self.admission_policy(context)?;
        vm::validate(&vm_launch_plan(context)?)
    }

    async fn build(
        &self,
        context: openshell_server::ComputeDriverBuildContext<'_>,
    ) -> openshell_core::Result<openshell_server::ComputeDriverInstance> {
        let plan = vm_launch_plan(context.config_context())?;
        require_guest_tls_for_local_driver(&context, "vm")?;
        let admission = self.admission_policy(context.config_context())?;
        let inputs = launcher::ConfigureInputs::from_environment(
            context.gateway_bind_address(),
            context.guest_tls_ca(),
            context.gateway_name(),
            context.network_trust_bundle(),
            context.otlp_config(),
            Some(&admission),
        )
        .with_configure_timeout(context.image_preparation_timeout());
        let endpoint = vm::spawn(&plan, context.gateway_log_level(), &inputs).await?;
        Ok(openshell_server::ComputeDriverInstance::ManagedRemote(
            endpoint,
        ))
    }
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
fn vm_launch_plan(
    context: openshell_server::ComputeDriverConfigContext<'_>,
) -> openshell_core::Result<vm::VmLaunchPlan> {
    vm::VmLaunchPlan::from_table(context.driver_table()?, context.driver_dir())
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
fn require_guest_tls_for_local_driver(
    context: &openshell_server::ComputeDriverBuildContext<'_>,
    driver_name: &str,
) -> openshell_core::Result<()> {
    validate_local_driver_guest_tls(
        context.gateway_tls_enabled(),
        context.guest_tls_ca().is_some(),
        driver_name,
    )
}

#[cfg(all(not(target_os = "windows"), feature = "driver-launcher"))]
fn validate_local_driver_guest_tls(
    gateway_tls_enabled: bool,
    has_guest_tls: bool,
    driver_name: &str,
) -> openshell_core::Result<()> {
    if gateway_tls_enabled && !has_guest_tls {
        return Err(openshell_core::Error::config(format!(
            "gateway TLS requires guest_tls_ca in [openshell.gateway] when using the {driver_name} compute driver"
        )));
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "windows"), feature = "driver-launcher"))]
mod local_driver_tests {
    use super::validate_local_driver_guest_tls;

    #[test]
    #[cfg(feature = "in-tree-compute-drivers")]
    fn linux_builtin_compute_driver_registry_has_expected_names() {
        assert_eq!(
            super::install_default_compute_drivers()
                .installed_driver_names()
                .collect::<Vec<_>>(),
            ["docker", "kubernetes", "podman", "vm"]
        );
    }

    #[test]
    fn tls_enabled_local_drivers_require_a_gateway_ca() {
        for driver_name in ["docker", "podman", "vm"] {
            let error = validate_local_driver_guest_tls(true, false, driver_name)
                .expect_err("TLS-enabled local driver must require guest TLS");
            let message = error.to_string();
            assert!(message.contains(driver_name));
            assert!(message.contains("guest_tls_ca"));
        }
        validate_local_driver_guest_tls(true, true, "docker")
            .expect("a gateway CA satisfies the requirement");
        validate_local_driver_guest_tls(false, false, "docker")
            .expect("plaintext gateways do not require guest TLS");
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;

    #[test]
    fn windows_builtin_compute_drivers_report_unsupported() {
        let registry = install_default_compute_drivers();
        for name in registry
            .installed_driver_names()
            .filter(|name| *name != "mxc")
        {
            let message = unsupported_windows_compute_driver(name).to_string();
            assert!(
                message.contains("unsupported on Windows"),
                "{name} rejection should be explicit, got: {message}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(all(not(target_os = "windows"), feature = "compute-driver-kubernetes"))]
    fn runtime_image_environment_overrides_configured_value() {
        assert_eq!(
            prefer_environment("driver-toml", Some("process-environment")),
            "process-environment"
        );
        assert_eq!(prefer_environment("driver-toml", None), "driver-toml");
    }

    #[test]
    fn default_registry_contains_exactly_the_enabled_compute_drivers() {
        let expected: Vec<&str> = vec![
            #[cfg(feature = "driver-launcher")]
            "docker",
            #[cfg(feature = "compute-driver-kubernetes")]
            "kubernetes",
            #[cfg(all(target_os = "windows", feature = "compute-driver-mxc"))]
            "mxc",
            #[cfg(feature = "driver-launcher")]
            "podman",
            #[cfg(feature = "driver-launcher")]
            "vm",
        ];
        assert_eq!(
            install_default_compute_drivers()
                .installed_driver_names()
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn first_party_network_supervisor_drivers_opt_into_trust_propagation() {
        #[cfg(feature = "driver-launcher")]
        {
            assert!(<DockerFactory as openshell_server::ComputeDriverFactory>::supports_network_supervisor_trust(&DockerFactory));
            assert!(<PodmanFactory as openshell_server::ComputeDriverFactory>::supports_network_supervisor_trust(&PodmanFactory));
            assert!(<VmFactory as openshell_server::ComputeDriverFactory>::supports_network_supervisor_trust(&VmFactory));
        }
        #[cfg(feature = "compute-driver-kubernetes")]
        assert!(<KubernetesFactory as openshell_server::ComputeDriverFactory>::supports_network_supervisor_trust(&KubernetesFactory));
    }
}

#[cfg(test)]
#[path = "../../../tests/support/environment.rs"]
mod test_environment;
