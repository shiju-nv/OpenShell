// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `OpenShell` supervisor executable.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::{Parser, ValueEnum};
use miette::{IntoDiagnostic, Result, WrapErr as _};
use openshell_core::jwt::{
    OtlpExportCredentials, OtlpTlsMaterial, SecretOtlpHeaders, SupervisorAuthBundle,
    SupervisorMetrics,
};
use openshell_core::sandbox_env::OtlpProtocol;
use openshell_isolation_interface::contract::BackendDescriptor;
use openshell_otel::{CollectorTransport, OtlpTls, parse_otlp_headers};
use openshell_supervisor::metrics::{Exporters, OtlpMetricsConfig};
use openshell_supervisor_network::run::ProviderIdentitySource;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};

mod logging;
mod shared;
#[cfg(test)]
#[path = "../../../tests/support/environment.rs"]
mod test_environment;
mod warm;

const DEBUG_RPC_SUBCOMMAND: &str = "debug-rpc";
const HEALTH_SUBCOMMAND: &str = "health";
const SERVICE_NAME: &str = "openshell-supervisor";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum SupervisorMode {
    /// Supervise a single sandbox generation.
    #[default]
    Dedicated,
    /// Host sandbox supervision sessions in a shared process.
    Shared,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum SupervisorRole {
    /// Attach an Isolation Backend and supervise one sandbox generation.
    #[default]
    IsolationBackend,
    /// Run only the explicit HTTP/CONNECT network proxy.
    NetworkProxy,
}

/// AAAA handling for mediated policy DNS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum PolicyDnsIpv6EgressArg {
    /// Answer AAAA only when the supervisor has an IPv6 default route and no
    /// IPv4 default route.
    #[default]
    Auto,
    /// Always answer AAAA from the synthetic IPv6 pool.
    Enabled,
    /// Always answer AAAA with an empty NOERROR response.
    Disabled,
}

impl From<PolicyDnsIpv6EgressArg> for openshell_supervisor_network::run::PolicyDnsIpv6Egress {
    fn from(value: PolicyDnsIpv6EgressArg) -> Self {
        match value {
            PolicyDnsIpv6EgressArg::Auto => Self::Auto,
            PolicyDnsIpv6EgressArg::Enabled => Self::Enabled,
            PolicyDnsIpv6EgressArg::Disabled => Self::Disabled,
        }
    }
}

fn parse_nat64_prefix(raw: &str) -> Result<openshell_supervisor_network::run::Nat64Prefix, String> {
    raw.parse()
}

#[derive(Parser, Debug)]
#[command(name = "openshell-supervisor health")]
struct HealthArgs {
    /// Private supervisor readiness socket.
    #[arg(long, env = "OPENSHELL_HEALTH_SOCKET_PATH")]
    socket: PathBuf,
}

#[derive(Parser, Debug)]
#[command(name = "openshell-supervisor")]
#[command(version = openshell_core::VERSION)]
#[command(about = "OpenShell policy and workload supervisor")]
#[allow(clippy::struct_excessive_bools)]
struct Args {
    /// Supervisor deployment mode.
    #[arg(long, value_enum, default_value_t)]
    mode: SupervisorMode,

    /// Request final SPIFFE provider tokens from the gateway for this generation.
    #[arg(long)]
    gateway_provider_tokens: bool,

    /// Startup probe port opened after the warm runtime authenticates.
    #[arg(long, requires = "warm_prepared_file")]
    warm_health_port: Option<u16>,

    /// Public coordinates for a dedicated warm runtime.
    #[arg(long)]
    warm_prepared_file: Option<PathBuf>,

    /// Gateway endpoint for the shared supervisor's outbound connection.
    #[arg(long, required_if_eq("mode", "shared"))]
    gateway_endpoint: Option<String>,

    /// Shared supervisor TCP health listener: it accepts and closes probe
    /// connections and carries no control traffic.
    #[arg(long, required_if_eq("mode", "shared"))]
    address: Option<std::net::SocketAddr>,

    /// File holding the supervisor token the gateway issues for the shared
    /// supervisor's assignment stream. Re-read on every connection attempt,
    /// so a renewed token takes effect without a restart.
    #[arg(long, required_if_eq("mode", "shared"))]
    token_file: Option<PathBuf>,

    /// File holding this Pod's projected `ServiceAccount` token, audience
    /// `openshell-supervisor`, sent beside the supervisor token. Re-read on
    /// every connection attempt.
    #[arg(long, env = "OPENSHELL_SUPERVISOR_IDENTITY_TOKEN_FILE")]
    identity_token_file: Option<PathBuf>,

    /// Serve only this node's sandboxes, as one supervisor per node: the
    /// pool member ID must be the node name, and the supervisor doesn't leave
    /// the pool on shutdown, since no other member may take its instances.
    #[arg(
        long,
        env = "OPENSHELL_SUPERVISOR_NODE",
        requires = "identity_token_file"
    )]
    node_supervisor: bool,

    /// Listener for routed runtime-initiated Sandbox Protocol connections.
    #[arg(long, required_if_eq("mode", "shared"))]
    runtime_listen: Option<std::net::SocketAddr>,

    /// Private directory for shared-host sandbox instance files.
    #[arg(long, required_if_eq("mode", "shared"))]
    session_root: Option<PathBuf>,

    /// Opaque, stable logical ID of this shared supervisor as a member of
    /// the gateway's supervisor pool, so the gateway can place, keep, and
    /// fail over sandbox instances among members. One process serves a
    /// member at a time. Required for `--mode=shared`.
    #[arg(long, env = "OPENSHELL_SUPERVISOR_POOL_MEMBER_ID")]
    pool_member_id: Option<String>,

    /// IP address, reachable from sandbox runtimes, that other pool members
    /// redirect this member's sandbox runtimes to; the runtime listener's
    /// port is appended. Required for `--mode=shared`.
    #[arg(long, env = "OPENSHELL_SUPERVISOR_POOL_ADVERTISE_IP")]
    pool_advertise_ip: Option<std::net::IpAddr>,

    /// Most sandbox instances this pool member runs, from 1 to 1024. Set it
    /// to the gateway's `[openshell.gateway.supervisor_pool]`
    /// `max_instances_per_member`; it also sizes the gateway stream's message
    /// bounds.
    #[arg(
        long,
        env = "OPENSHELL_SUPERVISOR_POOL_MAX_INSTANCES",
        default_value_t = 128,
        value_parser = clap::value_parser!(u32).range(1..=1024)
    )]
    pool_max_instances: u32,

    /// Supervisor responsibility to run.
    #[arg(long, value_enum, default_value_t)]
    role: SupervisorRole,

    /// Command to execute as the canonical workload process.
    #[arg(trailing_var_arg = true)]
    command: Vec<String>,

    #[arg(long, short)]
    workdir: Option<String>,

    #[arg(long, short, default_value = "0")]
    timeout: u64,

    #[arg(long, short = 'i')]
    interactive: bool,

    #[arg(long, env = openshell_core::sandbox_env::SANDBOX_ID)]
    sandbox_id: Option<String>,

    #[arg(long, env = openshell_core::sandbox_env::SANDBOX)]
    sandbox: Option<String>,

    #[arg(long, env = openshell_core::sandbox_env::ENDPOINT)]
    openshell_endpoint: Option<String>,

    #[arg(long, env = "OPENSHELL_POLICY_RULES")]
    policy_rules: Option<String>,

    #[arg(long, env = "OPENSHELL_POLICY_DATA")]
    policy_data: Option<String>,

    #[arg(long, env = openshell_core::sandbox_env::SSH_SOCKET_PATH)]
    ssh_socket_path: Option<String>,

    #[arg(long, default_value = "warn", env = openshell_core::sandbox_env::LOG_LEVEL)]
    log_level: String,

    /// Directory for rotated supervisor logs and per-sandbox history.
    #[arg(
        long,
        default_value = openshell_core::sandbox_env::DEFAULT_LOG_DIR,
        env = openshell_core::sandbox_env::LOG_DIR
    )]
    log_dir: PathBuf,

    /// JSON supervisor log limits and inactive-history retention settings.
    #[arg(long, env = "OPENSHELL_SUPERVISOR_LOG_SETTINGS", default_value = "{}")]
    log_settings: String,

    /// OTLP collector endpoint for supervisor trace export.
    #[arg(long, env = openshell_core::sandbox_env::OTLP_ENDPOINT)]
    otlp_endpoint: Option<String>,

    /// OTLP transport for supervisor trace export: `grpc` or
    /// `http/protobuf`.
    #[arg(long, env = openshell_core::sandbox_env::OTLP_PROTOCOL, default_value_t)]
    otlp_protocol: OtlpProtocol,

    /// OTLP collector endpoint for supervisor OCSF event export.
    #[arg(long, env = openshell_core::sandbox_env::OTLP_OCSF_ENDPOINT)]
    otlp_ocsf_endpoint: Option<String>,

    /// OTLP transport for supervisor OCSF event export: `grpc` or
    /// `http/protobuf`.
    #[arg(long, env = openshell_core::sandbox_env::OTLP_OCSF_PROTOCOL, default_value_t)]
    otlp_ocsf_protocol: OtlpProtocol,

    #[command(flatten)]
    metrics: MetricsArgs,

    /// OTLP collector endpoint that workload traces are relayed to. Absent
    /// keeps the relay inactive.
    #[arg(long, env = openshell_core::sandbox_env::OTLP_AGENT_ENDPOINT)]
    otlp_agent_endpoint: Option<String>,

    /// OTLP transport to the relayed trace collector: `grpc` or
    /// `http/protobuf`.
    #[arg(long, env = openshell_core::sandbox_env::OTLP_AGENT_PROTOCOL, default_value_t)]
    otlp_agent_protocol: OtlpProtocol,

    /// Name of the gateway that launched this sandbox, for telemetry.
    #[arg(long, env = openshell_core::sandbox_env::GATEWAY_NAME)]
    gateway_name: Option<String>,

    /// Create the private readiness socket after boundary and gateway attach.
    #[arg(long, env = "OPENSHELL_HEALTH_SOCKET_PATH")]
    health_socket_path: Option<PathBuf>,

    /// TCP port that accepts connections only while the supervisor is ready.
    #[arg(long, env = "OPENSHELL_HEALTH_PORT")]
    health_port: Option<u16>,

    #[arg(long)]
    upstream_proxy: Option<String>,

    /// Driver-pinned TCP dial address for the configured upstream proxy.
    #[arg(long)]
    upstream_proxy_dial_ip: Option<std::net::IpAddr>,

    #[arg(long)]
    upstream_no_proxy: Option<String>,

    #[arg(long)]
    upstream_proxy_auth_file: Option<String>,

    #[arg(long)]
    upstream_proxy_auth_allow_insecure: bool,

    #[arg(long)]
    upstream_proxy_connect_by_hostname: bool,

    #[arg(long)]
    upstream_proxy_ca_bundle: Option<String>,

    /// Path to a PEM CA bundle trusted for direct (non-proxied), inspected
    /// upstream HTTPS egress. Independent of `--upstream-proxy-ca-bundle`:
    /// applies regardless of whether a corporate proxy is configured.
    #[arg(long)]
    additional_ca_bundle: Option<String>,

    /// Driver-selected AAAA handling for mediated policy DNS.
    #[arg(long, value_enum, default_value_t)]
    policy_dns_ipv6_egress: PolicyDnsIpv6EgressArg,

    /// NAT64 prefix (RFC 6052) used by the sandbox network. Repeatable.
    /// Addresses inside it are classified by their embedded IPv4 address for
    /// SSRF checks, in addition to `64:ff9b::/96` and the prefix discovered
    /// through `ipv4only.arpa`.
    #[arg(long = "nat64-prefix", value_parser = parse_nat64_prefix)]
    nat64_prefixes: Vec<openshell_supervisor_network::run::Nat64Prefix>,

    #[arg(long)]
    backend_descriptor_file: Option<PathBuf>,

    /// Operator-owned endpoint registrations (JSON), outside the workload mount.
    #[arg(long)]
    isolation_backends_file: Option<PathBuf>,

    /// Protected driver launch identity and generation-pinned TLS (JSON).
    #[arg(long)]
    boundary_launch_file: Option<PathBuf>,

    /// Protected gateway-issued credentials for this exact sandbox launch.
    #[arg(long)]
    auth_bundle_file: Option<PathBuf>,

    /// Loopback HTTP/CONNECT listener used by `--role=network-proxy`.
    #[arg(long)]
    listen: Option<std::net::SocketAddr>,

    /// Directory for the generated proxy CA certificate and trust bundle.
    #[arg(long)]
    tls_dir: Option<PathBuf>,

    #[arg(long, hide = true)]
    main_exit_marker: Option<PathBuf>,

    /// Stdin is a driver-owned liveness pipe. EOF means the driver exited.
    #[arg(long, hide = true)]
    parent_liveness_stdin: bool,

    /// Attach and policy-discover request timeout, in seconds. Slow
    /// VM-backed runtimes (CoCo/peer-pods) need longer than the default for
    /// the remote boundary to boot before the supervisor gives up.
    #[arg(
        long,
        env = "OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS",
        default_value = "300",
        value_parser = clap::value_parser!(u64).range(1..=86_400)
    )]
    attach_request_timeout_seconds: u64,
}

#[derive(clap::Args, Debug)]
struct MetricsArgs {
    /// Prometheus port on the --runtime-listen IP, or loopback by default. Set to 0 to disable.
    #[arg(long, default_value_t = 0, env = "OPENSHELL_METRICS_PORT")]
    metrics_port: u16,

    /// Explicit address for the supervisor's Prometheus /metrics listener.
    #[arg(long, env = "OPENSHELL_METRICS_BIND_ADDRESS")]
    metrics_bind_address: Option<std::net::SocketAddr>,

    /// OTLP collector endpoint for supervisor metrics.
    #[arg(long, env = "OPENSHELL_OTLP_METRICS_ENDPOINT")]
    otlp_metrics_endpoint: Option<String>,

    /// OTLP transport for supervisor metrics: `grpc` or `http/protobuf`.
    #[arg(long, env = "OPENSHELL_OTLP_METRICS_PROTOCOL", default_value_t)]
    otlp_metrics_protocol: OtlpProtocol,

    /// Collector headers in OTLP key=value format.
    #[arg(
        long,
        env = "OPENSHELL_OTLP_METRICS_HEADERS",
        hide_env_values = true,
        value_parser = |value: &str| Ok::<_, std::convert::Infallible>(SecretOtlpHeaders::new(value.to_owned()))
    )]
    otlp_metrics_headers: Option<SecretOtlpHeaders>,

    /// PEM CA certificates to trust for the OTLP metrics collector.
    #[arg(long, env = "OPENSHELL_OTLP_METRICS_CA_FILE")]
    otlp_metrics_ca_file: Option<PathBuf>,

    /// PEM client certificate for the OTLP metrics collector.
    #[arg(
        long,
        env = "OPENSHELL_OTLP_METRICS_CERT_FILE",
        requires = "otlp_metrics_key_file"
    )]
    otlp_metrics_cert_file: Option<PathBuf>,

    /// PEM client key for the OTLP metrics certificate.
    #[arg(
        long,
        env = "OPENSHELL_OTLP_METRICS_KEY_FILE",
        requires = "otlp_metrics_cert_file"
    )]
    otlp_metrics_key_file: Option<PathBuf>,

    /// Stable service.instance.id for supervisor OTLP metrics.
    #[arg(
        long,
        env = "OPENSHELL_OTLP_METRICS_INSTANCE_ID",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    otlp_metrics_instance_id: Option<String>,
}

impl MetricsArgs {
    fn bind_address(
        &self,
        runtime_listen: Option<std::net::SocketAddr>,
        managed: Option<&SupervisorMetrics>,
    ) -> Option<std::net::SocketAddr> {
        let (bind_address, port) = managed
            .map_or((self.metrics_bind_address, self.metrics_port), |metrics| {
                (metrics.bind_address, metrics.port)
            });
        bind_address.or_else(|| {
            (port != 0).then(|| {
                let mut address = runtime_listen.unwrap_or_else(|| ([127, 0, 0, 1], 0).into());
                address.set_port(port);
                address
            })
        })
    }

    fn otlp_config<'a>(
        &'a self,
        gateway_name: Option<&'a str>,
        managed: Option<&'a SupervisorMetrics>,
        default_instance_id: impl FnOnce() -> String,
    ) -> Result<Option<OtlpMetricsConfig<'a>>> {
        let (endpoint, protocol, headers, tls) = if let Some(metrics) = managed {
            let Some(otlp) = &metrics.otlp else {
                return Ok(None);
            };
            (
                otlp.endpoint.as_str(),
                otlp.protocol,
                otlp.headers.as_ref(),
                otlp.tls
                    .as_ref()
                    .map_or_else(|| Ok(OtlpTls::default()), OtlpTlsMaterial::otlp_tls)
                    .into_diagnostic(),
            )
        } else {
            let Some(endpoint) = self.otlp_metrics_endpoint.as_deref() else {
                return Ok(None);
            };
            (
                endpoint,
                self.otlp_metrics_protocol,
                self.otlp_metrics_headers.as_ref(),
                OtlpTls::from_files(
                    self.otlp_metrics_ca_file.as_deref(),
                    self.otlp_metrics_cert_file.as_deref(),
                    self.otlp_metrics_key_file.as_deref(),
                )
                .into_diagnostic(),
            )
        };
        let tls = tls.wrap_err("configure supervisor OTLP metrics TLS")?;
        Ok(Some(OtlpMetricsConfig {
            endpoint,
            transport: CollectorTransport {
                protocol: protocol.into(),
                headers: headers.map_or_else(http::HeaderMap::new, |headers| {
                    parse_otlp_headers(headers.expose_secret())
                }),
                tls: tls.into(),
            },
            gateway_name,
            instance_id: self
                .otlp_metrics_instance_id
                .clone()
                .unwrap_or_else(default_instance_id),
        }))
    }
}

#[cfg(unix)]
fn arm_parent_liveness(enabled: bool) -> Result<()> {
    use std::io::Read as _;
    if !enabled {
        return Ok(());
    }
    std::thread::Builder::new()
        .name("supervisor-parent-liveness".to_string())
        .spawn(move || {
            let mut stream = std::io::stdin().lock();
            let mut byte = [0_u8; 1];
            loop {
                match stream.read(&mut byte) {
                    Ok(0) | Err(_) => std::process::exit(1),
                    Ok(_) => {}
                }
            }
        })
        .map(|_| ())
        .into_diagnostic()
}

#[cfg(not(unix))]
fn arm_parent_liveness(enabled: bool) -> Result<()> {
    if enabled {
        return Err(miette::miette!(
            "parent liveness stdin is unsupported on this platform"
        ));
    }
    Ok(())
}

fn backend_descriptor(args: &Args, admitted_backend: &str) -> Result<BackendDescriptor> {
    let path = args.backend_descriptor_file.as_deref().ok_or_else(|| {
        miette::miette!("--backend-descriptor-file is required for --role=isolation-backend")
    })?;
    let payload = std::fs::read(path)
        .map_err(|error| miette::miette!("read backend descriptor {}: {error}", path.display()))?;
    Ok(BackendDescriptor {
        backend_name: admitted_backend.to_string(),
        payload,
    })
}

// Bound the protected identity and TLS metadata before allocating it.
const MAX_BOUNDARY_LAUNCH_BYTES: usize = 1024 * 1024;

fn read_boundary_launch(
    path: &Path,
) -> Result<openshell_sandbox_backend::delegated::DelegatedLaunch> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|error| miette::miette!("read boundary launch metadata: {error}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_BOUNDARY_LAUNCH_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| miette::miette!("read boundary launch metadata: {error}"))?;
    if bytes.len() > MAX_BOUNDARY_LAUNCH_BYTES {
        return Err(miette::miette!("boundary launch metadata exceeds 1 MiB"));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| miette::miette!("decode boundary launch metadata: {error}"))
}

fn backend_setup(
    args: &Args,
    admitted_backend: &str,
) -> Result<Box<dyn openshell_supervisor::backend_setup::BackendSetup>> {
    use openshell_supervisor::backend_setup::{BackendRegistrations, OpenShellBackendSetup};
    let registrations = match &args.isolation_backends_file {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|error| {
                miette::miette!("read isolation backend registrations: {error}")
            })?;
            let registrations: BackendRegistrations =
                serde_json::from_slice(&bytes).map_err(|error| {
                    miette::miette!("decode isolation backend registrations: {error}")
                })?;
            registrations.validate()?;
            registrations
        }
        None => BackendRegistrations::default(),
    };
    if admitted_backend == openshell_sandbox_backend::BACKEND_NAME {
        if args.boundary_launch_file.is_some() {
            return Err(miette::miette!(
                "--boundary-launch-file is only valid for a registered external backend"
            ));
        }
        return Ok(Box::new(OpenShellBackendSetup));
    }
    if !registrations
        .backends
        .iter()
        .any(|backend| backend.name == admitted_backend)
    {
        return Err(miette::miette!(
            "isolation backend {admitted_backend:?} is not registered"
        ));
    }
    let path = args.boundary_launch_file.as_ref().ok_or_else(|| {
        miette::miette!("--boundary-launch-file is required for a registered external backend")
    })?;
    let launch = read_boundary_launch(path)?;
    Ok(Box::new(registrations.resolve(admitted_backend, launch)?))
}

fn dedicated_provider_identity(gateway_provider_tokens: bool) -> ProviderIdentitySource {
    if gateway_provider_tokens {
        return ProviderIdentitySource::Gateway;
    }
    ProviderIdentitySource::WorkloadApi(
        std::env::var_os(openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from),
    )
}

fn auth_bundle(args: &Args) -> Result<SupervisorAuthBundle> {
    let path = args.auth_bundle_file.as_deref().ok_or_else(|| {
        miette::miette!("--auth-bundle-file is required for --role=isolation-backend")
    })?;
    let bytes = std::fs::read(path).map_err(|error| {
        miette::miette!(
            "read supervisor authentication bundle {}: {error}",
            path.display()
        )
    })?;
    let bundle = serde_json::from_slice::<SupervisorAuthBundle>(&bytes)
        .map_err(|error| miette::miette!("decode supervisor authentication bundle: {error}"))?;
    bundle
        .validate()
        .map_err(|error| miette::miette!("validate supervisor authentication bundle: {error}"))?;
    Ok(bundle)
}

fn validate_role_arguments(args: &Args) -> Result<()> {
    if args.warm_prepared_file.is_some()
        && (args.mode != SupervisorMode::Dedicated || args.role != SupervisorRole::IsolationBackend)
    {
        return Err(miette::miette!(
            "warm preparation requires a dedicated isolation supervisor"
        ));
    }
    match args.role {
        SupervisorRole::IsolationBackend => {
            if args.backend_descriptor_file.is_none() && args.warm_prepared_file.is_none() {
                return Err(miette::miette!(
                    "--backend-descriptor-file is required for --role=isolation-backend"
                ));
            }
            if args.auth_bundle_file.is_none() && args.warm_prepared_file.is_none() {
                return Err(miette::miette!(
                    "--auth-bundle-file is required for --role=isolation-backend"
                ));
            }
            if args.listen.is_some() {
                return Err(miette::miette!(
                    "--listen is only valid with --role=network-proxy"
                ));
            }
            if args.tls_dir.is_some() {
                return Err(miette::miette!(
                    "--tls-dir is only valid with --role=network-proxy"
                ));
            }
        }
        SupervisorRole::NetworkProxy => {
            if args.isolation_backends_file.is_some()
                || args.boundary_launch_file.is_some()
                || args.backend_descriptor_file.is_some()
                || args.auth_bundle_file.is_some()
                || args.sandbox_id.is_some()
                || args.sandbox.is_some()
                || args.openshell_endpoint.is_some()
                || args.ssh_socket_path.is_some()
                || args.health_socket_path.is_some()
                || args.health_port.is_some()
                || args.main_exit_marker.is_some()
                || args.parent_liveness_stdin
            {
                return Err(miette::miette!(
                    "--role=network-proxy does not use sandbox identity, gateway, runtime, or process-control arguments"
                ));
            }
            if !args.command.is_empty()
                || args.workdir.is_some()
                || args.interactive
                || args.timeout != 0
            {
                return Err(miette::miette!(
                    "--role=network-proxy does not launch or manage a workload"
                ));
            }
            if args.policy_rules.is_none() || args.policy_data.is_none() {
                return Err(miette::miette!(
                    "--policy-rules and --policy-data are required for --role=network-proxy"
                ));
            }
        }
    }
    Ok(())
}

fn validate_main_exit_marker(marker: Option<&Path>) -> Result<()> {
    if let Some(marker) = marker
        && !marker.is_absolute()
    {
        return Err(miette::miette!(
            "--main-exit-marker must be an absolute path"
        ));
    }
    Ok(())
}

fn main() -> Result<()> {
    let raw_args = std::env::args().collect::<Vec<_>>();
    if raw_args.get(1).map(String::as_str) == Some(DEBUG_RPC_SUBCOMMAND) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .into_diagnostic()?;
        return runtime.block_on(async move {
            openshell_crypto::tls::ensure_default_provider();
            let exit = openshell_supervisor_process::debug_rpc::run(
                &raw_args[2..],
                openshell_core::extension_protocol::capabilities_if(
                    openshell_core::extension_protocol::POLICY_CEDAR_V1,
                    cfg!(feature = "experimental"),
                ),
            )
            .await?;
            std::process::exit(exit);
        });
    }
    if raw_args.get(1).map(String::as_str) == Some(HEALTH_SUBCOMMAND) {
        let args = HealthArgs::parse_from(&raw_args[1..]);
        return openshell_supervisor::check_control_readiness(&args.socket);
    }

    openshell_ocsf::register_trace_correlation_extractor(
        openshell_otel::current_ocsf_trace_correlation,
    );

    let mut args = Args::parse();
    openshell_supervisor_process::log_store::runtime::configure(&args.log_settings)
        .into_diagnostic()?;
    openshell_supervisor_process::log_store::runtime::set_directory(
        openshell_supervisor_process::log_store::runtime::history_directory(&args.log_dir),
    )
    .into_diagnostic()?;
    if args.mode == SupervisorMode::Shared {
        if args.warm_prepared_file.is_some() {
            return Err(miette::miette!(
                "warm preparation files require a dedicated supervisor"
            ));
        }
        return shared::run(args);
    }
    if args.gateway_endpoint.is_some()
        || args.address.is_some()
        || args.token_file.is_some()
        || args.identity_token_file.is_some()
        || args.node_supervisor
        || (args.runtime_listen.is_some() && args.warm_prepared_file.is_none())
        || args.session_root.is_some()
    {
        return Err(miette::miette!(
            "shared supervisor options require --mode=shared"
        ));
    }
    validate_role_arguments(&args)?;
    openshell_crypto::tls::ensure_default_provider();
    arm_parent_liveness(args.parent_liveness_stdin)?;
    validate_main_exit_marker(args.main_exit_marker.as_deref())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;
    let (warm_claim, _warm_log_guards) = if args.warm_prepared_file.is_some() {
        // Claim credentials are needed to build the final export layers. Use a
        // scoped subscriber for the wait, then install the normal subscriber
        // once the sandbox identity and credentials are available.
        let console_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&args.log_level));
        let (layers, guards, file_available) = logging::layers(
            std::io::stderr(),
            Path::new("/var/log"),
            console_filter,
            Arc::new(AtomicBool::new(false)),
        );
        let claim =
            tracing::subscriber::with_default(tracing_subscriber::registry().with(layers), || {
                if !file_available {
                    warn!("Could not open /var/log for log rotation; using stderr-only logging");
                }
                runtime.block_on(warm::wait_for_claim(&mut args))
            })?;
        (Some(claim), Some(guards))
    } else {
        (None, None)
    };
    // Claim-specific CA material arrives on the authenticated stream. Keep it
    // in a private process-owned directory for the existing proxy TLS reader.
    let warm_tls_dir = warm_claim
        .as_ref()
        .map(|_| tempfile::tempdir_in("/run/openshell"))
        .transpose()
        .into_diagnostic()?;
    let warm_proxy_tls = warm_claim
        .as_ref()
        .zip(warm_tls_dir.as_ref())
        .map(|((_, registration), dir)| warm::proxy_tls(&registration.proxy_ca, dir.path()))
        .transpose()?;
    let warm_image = warm_claim
        .as_ref()
        .map(|(_, registration)| registration.container_image.clone());
    let warm_trace_context = warm_claim
        .as_ref()
        .and_then(|(_, registration)| registration.trace_context.clone());
    let warm_process = warm_claim
        .as_ref()
        .map(|(_, registration)| registration.main_process_spec.clone());
    let isolation_inputs = if args.role == SupervisorRole::IsolationBackend {
        let admitted_backend =
            std::env::var(openshell_core::sandbox_env::ADMITTED_ISOLATION_BACKEND)
                .map_err(|_| miette::miette!("driver must supply an admitted isolation backend"))?;
        let (setup, descriptor, auth) = match warm_claim {
            Some((setup, registration)) => (
                setup,
                registration
                    .runtime_descriptor
                    .backend_descriptor()
                    .map_err(|e| miette::miette!(e.to_string()))?,
                registration.auth,
            ),
            None => (
                backend_setup(&args, &admitted_backend)?,
                backend_descriptor(&args, &admitted_backend)?,
                auth_bundle(&args)?,
            ),
        };
        // Log push and supervision share these credentials, so either one's
        // renewal keeps the other's gateway token current.
        let credentials = openshell_core::grpc_client::GatewayCredentials::from_auth_bundle(&auth)?;
        Some((setup, descriptor, auth, admitted_backend, credentials))
    } else {
        None
    };

    let console_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&args.log_level));
    let export_config = |endpoint| openshell_otel::OtlpExportConfig {
        endpoint,
        service_name: openshell_otel::ServiceName::Fixed(SERVICE_NAME),
        service_version: Some(openshell_core::VERSION),
        resource_attributes: supervisor_resource_attributes(
            args.sandbox_id.as_deref(),
            args.gateway_name.as_deref(),
        ),
    };
    // The exporters must be created inside the runtime that drives them.
    let auth = isolation_inputs.as_ref().map(|(_, _, auth, _, _)| auth);
    let settings = bundle_export_settings(auth, args.otlp_protocol, args.otlp_ocsf_protocol);
    let (otlp_provider, otlp_setup_error) = runtime.block_on(async {
        start_trace_export(
            args.otlp_endpoint.as_deref().map(export_config),
            settings.traces,
        )
    });
    let (ocsf_export, ocsf_setup_error) = runtime.block_on(async {
        start_ocsf_export(
            args.otlp_ocsf_endpoint.as_deref().map(export_config),
            settings.ocsf,
        )
    });
    let otlp_layer_provider = otlp_provider.clone();
    let ocsf_layer = ocsf_export.as_ref().map(openshell_otel::OcsfOtlp::layer);

    let mut metrics = None;
    let exit_code = runtime.block_on(async {
        openshell_crypto::tls::ensure_default_provider();
        let log_capture_state = if let Some(sandbox_id) = &args.sandbox_id {
            match openshell_supervisor_process::log_store::runtime::prepare_or_degrade(
                &openshell_supervisor_process::log_store::runtime::directory(),
                sandbox_id,
            ) {
                Some((sink, worker)) => {
                    if let Some(identity) = isolation_inputs
                        .as_ref()
                        .and_then(|(_, _, auth, _, _)| auth.ssh_host_private_key.as_ref())
                    {
                        sink.runtime
                            .as_ref()
                            .expect("prepared runtime")
                            .install_integrity(identity.expose_secret())
                            .into_diagnostic()?;
                    }
                    let layer = openshell_supervisor_process::log_capture::LogLayer::from_sink(
                        sink.clone(),
                    );
                    Some((sink, layer, tokio::spawn(worker.run())))
                }
                None => None,
            }
        } else {
            None
        };
        let local_log_sink = log_capture_state.as_ref().map(|(sink, _, _)| sink.clone());
        let capture_layer = log_capture_state
            .as_ref()
            .map(|(_, layer, _)| layer.clone());
        let _log_worker = log_capture_state.map(|(_, _, task)| task);
        let ocsf_enabled = Arc::new(AtomicBool::new(false));

        let (logging_layers, _logging_guards, file_available) = logging::layers(
            std::io::stderr(),
            &args.log_dir,
            console_filter,
            ocsf_enabled.clone(),
        );
        tracing_subscriber::registry()
            .with(logging_layers)
            .with(capture_layer)
            .with(ocsf_layer)
            .with(
                otlp_layer_provider
                    .as_ref()
                    .map(|provider| openshell_otel::layer(provider, SERVICE_NAME))
                    .with_filter(openshell_otel::supervisor_span_filter(&args.log_level)),
            )
            .init();
        if let Err(error) = openshell_supervisor_process::log_store::runtime::start_collection() {
            warn!(%error, "Supervisor log collection unavailable; continuing supervision");
        }
        if !file_available {
            warn!(
                log_dir = %args.log_dir.display(),
                "Could not open log directory for rotation; using stderr-only logging"
            );
        }
        if let Some(error) = otlp_setup_error {
            warn!(%error, "OTLP exporting could not be started; continuing without it");
        } else if let Some(endpoint) = &args.otlp_endpoint {
            info!(endpoint, protocol = %args.otlp_protocol, "OTLP exporting enabled");
        }
        if let Some(error) = ocsf_setup_error {
            warn!(%error, "OTLP OCSF export could not be started; continuing without it");
        } else if let Some(endpoint) = &args.otlp_ocsf_endpoint {
            info!(endpoint, protocol = %args.otlp_ocsf_protocol, "OTLP OCSF export enabled");
        }

        let managed_metrics = isolation_inputs
            .as_ref()
            .and_then(|(_, _, auth, _, _)| auth.metrics.as_ref());
        let metrics_otlp =
            args.metrics
                .otlp_config(args.gateway_name.as_deref(), managed_metrics, || {
                    uuid::Uuid::new_v4().to_string()
                })?;
        let metrics_bind_address = args
            .metrics
            .bind_address(args.runtime_listen, managed_metrics);
        metrics = Some(Exporters::start(metrics_bind_address, metrics_otlp.as_ref()).await?);
        openshell_supervisor::metrics::set_managed_sandboxes(usize::from(
            args.sandbox_id.is_some(),
        ));

        let workdir = args.workdir.clone();
        let (command, interactive, await_main_process_attachment) = if !args.command.is_empty() {
            (args.command, args.interactive, false)
        } else if let Some(json) = warm_process
            .or_else(|| std::env::var(openshell_core::sandbox_env::MAIN_PROCESS_SPEC).ok())
        {
            let config = openshell_core::sandbox_env::MainProcessConfig::decode(&json)
                .map_err(|error| miette::miette!("{error}"))?;
            (
                config.command,
                config.tty,
                config.await_main_process_attachment,
            )
        } else {
            let config = openshell_core::sandbox_env::MainProcessConfig::scratch();
            (
                config.command,
                config.tty,
                config.await_main_process_attachment,
            )
        };
        let upstream_proxy_args = openshell_supervisor_network::upstream_proxy::UpstreamProxyArgs {
            https_proxy: args.upstream_proxy,
            proxy_dial_ip: args.upstream_proxy_dial_ip,
            no_proxy: args.upstream_no_proxy,
            proxy_auth_file: args.upstream_proxy_auth_file,
            proxy_auth_allow_insecure: args.upstream_proxy_auth_allow_insecure,
            proxy_connect_by_hostname: args.upstream_proxy_connect_by_hostname,
            proxy_ca_bundle: args.upstream_proxy_ca_bundle,
        };
        match args.role {
            SupervisorRole::IsolationBackend => {
                info!(command = ?command, "Starting sandbox supervision");
                let Some((
                    backend_setup,
                    backend_descriptor,
                    auth_bundle,
                    admitted_backend,
                    gateway_credentials,
                )) = isolation_inputs
                else {
                    return Err(miette::miette!(
                        "isolation-backend role started without validated runtime inputs"
                    ));
                };
                let mut app_host = openshell_supervisor::app_listener::Config::from_env()?
                    .map(openshell_supervisor::app_listener::Config::bind)
                    .transpose()?
                    .map(openshell_supervisor::app_listener::BoundListener::start);
                if let (Some(host), Some(endpoint), Ok(credential_path)) = (
                    app_host.as_mut(),
                    args.openshell_endpoint.as_deref(),
                    std::env::var(openshell_core::sandbox_env::K8S_SA_TOKEN_FILE),
                ) {
                    host.register_dedicated_endpoint(endpoint.to_string(), credential_path);
                }
                let config = openshell_supervisor::SandboxInstanceConfig {
                    app_router: app_host
                        .as_ref()
                        .map(openshell_supervisor::app_listener::HostHandle::router),
                    command,
                    workdir,
                    timeout_secs: args.timeout,
                    interactive,
                    await_main_process_attachment,
                    sandbox_id: args.sandbox_id,
                    sandbox: args.sandbox,
                    container_image: warm_image.unwrap_or_else(|| {
                        std::env::var(openshell_core::sandbox_env::CONTAINER_IMAGE)
                            .unwrap_or_default()
                    }),
                    container_image_uid: std::env::var(
                        openshell_core::sandbox_env::CONTAINER_IMAGE_UID,
                    )
                    .ok()
                    .filter(|uid| !uid.trim().is_empty()),
                    openshell_endpoint: args.openshell_endpoint,
                    gateway_home: None,
                    policy_rules: args.policy_rules,
                    policy_data: args.policy_data,
                    ssh_socket_path: args.ssh_socket_path,
                    shared_ssh_socket: openshell_supervisor::shared_ssh_socket_from_env(),
                    upstream_proxy_args,
                    additional_ca_bundle: args.additional_ca_bundle,
                    policy_dns_ipv6_egress: args.policy_dns_ipv6_egress.into(),
                    nat64_prefixes: args.nat64_prefixes,
                    backend_descriptor,
                    auth_bundle,
                    admitted_isolation_backend: Some(admitted_backend),
                    main_exit_marker: args.main_exit_marker,
                    attach_request_timeout: std::time::Duration::from_secs(
                        args.attach_request_timeout_seconds,
                    ),
                    trace_context: warm_trace_context
                        .or_else(openshell_supervisor::trace_context_from_environment),
                    provider_identity: dedicated_provider_identity(args.gateway_provider_tokens),
                    proxy_tls: warm_proxy_tls.unwrap_or_else(
                        openshell_supervisor_network::run::ProxyTlsFiles::from_environment,
                    ),
                    takeover: None,
                    supervisor_recovery_timeout_secs: None,
                    otlp_agent_endpoint: args.otlp_agent_endpoint.clone(),
                    otlp_agent_protocol: args.otlp_agent_protocol,
                };
                // The logging layers share these OCSF JSON settings.
                let mut bindings = openshell_supervisor::SandboxInstanceBindings::dedicated(
                    &config,
                    gateway_credentials,
                    openshell_ocsf::OcsfJsonSettings {
                        enabled: ocsf_enabled,
                    },
                    args.log_dir.clone(),
                );
                bindings.log_sink = local_log_sink.clone();
                let result = Box::pin(openshell_supervisor::run_sandbox_with_backend(
                    backend_setup.as_ref(),
                    config,
                    bindings,
                    args.health_socket_path,
                    args.health_port,
                ))
                .await;
                supervisor_exit(result)
            }
            SupervisorRole::NetworkProxy => {
                let listen = args.listen.unwrap_or_else(|| ([127, 0, 0, 1], 3128).into());
                let (Some(policy_rules), Some(policy_data)) = (args.policy_rules, args.policy_data)
                else {
                    return Err(miette::miette!(
                        "network-proxy role started without validated policy files"
                    ));
                };
                Box::pin(openshell_supervisor::run_network_proxy(
                    listen,
                    policy_rules,
                    policy_data,
                    args.tls_dir,
                    upstream_proxy_args,
                    args.additional_ca_bundle,
                    args.nat64_prefixes,
                ))
                .await
            }
        }
    });
    openshell_supervisor::metrics::set_managed_sandboxes(0);
    // Flush exports before `process::exit` skips destructors.
    if let Some(metrics) = metrics {
        runtime.block_on(metrics.shutdown());
    }
    if let Some(export) = ocsf_export {
        runtime.block_on(export.shutdown());
    }
    if let Some(provider) = otlp_provider
        && let Err(error) = provider.shutdown()
    {
        warn!(%error, "OTLP tracer provider shutdown failed");
    }

    std::process::exit(exit_code?);
}

/// Settings for the supervisor's own exports: each export's protocol, with
/// headers and TLS material from the launch bundle.
#[derive(Clone, Copy, Default)]
struct BundleExportSettings<'a> {
    traces: ExportSettings<'a>,
    ocsf: ExportSettings<'a>,
}

fn bundle_export_settings(
    auth: Option<&SupervisorAuthBundle>,
    traces_protocol: OtlpProtocol,
    ocsf_protocol: OtlpProtocol,
) -> BundleExportSettings<'_> {
    fn settings(
        protocol: OtlpProtocol,
        credentials: OtlpExportCredentials<'_>,
    ) -> ExportSettings<'_> {
        ExportSettings {
            protocol,
            headers: credentials.headers.map(SecretOtlpHeaders::expose_secret),
            tls: credentials.tls,
        }
    }
    BundleExportSettings {
        traces: settings(
            traces_protocol,
            auth.map(SupervisorAuthBundle::traces_otlp)
                .unwrap_or_default(),
        ),
        ocsf: settings(
            ocsf_protocol,
            auth.map(SupervisorAuthBundle::ocsf_otlp)
                .unwrap_or_default(),
        ),
    }
}

/// Start OCSF event export to an OTLP collector.
///
/// A setup failure disables export and is returned for the caller to report
/// once its tracing subscriber is installed.
fn start_ocsf_export(
    config: Option<openshell_otel::OtlpExportConfig<'_>>,
    settings: ExportSettings<'_>,
) -> (
    Option<openshell_otel::OcsfOtlp>,
    Option<openshell_otel::SetupError>,
) {
    let Some(config) = config else {
        return (None, None);
    };
    let started = target(&config, settings).and_then(|target| target.start_ocsf_export());
    match started {
        Ok(export) => (Some(export), None),
        Err(error) => (None, Some(error)),
    }
}

/// Starts supervisor trace export to `config` over `protocol`. A setup
/// failure disables export and is returned for the caller to report once its
/// tracing subscriber is installed.
fn start_trace_export(
    config: Option<openshell_otel::OtlpExportConfig<'_>>,
    settings: ExportSettings<'_>,
) -> (
    Option<openshell_otel::SdkTracerProvider>,
    Option<openshell_otel::SetupError>,
) {
    openshell_otel::provider_for_target(config.as_ref().map(|config| target(config, settings)))
}

/// How one supervisor export reaches its collector.
#[derive(Clone, Copy, Default)]
struct ExportSettings<'a> {
    protocol: OtlpProtocol,
    /// Headers in the `OTEL_EXPORTER_OTLP_HEADERS` format.
    headers: Option<&'a str>,
    tls: Option<&'a OtlpTlsMaterial>,
}

fn target(
    config: &openshell_otel::OtlpExportConfig<'_>,
    settings: ExportSettings<'_>,
) -> Result<openshell_otel::OtlpTarget, openshell_otel::SetupError> {
    let transport = CollectorTransport {
        protocol: settings.protocol.into(),
        headers: settings.headers.map(parse_otlp_headers).unwrap_or_default(),
        tls: settings
            .tls
            .map(OtlpTlsMaterial::otlp_tls)
            .transpose()?
            .unwrap_or_default()
            .into(),
    };
    Ok(openshell_otel::OtlpTarget::new(config)?.with_transport(&transport))
}

/// Resource attributes identifying this supervisor's sandbox and the gateway
/// that launched it.
fn supervisor_resource_attributes(
    sandbox_id: Option<&str>,
    gateway_name: Option<&str>,
) -> Vec<opentelemetry::KeyValue> {
    sandbox_id
        .map(|id| opentelemetry::KeyValue::new("openshell.sandbox.id", id.to_string()))
        .into_iter()
        .chain(openshell_otel::gateway_resource_attributes(
            gateway_name,
            None,
        ))
        .collect()
}

/// Choose the supervisor's exit status for a sandbox run.
///
/// The reserved status tells the compute driver that the sandbox rejected the
/// image working directory. After the workload exits, the supervisor exits
/// with the workload's status, so a workload that itself exits with the
/// reserved status is reported as 1 instead. The gateway receives the
/// workload's exact status separately.
fn supervisor_exit(result: Result<i32>) -> Result<i32> {
    use openshell_core::driver_utils::SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED;
    match result {
        Ok(SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED) => Ok(1),
        Err(error)
            if error
                .downcast_ref::<openshell_supervisor::WorkspaceValidationFailed>()
                .is_some() =>
        {
            error!(error = ?error, "Image workspace validation failed");
            Ok(SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dedicated_spiffe_gateway_mode_is_opt_in() {
        let default = Args::try_parse_from(["openshell-supervisor"]).unwrap();
        let broker =
            Args::try_parse_from(["openshell-supervisor", "--gateway-provider-tokens"]).unwrap();
        assert!(matches!(
            dedicated_provider_identity(default.gateway_provider_tokens),
            ProviderIdentitySource::WorkloadApi(_)
        ));
        assert!(matches!(
            dedicated_provider_identity(broker.gateway_provider_tokens),
            ProviderIdentitySource::Gateway
        ));
    }

    #[test]
    fn bootstrap_timeout_arguments_reject_invalid_values() {
        assert_eq!(
            Args::try_parse_from(["openshell-supervisor"])
                .unwrap()
                .attach_request_timeout_seconds,
            300
        );
        for value in ["0", "86401", "invalid"] {
            assert!(
                Args::try_parse_from([
                    "openshell-supervisor",
                    "--attach-request-timeout-seconds",
                    value
                ])
                .is_err()
            );
        }
        for value in ["1", "900", "86400"] {
            let args = Args::try_parse_from([
                "openshell-supervisor",
                "--attach-request-timeout-seconds",
                value,
            ])
            .unwrap();
            assert_eq!(
                args.attach_request_timeout_seconds,
                value.parse::<u64>().unwrap()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn parent_liveness_stdin_child() {
        let Some(marker) = std::env::var_os("OPENSHELL_LIVENESS_TEST_MARKER") else {
            return;
        };
        arm_parent_liveness(true).unwrap();
        std::fs::write(marker, "ready").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(30));
        panic!("liveness EOF did not terminate the supervisor");
    }

    #[cfg(unix)]
    #[test]
    fn parent_liveness_exits_only_after_writer_closes() {
        use std::io::Write as _;
        use std::os::fd::AsRawFd as _;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        struct Probe(std::process::Child);
        impl Drop for Probe {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ready");
        let (read, write) = nix::unistd::pipe().unwrap();
        for fd in [&read, &write] {
            nix::fcntl::fcntl(
                fd.as_raw_fd(),
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )
            .unwrap();
        }
        let mut writer = std::fs::File::from(write);
        let mut probe = Probe(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::parent_liveness_stdin_child",
                    "--nocapture",
                ])
                .env("OPENSHELL_LIVENESS_TEST_MARKER", &marker)
                .stdin(Stdio::from(read))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !marker.exists() {
            assert!(probe.0.try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline, "liveness probe did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        writer.write_all(&[1]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            probe.0.try_wait().unwrap().is_none(),
            "data must not terminate supervisor"
        );
        drop(writer);
        loop {
            if let Some(status) = probe.0.try_wait().unwrap() {
                assert_eq!(status.code(), Some(1));
                break;
            }
            assert!(Instant::now() < deadline, "liveness EOF was not observed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    use super::*;

    #[test]
    fn only_workspace_validation_failure_exits_with_reserved_status() {
        use miette::WrapErr as _;
        use openshell_core::driver_utils::{
            SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED, WORKSPACE_VALIDATION_ERROR_CONTEXT,
        };
        // Mirror how the sandbox reports the rejection across the boundary.
        let sandbox_error = Err::<(), _>(miette::miette!(
            "workspace path component '/workspace/project' is not writable by the sandbox \
             identity in the image: Permission denied (os error 13)"
        ))
        .wrap_err(WORKSPACE_VALIDATION_ERROR_CONTEXT)
        .unwrap_err();
        let error = openshell_supervisor::start_agent_error(format!(
            "process error: boundary process leaf: start process supervisor leaf: {sandbox_error:?}"
        ));
        assert_eq!(
            supervisor_exit(Err(error)).expect("reserved exit status"),
            SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED
        );
        assert!(
            supervisor_exit(Err(openshell_supervisor::start_agent_error(
                "connect failed".into()
            )))
            .is_err()
        );
        // Only an agent start failure carries the rejection, even when another
        // error's text contains the same words.
        assert!(
            supervisor_exit(Err(miette::miette!(
                "policy sync failed: {WORKSPACE_VALIDATION_ERROR_CONTEXT}"
            )))
            .is_err()
        );

        // A workload's own exit with the reserved status is not a rejection.
        assert_eq!(
            supervisor_exit(Ok(SUPERVISOR_EXIT_WORKSPACE_VALIDATION_FAILED)).unwrap(),
            1
        );
        assert_eq!(supervisor_exit(Ok(0)).unwrap(), 0);
        assert_eq!(supervisor_exit(Ok(143)).unwrap(), 143);
    }

    #[test]
    fn node_supervisors_require_an_identity_token_file() {
        assert!(Args::try_parse_from(["openshell-supervisor", "--node-supervisor"]).is_err());
        assert!(
            Args::try_parse_from([
                "openshell-supervisor",
                "--node-supervisor",
                "--identity-token-file",
                "/var/run/identity/token",
            ])
            .is_ok()
        );
    }

    #[test]
    fn telemetry_names_the_sandbox_and_its_gateway() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--sandbox-id",
            "sb-1",
            "--gateway-name",
            "prod-west",
        ])
        .expect("parse telemetry identity");
        let attributes = supervisor_resource_attributes(
            args.sandbox_id.as_deref(),
            args.gateway_name.as_deref(),
        );
        assert_eq!(
            attributes,
            vec![
                opentelemetry::KeyValue::new("openshell.sandbox.id", "sb-1"),
                opentelemetry::KeyValue::new("openshell.gateway.name", "prod-west"),
            ]
        );
        assert!(supervisor_resource_attributes(None, None).is_empty());
    }

    #[test]
    fn agent_relay_endpoint_is_separate_from_trace_export() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--otlp-endpoint",
            "http://traces:4317",
        ])
        .expect("parse trace export");
        assert_eq!(
            args.otlp_agent_endpoint, None,
            "trace export alone leaves the relay inactive"
        );
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--otlp-agent-endpoint",
            "http://agents:4317",
        ])
        .expect("parse agent relay");
        assert_eq!(
            args.otlp_agent_endpoint.as_deref(),
            Some("http://agents:4317")
        );
        assert_eq!(args.otlp_endpoint, None);
    }

    #[test]
    fn otlp_protocols_default_to_grpc() {
        let args = Args::try_parse_from(["openshell-supervisor"]).expect("parse defaults");
        assert_eq!(
            [
                args.otlp_protocol,
                args.otlp_ocsf_protocol,
                args.otlp_agent_protocol
            ],
            [OtlpProtocol::Grpc; 3]
        );
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--otlp-protocol",
            "http/protobuf",
            "--otlp-ocsf-protocol",
            "http/protobuf",
            "--otlp-agent-protocol",
            "http/protobuf",
        ])
        .expect("parse HTTP protocols");
        assert_eq!(
            [
                args.otlp_protocol,
                args.otlp_ocsf_protocol,
                args.otlp_agent_protocol
            ],
            [OtlpProtocol::HttpProtobuf; 3]
        );
        assert!(
            Args::try_parse_from(["openshell-supervisor", "--otlp-protocol", "http/json"]).is_err()
        );
    }

    #[test]
    fn dedicated_metrics_use_loopback_and_configured_otlp_identity() {
        test_environment::Environment::new()
            .remove("OPENSHELL_METRICS_BIND_ADDRESS")
            .remove("OPENSHELL_OTLP_METRICS_CA_FILE")
            .remove("OPENSHELL_OTLP_METRICS_CERT_FILE")
            .remove("OPENSHELL_OTLP_METRICS_KEY_FILE")
            .run(|| {
                let args = Args::try_parse_from([
                    "openshell-supervisor",
                    "--mode=dedicated",
                    "--metrics-port=9191",
                    "--otlp-metrics-endpoint=http://localhost:4318",
                    "--otlp-metrics-protocol=http/protobuf",
                    "--otlp-metrics-instance-id=test-process",
                ])
                .unwrap();
                assert_eq!(
                    args.metrics.bind_address(args.runtime_listen, None),
                    Some("127.0.0.1:9191".parse().unwrap())
                );
                let otlp = args
                    .metrics
                    .otlp_config(None, None, || panic!("use the configured instance ID"))
                    .unwrap()
                    .unwrap();
                assert_eq!(otlp.endpoint, "http://localhost:4318");
                assert_eq!(otlp.instance_id, "test-process");
            });
    }

    #[test]
    fn managed_metrics_match_direct_launch_and_enable_each_export_independently() {
        use openshell_core::jwt::SupervisorMetricsOtlp;

        test_environment::Environment::new()
            .remove("OPENSHELL_METRICS_BIND_ADDRESS")
            .remove("OPENSHELL_OTLP_METRICS_CA_FILE")
            .remove("OPENSHELL_OTLP_METRICS_CERT_FILE")
            .remove("OPENSHELL_OTLP_METRICS_KEY_FILE")
            .run(|| {
                let args = Args::try_parse_from([
                    "openshell-supervisor",
                    "--metrics-port=9191",
                    "--otlp-metrics-endpoint=http://localhost:4318",
                    "--otlp-metrics-protocol=http/protobuf",
                    "--otlp-metrics-headers=authorization=smoke",
                    "--otlp-metrics-instance-id=process",
                ])
                .unwrap();
                let mut managed = SupervisorMetrics {
                    bind_address: None,
                    port: 9191,
                    otlp: Some(SupervisorMetricsOtlp {
                        endpoint: "http://localhost:4318".into(),
                        protocol: OtlpProtocol::HttpProtobuf,
                        headers: Some(SecretOtlpHeaders::new("authorization=smoke".into())),
                        tls: None,
                    }),
                };
                assert_eq!(
                    args.metrics.bind_address(None, Some(&managed)),
                    args.metrics.bind_address(None, None)
                );
                let standalone = args
                    .metrics
                    .otlp_config(None, None, String::new)
                    .unwrap()
                    .unwrap();
                let configured = args
                    .metrics
                    .otlp_config(None, Some(&managed), String::new)
                    .unwrap()
                    .unwrap();
                assert_eq!(configured.endpoint, standalone.endpoint);
                assert_eq!(configured.transport.protocol, standalone.transport.protocol);
                assert_eq!(configured.transport.headers, standalone.transport.headers);
                assert_eq!(configured.instance_id, standalone.instance_id);
                managed.port = 0;
                assert_eq!(args.metrics.bind_address(None, Some(&managed)), None);
                managed.port = 9191;
                managed.otlp = None;
                assert!(
                    args.metrics
                        .otlp_config(None, Some(&managed), String::new)
                        .unwrap()
                        .is_none()
                );
            });
    }

    #[test]
    fn shared_metrics_port_uses_runtime_listen_address() {
        test_environment::Environment::new()
            .set("OPENSHELL_METRICS_PORT", "9191")
            .remove("OPENSHELL_METRICS_BIND_ADDRESS")
            .run(|| {
                let args = Args::try_parse_from(["openshell-supervisor"]).unwrap();
                let runtime_listen = "[::]:5500".parse().unwrap();
                assert_eq!(
                    args.metrics.bind_address(Some(runtime_listen), None),
                    Some("[::]:9191".parse().unwrap())
                );

                let args =
                    Args::try_parse_from(["openshell-supervisor", "--metrics-port", "0"]).unwrap();
                assert_eq!(args.metrics.bind_address(Some(runtime_listen), None), None);
            });
    }

    #[test]
    fn shared_metrics_bind_address_can_use_a_separate_interface() {
        test_environment::Environment::new()
            .remove("OPENSHELL_METRICS_PORT")
            .remove("OPENSHELL_METRICS_BIND_ADDRESS")
            .run(|| {
                let runtime_listen = "0.0.0.0:5500".parse().unwrap();
                let args = Args::try_parse_from(["openshell-supervisor"]).unwrap();
                assert_eq!(args.metrics.bind_address(Some(runtime_listen), None), None);

                let args = Args::try_parse_from([
                    "openshell-supervisor",
                    "--metrics-bind-address",
                    "127.0.0.1:9091",
                ])
                .unwrap();
                assert_eq!(
                    args.metrics.bind_address(Some(runtime_listen), None),
                    Some("127.0.0.1:9091".parse().unwrap())
                );

                let args = Args::try_parse_from([
                    "openshell-supervisor",
                    "--metrics-bind-address",
                    "127.0.0.1:9091",
                    "--metrics-port",
                    "9191",
                ])
                .unwrap();
                assert_eq!(
                    args.metrics.bind_address(Some(runtime_listen), None),
                    Some("127.0.0.1:9091".parse().unwrap())
                );
            });
    }

    #[test]
    fn shared_metrics_bind_environment_overrides_the_helm_port() {
        test_environment::Environment::new()
            .set("OPENSHELL_METRICS_PORT", "9090")
            .set("OPENSHELL_METRICS_BIND_ADDRESS", "127.0.0.1:9090")
            .run(|| {
                let runtime_listen = "0.0.0.0:5500".parse().unwrap();
                let args = Args::try_parse_from(["openshell-supervisor"]).unwrap();
                assert_eq!(
                    args.metrics.bind_address(Some(runtime_listen), None),
                    Some("127.0.0.1:9090".parse().unwrap())
                );
            });
    }

    #[test]
    fn metrics_headers_are_redacted_in_debug_output() {
        test_environment::Environment::new()
            .set(
                "OPENSHELL_OTLP_METRICS_HEADERS",
                "authorization=Bearer%20test-value",
            )
            .run(|| {
                let args = Args::try_parse_from(["openshell-supervisor"]).unwrap();
                assert_eq!(
                    args.metrics
                        .otlp_metrics_headers
                        .as_ref()
                        .unwrap()
                        .expose_secret(),
                    "authorization=Bearer%20test-value"
                );
                assert!(!format!("{args:?}").contains("test-value"));
            });
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn supervisor_signals_export_with_their_protocol_headers_and_tls() {
        test_environment::Environment::new()
            .remove("OTEL_EXPORTER_OTLP_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_TRACES_HEADERS")
            .remove("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
            .run_async(async {
                use openshell_core::jwt::SecretPrivateKeyPem;
                use openshell_ocsf::{ConfigStateChangeBuilder, ocsf_emit};
                use openshell_otel_test_support::{OtlpHttpTestServer, ServerTls, TestPki};
                use opentelemetry::trace::{Tracer as _, TracerProvider as _};
                use tracing_subscriber::prelude::*;

                let pki = TestPki::generate();
                let mut collector =
                    OtlpHttpTestServer::start_with_tls(&ServerTls::mutual(&pki)).await;
                let tls = OtlpTlsMaterial {
                    ca_pem: Some(pki.ca_pem.clone()),
                    client: Some(openshell_core::jwt::OtlpClientIdentity {
                        cert_pem: pki.client.cert_pem.clone(),
                        key_pem: SecretPrivateKeyPem::new(pki.client.key_pem.clone()),
                    }),
                };
                let settings = |headers| ExportSettings {
                    protocol: OtlpProtocol::HttpProtobuf,
                    headers: Some(headers),
                    tls: Some(&tls),
                };
                let config = || openshell_otel::OtlpExportConfig {
                    endpoint: collector.endpoint(),
                    service_name: openshell_otel::ServiceName::Fixed(SERVICE_NAME),
                    service_version: None,
                    resource_attributes: Vec::new(),
                };
                let (provider, error) =
                    start_trace_export(Some(config()), settings("authorization=traces"));
                assert!(error.is_none(), "unexpected setup error: {error:?}");
                let provider = provider.expect("trace export");
                let (ocsf, error) =
                    start_ocsf_export(Some(config()), settings("authorization=logs"));
                assert!(error.is_none(), "unexpected setup error: {error:?}");
                let ocsf = ocsf.expect("OCSF export");

                provider.tracer("test").in_span("supervisor-span", |_| {});
                let event = ConfigStateChangeBuilder::new(openshell_ocsf::ctx::ctx())
                    .message("policy loaded")
                    .build();
                let subscriber = tracing_subscriber::registry().with(ocsf.layer());
                tracing::subscriber::with_default(subscriber, || ocsf_emit!(event));
                tokio::task::spawn_blocking(move || provider.force_flush())
                    .await
                    .unwrap()
                    .expect("trace flush");
                ocsf.shutdown().await;

                let mut exports = [collector.next_export().await, collector.next_export().await]
                    .map(|export| {
                        let authorization = export
                            .headers
                            .get("authorization")
                            .map(|value| value.to_str().unwrap().to_string());
                        (export.path, authorization)
                    });
                exports.sort();
                assert_eq!(
                    exports,
                    [
                        ("/v1/logs".to_string(), Some("logs".to_string())),
                        ("/v1/traces".to_string(), Some("traces".to_string())),
                    ]
                );
            })
            .await;
    }

    #[test]
    fn each_export_takes_its_own_settings_from_the_launch_bundle() {
        use openshell_core::jwt::{
            CredentialEpoch, SecretJwt, SecretOtlpHeaders, SessionRotation, SupervisorAuthBundle,
        };

        let secret = |value: &str| Some(SecretOtlpHeaders::new(value.to_string()));
        let tls = |ca: &str| OtlpTlsMaterial {
            ca_pem: Some(ca.to_string()),
            ..OtlpTlsMaterial::default()
        };
        let bundle = SupervisorAuthBundle {
            session_id: openshell_core::SandboxSessionId::new(),
            runtime_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
                "generation-1",
            )
            .unwrap(),
            session_rotation: SessionRotation::new(1).unwrap(),
            auth_epoch: CredentialEpoch::new(1).unwrap(),
            gateway_token: SecretJwt::parse("test-gateway-token").unwrap(),
            gateway_expires_at: 0,
            sandbox_token: SecretJwt::parse("test-sandbox-token").unwrap(),
            sandbox_expires_at: 0,
            ssh_host_private_key: None,
            traces_otlp_headers: secret("lane=traces"),
            ocsf_otlp_headers: secret("lane=ocsf"),
            agent_otlp_headers: secret("lane=agent"),
            otlp_tls: vec![tls("ocsf-ca"), tls("traces-ca")],
            traces_otlp_tls: Some(1),
            ocsf_otlp_tls: Some(0),
            agent_otlp_tls: None,
            metrics: None,
        };

        let summary = |settings: ExportSettings<'_>| {
            (
                settings.protocol,
                settings.headers.map(str::to_string),
                settings.tls.and_then(|tls| tls.ca_pem.clone()),
            )
        };
        let settings = bundle_export_settings(
            Some(&bundle),
            OtlpProtocol::HttpProtobuf,
            OtlpProtocol::Grpc,
        );
        assert_eq!(
            summary(settings.traces),
            (
                OtlpProtocol::HttpProtobuf,
                Some("lane=traces".to_string()),
                Some("traces-ca".to_string())
            )
        );
        assert_eq!(
            summary(settings.ocsf),
            (
                OtlpProtocol::Grpc,
                Some("lane=ocsf".to_string()),
                Some("ocsf-ca".to_string())
            )
        );
        let settings = bundle_export_settings(None, OtlpProtocol::Grpc, OtlpProtocol::Grpc);
        assert_eq!(summary(settings.traces), (OtlpProtocol::Grpc, None, None));
        assert_eq!(summary(settings.ocsf), (OtlpProtocol::Grpc, None, None));
    }

    #[tokio::test]
    async fn ocsf_export_starts_only_with_a_valid_endpoint() {
        let config = |endpoint| openshell_otel::OtlpExportConfig {
            endpoint,
            service_name: openshell_otel::ServiceName::Fixed(SERVICE_NAME),
            service_version: None,
            resource_attributes: Vec::new(),
        };
        let (export, error) = start_ocsf_export(None, ExportSettings::default());
        assert!(export.is_none() && error.is_none());

        let (export, error) =
            start_ocsf_export(Some(config("not a url")), ExportSettings::default());
        assert!(export.is_none());
        assert!(error.is_some());

        let (export, error) = start_ocsf_export(
            Some(config("http://127.0.0.1:4317")),
            ExportSettings {
                headers: Some("authorization=Bearer%20t"),
                ..ExportSettings::default()
            },
        );
        assert!(error.is_none(), "unexpected setup error: {error:?}");
        export.expect("OCSF export").shutdown().await;
    }

    #[test]
    fn isolation_backend_is_the_default_role() {
        let directory = tempfile::tempdir().expect("temporary runtime descriptor directory");
        let descriptor_path = directory.path().join("runtime-descriptor.json");
        let auth_bundle_path = directory.path().join("auth-bundle.json");
        std::fs::write(&descriptor_path, [0]).expect("write runtime descriptor payload");
        std::fs::write(&auth_bundle_path, [0]).expect("write auth bundle payload");
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--backend-descriptor-file",
            descriptor_path
                .to_str()
                .expect("UTF-8 runtime descriptor path"),
            "--auth-bundle-file",
            auth_bundle_path.to_str().expect("UTF-8 auth bundle path"),
        ])
        .expect("supervisor arguments");
        assert_eq!(args.role, SupervisorRole::IsolationBackend);
        assert!(validate_role_arguments(&args).is_ok());
        assert_eq!(
            backend_descriptor(&args, openshell_sandbox_backend::BACKEND_NAME)
                .expect("runtime descriptor")
                .payload,
            vec![0]
        );
    }

    #[test]
    fn warm_arguments_supply_material_without_cold_files() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--warm-prepared-file",
            "/prepared.json",
            "--runtime-listen",
            "0.0.0.0:5500",
        ])
        .unwrap();
        assert!(validate_role_arguments(&args).is_ok());
        let mut invalid = args;
        invalid.role = SupervisorRole::NetworkProxy;
        assert!(validate_role_arguments(&invalid).is_err());
    }

    #[test]
    fn log_dir_defaults_to_var_log_and_accepts_an_override() {
        let args = Args::try_parse_from(["openshell-supervisor"]).unwrap();
        assert_eq!(
            args.log_dir,
            Path::new(openshell_core::sandbox_env::DEFAULT_LOG_DIR)
        );
        let args =
            Args::try_parse_from(["openshell-supervisor", "--log-dir", "/tmp/logs"]).unwrap();
        assert_eq!(args.log_dir, Path::new("/tmp/logs"));
    }

    #[tokio::test]
    async fn configured_log_dir_contains_native_logs_and_sandbox_history() {
        use openshell_supervisor_process::{
            log_capture::LogLayer,
            log_store::runtime::{LogRuntime, history_directory},
        };

        let root = tempfile::tempdir().unwrap();
        let log_dir = root.path().join("custom-logs");
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--log-dir",
            log_dir.to_str().unwrap(),
        ])
        .unwrap();
        let history = history_directory(&args.log_dir);
        let (sink, worker) = LogRuntime::prepare(&history, "sb-layout").unwrap();
        let worker = tokio::spawn(worker.run());
        let (layers, guards, file_available) = logging::layers(
            std::io::sink(),
            &args.log_dir,
            EnvFilter::new("info"),
            Arc::new(AtomicBool::new(false)),
        );
        assert!(file_available);
        let subscriber = tracing_subscriber::registry()
            .with(layers)
            .with(LogLayer::from_sink(sink));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("consolidated-log-root-marker");
        });
        worker.await.unwrap();
        drop(guards);

        let contains_marker = |directory: &Path, prefix: &str| {
            std::fs::read_dir(directory).unwrap().any(|entry| {
                let entry = entry.unwrap();
                entry.file_name().to_string_lossy().starts_with(prefix)
                    && std::fs::read_to_string(entry.path())
                        .unwrap()
                        .contains("consolidated-log-root-marker")
            })
        };
        assert!(contains_marker(&log_dir, "openshell."));
        assert!(contains_marker(&history.join("sb-layout"), "segment-"));
    }

    #[test]
    fn isolation_backend_inputs_are_mandatory() {
        let args = Args::try_parse_from(["openshell-supervisor"]).expect("parse defaults");
        assert!(validate_role_arguments(&args).is_err());
    }

    #[test]
    fn external_backend_names_require_operator_registration() {
        let args = Args::try_parse_from(["openshell-supervisor"]).unwrap();
        assert_eq!(
            backend_setup(&args, openshell_sandbox_backend::BACKEND_NAME)
                .unwrap()
                .backend_name(),
            openshell_sandbox_backend::BACKEND_NAME
        );
        assert!(
            backend_setup(&args, "external")
                .err()
                .unwrap()
                .to_string()
                .contains("not registered")
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("backends.json");
        std::fs::write(&path, r#"{"backends":[{"name":"external","endpoint":{"kind":"tcp","authority":"backend.example:443","addresses":["127.0.0.1:47000"]}}]}"#).unwrap();
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--isolation-backends-file",
            path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(
            backend_setup(&args, "external")
                .err()
                .unwrap()
                .to_string()
                .contains("--boundary-launch-file is required")
        );
        assert!(
            backend_setup(&args, "External")
                .err()
                .unwrap()
                .to_string()
                .contains("not registered")
        );
    }

    #[test]
    fn network_proxy_accepts_local_policy_files() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--role",
            "network-proxy",
            "--policy-rules",
            "/tmp/policy.rego",
            "--policy-data",
            "/tmp/policy.yaml",
        ])
        .expect("network-proxy arguments");
        assert_eq!(args.role, SupervisorRole::NetworkProxy);
        assert!(validate_role_arguments(&args).is_ok());
    }

    #[test]
    fn policy_dns_ipv6_egress_defaults_to_auto_and_accepts_overrides() {
        let args = Args::try_parse_from(["openshell-supervisor"]).expect("parse defaults");
        assert_eq!(args.policy_dns_ipv6_egress, PolicyDnsIpv6EgressArg::Auto);
        for (value, expected) in [
            (
                "enabled",
                openshell_supervisor_network::run::PolicyDnsIpv6Egress::Enabled,
            ),
            (
                "disabled",
                openshell_supervisor_network::run::PolicyDnsIpv6Egress::Disabled,
            ),
        ] {
            let args =
                Args::try_parse_from(["openshell-supervisor", "--policy-dns-ipv6-egress", value])
                    .expect("policy DNS IPv6 egress argument");
            assert_eq!(
                openshell_supervisor_network::run::PolicyDnsIpv6Egress::from(
                    args.policy_dns_ipv6_egress
                ),
                expected
            );
        }
        assert!(
            Args::try_parse_from(["openshell-supervisor", "--policy-dns-ipv6-egress", "yes"])
                .is_err()
        );
    }

    #[test]
    fn nat64_prefixes_are_repeatable_and_validated() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--nat64-prefix",
            "64:ff9b:1::/96",
            "--nat64-prefix",
            "2001:db8:122:344::/64",
        ])
        .expect("NAT64 prefixes");
        assert_eq!(
            args.nat64_prefixes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["64:ff9b:1::/96", "2001:db8:122:344::/64"]
        );
        assert!(
            Args::try_parse_from(["openshell-supervisor"])
                .unwrap()
                .nat64_prefixes
                .is_empty()
        );
        for bad in ["2001:db8::/80", "10.0.0.0/8", "nope"] {
            assert!(
                Args::try_parse_from(["openshell-supervisor", "--nat64-prefix", bad]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn network_proxy_rejects_isolation_inputs() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--role",
            "network-proxy",
            "--policy-rules",
            "/tmp/policy.rego",
            "--policy-data",
            "/tmp/policy.yaml",
            "--backend-descriptor-file",
            "/tmp/descriptor.json",
        ])
        .expect("network-proxy arguments");
        assert!(validate_role_arguments(&args).is_err());
    }

    #[test]
    fn network_proxy_requires_both_policy_files() {
        let args = Args::try_parse_from([
            "openshell-supervisor",
            "--role",
            "network-proxy",
            "--policy-rules",
            "/tmp/policy.rego",
        ])
        .expect("network-proxy arguments");
        assert!(validate_role_arguments(&args).is_err());
    }

    #[test]
    fn boundary_launch_input_is_bounded_before_decoding() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("boundary.json");
        assert!(read_boundary_launch(&path).is_err());
        std::fs::write(&path, vec![b' '; MAX_BOUNDARY_LAUNCH_BYTES + 1]).unwrap();
        let error = read_boundary_launch(&path).unwrap_err();
        assert!(error.to_string().contains("exceeds 1 MiB"));
        std::fs::write(&path, b"{}").unwrap();
        assert!(read_boundary_launch(&path).is_err());
    }

    #[test]
    fn completion_marker_must_be_absolute() {
        assert!(validate_main_exit_marker(Some(Path::new("relative"))).is_err());
        let absolute = std::env::temp_dir().join("openshell-main-exit");
        assert!(validate_main_exit_marker(Some(&absolute)).is_ok());
    }
}
