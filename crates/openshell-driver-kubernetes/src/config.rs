// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

pub use openshell_core::DynamicStringAllowlist as OperatorNamespaceAllowlist;
use openshell_core::config;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::path::Path;
use std::str::FromStr;

/// Image pull policies accepted by the Kubernetes API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KubernetesImagePullPolicy {
    #[serde(alias = "Always")]
    Always,
    #[serde(alias = "IfNotPresent")]
    IfNotPresent,
    #[serde(alias = "Never")]
    Never,
}

impl KubernetesImagePullPolicy {
    /// Return the spelling required by Kubernetes Pod specs.
    #[must_use]
    pub const fn as_kubernetes_str(self) -> &'static str {
        match self {
            Self::Always => "Always",
            Self::IfNotPresent => "IfNotPresent",
            Self::Never => "Never",
        }
    }
}

impl FromStr for KubernetesImagePullPolicy {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "always" | "Always" => Ok(Self::Always),
            "if_not_present" | "IfNotPresent" => Ok(Self::IfNotPresent),
            "never" | "Never" => Ok(Self::Never),
            other => Err(format!(
                "invalid Kubernetes image pull policy '{other}'; expected always, if_not_present, or never"
            )),
        }
    }
}

/// Default gateway identity used in managed-mode namespace naming.
pub const DEFAULT_GATEWAY_ID: &str = "openshell";

/// Default Kubernetes namespace for sandbox resources.
pub const DEFAULT_K8S_NAMESPACE: &str = "openshell";

/// Hard upper bound on a `proxy_ca_bundle` staged into a bootstrap Secret.
///
/// The shared reader already bounds the file at
/// [`MAX_UPSTREAM_PROXY_CA_BUNDLE_BYTES`](openshell_core::driver_utils::MAX_UPSTREAM_PROXY_CA_BUNDLE_BYTES),
/// but that bound is exactly the apiserver's own ~1 MiB limit on a Secret,
/// and the bootstrap Secret carries four other keys besides this one. A
/// bundle between the two limits would be accepted on the gateway host and
/// then fail every sandbox create with an opaque apiserver `data: Too long`
/// error, so this driver bounds it well clear of that ceiling and names the
/// operator setting in the error. A bundle holding every corporate trust
/// anchor is a few tens of kilobytes.
pub const MAX_STAGED_PROXY_CA_BUNDLE_BYTES: usize = 256 * 1024;

/// Default Kubernetes `ServiceAccount` assigned to sandbox pods.
pub const DEFAULT_SANDBOX_SERVICE_ACCOUNT_NAME: &str = "default";

/// Default storage size for the workspace PVC.
pub const DEFAULT_WORKSPACE_STORAGE_SIZE: &str = "2Gi";

/// Which side opens the Sandbox Protocol TCP connection.
///
/// Internal state for the current runtime generation. A missing Sandbox
/// annotation identifies a legacy generation; every new generation uses
/// `RuntimeInitiated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KubernetesControlConnection {
    /// The sandbox runtime dials its supervisor's per-sandbox Service.
    #[default]
    RuntimeInitiated,
    /// The supervisor dials the sandbox runtime's listener (original mode).
    SupervisorInitiated,
}

impl KubernetesControlConnection {
    /// Stable spelling used in configuration and Sandbox annotations.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeInitiated => "runtime-initiated",
            Self::SupervisorInitiated => "supervisor-initiated",
        }
    }
}

impl FromStr for KubernetesControlConnection {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "runtime-initiated" => Ok(Self::RuntimeInitiated),
            "supervisor-initiated" => Ok(Self::SupervisorInitiated),
            other => Err(format!(
                "invalid sandbox control connection '{other}'; expected runtime-initiated or supervisor-initiated"
            )),
        }
    }
}

/// Default ceiling for a per-sandbox `workspace_storage_size` override.
///
/// Caller requests above this are rejected so a single sandbox cannot claim an
/// unbounded `emptyDir` (and starve the node) or an oversized PVC.
pub const DEFAULT_WORKSPACE_MAX_STORAGE_SIZE: &str = "10Gi";

/// How the sandbox workspace (`/sandbox`) is backed on Kubernetes.
///
/// - `PersistentVolumeClaim` (default) — a per-sandbox PVC declared via
///   `volumeClaimTemplates` on the `agents.x-k8s.io/Sandbox` CR. Survives pod
///   rescheduling, but requires dynamic provisioning (a `StorageClass`).
/// - `EmptyDir` — a size-capped `emptyDir` mounted at `/sandbox`. No PVC is
///   created, so it works on clusters without dynamic provisioning; the
///   workspace is reclaimed by kubelet when the Pod goes away.
///
/// Set gateway-wide via `workspace_volume`, and per-sandbox via
/// `driver_config.kubernetes.workspace_volume` on gateways that enable
/// `allow_driver_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceVolume {
    /// Per-sandbox PVC via `volumeClaimTemplates` on the Sandbox CR.
    #[default]
    PersistentVolumeClaim,
    /// Size-capped `emptyDir` volume — no PVC, reclaimed with the Pod.
    EmptyDir,
}

impl std::fmt::Display for WorkspaceVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PersistentVolumeClaim => f.write_str("persistent_volume_claim"),
            Self::EmptyDir => f.write_str("empty_dir"),
        }
    }
}

impl FromStr for WorkspaceVolume {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "persistent_volume_claim" => Ok(Self::PersistentVolumeClaim),
            "empty_dir" => Ok(Self::EmptyDir),
            other => Err(format!(
                "unknown workspace volume '{other}'; expected 'persistent_volume_claim' or 'empty_dir'"
            )),
        }
    }
}

/// Parse a Kubernetes resource quantity into a byte count for comparison.
///
/// Supports bare integers (bytes), IEC binary suffixes (`Ki Mi Gi Ti Pi Ei`),
/// and SI decimal suffixes (`k M G T P E`, plus the `m` milli suffix which
/// rounds up to at least one byte). This is deliberately a small subset of the
/// full quantity grammar — enough to bound a workspace size. The number must be
/// plain decimal digits with an optional fraction: no sign, no exponent (`e`)
/// notation. Zero is rejected because a zero-sized workspace evicts the pod.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "value is validated finite and non-negative, then clamped below u64::MAX before the cast"
)]
pub(crate) fn parse_quantity_bytes(quantity: &str) -> Result<u64, String> {
    let trimmed = quantity.trim();
    if trimmed.is_empty() {
        return Err("empty quantity".to_string());
    }

    let (number, multiplier) = split_quantity_suffix(trimmed);
    if number.is_empty() {
        return Err(format!("invalid quantity '{quantity}': missing number"));
    }

    let plain_decimal = number.chars().all(|c| c.is_ascii_digit() || c == '.')
        && number.chars().filter(|c| *c == '.').count() <= 1
        && number.chars().any(|c| c.is_ascii_digit());
    if !plain_decimal {
        return Err(format!(
            "invalid quantity '{quantity}': '{number}' is not a plain decimal number"
        ));
    }
    let value: f64 = number
        .parse()
        .map_err(|_| format!("invalid quantity '{quantity}': '{number}' is not a number"))?;

    // Round up so a fractional or milli quantity never resolves to zero bytes.
    let bytes = (value * multiplier).ceil();
    if !bytes.is_finite() || bytes > u64::MAX as f64 {
        return Err(format!("invalid quantity '{quantity}': out of range"));
    }
    if bytes == 0.0 {
        return Err(format!(
            "invalid quantity '{quantity}': must be greater than zero"
        ));
    }
    Ok(bytes as u64)
}

/// Split a quantity string into its numeric part and the byte multiplier its
/// suffix implies.
fn split_quantity_suffix(quantity: &str) -> (&str, f64) {
    const KI: f64 = 1024.0;
    const K: f64 = 1000.0;
    let binary = [
        ("Ki", KI),
        ("Mi", KI * KI),
        ("Gi", KI * KI * KI),
        ("Ti", KI * KI * KI * KI),
        ("Pi", KI * KI * KI * KI * KI),
        ("Ei", KI * KI * KI * KI * KI * KI),
    ];
    for (suffix, multiplier) in binary {
        if let Some(number) = quantity.strip_suffix(suffix) {
            return (number, multiplier);
        }
    }
    let decimal = [
        ("m", 0.001),
        ("k", K),
        ("M", K * K),
        ("G", K * K * K),
        ("T", K * K * K * K),
        ("P", K * K * K * K * K),
        ("E", K * K * K * K * K * K),
    ];
    for (suffix, multiplier) in decimal {
        if let Some(number) = quantity.strip_suffix(suffix) {
            return (number, multiplier);
        }
    }
    (quantity, 1.0)
}

/// Driver-owned requirements for the Kubernetes sandbox runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KubernetesSandboxRuntimeConfig {
    pub app_listener: KubernetesAppListenerConfig,
    /// TCP port of the Sandbox Protocol listener: the workload boundary for
    /// supervisor-initiated sandboxes, the supervisor for runtime-initiated ones.
    pub boundary_port: u16,
}

impl Default for KubernetesSandboxRuntimeConfig {
    fn default() -> Self {
        Self {
            boundary_port: 5500,
            app_listener: KubernetesAppListenerConfig::default(),
        }
    }
}

/// Driver-owned TLS deployment inputs. Common listener settings
/// are injected by the gateway so there is only one port/domain source.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KubernetesAppListenerConfig {
    pub tls_secret_name: String,
    #[serde(skip)]
    pub common: openshell_core::app_listener::AppListenerConfig,
}

impl KubernetesSandboxRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.app_listener.common.validate()?;
        if self.app_listener.common.enabled {
            if !is_dns_subdomain(&self.app_listener.tls_secret_name) {
                return Err("sandbox_runtime.app_listener.tls_secret_name is required when the app listener is enabled".into());
            }
            if [self.boundary_port, 5501].contains(&self.app_listener.common.port) {
                return Err("supervisor.app_listener.port conflicts with a supervisor runtime or health port".into());
            }
        }
        if self.boundary_port < 1024 {
            return Err("sandbox_runtime.boundary_port must be at least 1024".to_string());
        }
        Ok(())
    }
}

/// How workspaces map to Kubernetes namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspaceMode {
    /// All sandboxes render into a single statically-configured namespace.
    /// New sandbox resources use deterministic hashed names.
    #[default]
    Shared,
    /// The driver manages a namespace per workspace and hashes new names.
    Managed,
    /// Sandboxes render into pre-existing K8s namespaces. The driver has no
    /// namespace create/delete permissions. Platform teams manage namespaces
    /// via their existing tooling.
    Operator,
}

impl std::fmt::Display for WorkspaceMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shared => f.write_str("shared"),
            Self::Managed => f.write_str("managed"),
            Self::Operator => f.write_str("operator"),
        }
    }
}

impl FromStr for WorkspaceMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "shared" => Ok(Self::Shared),
            "managed" => Ok(Self::Managed),
            "operator" => Ok(Self::Operator),
            other => Err(format!(
                "unknown workspace mode '{other}'; expected 'shared', 'managed', or 'operator'"
            )),
        }
    }
}

fn deserialize_provider_spiffe_workload_api_socket_path<'de, D>(
    deserializer: D,
) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    validate_provider_spiffe_workload_api_socket_path_value(&value)
        .map_err(serde::de::Error::custom)?;
    Ok(value)
}

/// Identity used for dynamic SPIFFE provider grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSpiffeIdentitySource {
    WorkloadApi,
    Gateway,
}

/// Scope of a shared supervisor deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorTopology {
    Gateway,
    /// One shared supervisor per node, serving the sandboxes whose workload
    /// Pods run on that node.
    Node,
    Workspace,
}

/// The supervisor Helm deploys for the gateway or node topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedSupervisorConfig {
    /// Service selecting the shared supervisor Pod.
    pub service_name: String,
    pub service_namespace: String,
    /// Service port for runtime-initiated Sandbox Protocol connections.
    pub runtime_port: u16,
    /// Secret in `service_namespace` the driver keeps current with the
    /// gateway-minted supervisor token (key `token`); the supervisor Pod
    /// mounts it and presents the token on its assignment stream.
    pub token_secret_name: String,
    /// `ServiceAccount` in `service_namespace` the supervisor Pods run as; a
    /// pod-bound token for it accompanies the supervisor token. Unset, the
    /// gateway topology accepts the supervisor token alone and refuses a
    /// pod-bound token it cannot verify.
    #[serde(default)]
    pub service_account_name: Option<String>,
    /// Refuse a supervisor token without the pod-bound token. A present
    /// token is verified either way.
    #[serde(default)]
    pub require_identity_token: bool,
}

impl SharedSupervisorConfig {
    fn validate(&self) -> Result<(), String> {
        if !is_dns_label(&self.service_name) || !is_dns_label(&self.service_namespace) {
            return Err(
                "shared_supervisor service_name and service_namespace must be DNS labels".into(),
            );
        }
        if self.runtime_port == 0 {
            return Err("shared_supervisor runtime_port must be nonzero".into());
        }
        if !is_dns_subdomain(&self.token_secret_name) {
            return Err("shared_supervisor token_secret_name must be a DNS subdomain name".into());
        }
        if self
            .service_account_name
            .as_deref()
            .is_some_and(|name| !is_dns_subdomain(name))
        {
            return Err(
                "shared_supervisor service_account_name must be a DNS subdomain name".into(),
            );
        }
        Ok(())
    }

    /// DNS name of the shared supervisor Service, which sandbox runtimes dial.
    #[must_use]
    pub fn service_host(&self) -> String {
        format!("{}.{}.svc", self.service_name, self.service_namespace)
    }
}

/// RFC 1123 subdomain, as Kubernetes object names require.
fn is_dns_subdomain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn is_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// Each pass may run this many Kubernetes operations concurrently per pool.
pub const MAX_REFILL_PER_PASS: u32 = 64;

/// Operator limits for template-driven spare capacity. Templates supply the
/// workload and desired count.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WarmPoolSettings {
    /// Per-template bound, including provisioning and deleting spares.
    pub max_size: u32,
    pub max_age_secs: u64,
    pub preparation_timeout_secs: u64,
    /// Pool operations (new spares, resumptions, retirements) started per
    /// template on each reconcile pass. Local pacing, not journal policy.
    pub refill_per_pass: u32,
    /// Removed settings, accepted so earlier configurations still load.
    #[serde(rename = "enabled", skip_serializing)]
    removed_enabled: Option<bool>,
    #[serde(rename = "revision", skip_serializing)]
    removed_revision: Option<u64>,
}

impl Default for WarmPoolSettings {
    fn default() -> Self {
        Self {
            max_size: 16,
            max_age_secs: 3600,
            preparation_timeout_secs: 300,
            refill_per_pass: 4,
            removed_enabled: None,
            removed_revision: None,
        }
    }
}

impl WarmPoolSettings {
    /// The configuration still sets `enabled` or `revision`, which are ignored.
    #[must_use]
    pub fn has_removed_settings(&self) -> bool {
        self.removed_enabled.is_some() || self.removed_revision.is_some()
    }
}

/// Internal plan derived from a persisted workload template, never TOML input.
#[derive(Debug, Clone)]
pub struct WarmPoolConfig {
    pub name: String,
    pub workspace: String,
    pub max_size: u32,
    pub max_age_secs: u64,
    pub preparation_timeout_secs: u64,
    pub refill_per_pass: u32,
    /// `None` once the template is gone: the pool drains every unclaimed spare.
    pub desired: Option<ActiveWarmPool>,
}

#[derive(Debug, Clone)]
pub struct ActiveWarmPool {
    pub target_size: u32,
    pub spec: openshell_core::proto::compute::v1::DriverSandboxSpec,
}

impl WarmPoolConfig {
    #[must_use]
    pub fn draining(&self) -> bool {
        self.desired.is_none()
    }

    #[must_use]
    pub fn target_size(&self) -> u32 {
        self.desired
            .as_ref()
            .map_or(0, |desired| desired.target_size)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !is_dns_label(&self.name)
            || !is_dns_label(&self.workspace)
            || self.max_size == 0
            || self.max_size > 256
            || self.target_size() > self.max_size
            || !(60..=86_400).contains(&self.max_age_secs)
            || !(30..=3600).contains(&self.preparation_timeout_secs)
            || self.preparation_timeout_secs > self.max_age_secs
            || !(1..=MAX_REFILL_PER_PASS).contains(&self.refill_per_pass)
        {
            return Err("invalid template warm-pool plan".into());
        }
        Ok(())
    }
}

/// Administrator-owned admission contract for one injected, trusted sidecar.
/// Presence opts in; sandbox requests cannot supply or override this contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedSidecarConfig {
    pub name: String,
    pub image: String,
    pub uid: u32,
    pub gid: u32,
    pub token_volume: String,
    pub token_audience: String,
    pub token_path: String,
    pub token_mount_path: String,
    pub max_token_expiration_seconds: u32,
    /// Workload-denied destination ports, including sidecar management listeners.
    #[serde(default)]
    pub protected_ports: Vec<u16>,
    /// Exact volume names the sidecar may mount. Private unless listed below.
    pub allowed_volumes: Vec<String>,
    /// Public metadata/CA volumes that may also be mounted by other containers.
    #[serde(default)]
    pub shared_volumes: Vec<String>,
    #[serde(default)]
    pub pod_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub pod_annotations: BTreeMap<String, String>,
    /// Control-plane DNS aliases; bootstrap `NetworkPolicy` remains operator-owned.
    #[serde(default)]
    pub host_aliases: BTreeMap<String, std::net::Ipv4Addr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct KubernetesComputeConfig {
    /// Experimental, administrator-approved injected sidecar; absent by default.
    pub trusted_sidecar: Option<TrustedSidecarConfig>,
    /// Limits for template-driven spare capacity.
    pub warm_pool: WarmPoolSettings,
    /// Supervise new sandbox generations with one supervisor shared by the
    /// gateway instead of a supervisor Pod per sandbox. Existing generations
    /// keep the topology recorded when they started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supervisor_topology: Option<SupervisorTopology>,
    /// Shared supervisor connection rendered by Helm with the gateway topology.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_supervisor: Option<SharedSupervisorConfig>,
    /// Permit caller-supplied driver JSON. Does not waive resource admission.
    pub allow_driver_config: bool,
    /// Permit caller-selected image-pull Secret references in driver JSON.
    /// Independent opt-in: enabling it grants the gateway namespace-scoped `get`
    /// on Secrets, so it is never implied by `allow_driver_config`.
    pub allow_driver_config_image_pull_secrets: bool,
    /// Operator-owned external attachment approval policy.
    pub resource_admission: openshell_core::resource_admission::ResourceAdmissionConfig,
    /// How workspaces map to Kubernetes namespaces. `"shared"` (default)
    /// renders all sandboxes into `namespace`; `"managed"` creates per-workspace
    /// namespaces on demand; `"operator"` uses pre-provisioned namespaces.
    pub workspace_mode: WorkspaceMode,
    /// Stable Kubernetes ownership and naming identity from
    /// `gateway_jwt.gateway_id`.
    pub gateway_id: String,
    pub namespace: String,
    /// K8s label selector for operator-mode namespace discovery (e.g.,
    /// `"openshell.ai/workspace=true"`). The driver watches namespaces matching
    /// this label and builds the allowlist dynamically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_namespace_label: Option<String>,
    /// Path to a JSON file containing an array of namespace names allowed in
    /// operator mode. Hot-reloaded on change. Delivered via `ConfigMap` volume mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_namespace_file: Option<String>,
    /// Kubernetes `ServiceAccount` assigned to the workload and supervisor Pods. Automatic
    /// token mounting is disabled; only the supervisor receives an explicit
    /// audience-bound projected token accepted by the bootstrap authenticator.
    pub service_account_name: String,
    pub default_image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_policy: Option<KubernetesImagePullPolicy>,
    /// Kubernetes `imagePullSecrets` names attached to sandbox pods.
    pub image_pull_secrets: Vec<String>,
    /// Managed-mode SSH ingress isolation. When enabled, the driver creates a
    /// `NetworkPolicy` in each managed workspace namespace that permits TCP 2222
    /// only from gateway pods matching this peer.
    pub managed_ssh_ingress: ManagedSshIngressConfig,
    /// Image that provides the trusted `openshell-sandbox` bootstrap binary.
    pub sandbox_runtime_image: String,
    /// Kubernetes `imagePullPolicy` for the sandbox runtime image.
    /// When omitted, Kubernetes selects its default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_runtime_image_pull_policy: Option<KubernetesImagePullPolicy>,
    /// Image that provides the trusted `openshell-supervisor` control binary.
    pub supervisor_image: String,
    /// Kubernetes `imagePullPolicy` for the supervisor image.
    /// When omitted, Kubernetes selects its default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_image_pull_policy: Option<KubernetesImagePullPolicy>,
    /// Cross-pod sandbox/supervisor settings.
    pub sandbox_runtime: KubernetesSandboxRuntimeConfig,
    /// Bound on how long a crash-interrupted, fail-closed sandbox runtime
    /// bootstrap may remain stranded before the driver reclaims it, in seconds. Slow
    /// VM-backed runtimes (CoCo/peer-pods) need longer than the default.
    pub runtime_bootstrap_grace_seconds: u64,
    /// Supervisor attach/policy-discover request timeout, in seconds.
    /// When set, the driver copies the value into the supervisor pod
    /// environment (`OPENSHELL_ATTACH_REQUEST_TIMEOUT_SECONDS`) so slow VM-backed
    /// runtimes have time to boot the remote boundary before the supervisor
    /// gives up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_attach_request_timeout_seconds: Option<u64>,
    /// Corporate HTTP forward proxy used by the network supervisor for
    /// policy-approved TLS CONNECT egress.
    pub https_proxy: Option<String>,
    /// Comma-separated destinations that bypass the corporate proxy while
    /// continuing through `OpenShell` policy evaluation.
    pub no_proxy: Option<String>,
    /// Name of the Kubernetes Secret holding the `user:pass` proxy credential.
    /// The Secret is mounted only in the network-supervising container. The
    /// driver validates this reference at startup; the supervisor validates
    /// the Secret content when kubelet mounts it before accepting egress.
    pub proxy_auth_secret_name: Option<String>,
    /// Key in `proxy_auth_secret_name` containing the `user:pass` credential.
    pub proxy_auth_secret_key: Option<String>,
    /// Explicit acknowledgement that Basic authentication is cleartext over
    /// the connection to an `http://` forward proxy.
    pub proxy_auth_allow_insecure: Option<bool>,
    /// Send hostnames rather than validated IPs in CONNECT requests. This is a
    /// last-resort compatibility mode for hostname-filtering proxy ACLs.
    pub proxy_connect_by_hostname: Option<bool>,
    /// Path, on the gateway Pod's filesystem, to a PEM CA bundle trusted for
    /// the corporate proxy.
    ///
    /// A CA certificate is not secret, so the gateway reads this file and
    /// stages it into the per-generation supervisor bootstrap Secret, which
    /// kubelet mounts read-only in the supervisor Pod. The supervisor trusts
    /// it for the TLS handshake with an `https://` proxy and, because a
    /// TLS-intercepting proxy re-signs tunneled server certificates with the
    /// same CA, folds it into the sandbox trust bundle and upstream
    /// verification.
    ///
    /// The bundle is deliberately read from the gateway's own filesystem
    /// rather than referenced as an object in the sandbox namespace: it
    /// becomes a trust anchor for every upstream the sandbox reaches, so it
    /// must stay in the gateway's trust domain. The staging Secret is
    /// immutable, so the anchor cannot change underneath a running sandbox.
    /// Only meaningful with `https_proxy` set; the bundle must exist and
    /// contain at least one usable trust anchor.
    pub proxy_ca_bundle: Option<String>,
    /// AAAA handling for the supervisor's mediated policy DNS (`auto`,
    /// `enabled` or `disabled`). Unset means the supervisor default, `auto`.
    pub policy_dns_ipv6_egress: Option<openshell_core::PolicyDnsIpv6Egress>,
    /// NAT64 prefixes (RFC 6052) of the cluster network. The supervisor
    /// classifies addresses inside them by their embedded IPv4 address.
    pub nat64_prefixes: Vec<String>,
    pub grpc_endpoint: String,
    /// OTLP exports passed to supervisor pods. The gateway supplies them
    /// from `[otlp]`; driver TOML cannot set them.
    #[serde(skip)]
    pub supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp,

    /// Gateway name passed to supervisors for their telemetry. The gateway
    /// supplies its own name; driver TOML cannot set it.
    #[serde(skip)]
    pub supervisor_gateway_name: Option<String>,
    pub ssh_socket_path: String,
    pub client_tls_secret_name: String,
    pub host_gateway_ip: String,
    pub enable_user_namespaces: bool,
    pub workspace_default_storage_size: String,
    /// How the sandbox workspace (`/sandbox`) is backed. `"persistent_volume_claim"`
    /// (default) creates a per-sandbox PVC via `volumeClaimTemplates`;
    /// `"empty_dir"` mounts a size-capped `emptyDir` instead, so sandboxes run
    /// on clusters without dynamic storage provisioning. The workspace is then
    /// reclaimed with the Pod and does not survive a reschedule or eviction.
    pub workspace_volume: WorkspaceVolume,
    /// Upper bound for a per-sandbox `workspace_storage_size` override. A caller
    /// request above this is rejected. Bounds both the `emptyDir` `sizeLimit`
    /// and the PVC storage request. Empty (default) = `10Gi`, raised to
    /// `workspace_default_storage_size` when the default is larger.
    pub workspace_max_storage_size: String,
    /// When `true`, an `empty_dir` workspace also sets the agent container's
    /// `ephemeral-storage` request to the workspace size, so the scheduler only
    /// places the sandbox on a node with that much free local disk. Off by
    /// default because namespaces with an `ephemeral-storage` `ResourceQuota`
    /// or `LimitRange` may then reject the pod.
    pub workspace_request_ephemeral_storage: bool,
    /// Kubernetes `StorageClass` name for the default workspace PVC.
    /// Empty string (default) = omit `storageClassName`, using the cluster's
    /// default `StorageClass`. Set this on clusters with no default
    /// `StorageClass`, otherwise the workspace PVC stays `Pending` and the
    /// sandbox never starts. Ignored when `workspace_volume = "empty_dir"`.
    pub workspace_storage_class: String,
    /// Default Kubernetes `runtimeClassName` for sandbox pods.
    /// Applied when a `CreateSandbox` request does not specify one.
    /// Empty string (default) = omit the field, using the cluster default.
    pub default_runtime_class_name: String,
    /// Operator-required node labels for newly created workload Pod templates.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sandbox_node_selector: BTreeMap<String, String>,
    /// Kubernetes `runtimeClassName` for dedicated supervisor pods. Set only
    /// by the gateway administrator; sandbox creators cannot change it, and
    /// it never inherits the workload class. Empty (default) = omit the field.
    pub supervisor_runtime_class_name: String,
    /// Pod annotation keys that sandbox templates may set. Each entry is an
    /// exact key (`example.com/team`) or a prefix wildcard (`example.com/*`).
    /// Empty (default) rejects every caller-supplied pod annotation.
    ///
    /// Keys in `openshell.ai` and `agents.x-k8s.io` (and their subdomains)
    /// are always rejected and cannot be allowlisted. `OpenShell` writes sandbox
    /// identity under `openshell.ai`, and the Agent Sandbox controller owns
    /// `agents.x-k8s.io` and strips those keys from pod templates.
    pub allowed_pod_annotations: Vec<String>,
    /// Pod label keys that sandbox templates may set, using the same entry
    /// format and reserved domains as `allowed_pod_annotations`. Empty
    /// (default) rejects every caller-supplied pod label.
    pub allowed_pod_labels: Vec<String>,
    /// Kubernetes `priorityClassName` for every sandbox workload Pod. Set only
    /// by the gateway administrator. Empty (default) = omit the field. A
    /// sandbox that requests a different class through `driver_config` is
    /// rejected.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub workload_priority_class_name: String,
    /// Annotations added to every sandbox workload Pod, such as an autoscaler
    /// do-not-disrupt hint. Set only by the gateway administrator. Keys must
    /// be exact qualified names outside the reserved `allowed_pod_annotations`
    /// domains. A sandbox template that sets one of these keys to a different
    /// value is rejected.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub workload_pod_annotations: BTreeMap<String, String>,
    /// Lifetime (seconds) of the projected `ServiceAccount` token kubelet
    /// writes into each sandbox pod. Used only for the one-shot
    /// `IssueSandboxToken` bootstrap exchange — the gateway-minted JWT
    /// that follows has its own TTL set via `gateway_jwt.ttl_secs`.
    ///
    /// Kubelet enforces a minimum of 600 seconds; the supervisor uses
    /// this token within a few seconds of pod start, so any value at
    /// the floor is sufficient. Default 3600.
    pub sa_token_ttl_secs: i64,
    /// Dedicated supervisors default to the Workload API. Shared supervisors
    /// always request final provider tokens from the gateway.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_spiffe_identity_source: Option<ProviderSpiffeIdentitySource>,
    /// SPIFFE Workload API socket path mounted into dedicated supervisors for dynamic
    /// provider token grants. Empty disables provider token-grant SPIFFE
    /// material.
    #[serde(
        default,
        deserialize_with = "deserialize_provider_spiffe_workload_api_socket_path"
    )]
    pub provider_spiffe_workload_api_socket_path: String,
    /// Exact UID shared by `openshell-sandbox`, its agent children, the trusted
    /// workspace/bootstrap init containers, and `openshell-supervisor`.
    /// When empty, the driver auto-detects from `OpenShift` SCC annotations on
    /// the target namespace; if those are also absent, falls back to `10001`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_uid: Option<u32>,
    /// GID used alongside `sandbox_uid` for PVC init container operations.
    /// When empty and `sandbox_uid` is set, defaults to the resolved UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_gid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagedSshIngressConfig {
    pub enabled: bool,
    pub gateway_namespace: String,
    pub gateway_pod_selector: BTreeMap<String, String>,
}

/// Lower bound enforced by kubelet for projected SA tokens.
pub const MIN_SA_TOKEN_TTL_SECS: i64 = 600;

/// Cap at 24h — operators who want longer-lived bootstrap tokens are
/// almost certainly misconfigured (the token is consumed seconds after
/// pod start).
pub const MAX_SA_TOKEN_TTL_SECS: i64 = 86_400;

/// Default sandbox UID used when neither config nor `OpenShift` SCC annotations
/// provide a resolved value.
pub(crate) const DEFAULT_SANDBOX_UID: u32 = 10001;

/// The annotation key for the `OpenShift` `ServiceAccount` UID range.
/// Format: `<start>/<size>` (e.g. `1000000000/10000`).
pub const ANNOTATION_SCC_UID_RANGE: &str = "openshift.io/sa.scc.uid-range";

/// The annotation key for the `OpenShift` MCS label allocated to a namespace.
pub const ANNOTATION_SCC_MCS: &str = "openshift.io/sa.scc.mcs";

/// The annotation key for the `OpenShift` `ServiceAccount` supplemental groups.
/// Format: `<start>/<size>` (e.g. `1000000000/10000`).
pub const ANNOTATION_SCC_SUPPLEMENTAL_GROUPS: &str = "openshift.io/sa.scc.supplemental-groups";

impl Default for KubernetesComputeConfig {
    fn default() -> Self {
        Self {
            trusted_sidecar: None,
            warm_pool: WarmPoolSettings::default(),
            supervisor_topology: None,
            shared_supervisor: None,
            workspace_mode: WorkspaceMode::default(),
            allow_driver_config: false,
            allow_driver_config_image_pull_secrets: false,
            resource_admission:
                openshell_core::resource_admission::ResourceAdmissionConfig::default(),
            gateway_id: DEFAULT_GATEWAY_ID.to_string(),
            namespace: DEFAULT_K8S_NAMESPACE.to_string(),
            operator_namespace_label: None,
            operator_namespace_file: None,
            service_account_name: DEFAULT_SANDBOX_SERVICE_ACCOUNT_NAME.to_string(),
            default_image: openshell_core::image::default_sandbox_image(),
            // Default empty so the gateway omits `imagePullPolicy` from pod
            // specs and Kubernetes applies its own default (Always for `latest`,
            // IfNotPresent otherwise). `DEFAULT_IMAGE_PULL_POLICY` ("missing")
            // is Podman vocabulary and is not a valid Kubernetes value.
            image_pull_policy: None,
            image_pull_secrets: Vec::new(),
            managed_ssh_ingress: ManagedSshIngressConfig::default(),
            sandbox_runtime_image: config::default_sandbox_runtime_image(),
            sandbox_runtime_image_pull_policy: None,
            supervisor_image: config::default_supervisor_image(),
            supervisor_image_pull_policy: None,
            sandbox_runtime: KubernetesSandboxRuntimeConfig::default(),
            runtime_bootstrap_grace_seconds: 300,
            sandbox_attach_request_timeout_seconds: None,
            https_proxy: None,
            no_proxy: None,
            proxy_auth_secret_name: None,
            proxy_auth_secret_key: None,
            proxy_auth_allow_insecure: None,
            proxy_connect_by_hostname: None,
            proxy_ca_bundle: None,
            policy_dns_ipv6_egress: None,
            nat64_prefixes: Vec::new(),
            grpc_endpoint: String::new(),
            supervisor_otlp: openshell_core::sandbox_env::SupervisorOtlp::default(),
            supervisor_gateway_name: None,
            ssh_socket_path: openshell_core::container_paths::SSH_SOCKET_PATH.to_string(),
            client_tls_secret_name: String::new(),
            host_gateway_ip: String::new(),
            enable_user_namespaces: false,
            workspace_default_storage_size: DEFAULT_WORKSPACE_STORAGE_SIZE.to_string(),
            workspace_volume: WorkspaceVolume::default(),
            workspace_max_storage_size: String::new(),
            workspace_request_ephemeral_storage: false,
            workspace_storage_class: String::new(),
            default_runtime_class_name: String::new(),
            sandbox_node_selector: BTreeMap::new(),
            supervisor_runtime_class_name: String::new(),
            allowed_pod_annotations: Vec::new(),
            allowed_pod_labels: Vec::new(),
            workload_priority_class_name: String::new(),
            workload_pod_annotations: BTreeMap::new(),
            sa_token_ttl_secs: 3600,
            provider_spiffe_identity_source: None,
            provider_spiffe_workload_api_socket_path: String::new(),
            sandbox_uid: None,
            sandbox_gid: None,
        }
    }
}

impl KubernetesComputeConfig {
    pub fn validate_warm_pools(&self) -> Result<(), String> {
        let pool = &self.warm_pool;
        if pool.max_size == 0
            || pool.max_size > 256
            || !(60..=86_400).contains(&pool.max_age_secs)
            || !(30..=3600).contains(&pool.preparation_timeout_secs)
            || pool.preparation_timeout_secs > pool.max_age_secs
            || !(1..=MAX_REFILL_PER_PASS).contains(&pool.refill_per_pass)
        {
            return Err("warm_pool requires max_size 1..256, age 60..86400s, preparation timeout 30..3600s <= age, and refill_per_pass 1..64".into());
        }
        Ok(())
    }
    /// Validate startup configuration without connecting to Kubernetes.
    pub fn validate_configuration(&self) -> Result<(), String> {
        self.validate_trusted_sidecar()?;
        self.validate_bootstrap_windows()?;
        self.validate_warm_pools()?;
        self.validate_supervisor_topology()?;
        self.validate_workspace_mode()?;
        self.validate_workspace_sizes()?;
        self.validate_sandbox_node_selector()?;
        self.validate_provider_spiffe_workload_api_socket_path()?;
        self.validate_sandbox_identity_config()?;
        self.validate_proxy_uid()?;
        self.validate_upstream_proxy_config()?;
        self.validate_allowed_pod_annotations()?;
        self.validate_allowed_pod_labels()?;
        self.validate_image_pull_secret_gate()?;
        self.validate_workload_pod_placement()?;
        self.ipv6_egress_config().validate()
    }

    /// Canonicalize gateway-wide image-pull Secret names so every consumer sees
    /// the same form. The Pod renderer trims names and drops empties; ownership
    /// classification during admission compares rendered names against this
    /// configured set. Normalizing once at the source keeps those in agreement,
    /// so a gateway-wide name with incidental whitespace is not misclassified as
    /// a caller selection and does not trigger a Secret lookup.
    pub fn normalize_image_pull_secrets(&mut self) {
        self.image_pull_secrets = self
            .image_pull_secrets
            .iter()
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect();
    }

    /// Fail closed at startup when the caller image-pull Secret opt-in is set
    /// without the conditions that confine it to the caller's workspace. Caller
    /// selection travels in driver config, so `allow_driver_config` must be on;
    /// Secrets are admitted with `Scope::Workspace`, which only bounds them when
    /// admission is enabled and a required label pins the workspace via
    /// `${workspace}`. Without these, enabling the flag would grant the gateway
    /// namespace-wide Secret `get` with no workspace boundary.
    pub fn validate_image_pull_secret_gate(&self) -> Result<(), String> {
        if !self.allow_driver_config_image_pull_secrets {
            return Ok(());
        }
        if !self.allow_driver_config {
            return Err(
                "allow_driver_config_image_pull_secrets requires allow_driver_config = true".into(),
            );
        }
        if !self.resource_admission.enabled {
            return Err(
                "allow_driver_config_image_pull_secrets requires resource_admission.enabled = true"
                    .into(),
            );
        }
        if !self
            .resource_admission
            .required_labels
            .values()
            .any(|value| value == "${workspace}")
        {
            return Err(
                "allow_driver_config_image_pull_secrets requires a resource_admission required label scoped to the caller workspace (value \"${workspace}\")".into(),
            );
        }
        Ok(())
    }

    pub(crate) fn validate_sandbox_node_selector(&self) -> Result<(), String> {
        for (key, value) in &self.sandbox_node_selector {
            let (prefix, name) = key
                .split_once('/')
                .map_or((None, key.as_str()), |(prefix, name)| (Some(prefix), name));
            if prefix.is_some_and(|prefix| !is_dns1123_subdomain(prefix))
                || !is_qualified_name_segment(name)
            {
                return Err(format!("sandbox_node_selector: invalid label key {key:?}"));
            }
            if !value.is_empty() && !is_qualified_name_segment(value) {
                return Err(format!(
                    "sandbox_node_selector: invalid label value {value:?} for {key:?}"
                ));
            }
        }
        Ok(())
    }

    fn validate_bootstrap_windows(&self) -> Result<(), String> {
        for (name, value) in [
            (
                "runtime_bootstrap_grace_seconds",
                Some(self.runtime_bootstrap_grace_seconds),
            ),
            (
                "sandbox_attach_request_timeout_seconds",
                self.sandbox_attach_request_timeout_seconds,
            ),
        ] {
            if value.is_some_and(|value| !(1..=86_400).contains(&value)) {
                return Err(format!("{name} must be between 1 and 86400 seconds"));
            }
        }
        Ok(())
    }

    /// The shared supervisor serves only sandbox instances it can isolate: it
    /// holds no per-sandbox workload identity, upstream proxy credential, or
    /// proxy CA.
    pub fn validate_supervisor_topology(&self) -> Result<(), String> {
        match self.supervisor_topology {
            None => {
                if self.shared_supervisor.is_some() {
                    return Err(
                        "shared_supervisor requires supervisor_topology=gateway or node".into(),
                    );
                }
                if self.sandbox_runtime.boundary_port == crate::sandbox_runtime::CONTROL_HEALTH_PORT
                {
                    return Err("dedicated supervisors reserve port 5501 for readiness; choose another sandbox_runtime.boundary_port".into());
                }
                Ok(())
            }
            Some(SupervisorTopology::Workspace) => {
                Err("supervisor_topology=workspace is not implemented".into())
            }
            Some(topology @ (SupervisorTopology::Gateway | SupervisorTopology::Node)) => {
                let topology_name = if topology == SupervisorTopology::Node {
                    "node"
                } else {
                    "gateway"
                };
                let shared = self.shared_supervisor.as_ref().ok_or_else(|| {
                    format!("supervisor_topology={topology_name} requires shared_supervisor")
                })?;
                shared.validate()?;
                if shared.service_account_name.is_none() {
                    if topology == SupervisorTopology::Node {
                        return Err("supervisor_topology=node requires shared_supervisor.service_account_name; the pod-bound token for it proves each supervisor's node".into());
                    }
                    if shared.require_identity_token {
                        return Err("shared_supervisor.require_identity_token requires shared_supervisor.service_account_name".into());
                    }
                }
                if self.sandbox_runtime.app_listener.common.enabled
                    && self.sandbox_runtime.app_listener.common.port == shared.runtime_port
                {
                    return Err("supervisor.app_listener.port conflicts with shared_supervisor.runtime_port".into());
                }
                if self.https_proxy.is_some()
                    || self.proxy_auth_secret_name.is_some()
                    || self.proxy_ca_bundle.is_some()
                {
                    return Err(format!(
                        "supervisor_topology={topology_name} does not support upstream proxy settings"
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn validate_allowed_pod_annotations(&self) -> Result<(), String> {
        validate_pod_metadata_allowlist("allowed_pod_annotations", &self.allowed_pod_annotations)
    }

    pub fn validate_allowed_pod_labels(&self) -> Result<(), String> {
        validate_pod_metadata_allowlist("allowed_pod_labels", &self.allowed_pod_labels)
    }

    pub(crate) fn validate_workload_pod_placement(&self) -> Result<(), String> {
        if !self.workload_priority_class_name.is_empty()
            && !is_dns1123_subdomain(&self.workload_priority_class_name)
        {
            return Err(format!(
                "workload_priority_class_name {:?} is not a valid PriorityClass name",
                self.workload_priority_class_name
            ));
        }
        for key in self.workload_pod_annotations.keys() {
            if key.ends_with("/*") {
                return Err(format!(
                    "workload_pod_annotations key {key:?}: wildcards are not allowed"
                ));
            }
            validate_pod_metadata_allowlist("workload_pod_annotations", std::slice::from_ref(key))?;
        }
        Ok(())
    }

    /// Whether a caller-supplied pod annotation key passes the operator allowlist.
    #[must_use]
    pub fn pod_annotation_allowed(&self, key: &str) -> bool {
        pod_metadata_key_allowed(&self.allowed_pod_annotations, key)
    }

    /// Whether a caller-supplied pod label key passes the operator allowlist.
    #[must_use]
    pub fn pod_label_allowed(&self, key: &str) -> bool {
        pod_metadata_key_allowed(&self.allowed_pod_labels, key)
    }

    /// Supervisor IPv6 egress settings in their shared form.
    #[must_use]
    pub fn ipv6_egress_config(&self) -> openshell_core::SupervisorIpv6EgressConfig {
        openshell_core::SupervisorIpv6EgressConfig {
            policy_dns_ipv6_egress: self.policy_dns_ipv6_egress,
            nat64_prefixes: self.nat64_prefixes.clone(),
        }
    }

    /// Reject workspace size settings that would never admit a sandbox: a
    /// malformed quantity, or a default size above an explicitly configured
    /// per-sandbox maximum. Surfaces operator mistakes at startup instead of
    /// at first `sandbox create`.
    pub fn validate_workspace_sizes(&self) -> Result<(), String> {
        let default_size = self.effective_workspace_default_storage_size();
        let default_bytes = parse_quantity_bytes(default_size)
            .map_err(|err| format!("workspace_default_storage_size: {err}"))?;

        let max_size = self.workspace_max_storage_size.trim();
        if max_size.is_empty() {
            return Ok(());
        }
        let max_bytes = parse_quantity_bytes(max_size)
            .map_err(|err| format!("workspace_max_storage_size: {err}"))?;

        if default_bytes > max_bytes {
            return Err(format!(
                "workspace_default_storage_size ('{default_size}') exceeds \
                 workspace_max_storage_size ('{max_size}')"
            ));
        }
        Ok(())
    }

    /// The gateway default workspace size, trimmed, with the empty-string
    /// sentinel resolved to the built-in default.
    #[must_use]
    pub fn effective_workspace_default_storage_size(&self) -> &str {
        let size = self.workspace_default_storage_size.trim();
        if size.is_empty() {
            DEFAULT_WORKSPACE_STORAGE_SIZE
        } else {
            size
        }
    }

    /// The effective per-sandbox maximum workspace size. When unset, this is
    /// the built-in maximum, raised to the gateway default size if that is
    /// larger, so gateways configured before the maximum existed keep starting.
    #[must_use]
    pub fn effective_workspace_max_storage_size(&self) -> &str {
        let max_size = self.workspace_max_storage_size.trim();
        if !max_size.is_empty() {
            return max_size;
        }
        let default_size = self.effective_workspace_default_storage_size();
        match (
            parse_quantity_bytes(default_size),
            parse_quantity_bytes(DEFAULT_WORKSPACE_MAX_STORAGE_SIZE),
        ) {
            (Ok(default_bytes), Ok(max_bytes)) if default_bytes > max_bytes => default_size,
            _ => DEFAULT_WORKSPACE_MAX_STORAGE_SIZE,
        }
    }

    /// Clamp `sa_token_ttl_secs` into the `[MIN_SA_TOKEN_TTL_SECS,
    /// MAX_SA_TOKEN_TTL_SECS]` range used by the projected-volume spec.
    /// Invalid (≤0) values fall back to the default 3600.
    #[must_use]
    pub fn effective_sa_token_ttl_secs(&self) -> i64 {
        if self.sa_token_ttl_secs <= 0 {
            3600
        } else {
            self.sa_token_ttl_secs
                .clamp(MIN_SA_TOKEN_TTL_SECS, MAX_SA_TOKEN_TTL_SECS)
        }
    }

    pub(crate) fn dedicated_provider_identity(
        &self,
    ) -> Option<crate::sandbox_runtime::ProviderIdentity<'_>> {
        use crate::sandbox_runtime::ProviderIdentity;
        if self.provider_spiffe_identity_source == Some(ProviderSpiffeIdentitySource::Gateway) {
            Some(ProviderIdentity::Gateway)
        } else {
            self.provider_spiffe_enabled()
                .then_some(ProviderIdentity::WorkloadApi(
                    &self.provider_spiffe_workload_api_socket_path,
                ))
        }
    }

    #[must_use]
    pub fn provider_spiffe_enabled(&self) -> bool {
        !self
            .provider_spiffe_workload_api_socket_path
            .trim()
            .is_empty()
    }

    /// Check cross-table requirements during gateway preflight and startup.
    pub fn validate_spiffe_broker(
        &self,
        configured: bool,
        gateway_tls: bool,
    ) -> Result<(), String> {
        if !configured {
            if self.provider_spiffe_identity_source == Some(ProviderSpiffeIdentitySource::Gateway) {
                return Err("provider_spiffe_identity_source=gateway requires openshell.gateway.spiffe_broker".into());
            }
            if self.supervisor_topology.is_some() && self.provider_spiffe_enabled() {
                return Err("shared supervisor SPIFFE grants require spiffe_broker; remove provider_spiffe_workload_api_socket_path from the shared supervisor".into());
            }
        }
        if self.provider_spiffe_identity_source == Some(ProviderSpiffeIdentitySource::Gateway)
            && self.supervisor_topology.is_none()
            && (!gateway_tls
                || crate::sandbox_runtime::gateway_tls_server_name(&self.grpc_endpoint).is_none())
        {
            return Err("provider_spiffe_identity_source=gateway requires gateway TLS and an HTTPS grpc_endpoint".into());
        }
        Ok(())
    }

    pub fn validate_provider_spiffe_workload_api_socket_path(&self) -> Result<(), String> {
        match self.provider_spiffe_identity_source {
            Some(ProviderSpiffeIdentitySource::WorkloadApi) if self.supervisor_topology.is_some() =>
                return Err("provider_spiffe_identity_source=workload_api requires dedicated supervisors".into()),
            Some(ProviderSpiffeIdentitySource::WorkloadApi) if !self.provider_spiffe_enabled() =>
                return Err("provider_spiffe_identity_source=workload_api requires provider_spiffe_workload_api_socket_path".into()),
            Some(ProviderSpiffeIdentitySource::Gateway) if self.provider_spiffe_enabled() =>
                return Err("provider_spiffe_identity_source=gateway conflicts with provider_spiffe_workload_api_socket_path".into()),
            _ => {}
        }
        validate_provider_spiffe_workload_api_socket_path_value(
            &self.provider_spiffe_workload_api_socket_path,
        )
    }

    pub fn validate_proxy_uid(&self) -> Result<(), String> {
        self.sandbox_runtime.validate()
    }

    /// Validate the operator-owned corporate upstream proxy configuration.
    ///
    /// The URL grammar and the pairing rules for `no_proxy`,
    /// `proxy_connect_by_hostname`, and `proxy_ca_bundle` are delegated to
    /// [`validate_upstream_proxy_settings`](openshell_core::driver_utils::validate_upstream_proxy_settings)
    /// so this driver can never accept a value the supervisor rejects, or
    /// drift from the Podman and VM drivers.
    ///
    /// Credential validation stays local, because this driver takes
    /// credentials from a Kubernetes Secret reference rather than the
    /// `proxy_auth_file` the shared rules describe.
    ///
    /// # Errors
    ///
    /// Returns a message naming the offending key.
    pub fn validate_upstream_proxy_config(&self) -> Result<(), String> {
        use openshell_core::driver_utils::{
            UpstreamProxySettings, parse_upstream_proxy_url, validate_upstream_proxy_settings,
        };

        validate_upstream_proxy_settings(&UpstreamProxySettings {
            url: self.https_proxy.as_deref(),
            no_proxy: self.no_proxy.as_deref(),
            connect_by_hostname: self.proxy_connect_by_hostname,
            ca_bundle: self.proxy_ca_bundle.as_deref(),
            // Credentials are validated below, so the shared auth fields stay
            // unset; this label only redirects the inline-credential
            // diagnostic away from `proxy_auth_file`, which this driver
            // rejects as an unknown key.
            auth_setting_label: Some("proxy_auth_secret_name and proxy_auth_secret_key"),
            ..UpstreamProxySettings::default()
        })?;

        // A credential sent to an `https://` proxy travels inside the verified
        // TLS session to that proxy, so the cleartext acknowledgement below is
        // only meaningful for an `http://` one. The URL already parsed above.
        let proxy_secure = self
            .https_proxy
            .as_deref()
            .and_then(|url| parse_upstream_proxy_url(url).ok())
            .is_some_and(|addr| addr.secure);

        let secret_name = self.proxy_auth_secret_name.as_deref();
        let secret_key = self.proxy_auth_secret_key.as_deref();
        match (secret_name, secret_key) {
            (None, None) => {
                if self.proxy_auth_allow_insecure == Some(true) {
                    return Err("proxy_auth_allow_insecure is set but no proxy credential Secret is configured".to_string());
                }
            }
            (Some(name), Some(key)) => {
                if name.trim().is_empty() || key.trim().is_empty() {
                    return Err(
                        "proxy credential Secret name and key must not be empty".to_string()
                    );
                }
                if !is_dns1123_subdomain(name) {
                    return Err(
                        "proxy_auth_secret_name must be a valid Kubernetes DNS-1123 subdomain"
                            .to_string(),
                    );
                }
                if !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
                {
                    return Err(
                        "proxy_auth_secret_key must contain only letters, digits, '.', '-', or '_'"
                            .to_string(),
                    );
                }
                // Kubernetes rejects Secret keys longer than 253 bytes and the
                // reserved `.`/`..` names. Reject them here so an invalid
                // deployment setting fails at gateway startup instead of
                // surfacing as repeated Pod-provisioning failures.
                if key.len() > 253 {
                    return Err(
                        "proxy_auth_secret_key must be at most 253 bytes to satisfy Kubernetes Secret key limits"
                            .to_string(),
                    );
                }
                if key == "." || key == ".." {
                    return Err("proxy_auth_secret_key must not be '.' or '..'".to_string());
                }
                if self.https_proxy.is_none() {
                    return Err(
                        "proxy credential Secret is set but no https_proxy is configured"
                            .to_string(),
                    );
                }
                if !proxy_secure && self.proxy_auth_allow_insecure != Some(true) {
                    return Err("proxy credentials use cleartext Basic auth over the connection to the http:// proxy; set proxy_auth_allow_insecure = true to accept that exposure, use an https:// proxy, or remove the credential Secret".to_string());
                }
            }
            _ => {
                return Err(
                    "proxy_auth_secret_name and proxy_auth_secret_key must be set together"
                        .to_string(),
                );
            }
        }

        Ok(())
    }

    /// Resolve the sandbox UID/GID pair.
    ///
    /// Resolution order:
    /// 1. Configured `sandbox_uid` / `sandbox_gid` (explicit override)
    /// 2. `OpenShift` SCC namespace annotations (`sa.scc.uid-range`,
    ///    `sa.scc.supplemental-groups`) — passed in as the optional
    ///    `namespace_annotations` map
    /// 3. Fallback defaults: UID=`10001`, GID=UID
    pub fn resolve_sandbox_uid(
        &self,
        namespace_annotations: Option<&BTreeMap<String, String>>,
    ) -> u32 {
        if let Some(uid) = self.sandbox_uid {
            return uid;
        }
        // Try OpenShift SCC annotation.
        if let Some(anns) = namespace_annotations
            && let Some(range) = anns.get(ANNOTATION_SCC_UID_RANGE)
            && let Some(uid) = Self::from_open_shift_uid_range(range)
        {
            return uid;
        }
        DEFAULT_SANDBOX_UID
    }

    pub fn resolve_sandbox_gid(
        &self,
        resolved_uid: u32,
        namespace_annotations: Option<&BTreeMap<String, String>>,
    ) -> u32 {
        self.sandbox_gid
            .or(self.sandbox_uid)
            .or_else(|| {
                namespace_annotations?
                    .get(ANNOTATION_SCC_SUPPLEMENTAL_GROUPS)
                    .and_then(|range| Self::from_open_shift_supplemental_groups(range))
            })
            .unwrap_or(resolved_uid)
    }

    /// Parse `OpenShift` SCC `sa.scc.uid-range` annotation.
    ///
    /// Format: `<start>/<size>` (e.g. `1000000000/10000`).
    pub fn from_open_shift_uid_range(annotation: &str) -> Option<u32> {
        let (start, _) = annotation.split_once('/')?;
        start.trim().parse::<u32>().ok().filter(|&uid| {
            (openshell_policy::MIN_SANDBOX_UID..=openshell_policy::MAX_SANDBOX_UID).contains(&uid)
        })
    }

    /// Parse `OpenShift` SCC `sa.scc.supplemental-groups` annotation.
    pub fn from_open_shift_supplemental_groups(annotation: &str) -> Option<u32> {
        let (start, _) = annotation.split_once('/')?;
        start.trim().parse::<u32>().ok().filter(|&gid| {
            (openshell_policy::MIN_SANDBOX_UID..=openshell_policy::MAX_SANDBOX_UID).contains(&gid)
        })
    }

    /// Validate that configured `sandbox_uid` and `sandbox_gid` fall within
    /// the policy-enforced UID/GID range. Called during driver initialization
    /// before any pod parameters are rendered.
    pub fn validate_sandbox_identity_config(&self) -> Result<(), String> {
        let range = openshell_policy::MIN_SANDBOX_UID..=openshell_policy::MAX_SANDBOX_UID;
        if let Some(uid) = self.sandbox_uid
            && !range.contains(&uid)
        {
            return Err(format!(
                "sandbox_uid {uid} is outside the allowed range [{}, {}]",
                openshell_policy::MIN_SANDBOX_UID,
                openshell_policy::MAX_SANDBOX_UID,
            ));
        }
        if let Some(gid) = self.sandbox_gid
            && !range.contains(&gid)
        {
            return Err(format!(
                "sandbox_gid {gid} is outside the allowed range [{}, {}]",
                openshell_policy::MIN_SANDBOX_UID,
                openshell_policy::MAX_SANDBOX_UID,
            ));
        }
        Ok(())
    }

    /// Resolve the K8s namespace for a workspace.
    ///
    /// - **Shared:** returns the static `namespace` config field.
    /// - **Managed:** returns the name for a new managed namespace.
    /// - **Operator:** looks up `workspace` in the dynamic allowlist. Fails
    ///   closed if the workspace is not found.
    pub fn namespace_for_workspace(
        &self,
        workspace: &str,
        operator_allowlist: Option<&OperatorNamespaceAllowlist>,
    ) -> Result<String, String> {
        match self.workspace_mode {
            WorkspaceMode::Shared => Ok(self.namespace.clone()),
            WorkspaceMode::Managed => Ok(managed_namespace(&self.gateway_id, workspace)),
            WorkspaceMode::Operator => {
                let allowlist =
                    operator_allowlist.ok_or("operator mode requires a namespace allowlist")?;
                let namespaces = allowlist.read();
                if namespaces.contains(workspace) {
                    Ok(workspace.to_string())
                } else {
                    Err(format!(
                        "workspace '{workspace}' is not in the operator namespace allowlist"
                    ))
                }
            }
        }
    }

    /// Whether the driver operates across multiple namespaces.
    #[must_use]
    pub fn is_multi_namespace(&self) -> bool {
        !matches!(self.workspace_mode, WorkspaceMode::Shared)
    }

    /// Where supervisor Pods read the gateway CA. Outside
    /// shared mode it is staged into each generation's bootstrap Secret.
    #[must_use]
    pub fn supervisor_client_tls(&self) -> crate::sandbox_runtime::SupervisorClientTls<'_> {
        use crate::sandbox_runtime::SupervisorClientTls;
        if self.client_tls_secret_name.is_empty() {
            SupervisorClientTls::Disabled
        } else if self.is_multi_namespace() {
            SupervisorClientTls::Bootstrap
        } else {
            SupervisorClientTls::Secret(&self.client_tls_secret_name)
        }
    }

    /// Compute the K8s resource name for a sandbox.
    ///
    /// - **Shared:** a deterministic hash of gateway, workspace and sandbox.
    /// - **Managed/Operator:** bare sandbox name (namespace provides isolation).
    #[must_use]
    pub fn kube_resource_name(&self, workspace: &str, name: &str) -> String {
        match self.workspace_mode {
            WorkspaceMode::Shared => {
                let digest = openshell_core::naming::dns_name_hash(&[
                    "kubernetes-shared-sandbox-v1",
                    &self.gateway_id,
                    workspace,
                    name,
                ]);
                format!("os-sbx-v1-{digest}")
            }
            WorkspaceMode::Managed | WorkspaceMode::Operator => name.to_string(),
        }
    }

    /// Validate workspace-mode-specific configuration at startup.
    pub fn validate_workspace_mode(&self) -> Result<(), String> {
        match self.workspace_mode {
            WorkspaceMode::Shared => Ok(()),
            WorkspaceMode::Managed => {
                if self.gateway_id.is_empty() {
                    return Err("managed workspace mode requires a non-empty gateway_id".into());
                }
                if !is_dns_1123_label(&self.gateway_id) {
                    return Err(format!(
                        "gateway_id '{}' is not a valid DNS-1123 label",
                        self.gateway_id
                    ));
                }
                if self.managed_ssh_ingress.enabled {
                    if self.managed_ssh_ingress.gateway_namespace.is_empty() {
                        return Err(
                            "managed SSH ingress isolation requires gateway_namespace".into()
                        );
                    }
                    if self.managed_ssh_ingress.gateway_pod_selector.is_empty() {
                        return Err(
                            "managed SSH ingress isolation requires gateway_pod_selector".into(),
                        );
                    }
                }
                Ok(())
            }
            WorkspaceMode::Operator => {
                if self.operator_namespace_label.is_none() && self.operator_namespace_file.is_none()
                {
                    return Err("operator workspace mode requires exactly one of \
                         operator_namespace_label or operator_namespace_file"
                        .into());
                }
                if self.operator_namespace_label.is_some() && self.operator_namespace_file.is_some()
                {
                    return Err("operator workspace mode requires exactly one of \
                         operator_namespace_label or operator_namespace_file, not both"
                        .into());
                }
                if let Some(ref label) = self.operator_namespace_label
                    && label.is_empty()
                {
                    return Err("operator_namespace_label must not be empty when set".into());
                }
                if let Some(ref file) = self.operator_namespace_file
                    && file.is_empty()
                {
                    return Err("operator_namespace_file must not be empty when set".into());
                }
                Ok(())
            }
        }
    }
}

pub(crate) const HASHED_MANAGED_NAMESPACE_PREFIX: &str = "os-ws-v1-";

/// Compute the managed-mode namespace name for a workspace.
#[must_use]
pub fn managed_namespace(gateway_id: &str, workspace: &str) -> String {
    let digest = openshell_core::naming::dns_name_hash(&[
        "kubernetes-managed-namespace-v1",
        gateway_id,
        workspace,
    ]);
    format!("{HASHED_MANAGED_NAMESPACE_PREFIX}{digest}")
}

/// The prefix of readable managed namespaces from earlier versions.
#[must_use]
pub fn managed_namespace_prefix(gateway_id: &str) -> String {
    format!("openshell-{gateway_id}-")
}

/// Check whether a string is a valid DNS-1123 label (lowercase alphanumeric
/// and hyphens, 1-63 chars, must start and end with alphanumeric).
#[must_use]
pub fn is_dns_1123_label(s: &str) -> bool {
    let len = s.len();
    if len == 0 || len > 63 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[len - 1].is_ascii_lowercase() && !bytes[len - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validate the workspace name used in managed namespace labels.
pub fn validate_managed_namespace_name(workspace: &str) -> Result<(), String> {
    if !is_dns_1123_label(workspace) {
        return Err(format!(
            "workspace '{workspace}' is not a valid DNS-1123 label"
        ));
    }
    Ok(())
}

fn is_dns1123_subdomain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// Validate an `allowed_pod_annotations` or `allowed_pod_labels` list. Each
/// entry is an exact qualified key or a `<domain>/*` wildcard outside the
/// reserved domains.
fn validate_pod_metadata_allowlist(field: &str, entries: &[String]) -> Result<(), String> {
    for entry in entries {
        let key = entry.strip_suffix("/*").unwrap_or(entry);
        let wildcard = key.len() != entry.len();
        let (prefix, name) = match key.split_once('/') {
            Some((prefix, name)) if !wildcard => (Some(prefix), Some(name)),
            Some(_) => {
                return Err(format!(
                    "{field} entry {entry:?}: wildcard entries must be `<domain>/*`"
                ));
            }
            None if wildcard => (Some(key), None),
            None => (None, Some(key)),
        };
        if let Some(prefix) = prefix
            && !is_dns1123_subdomain(prefix)
        {
            return Err(format!(
                "{field} entry {entry:?}: invalid key prefix {prefix:?}"
            ));
        }
        if let Some(name) = name
            && !is_qualified_name_segment(name)
        {
            return Err(format!(
                "{field} entry {entry:?}: invalid key name {name:?}"
            ));
        }
        if prefix.is_some_and(is_reserved_pod_metadata_domain) {
            return Err(format!(
                "{field} entry {entry:?}: domain is reserved for OpenShell and Agent Sandbox"
            ));
        }
    }
    Ok(())
}

fn pod_metadata_key_allowed(entries: &[String], key: &str) -> bool {
    let prefix = key.split_once('/').map(|(prefix, _)| prefix);
    if prefix.is_some_and(is_reserved_pod_metadata_domain) {
        return false;
    }
    entries.iter().any(|entry| {
        entry
            .strip_suffix("/*")
            .map_or_else(|| entry == key, |domain| prefix == Some(domain))
    })
}

/// Pod annotation and label domains owned by `OpenShell` (sandbox identity
/// such as `openshell.ai/sandbox-id` and boundary labels) and the Agent
/// Sandbox controller (which strips them from pod templates). Sandbox
/// templates can never set keys in these domains or their subdomains,
/// regardless of `allowed_pod_annotations` or `allowed_pod_labels`.
const RESERVED_POD_METADATA_DOMAINS: &[&str] = &["openshell.ai", "agents.x-k8s.io"];

fn is_reserved_pod_metadata_domain(domain: &str) -> bool {
    RESERVED_POD_METADATA_DOMAINS.iter().any(|reserved| {
        domain == *reserved
            || domain
                .strip_suffix(reserved)
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// Kubernetes qualified-name segment: at most 63 alphanumeric, `-`, `_`, or
/// `.` characters, beginning and ending with an alphanumeric character.
fn is_qualified_name_segment(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
}

fn validate_provider_spiffe_workload_api_socket_path_value(
    socket_path: &str,
) -> Result<(), String> {
    let trimmed = socket_path.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed != socket_path {
        return Err(
            "provider_spiffe_workload_api_socket_path must not contain leading or trailing whitespace"
                .to_string(),
        );
    }
    let path = Path::new(socket_path);
    if !path.is_absolute() {
        return Err(
            "provider_spiffe_workload_api_socket_path must be an absolute UNIX socket path"
                .to_string(),
        );
    }
    let parent = path.parent().ok_or_else(|| {
        "provider_spiffe_workload_api_socket_path must include a parent directory".to_string()
    })?;
    if parent == Path::new("/") {
        return Err(
            "provider_spiffe_workload_api_socket_path must live below a dedicated directory"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap as HashMap;

    #[test]
    fn app_endpoint_configuration_has_one_port_source_and_explicit_enablement() {
        let mut config = KubernetesSandboxRuntimeConfig::default();
        config.app_listener.tls_secret_name = "app-tls".into();
        assert!(!config.app_listener.common.enabled);
        assert!(config.validate().is_ok());
        config.app_listener.common = openshell_core::app_listener::AppListenerConfig {
            base_url: Some("https://services.example.com".into()),
            enabled: true,
            port: 9443,
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        config.app_listener.common.port = config.boundary_port;
        assert!(config.validate().is_err());
        config.app_listener.common.port = 9443;
        config.app_listener.tls_secret_name.clear();
        assert!(config.validate().is_err());
    }

    #[test]
    fn dedicated_boundary_cannot_use_readiness_port() {
        let mut config = KubernetesComputeConfig::default();
        assert!(config.validate_configuration().is_ok());
        config.sandbox_runtime.boundary_port = crate::sandbox_runtime::CONTROL_HEALTH_PORT;
        assert!(
            config
                .validate_configuration()
                .unwrap_err()
                .contains("5501")
        );
    }

    #[test]
    fn removed_warm_pool_settings_still_load() {
        let config: KubernetesComputeConfig =
            toml::from_str("[warm_pool]\nenabled = true\nrevision = 3\nmax_size = 2\n").unwrap();
        assert_eq!(config.warm_pool.max_size, 2);
        assert!(config.warm_pool.has_removed_settings());
        assert!(config.validate_warm_pools().is_ok());
        assert!(toml::from_str::<KubernetesComputeConfig>("[warm_pool]\ntarget = 1\n").is_err());
    }

    #[test]
    fn gateway_supervisor_topology_requires_its_connection_and_refuses_unsupported_inputs() {
        let shared = || SharedSupervisorConfig {
            service_name: "openshell-supervisor".to_string(),
            service_namespace: "openshell".to_string(),
            runtime_port: 8443,
            token_secret_name: "openshell-supervisor-token".to_string(),
            service_account_name: Some("openshell-supervisor".to_string()),
            require_identity_token: false,
        };
        let gateway = |shared: Option<SharedSupervisorConfig>| KubernetesComputeConfig {
            supervisor_topology: Some(SupervisorTopology::Gateway),
            shared_supervisor: shared,
            ..KubernetesComputeConfig::default()
        };
        assert!(
            gateway(Some(shared()))
                .validate_supervisor_topology()
                .is_ok()
        );
        assert!(gateway(None).validate_supervisor_topology().is_err());
        // The connection alone does not opt a gateway in.
        let unset = KubernetesComputeConfig {
            shared_supervisor: Some(shared()),
            ..KubernetesComputeConfig::default()
        };
        assert!(unset.validate_supervisor_topology().is_err());
        for invalid in [
            SharedSupervisorConfig {
                runtime_port: 0,
                ..shared()
            },
            SharedSupervisorConfig {
                service_namespace: "Not_A_Label".to_string(),
                ..shared()
            },
            SharedSupervisorConfig {
                token_secret_name: "Not_A_Secret_Name".to_string(),
                ..shared()
            },
            SharedSupervisorConfig {
                service_account_name: Some("Not_A_Name".to_string()),
                ..shared()
            },
        ] {
            assert!(
                gateway(Some(invalid))
                    .validate_supervisor_topology()
                    .is_err()
            );
        }
        // A shared supervisor holds no per-sandbox workload identity or proxy credential.
        let with_proxy = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.example:3128".to_string()),
            ..gateway(Some(shared()))
        };
        assert!(with_proxy.validate_supervisor_topology().is_err());
        let with_proxy_ca = KubernetesComputeConfig {
            proxy_ca_bundle: Some("/etc/proxy/ca.pem".to_string()),
            ..gateway(Some(shared()))
        };
        assert!(with_proxy_ca.validate_supervisor_topology().is_err());
        let workspace = KubernetesComputeConfig {
            supervisor_topology: Some(SupervisorTopology::Workspace),
            ..KubernetesComputeConfig::default()
        };
        assert!(workspace.validate_supervisor_topology().is_err());
    }

    #[test]
    fn shared_supervisor_account_is_required_only_to_verify_pod_identity() {
        let legacy: KubernetesComputeConfig = toml::from_str(
            r#"
            supervisor_topology = "gateway"

            [shared_supervisor]
            service_name = "openshell-supervisor"
            service_namespace = "openshell"
            runtime_port = 5500
            token_secret_name = "openshell-supervisor-token"
            "#,
        )
        .expect("a shared_supervisor table without the account parses");
        let shared = legacy.shared_supervisor.clone().unwrap();
        assert_eq!(shared.service_account_name, None);
        assert!(legacy.validate_supervisor_topology().is_ok());

        let node = KubernetesComputeConfig {
            supervisor_topology: Some(SupervisorTopology::Node),
            ..legacy.clone()
        };
        assert!(
            node.validate_supervisor_topology()
                .unwrap_err()
                .contains("service_account_name")
        );
        let enforced = KubernetesComputeConfig {
            shared_supervisor: Some(SharedSupervisorConfig {
                require_identity_token: true,
                ..shared
            }),
            ..legacy
        };
        assert!(
            enforced
                .validate_supervisor_topology()
                .unwrap_err()
                .contains("service_account_name")
        );
    }

    #[test]
    fn image_pull_policy_accepts_config_and_kubernetes_spellings() {
        for (value, expected) in [
            ("always", KubernetesImagePullPolicy::Always),
            ("Always", KubernetesImagePullPolicy::Always),
            ("if_not_present", KubernetesImagePullPolicy::IfNotPresent),
            ("IfNotPresent", KubernetesImagePullPolicy::IfNotPresent),
            ("never", KubernetesImagePullPolicy::Never),
            ("Never", KubernetesImagePullPolicy::Never),
        ] {
            assert_eq!(value.parse(), Ok(expected));
        }
        assert!("newer".parse::<KubernetesImagePullPolicy>().is_err());
        assert!("sometimes".parse::<KubernetesImagePullPolicy>().is_err());
    }

    #[test]
    fn image_pull_policy_fields_reject_unsupported_values() {
        for field in [
            "image_pull_policy",
            "sandbox_runtime_image_pull_policy",
            "supervisor_image_pull_policy",
        ] {
            let input = format!("{field} = \"sometimes\"");
            assert!(toml::from_str::<KubernetesComputeConfig>(&input).is_err());
        }
    }

    #[test]
    fn bootstrap_grace_defaults_and_parses_from_toml() {
        assert_eq!(
            KubernetesComputeConfig::default().runtime_bootstrap_grace_seconds,
            300
        );
        assert!(
            KubernetesComputeConfig::default()
                .sandbox_attach_request_timeout_seconds
                .is_none()
        );
        let config: KubernetesComputeConfig = toml::from_str(
            "runtime_bootstrap_grace_seconds = 900\nsandbox_attach_request_timeout_seconds = 900\n",
        )
        .unwrap();
        assert_eq!(config.runtime_bootstrap_grace_seconds, 900);
        assert_eq!(config.sandbox_attach_request_timeout_seconds, Some(900));
        assert!(config.validate_configuration().is_ok());
        let partial: KubernetesComputeConfig = toml::from_str("namespace = 'custom'").unwrap();
        assert_eq!(partial.runtime_bootstrap_grace_seconds, 300);
        for field in [
            "runtime_bootstrap_grace_seconds",
            "sandbox_attach_request_timeout_seconds",
        ] {
            for value in [0, 86_401] {
                let config: KubernetesComputeConfig =
                    toml::from_str(&format!("{field} = {value}")).unwrap();
                assert!(config.validate_configuration().unwrap_err().contains(field));
            }
            for value in [1, 86_400] {
                let config: KubernetesComputeConfig =
                    toml::from_str(&format!("{field} = {value}")).unwrap();
                assert!(config.validate_configuration().is_ok());
            }
        }
    }

    #[test]
    fn published_kubernetes_example_is_valid_toml() {
        let docs = include_str!("../../../docs/how-it-works/gateways/configuration.mdx");
        let section = docs
            .split_once("### Kubernetes")
            .expect("Kubernetes documentation section")
            .1;
        let example = section
            .split_once("```toml")
            .expect("Kubernetes TOML fence")
            .1
            .split_once("```")
            .expect("closed Kubernetes TOML fence")
            .0;
        toml::from_str::<toml::Value>(example).expect("valid Kubernetes gateway TOML example");
    }

    #[test]
    fn default_workspace_storage_size_is_2gi() {
        let cfg = KubernetesComputeConfig::default();
        assert_eq!(
            cfg.workspace_default_storage_size,
            DEFAULT_WORKSPACE_STORAGE_SIZE
        );
    }

    #[test]
    fn default_workspace_storage_class_is_empty() {
        let cfg = KubernetesComputeConfig::default();
        assert!(cfg.workspace_storage_class.is_empty());
    }

    #[test]
    fn serde_rejects_sidecar_binary_identity_field() {
        let json = serde_json::json!({
            "sidecar": {
                "binary_identity": "shared-pid"
            }
        });
        let err = serde_json::from_value::<KubernetesComputeConfig>(json).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn serde_rejects_removed_flat_sidecar_fields() {
        for json in [
            serde_json::json!({ "sidecar_binary_identity": "shared-pid" }),
            serde_json::json!({ "proxy_uid": 2000 }),
        ] {
            let err = serde_json::from_value::<KubernetesComputeConfig>(json).unwrap_err();
            assert!(err.to_string().contains("unknown field"));
        }
    }

    #[test]
    fn serde_rejects_removed_process_enforcement_field() {
        let json = serde_json::json!({
            "process_enforcement": "network-only"
        });
        let err = serde_json::from_value::<KubernetesComputeConfig>(json).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn default_service_account_name_is_default() {
        let cfg = KubernetesComputeConfig::default();
        assert_eq!(
            cfg.service_account_name,
            DEFAULT_SANDBOX_SERVICE_ACCOUNT_NAME
        );
    }

    #[test]
    fn serde_override_workspace_storage_size() {
        let json = serde_json::json!({
            "workspace_default_storage_size": "10Gi"
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.workspace_default_storage_size, "10Gi");
    }

    #[test]
    fn serde_override_workspace_storage_class() {
        let json = serde_json::json!({
            "workspace_storage_class": "fast-ssd"
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.workspace_storage_class, "fast-ssd");
    }

    #[test]
    fn default_workspace_volume_is_persistent_volume_claim() {
        let cfg = KubernetesComputeConfig::default();
        assert_eq!(cfg.workspace_volume, WorkspaceVolume::PersistentVolumeClaim);
    }

    #[test]
    fn default_workspace_max_storage_size_is_10gi() {
        let cfg = KubernetesComputeConfig::default();
        assert!(cfg.workspace_max_storage_size.is_empty());
        assert_eq!(
            cfg.effective_workspace_max_storage_size(),
            DEFAULT_WORKSPACE_MAX_STORAGE_SIZE
        );
    }

    #[test]
    fn unset_workspace_max_accepts_larger_default_and_follows_it() {
        let cfg = KubernetesComputeConfig {
            workspace_default_storage_size: "20Gi".to_string(),
            ..KubernetesComputeConfig::default()
        };
        cfg.validate_workspace_sizes().unwrap();
        assert_eq!(cfg.effective_workspace_max_storage_size(), "20Gi");
    }

    #[test]
    fn explicit_workspace_max_is_used_as_is() {
        let cfg = KubernetesComputeConfig {
            workspace_max_storage_size: "50Gi".to_string(),
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(cfg.effective_workspace_max_storage_size(), "50Gi");
    }

    #[test]
    fn serde_override_workspace_volume_empty_dir() {
        let json = serde_json::json!({ "workspace_volume": "empty_dir" });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.workspace_volume, WorkspaceVolume::EmptyDir);
    }

    #[test]
    fn serde_override_workspace_volume_persistent_volume_claim() {
        let json = serde_json::json!({ "workspace_volume": "persistent_volume_claim" });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.workspace_volume, WorkspaceVolume::PersistentVolumeClaim);
    }

    #[test]
    fn serde_rejects_unknown_workspace_volume() {
        let json = serde_json::json!({ "workspace_volume": "tmpfs" });
        let err = serde_json::from_value::<KubernetesComputeConfig>(json).unwrap_err();
        assert!(err.to_string().contains("unknown variant"));
    }

    #[test]
    fn workspace_volume_display_round_trips() {
        for volume in [
            WorkspaceVolume::PersistentVolumeClaim,
            WorkspaceVolume::EmptyDir,
        ] {
            let rendered = volume.to_string();
            let parsed: WorkspaceVolume = rendered.parse().unwrap();
            assert_eq!(parsed, volume);
        }
    }

    #[test]
    fn validate_workspace_sizes_accepts_default() {
        KubernetesComputeConfig::default()
            .validate_workspace_sizes()
            .unwrap();
    }

    #[test]
    fn validate_workspace_sizes_rejects_default_above_max() {
        let cfg = KubernetesComputeConfig {
            workspace_default_storage_size: "20Gi".to_string(),
            workspace_max_storage_size: "10Gi".to_string(),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_workspace_sizes().unwrap_err();
        assert!(err.contains("exceeds"), "unexpected error: {err}");
    }

    #[test]
    fn validate_workspace_sizes_rejects_malformed_quantity() {
        let cfg = KubernetesComputeConfig {
            workspace_default_storage_size: "banana".to_string(),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_workspace_sizes().is_err());
    }

    #[test]
    fn parse_quantity_bytes_handles_binary_and_decimal_suffixes() {
        assert_eq!(parse_quantity_bytes("2Gi").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_quantity_bytes("500Mi").unwrap(), 500 * 1024 * 1024);
        assert_eq!(parse_quantity_bytes("1G").unwrap(), 1_000_000_000);
        assert_eq!(parse_quantity_bytes("1000").unwrap(), 1000);
        // Comparisons used by the per-sandbox clamp.
        assert!(parse_quantity_bytes("5Gi").unwrap() < parse_quantity_bytes("10Gi").unwrap());
        assert!(parse_quantity_bytes("2000Mi").unwrap() > parse_quantity_bytes("1Gi").unwrap());
    }

    #[test]
    fn parse_quantity_bytes_rejects_garbage() {
        assert!(parse_quantity_bytes("").is_err());
        assert!(parse_quantity_bytes("abc").is_err());
        assert!(parse_quantity_bytes("-5Gi").is_err());
        assert!(parse_quantity_bytes("+5Gi").is_err());
        assert!(parse_quantity_bytes(".").is_err());
        assert!(parse_quantity_bytes("1.2.3Gi").is_err());
        assert!(parse_quantity_bytes("inf").is_err());
        assert!(parse_quantity_bytes("NaN").is_err());
    }

    #[test]
    fn parse_quantity_bytes_rejects_zero() {
        for zero in ["0", "0Gi", "0.0Mi", "0m"] {
            assert!(
                parse_quantity_bytes(zero).is_err(),
                "{zero} must be rejected"
            );
        }
        assert_eq!(parse_quantity_bytes("1m").unwrap(), 1);
    }

    #[test]
    fn parse_quantity_bytes_rejects_exponent_notation() {
        for exponent in ["1e3", "1E3", "2e9Mi", "1.5e3"] {
            assert!(
                parse_quantity_bytes(exponent).is_err(),
                "{exponent} must be rejected"
            );
        }
        assert_eq!(
            parse_quantity_bytes("1E").unwrap(),
            1_000_000_000_000_000_000
        );
    }

    #[test]
    fn workspace_sizes_are_trimmed() {
        let cfg = KubernetesComputeConfig {
            workspace_default_storage_size: " 20Gi ".to_string(),
            workspace_max_storage_size: " 30Gi ".to_string(),
            ..KubernetesComputeConfig::default()
        };
        cfg.validate_workspace_sizes().unwrap();
        assert_eq!(cfg.effective_workspace_default_storage_size(), "20Gi");
        assert_eq!(cfg.effective_workspace_max_storage_size(), "30Gi");
    }

    #[test]
    fn serde_override_service_account_name() {
        let json = serde_json::json!({
            "service_account_name": "openshell-sandbox"
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.service_account_name, "openshell-sandbox");
    }

    #[test]
    fn sandbox_node_selector_validates_kubernetes_labels() {
        let mut cfg: KubernetesComputeConfig = toml::from_str(
            r#"sandbox_node_selector = { "example.com/node-pool" = "sandboxes", marker = "" }"#,
        )
        .unwrap();
        assert_eq!(
            cfg.sandbox_node_selector["example.com/node-pool"],
            "sandboxes"
        );
        cfg.validate_configuration().unwrap();
        for (key, value) in [
            ("Bad.example/pool", "sandbox"),
            ("example.com/", "sandbox"),
            ("pool", "bad value"),
        ] {
            cfg.sandbox_node_selector = BTreeMap::from([(key.to_string(), value.to_string())]);
            assert!(
                cfg.validate_configuration()
                    .unwrap_err()
                    .contains("sandbox_node_selector")
            );
        }
    }

    #[test]
    fn serde_override_default_runtime_class_name() {
        let json = serde_json::json!({
            "default_runtime_class_name": "nvidia"
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.default_runtime_class_name, "nvidia");
    }

    fn with_allowed_pod_annotations(entries: &[&str]) -> KubernetesComputeConfig {
        KubernetesComputeConfig {
            allowed_pod_annotations: entries.iter().map(ToString::to_string).collect(),
            ..KubernetesComputeConfig::default()
        }
    }

    #[test]
    fn pod_annotation_allowed_matches_exact_and_domain_entries() {
        assert!(!KubernetesComputeConfig::default().pod_annotation_allowed("example.com/a"));

        let cfg = with_allowed_pod_annotations(&["example.com/*", "team.org/owner", "owner"]);
        for (key, allowed) in [
            ("example.com/a", true),
            ("sub.example.com/a", false),
            ("team.org/owner", true),
            ("team.org/other", false),
            ("owner", true),
        ] {
            assert_eq!(cfg.pod_annotation_allowed(key), allowed, "{key}");
        }

        // Reserved domains stay blocked even if validation was bypassed.
        let cfg = with_allowed_pod_annotations(&["openshell.ai/sandbox-id"]);
        assert!(!cfg.pod_annotation_allowed("openshell.ai/sandbox-id"));
    }

    #[test]
    fn validate_allowed_pod_annotations_rejects_malformed_and_reserved_entries() {
        with_allowed_pod_annotations(&["example.com/*", "team.org/owner", "owner"])
            .validate_allowed_pod_annotations()
            .unwrap();
        for entry in [
            "*",
            "",
            "example.com/",
            "Example.com/owner",
            "example.com/a/*",
            "example.com/*/owner",
            "-bad",
            "openshell.ai/*",
            "agents.x-k8s.io/pod-name",
            "extensions.agents.x-k8s.io/*",
        ] {
            assert!(
                with_allowed_pod_annotations(&[entry])
                    .validate_allowed_pod_annotations()
                    .is_err(),
                "{entry:?}"
            );
        }
    }

    #[test]
    fn validate_workload_pod_placement_rejects_invalid_and_reserved_entries() {
        let config = |priority: &str, key: &str| KubernetesComputeConfig {
            workload_priority_class_name: priority.into(),
            workload_pod_annotations: BTreeMap::from([(key.into(), "true".into())]),
            ..KubernetesComputeConfig::default()
        };
        KubernetesComputeConfig::default()
            .validate_workload_pod_placement()
            .unwrap();
        config("sandbox-workloads", "karpenter.sh/do-not-disrupt")
            .validate_configuration()
            .unwrap();
        for (priority, key) in [
            ("Bad_Class", "karpenter.sh/do-not-disrupt"),
            ("", "karpenter.sh/*"),
            ("", "openshell.ai/sandbox-id"),
            ("", "agents.x-k8s.io/pod-name"),
            ("", "Example.com/a"),
        ] {
            assert!(
                config(priority, key).validate_configuration().is_err(),
                "{priority:?} {key:?}"
            );
        }
    }

    #[test]
    fn pod_label_allowlist_is_separate_from_annotation_allowlist() {
        let cfg = KubernetesComputeConfig {
            allowed_pod_annotations: vec!["annotations.example.com/*".into()],
            allowed_pod_labels: vec!["app".into(), "labels.example.com/*".into()],
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.pod_label_allowed("app"));
        assert!(cfg.pod_label_allowed("labels.example.com/team"));
        assert!(!cfg.pod_label_allowed("annotations.example.com/team"));
        assert!(!cfg.pod_annotation_allowed("labels.example.com/team"));
        assert!(!KubernetesComputeConfig::default().pod_label_allowed("app"));

        let cfg = KubernetesComputeConfig {
            allowed_pod_labels: vec!["openshell.ai/managed-by".into()],
            ..KubernetesComputeConfig::default()
        };
        assert!(!cfg.pod_label_allowed("openshell.ai/managed-by"));
        let err = cfg.validate_allowed_pod_labels().unwrap_err();
        assert!(err.starts_with("allowed_pod_labels entry"), "{err}");
    }

    #[test]
    fn default_runtime_class_name_is_empty() {
        let cfg = KubernetesComputeConfig::default();
        assert!(cfg.default_runtime_class_name.is_empty());
        assert!(cfg.supervisor_runtime_class_name.is_empty());
    }

    #[test]
    fn serde_override_supervisor_runtime_class_name() {
        let json = serde_json::json!({
            "supervisor_runtime_class_name": "kata-supervisor"
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.supervisor_runtime_class_name, "kata-supervisor");
        assert!(cfg.default_runtime_class_name.is_empty());
    }

    #[test]
    fn provider_spiffe_identity_source_validation() {
        use ProviderSpiffeIdentitySource::{Gateway, WorkloadApi};

        assert!(
            toml::from_str::<KubernetesComputeConfig>("provider_spiffe_identity_source = 'auto'")
                .is_err()
        );
        let mut cfg: KubernetesComputeConfig =
            toml::from_str("provider_spiffe_identity_source = 'gateway'").unwrap();
        assert_eq!(cfg.provider_spiffe_identity_source, Some(Gateway));
        assert!(
            cfg.validate_spiffe_broker(false, true)
                .unwrap_err()
                .contains("spiffe_broker")
        );
        cfg.grpc_endpoint = "http://gateway:8080".into();
        assert!(
            cfg.validate_spiffe_broker(true, true)
                .unwrap_err()
                .contains("HTTPS")
        );
        cfg.grpc_endpoint = "https://gateway:8080".into();
        assert!(
            cfg.validate_spiffe_broker(true, false)
                .unwrap_err()
                .contains("TLS")
        );
        cfg.validate_spiffe_broker(true, true).unwrap();
        cfg.validate_provider_spiffe_workload_api_socket_path()
            .unwrap();
        cfg.provider_spiffe_workload_api_socket_path = "/spiffe/agent.sock".into();
        assert!(
            cfg.validate_provider_spiffe_workload_api_socket_path()
                .unwrap_err()
                .contains("conflicts")
        );
        cfg.provider_spiffe_identity_source = Some(WorkloadApi);
        cfg.validate_provider_spiffe_workload_api_socket_path()
            .unwrap();
        cfg.provider_spiffe_workload_api_socket_path.clear();
        assert!(
            cfg.validate_provider_spiffe_workload_api_socket_path()
                .unwrap_err()
                .contains("socket_path")
        );
        for topology in [SupervisorTopology::Gateway, SupervisorTopology::Node] {
            cfg.supervisor_topology = Some(topology);
            cfg.provider_spiffe_identity_source = Some(WorkloadApi);
            assert!(
                cfg.validate_provider_spiffe_workload_api_socket_path()
                    .unwrap_err()
                    .contains("dedicated")
            );
            cfg.provider_spiffe_identity_source = Some(Gateway);
            cfg.validate_spiffe_broker(true, true).unwrap();
            cfg.validate_provider_spiffe_workload_api_socket_path()
                .unwrap();
            cfg.provider_spiffe_identity_source = None;
            cfg.validate_spiffe_broker(false, true).unwrap();
        }
    }

    #[test]
    fn serde_accepts_absolute_provider_spiffe_socket_path() {
        let json = serde_json::json!({
            "provider_spiffe_workload_api_socket_path": "/spiffe-workload-api/spire-agent.sock"
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        cfg.validate_provider_spiffe_workload_api_socket_path()
            .unwrap();
    }

    #[test]
    fn serde_rejects_invalid_provider_spiffe_socket_path() {
        for socket_path in [
            "spiffe-workload-api/spire-agent.sock",
            "/spire-agent.sock",
            " /spiffe-workload-api/spire-agent.sock",
        ] {
            let json = serde_json::json!({
                "provider_spiffe_workload_api_socket_path": socket_path
            });
            let err = serde_json::from_value::<KubernetesComputeConfig>(json).unwrap_err();
            assert!(
                err.to_string()
                    .contains("provider_spiffe_workload_api_socket_path"),
                "unexpected error for {socket_path}: {err}"
            );
        }
    }

    #[test]
    fn serde_override_image_pull_secrets() {
        let json = serde_json::json!({
            "image_pull_secrets": ["regcred", "backup-regcred"]
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.image_pull_secrets, ["regcred", "backup-regcred"]);
    }

    #[test]
    fn normalize_image_pull_secrets_trims_names_and_drops_empties() {
        let mut cfg = KubernetesComputeConfig {
            image_pull_secrets: vec![
                " regcred ".to_string(),
                "backup-regcred".to_string(),
                "   ".to_string(),
                String::new(),
            ],
            ..Default::default()
        };
        cfg.normalize_image_pull_secrets();
        assert_eq!(cfg.image_pull_secrets, ["regcred", "backup-regcred"]);
    }

    #[test]
    fn image_pull_secret_gate_requires_allow_driver_config() {
        // The default resource_admission is enabled with a ${workspace} label,
        // so only the missing allow_driver_config should fail the gate.
        let cfg = KubernetesComputeConfig {
            allow_driver_config: false,
            allow_driver_config_image_pull_secrets: true,
            ..Default::default()
        };
        let error = cfg.validate_image_pull_secret_gate().unwrap_err();
        assert!(error.contains("allow_driver_config"), "{error}");
    }

    #[test]
    fn image_pull_secret_gate_requires_enabled_resource_admission() {
        let mut cfg = KubernetesComputeConfig {
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: true,
            ..Default::default()
        };
        cfg.resource_admission.enabled = false;
        let error = cfg.validate_image_pull_secret_gate().unwrap_err();
        assert!(error.contains("resource_admission.enabled"), "{error}");
    }

    #[test]
    fn image_pull_secret_gate_requires_workspace_scoped_label() {
        let mut cfg = KubernetesComputeConfig {
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: true,
            ..Default::default()
        };
        cfg.resource_admission.required_labels = [
            (
                "platform.example.com/approved".to_string(),
                "true".to_string(),
            ),
            (
                "platform.example.com/owner".to_string(),
                "team-${workspace}".to_string(),
            ),
        ]
        .into();
        let error = cfg.validate_image_pull_secret_gate().unwrap_err();
        assert!(error.contains("${workspace}"), "{error}");
    }

    #[test]
    fn image_pull_secret_gate_passes_with_allow_driver_config_and_workspace_label() {
        let cfg = KubernetesComputeConfig {
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: true,
            ..Default::default()
        };
        cfg.validate_image_pull_secret_gate()
            .expect("default admission with a ${workspace} label satisfies the gate");
    }

    #[test]
    fn image_pull_secret_gate_is_noop_when_flag_disabled() {
        let cfg = KubernetesComputeConfig {
            allow_driver_config: false,
            allow_driver_config_image_pull_secrets: false,
            ..Default::default()
        };
        cfg.validate_image_pull_secret_gate()
            .expect("the gate does nothing while the flag is off");
    }

    #[test]
    fn validate_configuration_enforces_image_pull_secret_gate() {
        // Preflight (gateway config validation) must run the same gate as driver
        // startup, so a config that enables the flag without allow_driver_config
        // is rejected up front instead of passing preflight and failing at startup.
        let cfg = KubernetesComputeConfig {
            allow_driver_config: false,
            allow_driver_config_image_pull_secrets: true,
            ..Default::default()
        };
        let error = cfg
            .validate_configuration()
            .expect_err("preflight must reject the ungated image-pull Secret opt-in");
        assert!(error.contains("allow_driver_config"), "{error}");
    }

    #[test]
    fn default_sandbox_uid_and_gid_are_none() {
        let cfg = KubernetesComputeConfig::default();
        assert_eq!(cfg.sandbox_uid, None);
        assert_eq!(cfg.sandbox_gid, None);
    }

    #[test]
    fn serde_override_sandbox_uid() {
        let json = serde_json::json!({
            "sandbox_uid": 1500
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.sandbox_uid, Some(1500));
    }

    #[test]
    fn serde_override_sandbox_gid() {
        let json = serde_json::json!({
            "sandbox_gid": 2000
        });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.sandbox_gid, Some(2000));
    }

    #[test]
    fn parse_openshift_uid_range() {
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_uid_range("1000000000/10000"),
            Some(1_000_000_000)
        );
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_uid_range("1000/50000"),
            Some(1000)
        );
    }

    #[test]
    fn parse_openshift_uid_range_accepts_non_root_system_uid() {
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_uid_range("999/50000"),
            Some(999)
        );
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_uid_range("1/50000"),
            Some(1)
        );
    }

    #[test]
    fn parse_openshift_uid_range_rejects_root() {
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_uid_range("0/50000"),
            None
        );
    }

    #[test]
    fn parse_openshift_uid_range_rejects_above_max() {
        // u32::MAX is the invalid identity sentinel.
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_uid_range("4294967295/10000"),
            None
        );
    }

    #[test]
    fn validate_sandbox_identity_config_accepts_valid_range() {
        let cfg = KubernetesComputeConfig {
            sandbox_uid: Some(500),
            sandbox_gid: Some(30),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_sandbox_identity_config().is_ok());
    }

    #[test]
    fn validate_sandbox_identity_config_rejects_uid_zero() {
        let cfg = KubernetesComputeConfig {
            sandbox_uid: Some(0),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_sandbox_identity_config().unwrap_err();
        assert!(err.contains("sandbox_uid"));
    }

    #[test]
    fn validate_sandbox_identity_config_rejects_gid_above_max() {
        let cfg = KubernetesComputeConfig {
            sandbox_gid: Some(openshell_policy::MAX_SANDBOX_UID + 1),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_sandbox_identity_config().unwrap_err();
        assert!(err.contains("sandbox_gid"));
    }

    #[test]
    fn validate_sandbox_identity_config_accepts_none_fields() {
        let cfg = KubernetesComputeConfig::default();
        assert!(cfg.validate_sandbox_identity_config().is_ok());
    }

    #[test]
    fn parse_openshift_supplemental_groups() {
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_supplemental_groups("1000/50000"),
            Some(1000)
        );
        assert_eq!(
            KubernetesComputeConfig::from_open_shift_supplemental_groups("30/50000"),
            Some(30)
        );
    }

    #[test]
    fn resolve_sandbox_uid_prefers_config() {
        let cfg = KubernetesComputeConfig {
            sandbox_uid: Some(5000),
            ..KubernetesComputeConfig::default()
        };
        // Config value should win even when annotations are present.
        let mut anns: HashMap<String, String> = HashMap::new();
        anns.insert(
            ANNOTATION_SCC_UID_RANGE.to_string(),
            "1000000000/10000".to_string(),
        );
        assert_eq!(cfg.resolve_sandbox_uid(Some(&anns)), 5000);
    }

    #[test]
    fn resolve_sandbox_uid_falls_back_to_openshift_annotation() {
        let cfg = KubernetesComputeConfig::default();
        let mut anns: HashMap<String, String> = HashMap::new();
        anns.insert(
            ANNOTATION_SCC_UID_RANGE.to_string(),
            "1000000000/10000".to_string(),
        );
        assert_eq!(cfg.resolve_sandbox_uid(Some(&anns)), 1_000_000_000);
    }

    #[test]
    fn resolve_sandbox_uid_falls_back_to_default() {
        let cfg = KubernetesComputeConfig::default();
        // No config, no annotations.
        assert_eq!(cfg.resolve_sandbox_uid(None), DEFAULT_SANDBOX_UID);
        // Empty annotations map.
        let anns: HashMap<String, String> = HashMap::new();
        assert_eq!(cfg.resolve_sandbox_uid(Some(&anns)), DEFAULT_SANDBOX_UID);
    }

    #[test]
    fn resolve_sandbox_gid_prefers_config() {
        let cfg = KubernetesComputeConfig {
            sandbox_uid: Some(5000),
            sandbox_gid: Some(6000),
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(
            cfg.resolve_sandbox_gid(cfg.resolve_sandbox_uid(None), None),
            6000
        );
    }

    #[test]
    fn resolve_sandbox_gid_falls_back_to_uid() {
        let cfg = KubernetesComputeConfig {
            sandbox_uid: Some(5000),
            ..KubernetesComputeConfig::default()
        };
        // sandbox_gid is None, should fall back to sandbox_uid.
        assert_eq!(
            cfg.resolve_sandbox_gid(cfg.resolve_sandbox_uid(None), None),
            5000
        );
    }

    #[test]
    fn resolve_sandbox_gid_falls_back_to_resolved_uid() {
        let cfg = KubernetesComputeConfig::default();
        // Both are None, should use the resolved UID.
        let uid = cfg.resolve_sandbox_uid(None);
        assert_eq!(cfg.resolve_sandbox_gid(uid, None), uid);
    }

    #[test]
    fn upstream_proxy_config_accepts_http_proxy_without_credentials() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            no_proxy: Some(".svc.cluster.local,10.96.0.0/12".to_string()),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn upstream_proxy_config_accepts_secret_credentials_with_acknowledgement() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
            proxy_auth_secret_key: Some("credentials".to_string()),
            proxy_auth_allow_insecure: Some(true),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn toml_deserializes_and_validates_ipv6_egress_settings() {
        let cfg: KubernetesComputeConfig = toml::from_str(
            r#"
                policy_dns_ipv6_egress = "enabled"
                nat64_prefixes = ["64:ff9b:1::/96"]
            "#,
        )
        .expect("config parses");
        assert_eq!(
            cfg.ipv6_egress_config().supervisor_args(),
            [
                "--policy-dns-ipv6-egress",
                "enabled",
                "--nat64-prefix",
                "64:ff9b:1::/96"
            ]
        );
        assert!(cfg.ipv6_egress_config().validate().is_ok());
        let bad = KubernetesComputeConfig {
            nat64_prefixes: vec!["64:ff9b:1::/100".to_string()],
            ..KubernetesComputeConfig::default()
        };
        assert!(bad.validate_configuration().is_err());
    }

    #[test]
    fn toml_deserializes_upstream_proxy_settings() {
        let cfg: KubernetesComputeConfig = toml::from_str(
            r#"
                https_proxy = "http://proxy.corp.example:8080"
                no_proxy = ".svc.cluster.local,10.96.0.0/12"
                proxy_auth_secret_name = "corporate-proxy-auth"
                proxy_auth_secret_key = "credentials"
                proxy_auth_allow_insecure = true
                proxy_connect_by_hostname = true
                proxy_ca_bundle = "/etc/openshell-tls/proxy-ca/ca.crt"
            "#,
        )
        .unwrap();
        assert!(cfg.validate_upstream_proxy_config().is_ok());
        assert_eq!(
            cfg.proxy_ca_bundle.as_deref(),
            Some("/etc/openshell-tls/proxy-ca/ca.crt")
        );
        assert_eq!(
            cfg.https_proxy.as_deref(),
            Some("http://proxy.corp.example:8080")
        );
        assert_eq!(
            cfg.proxy_auth_secret_name.as_deref(),
            Some("corporate-proxy-auth")
        );
    }

    #[test]
    fn upstream_proxy_config_rejects_incoherent_auxiliary_settings() {
        for cfg in [
            KubernetesComputeConfig {
                no_proxy: Some(".svc".to_string()),
                ..KubernetesComputeConfig::default()
            },
            KubernetesComputeConfig {
                https_proxy: Some("http://proxy.corp.example:8080".to_string()),
                proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
                ..KubernetesComputeConfig::default()
            },
            KubernetesComputeConfig {
                https_proxy: Some("http://proxy.corp.example:8080".to_string()),
                proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
                proxy_auth_secret_key: Some("credentials".to_string()),
                ..KubernetesComputeConfig::default()
            },
            KubernetesComputeConfig {
                proxy_connect_by_hostname: Some(true),
                ..KubernetesComputeConfig::default()
            },
        ] {
            assert!(cfg.validate_upstream_proxy_config().is_err());
        }
    }

    // -- WorkspaceMode tests --

    #[test]
    fn default_workspace_mode_is_shared() {
        let cfg = KubernetesComputeConfig::default();
        assert_eq!(cfg.workspace_mode, WorkspaceMode::Shared);
    }

    #[test]
    fn serde_override_workspace_mode_managed() {
        let json = serde_json::json!({ "workspace_mode": "managed" });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.workspace_mode, WorkspaceMode::Managed);
    }

    #[test]
    fn serde_override_workspace_mode_operator() {
        let json = serde_json::json!({ "workspace_mode": "operator" });
        let cfg: KubernetesComputeConfig = serde_json::from_value(json).unwrap();
        assert_eq!(cfg.workspace_mode, WorkspaceMode::Operator);
    }

    #[test]
    fn serde_rejects_invalid_workspace_mode() {
        let json = serde_json::json!({ "workspace_mode": "invalid" });
        let err = serde_json::from_value::<KubernetesComputeConfig>(json).unwrap_err();
        assert!(err.to_string().contains("unknown variant"));
    }

    #[test]
    fn workspace_mode_display_roundtrips() {
        for mode in [
            WorkspaceMode::Shared,
            WorkspaceMode::Managed,
            WorkspaceMode::Operator,
        ] {
            assert_eq!(mode.to_string().parse::<WorkspaceMode>().unwrap(), mode);
        }
    }

    #[test]
    fn upstream_proxy_config_rejects_unsupported_proxy_scheme() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("socks5://proxy.corp.example:1080".to_string()),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_upstream_proxy_config().unwrap_err();
        assert!(err.contains("https_proxy"), "{err}");
    }

    #[test]
    fn upstream_proxy_config_rejects_invalid_secret_name() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            proxy_auth_secret_name: Some("Not_A_Secret".to_string()),
            proxy_auth_secret_key: Some("credentials".to_string()),
            proxy_auth_allow_insecure: Some(true),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_upstream_proxy_config().unwrap_err();
        assert!(err.contains("proxy_auth_secret_name"), "{err}");
    }

    #[test]
    fn upstream_proxy_config_rejects_invalid_secret_key() {
        // A key that Kubernetes cannot create must fail at gateway startup
        // instead of surfacing as repeated Pod-provisioning failures.
        for key in [
            "a".repeat(254), // exceeds the 253-byte Secret key limit
            ".".to_string(),
            "..".to_string(),
            "bad key".to_string(), // whitespace is outside the allowed charset
        ] {
            let cfg = KubernetesComputeConfig {
                https_proxy: Some("http://proxy.corp.example:8080".to_string()),
                proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
                proxy_auth_secret_key: Some(key.clone()),
                proxy_auth_allow_insecure: Some(true),
                ..KubernetesComputeConfig::default()
            };
            let err = cfg.validate_upstream_proxy_config().unwrap_err();
            assert!(
                err.contains("proxy_auth_secret_key"),
                "key {key:?} should be rejected with a key-specific error: {err}"
            );
        }
    }

    #[test]
    fn upstream_proxy_config_accepts_max_length_secret_key() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
            proxy_auth_secret_key: Some("a".repeat(253)),
            proxy_auth_allow_insecure: Some(true),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn upstream_proxy_config_allows_explicit_false_acknowledgement_without_credentials() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            proxy_auth_allow_insecure: Some(false),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn upstream_proxy_config_accepts_a_ca_bundle_with_an_https_proxy() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("https://proxy.corp.example:3130".to_string()),
            proxy_ca_bundle: Some("/etc/openshell-tls/proxy-ca/ca.crt".to_string()),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn upstream_proxy_config_accepts_a_ca_bundle_for_an_intercepting_http_proxy() {
        // A proxy reached over plain HTTP still re-signs tunneled upstream
        // certificates when it intercepts TLS, so the bundle is meaningful
        // without an `https://` proxy URL.
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            proxy_ca_bundle: Some("/etc/openshell-tls/proxy-ca/ca.crt".to_string()),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn upstream_proxy_config_rejects_a_ca_bundle_without_a_proxy() {
        let cfg = KubernetesComputeConfig {
            proxy_ca_bundle: Some("/etc/openshell-tls/proxy-ca/ca.crt".to_string()),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_upstream_proxy_config().unwrap_err();
        assert!(err.contains("proxy_ca_bundle"), "{err}");
    }

    #[test]
    fn upstream_proxy_config_rejects_an_empty_ca_bundle() {
        // Present-but-empty is a misconfiguration, not "unset": the supervisor
        // treats an empty driver-supplied argument as a fatal error.
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("https://proxy.corp.example:3130".to_string()),
            proxy_ca_bundle: Some("   ".to_string()),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_upstream_proxy_config().unwrap_err();
        assert!(err.contains("proxy_ca_bundle"), "{err}");
    }

    #[test]
    fn upstream_proxy_config_accepts_credentials_without_acknowledgement_for_an_https_proxy() {
        // The credential travels inside the verified TLS session to the proxy,
        // so the cleartext acknowledgement is not meaningful here.
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("https://proxy.corp.example:3130".to_string()),
            proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
            proxy_auth_secret_key: Some("credentials".to_string()),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_upstream_proxy_config().is_ok());
    }

    #[test]
    fn upstream_proxy_config_still_requires_acknowledgement_for_an_http_proxy() {
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://proxy.corp.example:8080".to_string()),
            proxy_auth_secret_name: Some("corporate-proxy-auth".to_string()),
            proxy_auth_secret_key: Some("credentials".to_string()),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_upstream_proxy_config().unwrap_err();
        assert!(err.contains("proxy_auth_allow_insecure"), "{err}");
    }

    #[test]
    fn upstream_proxy_config_names_the_secret_keys_for_inline_credentials() {
        // `proxy_auth_file` is a Podman/VM key that this driver rejects under
        // `deny_unknown_fields`, so it must never appear in the diagnostic.
        let cfg = KubernetesComputeConfig {
            https_proxy: Some("http://user:pass@proxy.corp.example:8080".to_string()),
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_upstream_proxy_config().unwrap_err();
        assert!(err.contains("proxy_auth_secret_name"), "{err}");
        assert!(!err.contains("proxy_auth_file"), "{err}");
    }

    #[test]
    fn namespace_for_workspace_shared() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Shared,
            namespace: "sandbox-ns".to_string(),
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(
            cfg.namespace_for_workspace("team-a", None).unwrap(),
            "sandbox-ns"
        );
        assert_eq!(
            cfg.namespace_for_workspace("team-b", None).unwrap(),
            "sandbox-ns"
        );
    }

    #[test]
    fn namespace_for_workspace_managed() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            gateway_id: "gw1".to_string(),
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(
            cfg.namespace_for_workspace("team-a", None).unwrap(),
            managed_namespace("gw1", "team-a")
        );
    }

    #[test]
    fn namespace_for_workspace_operator() {
        let allowlist = OperatorNamespaceAllowlist::from_set(BTreeSet::from(["prod".to_string()]));
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_label: Some("openshell.ai/workspace=true".to_string()),
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(
            cfg.namespace_for_workspace("prod", Some(&allowlist))
                .unwrap(),
            "prod"
        );
        assert!(
            cfg.namespace_for_workspace("unknown", Some(&allowlist))
                .is_err()
        );
    }

    #[test]
    fn namespace_for_workspace_operator_requires_allowlist() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_label: Some("openshell.ai/workspace=true".to_string()),
            ..KubernetesComputeConfig::default()
        };

        let err = cfg.namespace_for_workspace("prod", None).unwrap_err();
        assert_eq!(err, "operator mode requires a namespace allowlist");
    }

    #[test]
    fn kube_resource_name_shared_prefixes_workspace() {
        let cfg = KubernetesComputeConfig::default();
        assert!(
            cfg.kube_resource_name("ws", "box1")
                .starts_with("os-sbx-v1-")
        );
    }

    #[test]
    fn shared_resource_names_are_stable_and_scoped_to_workspace() {
        let cfg = KubernetesComputeConfig::default();
        let hashed = cfg.kube_resource_name("ws", "s");
        assert_eq!(hashed, cfg.kube_resource_name("ws", "s"));
        assert!(is_dns_1123_label(&hashed));
        assert_ne!(hashed, cfg.kube_resource_name("other", "s"));
        assert_ne!(hashed, cfg.kube_resource_name("ws", "t"));
    }

    #[test]
    fn kube_resource_name_managed_uses_bare_name() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(cfg.kube_resource_name("ws", "box1"), "box1");
    }

    #[test]
    fn kube_resource_name_operator_uses_bare_name() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_label: Some("x=y".to_string()),
            ..KubernetesComputeConfig::default()
        };
        assert_eq!(cfg.kube_resource_name("ws", "box1"), "box1");
    }

    #[test]
    fn is_multi_namespace() {
        assert!(!KubernetesComputeConfig::default().is_multi_namespace());
        assert!(
            KubernetesComputeConfig {
                workspace_mode: WorkspaceMode::Managed,
                ..KubernetesComputeConfig::default()
            }
            .is_multi_namespace()
        );
        assert!(
            KubernetesComputeConfig {
                workspace_mode: WorkspaceMode::Operator,
                operator_namespace_label: Some("x=y".to_string()),
                ..KubernetesComputeConfig::default()
            }
            .is_multi_namespace()
        );
    }

    #[test]
    fn validate_workspace_mode_shared_always_ok() {
        let cfg = KubernetesComputeConfig::default();
        cfg.validate_workspace_mode().unwrap();
    }

    #[test]
    fn validate_workspace_mode_managed_requires_gateway_id() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            gateway_id: String::new(),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_workspace_mode().is_err());
    }

    #[test]
    fn validate_workspace_mode_managed_rejects_invalid_gateway_id() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            gateway_id: "INVALID".to_string(),
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_workspace_mode().is_err());
    }

    #[test]
    fn validate_workspace_mode_managed_accepts_dns_label_gateway_id() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            gateway_id: "a".repeat(63),
            ..KubernetesComputeConfig::default()
        };
        cfg.validate_workspace_mode().unwrap();
        let workspace = "b".repeat(63);
        let namespace = managed_namespace(&cfg.gateway_id, &workspace);
        assert!(namespace.starts_with(HASHED_MANAGED_NAMESPACE_PREFIX));
        assert!(is_dns_1123_label(&namespace));
        assert_ne!(namespace, managed_namespace("another-gateway", &workspace));
        let invalid = KubernetesComputeConfig {
            gateway_id: "a".repeat(64),
            ..cfg
        };
        assert!(invalid.validate_workspace_mode().is_err());
    }

    #[test]
    fn validate_workspace_mode_managed_requires_complete_ssh_ingress_peer() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            managed_ssh_ingress: ManagedSshIngressConfig {
                enabled: true,
                gateway_namespace: "gateway".to_string(),
                gateway_pod_selector: BTreeMap::new(),
            },
            ..KubernetesComputeConfig::default()
        };
        let err = cfg.validate_workspace_mode().unwrap_err();
        assert!(err.contains("gateway_pod_selector"), "{err}");
    }

    #[test]
    fn validate_workspace_mode_managed_accepts_complete_ssh_ingress_peer() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Managed,
            managed_ssh_ingress: ManagedSshIngressConfig {
                enabled: true,
                gateway_namespace: "gateway".to_string(),
                gateway_pod_selector: BTreeMap::from([(
                    "app.kubernetes.io/name".to_string(),
                    "openshell".to_string(),
                )]),
            },
            ..KubernetesComputeConfig::default()
        };
        cfg.validate_workspace_mode().unwrap();
    }

    #[test]
    fn validate_workspace_mode_operator_requires_discovery() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            ..KubernetesComputeConfig::default()
        };
        assert!(cfg.validate_workspace_mode().is_err());
    }

    #[test]
    fn validate_workspace_mode_operator_accepts_label_only() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_label: Some("openshell.ai/workspace=true".to_string()),
            ..KubernetesComputeConfig::default()
        };
        cfg.validate_workspace_mode().unwrap();
    }

    #[test]
    fn validate_workspace_mode_operator_accepts_file_only() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_file: Some("/etc/openshell/namespaces.json".to_string()),
            ..KubernetesComputeConfig::default()
        };
        cfg.validate_workspace_mode().unwrap();
    }

    #[test]
    fn validate_workspace_mode_operator_rejects_label_and_file() {
        let cfg = KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_label: Some("openshell.ai/workspace=true".to_string()),
            operator_namespace_file: Some("/etc/openshell/namespaces.json".to_string()),
            ..KubernetesComputeConfig::default()
        };

        let err = cfg.validate_workspace_mode().unwrap_err();
        assert!(err.contains("not both"), "{err}");
    }

    #[test]
    fn dns_1123_label_validation() {
        assert!(is_dns_1123_label("openshell"));
        assert!(is_dns_1123_label("my-gateway-1"));
        assert!(is_dns_1123_label("a"));
        assert!(!is_dns_1123_label(""));
        assert!(!is_dns_1123_label("UPPER"));
        assert!(!is_dns_1123_label("-starts-with-dash"));
        assert!(!is_dns_1123_label("ends-with-dash-"));
        assert!(!is_dns_1123_label("has_underscore"));
        assert!(!is_dns_1123_label(&"a".repeat(64)));
    }

    #[test]
    fn managed_namespace_naming() {
        let name = managed_namespace("openshell", "default");
        assert!(name.starts_with(HASHED_MANAGED_NAMESPACE_PREFIX));
        assert!(is_dns_1123_label(&name));
        assert_eq!(name, managed_namespace("openshell", "default"));
        assert_ne!(name, managed_namespace("gw1", "default"));
        assert_ne!(name, managed_namespace("openshell", "team-a"));
    }

    #[test]
    fn validate_managed_namespace_name_accepts_valid() {
        validate_managed_namespace_name("team-a").unwrap();
    }

    #[test]
    fn validate_managed_namespace_name_rejects_invalid_workspace_characters() {
        let err = validate_managed_namespace_name("INVALID").unwrap_err();
        assert!(err.contains("not a valid DNS-1123 label"));
    }

    #[test]
    fn validate_managed_namespace_name_rejects_too_long() {
        let long_workspace = "a".repeat(64);
        assert!(validate_managed_namespace_name(&long_workspace).is_err());
    }

    #[test]
    fn operator_allowlist_operations() {
        let al = OperatorNamespaceAllowlist::new();
        assert!(!al.contains("ns1"));

        al.replace(BTreeSet::from(["ns1".to_string(), "ns2".to_string()]));
        assert!(al.contains("ns1"));
        assert!(al.contains("ns2"));
        assert!(!al.contains("ns3"));

        al.merge(&BTreeSet::from(["ns3".to_string()]));
        assert!(al.contains("ns3"));

        al.replace(BTreeSet::new());
        assert!(!al.contains("ns1"));
    }

    #[test]
    fn operator_allowlist_recovers_from_poisoned_lock() {
        let al = OperatorNamespaceAllowlist::from_set(BTreeSet::from(["ns1".to_string()]));
        let shared = al.shared();
        let _ = std::thread::spawn(move || {
            let _guard = shared.write().unwrap();
            panic!("poison allowlist lock");
        })
        .join();

        assert!(al.contains("ns1"));
        assert!(al.insert("ns2".to_string()));
        assert!(al.read().contains("ns2"));
        assert!(al.remove("ns1"));
    }
}
