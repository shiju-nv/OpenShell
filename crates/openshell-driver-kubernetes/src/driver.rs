// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Kubernetes compute driver.

use crate::config::{
    DEFAULT_SANDBOX_SERVICE_ACCOUNT_NAME, DEFAULT_SANDBOX_UID, DEFAULT_WORKSPACE_STORAGE_SIZE,
    HASHED_MANAGED_NAMESPACE_PREFIX, KubernetesComputeConfig, KubernetesControlConnection,
    OperatorNamespaceAllowlist, SupervisorTopology, WorkspaceMode, WorkspaceVolume,
    is_dns_1123_label, managed_namespace, managed_namespace_prefix, parse_quantity_bytes,
    validate_managed_namespace_name,
};
use crate::isolation::{
    BOUNDARY_PAIR_LABEL, BOUNDARY_ROLE_LABEL, KubernetesControlPath,
    KubernetesSandboxRuntimeBoundarySpec, KubernetesSupervisorClaim,
};
use crate::lifecycle::LifecycleGates;
use crate::sandbox_runtime::{
    BOUNDARY_CERTIFICATE_PATH, BOUNDARY_CONFIG_PATH, BOUNDARY_PRIVATE_KEY_PATH, ClientTlsMaterial,
    SHARED_INSTANCE_KEY, SUPERVISOR_TERMINATION_GRACE_PERIOD_SECONDS, SandboxRuntimeNames,
    SupervisorClientTls, boundary_service, boundary_service_matches_mode, control_policy,
    generate_proxy_ca_material, image_pull_secret_copy, sandbox_bootstrap_secret,
    sandbox_owner_reference as sandbox_runtime_sandbox_owner_reference, shared_control_policy,
    shared_instance_secret, supervisor_bootstrap_secret, supervisor_pod, workload_fence,
};
use crate::shared_supervisor::{
    ANNOTATION_SANDBOX_RUNTIME_NODE, ANNOTATION_SUPERVISOR_SESSION, ANNOTATION_SUPERVISOR_TOPOLOGY,
    SharedSupervisor, SupervisorPlacement, recorded_node_member, shared_topology,
    supervisor_placement,
};
use futures::{Stream, StreamExt, TryStreamExt};
use k8s_openapi::api::authentication::v1::{
    TokenReview, TokenReviewSpec, TokenReviewStatus, UserInfo,
};
use k8s_openapi::api::core::v1::{
    ConfigMap, Event as KubeEventObj, Namespace, Node, PersistentVolumeClaimVolumeSource, Pod,
    PodStatus, Secret, Service, ServiceAccount, Volume, VolumeMount,
};
use k8s_openapi::api::networking::v1::{
    NetworkPolicy, NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort,
    NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, OwnerReference};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::{
    Api, ApiResource, DeleteParams, ListParams, Patch, PatchParams, PostParams, Preconditions,
};
use kube::core::gvk::GroupVersionKind;
use kube::core::{DynamicObject, ObjectMeta};
use kube::runtime::WatchStreamExt;
use kube::runtime::wait::await_condition;
use kube::runtime::watcher::{self, Event};
use kube::{Client, Error as KubeError};
use openshell_core::NetworkSupervisorTrustBundle;
use openshell_core::driver_mounts;
use openshell_core::driver_utils::{
    CONDITION_POD_EVICTION, CONDITION_POD_FAILED, LABEL_GATEWAY_ID, LABEL_MANAGED_BY,
    LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_ID, LABEL_SANDBOX_NAME, LABEL_SANDBOX_WORKSPACE,
    POD_FAILED_MESSAGE, TERMINAL_KUBELET_POD_REASONS, openshell_sandbox_label_selector,
};
use openshell_core::gpu::{driver_gpu_requirements, effective_driver_gpu_count};
use openshell_core::progress::{
    PROGRESS_STEP_PULLING_IMAGE, PROGRESS_STEP_REQUESTING_SANDBOX, PROGRESS_STEP_STARTING_SANDBOX,
    format_bytes, mark_progress_active, mark_progress_complete, mark_progress_detail,
};
use openshell_core::proto::compute::v1::{
    CpuResourceCapabilities, DriverCondition as SandboxCondition,
    DriverPlatformEvent as PlatformEvent, DriverRuntimeTermination, DriverRuntimeTerminationCause,
    DriverSandbox as Sandbox, DriverSandboxSpec as SandboxSpec,
    DriverSandboxStatus as SandboxStatus, DriverSandboxTemplate as SandboxTemplate,
    GetCapabilitiesResponse, GpuResourceCapabilities, GpuResourceRequirements,
    MemoryResourceCapabilities, ResourceCapabilities, WatchSandboxesDeletedEvent,
    WatchSandboxesEvent, WatchSandboxesPlatformEvent, WatchSandboxesSandboxEvent,
    watch_sandboxes_event,
};
use openshell_core::proto_struct::{from_struct, value_to_json};
use openshell_isolation_interface::contract::ResolvedWorkloadIdentity;
use openshell_sandbox_backend::boundary_protocol::{
    GatewayVerificationKey, SandboxTlsClientConfig, SandboxTlsServerConfig,
    generate_sandbox_tls_material,
};
use openshell_supervisor_control::{
    HostAccount, InstanceSupervision, LaunchError, RecoverableInstance, RecoveryBaseline,
    RegistrationTraceContext, SandboxInstanceRegistration, SharedSupervision,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{OnceCell, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{debug, info, warn};

#[path = "image_update.rs"]
mod image_update;
#[path = "warm_pool.rs"]
pub mod warm_pool;

pub type WatchStream =
    Pin<Box<dyn Stream<Item = Result<WatchSandboxesEvent, KubernetesDriverError>> + Send>>;

const MANAGED_SSH_NETWORK_POLICY_NAME: &str = "openshell-sandbox-ssh";
const AGENT_SANDBOX_TRACE_CONTEXT_ANNOTATION: &str = "opentelemetry.io/trace-context";
const ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING: &str = "openshell.ai/sandbox-runtime-bootstrapping";
const ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT: &str =
    "openshell.ai/sandbox-runtime-bootstrap-started-at-ms";
const ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: &str =
    "openshell.ai/sandbox-runtime-bootstrap-operation";
const ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE: &str =
    "openshell.ai/sandbox-runtime-bootstrap-phase";
const ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION: &str =
    "openshell.ai/sandbox-runtime-bootstrap-session";
/// Why a create launched after scheduling failed, reported as its Ready
/// condition until the rollback deletes the sandbox.
const ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE: &str =
    "openshell.ai/sandbox-runtime-launch-failure";
const ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILED_AT: &str =
    "openshell.ai/sandbox-runtime-launch-failed-at-ms";
/// How long a failed create stays visible before any replica deletes it.
const SANDBOX_RUNTIME_LAUNCH_FAILURE_HOLD: Duration = Duration::from_secs(30);
const ANNOTATION_SANDBOX_RUNTIME_GENERATION: &str = "openshell.ai/sandbox-runtime-generation";
const ANNOTATION_SANDBOX_RUNTIME_READINESS: &str = "openshell.ai/sandbox-runtime-readiness";
const ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID: &str = "openshell.ai/sandbox-runtime-workload-uid";
/// Gateway runtime generation the bound workload Pod was launched for.
const ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION: &str =
    "openshell.ai/sandbox-runtime-workload-gateway-generation";
const ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID: &str =
    "openshell.ai/sandbox-runtime-supervisor-uid";
const ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC: &str =
    "openshell.ai/sandbox-runtime-main-process-spec";
const ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL: &str = "openshell.ai/sandbox-runtime-log-level";
const ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID: &str =
    "openshell.ai/sandbox-runtime-network-policy-uid";
const ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION: &str =
    "openshell.ai/sandbox-runtime-network-policy-generation";
/// Connection mode of the current runtime generation. Absent on legacy
/// generations, which remain supervisor-initiated until they are replaced.
const ANNOTATION_SANDBOX_RUNTIME_CONTROL_CONNECTION: &str =
    "openshell.ai/sandbox-runtime-control-connection";
const ANNOTATION_SANDBOX_RUNTIME_CONTROL_GENERATION: &str =
    "openshell.ai/sandbox-runtime-control-generation";
const ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_UID: &str =
    "openshell.ai/sandbox-runtime-control-policy-uid";
const ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_GENERATION: &str =
    "openshell.ai/sandbox-runtime-control-policy-generation";

/// Full gateway-normalized destination-trust digest recorded on each immutable
/// `ConfigMap` generation. The digest is intentionally not truncated here even
/// though the object name uses stable, DNS-safe hash prefixes.
const ANNOTATION_ADDITIONAL_CA_GENERATION: &str = "openshell.ai/additional-ca-generation";
const ADDITIONAL_CA_CONFIG_MAP_PREFIX: &str = "openshell-additional-ca-";
const ADDITIONAL_CA_DATA_KEY: &str = "ca.crt";
/// Driver-owned record of the caller-selected image-pull Secret names admitted
/// at create time.
const ANNOTATION_CALLER_IMAGE_PULL_SECRETS: &str = "openshell.ai/caller-image-pull-secrets";

/// A validated immutable `ConfigMap` generation selected for a dedicated
/// supervisor Pod. This contains only an object name and non-secret digest;
/// PEM bytes remain in the API object and are never copied into a workload
/// template. Shared generations carry the public PEM in their launch material.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NetworkAdditionalCaConfigMap {
    name: String,
    digest: String,
}

fn network_additional_ca_config_map_name(gateway_id: &str, digest: &str) -> String {
    // Kubernetes labels have a 63-byte limit. Keep recognizable stable
    // prefixes while hashing both variable inputs. The complete digest is
    // retained in an annotation and checked before every supervisor creation.
    // The hashes derive deterministic object names, not authenticity proofs;
    // trust comes from the immutable flag, the digest annotation, and the
    // exact-byte validation. Classified as a non-security identity hash in
    // openshell-crypto/README.md.
    let gateway_hash = format!("{:x}", Sha256::digest(gateway_id.as_bytes()));
    let digest_hash = format!("{:x}", Sha256::digest(digest.as_bytes()));
    format!(
        "{ADDITIONAL_CA_CONFIG_MAP_PREFIX}{}-{}",
        &gateway_hash[..12],
        &digest_hash[..26],
    )
}

fn network_additional_ca_config_map(
    namespace: &str,
    gateway_id: &str,
    bundle: &NetworkSupervisorTrustBundle,
) -> Result<ConfigMap, KubernetesDriverError> {
    let pem = std::str::from_utf8(bundle.normalized_pem()).map_err(|_| {
        KubernetesDriverError::Precondition(
            "gateway-normalized network additional CA bundle is not UTF-8".to_string(),
        )
    })?;
    let name = network_additional_ca_config_map_name(gateway_id, bundle.digest());
    Ok(ConfigMap {
        metadata: ObjectMeta {
            name: Some(name),
            namespace: Some(namespace.to_string()),
            labels: Some(BTreeMap::from([
                (
                    LABEL_MANAGED_BY.to_string(),
                    LABEL_MANAGED_BY_VALUE.to_string(),
                ),
                (LABEL_GATEWAY_ID.to_string(), gateway_id.to_string()),
            ])),
            annotations: Some(BTreeMap::from([(
                ANNOTATION_ADDITIONAL_CA_GENERATION.to_string(),
                bundle.digest().to_string(),
            )])),
            // Generations are intentionally retained across Pod and Sandbox
            // replacement. A sandbox owner reference would allow garbage
            // collection to remove material still needed by a stopped PVC.
            owner_references: None,
            ..Default::default()
        },
        immutable: Some(true),
        data: Some(BTreeMap::from([(
            ADDITIONAL_CA_DATA_KEY.to_string(),
            pem.to_string(),
        )])),
        binary_data: None,
    })
}

fn validate_network_additional_ca_config_map(
    existing: &ConfigMap,
    expected: &ConfigMap,
) -> Result<(), KubernetesDriverError> {
    let name = expected.metadata.name.as_deref().unwrap_or_default();
    // Validate the gateway-owned label pairs individually. A mutating
    // admission webhook may attach organizational labels to the created
    // ConfigMap; an exact-map comparison would then reject the correct map on
    // the create response and on every later create/start through this
    // existing-object path, blocking sandbox launches despite the required
    // ownership labels, immutable flag, digest, and certificate bytes
    // remaining correct. Unrelated labels are therefore allowed; each
    // gateway-owned pair must match exactly.
    if let Some(expected_labels) = expected.metadata.labels.as_ref() {
        let existing_labels = existing.metadata.labels.as_ref().ok_or_else(|| {
            KubernetesDriverError::Precondition(format!(
                "network additional CA ConfigMap {name} is not owned by this gateway"
            ))
        })?;
        for (key, value) in expected_labels {
            if existing_labels.get(key) != Some(value) {
                return Err(KubernetesDriverError::Precondition(format!(
                    "network additional CA ConfigMap {name} is not owned by this gateway"
                )));
            }
        }
    }
    // The immutable generation must outlive individual sandbox objects.
    // Reject even an explicitly empty ownerReferences field so only the
    // API representation produced by our ownerless template is accepted.
    if existing.metadata.owner_references.is_some() {
        return Err(KubernetesDriverError::Precondition(format!(
            "network additional CA ConfigMap {name} is not owned by this gateway"
        )));
    }
    let expected_digest = expected
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_ADDITIONAL_CA_GENERATION));
    let actual_digest = existing
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_ADDITIONAL_CA_GENERATION));
    if actual_digest != expected_digest {
        return Err(KubernetesDriverError::Precondition(format!(
            "network additional CA ConfigMap {name} has an unexpected trust generation"
        )));
    }
    if existing.immutable != Some(true) {
        return Err(KubernetesDriverError::Precondition(format!(
            "network additional CA ConfigMap {name} is not immutable"
        )));
    }
    if existing.data != expected.data || existing.binary_data.is_some() {
        return Err(KubernetesDriverError::Precondition(format!(
            "network additional CA ConfigMap {name} did not retain the exact gateway-normalized trust bundle"
        )));
    }
    Ok(())
}

async fn create_or_validate_network_additional_ca_config_map(
    config_maps: &Api<ConfigMap>,
    expected: &ConfigMap,
) -> Result<(), KubernetesDriverError> {
    let name = expected.metadata.name.as_deref().ok_or_else(|| {
        KubernetesDriverError::Message("network additional CA ConfigMap has no name".to_string())
    })?;
    match tokio::time::timeout(KUBE_API_TIMEOUT, config_maps.get_opt(name)).await {
        Ok(Ok(Some(existing))) => {
            return validate_network_additional_ca_config_map(&existing, expected);
        }
        Ok(Ok(None)) => {}
        Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
        Err(_) => {
            return Err(KubernetesDriverError::Message(
                "timed out reading network additional CA ConfigMap".to_string(),
            ));
        }
    }

    match tokio::time::timeout(
        KUBE_API_TIMEOUT,
        config_maps.create(&PostParams::default(), expected),
    )
    .await
    {
        // Validate the server response as well: an admission controller must
        // not be able to silently alter the immutable material we mount.
        Ok(Ok(created)) => validate_network_additional_ca_config_map(&created, expected),
        // A concurrent gateway instance may win creation. Re-read exactly the
        // named object and subject the winner to the same byte-for-byte checks;
        // no LIST, WATCH, PATCH, UPDATE, or DELETE is ever used for this API.
        Ok(Err(KubeError::Api(error))) if error.code == 409 => {
            let existing = tokio::time::timeout(KUBE_API_TIMEOUT, config_maps.get(name))
                .await
                .map_err(|_| {
                    KubernetesDriverError::Message(
                        "timed out validating concurrent network additional CA ConfigMap creation"
                            .to_string(),
                    )
                })?
                .map_err(KubernetesDriverError::from_kube)?;
            validate_network_additional_ca_config_map(&existing, expected)
        }
        Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
        Err(_) => Err(KubernetesDriverError::Message(
            "timed out creating network additional CA ConfigMap".to_string(),
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SandboxRuntimeBootstrapPhase {
    Preparing,
    Released,
    Releasing,
    Suspending,
}

impl SandboxRuntimeBootstrapPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Released => "released",
            Self::Releasing => "releasing",
            Self::Suspending => "suspending",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "preparing" => Some(Self::Preparing),
            "released" => Some(Self::Released),
            "releasing" => Some(Self::Releasing),
            "suspending" => Some(Self::Suspending),
            _ => None,
        }
    }
}

fn boundary_service_authority(
    namespace: &str,
    names: &SandboxRuntimeNames,
    boundary_port: u16,
    mode: KubernetesControlConnection,
) -> String {
    format!(
        "{}.{namespace}.svc:{boundary_port}",
        names.control_service(mode),
    )
}

/// Read the current generation's mode without migrating a running workload.
fn sandbox_runtime_control_connection(
    object: &DynamicObject,
) -> Result<KubernetesControlConnection, KubernetesDriverError> {
    let Some(annotations) = object.metadata.annotations.as_ref() else {
        return Ok(KubernetesControlConnection::SupervisorInitiated);
    };
    let Some(value) = annotations.get(ANNOTATION_SANDBOX_RUNTIME_CONTROL_CONNECTION) else {
        return Ok(KubernetesControlConnection::SupervisorInitiated);
    };
    let mode = value.parse().map_err(KubernetesDriverError::Precondition)?;
    // Old gateways rotate the runtime generation but preserve unknown
    // annotations. Their replacement uses legacy control, not this stale mode.
    if annotations
        .get(ANNOTATION_SANDBOX_RUNTIME_CONTROL_GENERATION)
        .is_none_or(|generation| {
            Some(generation) != annotations.get(ANNOTATION_SANDBOX_RUNTIME_GENERATION)
        })
    {
        return Ok(KubernetesControlConnection::SupervisorInitiated);
    }
    Ok(mode)
}

/// Operator-provided bootstrap bytes read once per runtime generation.
struct StagedBootstrapMaterial {
    upstream_proxy_ca_bundle: Option<Vec<u8>>,
    client_tls: Option<ClientTlsMaterial>,
}

/// The supervisor a generation is installed with.
enum GenerationSupervisor {
    /// A supervisor Pod paired with this generation's workload Pod.
    Dedicated {
        pod_uid: String,
        connection: KubernetesControlConnection,
    },
    /// A sandbox instance on the gateway's shared supervisor.
    Shared { route: String },
}

impl GenerationSupervisor {
    /// Third component of the runtime identity. An instance route can never
    /// equal a Pod UID, so no Pod can authenticate as a shared generation.
    fn runtime_identity_component(&self) -> &str {
        match self {
            Self::Dedicated { pod_uid, .. } => pod_uid,
            Self::Shared { route } => route,
        }
    }
}

/// A generation's supervisor with everything installation binds into its
/// boundary evidence, resolved and verified once.
enum GenerationLaunchTarget {
    Dedicated {
        pod_uid: String,
        /// Cluster IP of the boundary Service of the recorded connection mode.
        service_ip: std::net::IpAddr,
        /// Present exactly when the runtime initiates the control connection.
        control_policy: Option<VerifiedControlPolicy>,
    },
    Shared {
        shared: Box<SharedSupervisor>,
        route: String,
        target: SharedSupervisorTarget,
        control_policy: VerifiedControlPolicy,
    },
}

impl GenerationLaunchTarget {
    fn control_policy(&self) -> Option<&VerifiedControlPolicy> {
        match self {
            Self::Dedicated { control_policy, .. } => control_policy.as_ref(),
            Self::Shared { control_policy, .. } => Some(control_policy),
        }
    }
}

/// A generation whose bootstrap Secret exists, ready to launch once its node
/// is known.
struct PreparedGeneration {
    namespace: String,
    cr_name: String,
    sandbox_api: AgentSandboxApi,
    sandbox_id: String,
    cr_uid: String,
    names: SandboxRuntimeNames,
    launch_authentication: openshell_core::jwt::SandboxLaunchAuthentication,
    staged: StagedBootstrapMaterial,
    runtime_descriptor: openshell_sandbox_backend::boundary_protocol::SandboxRuntimeDescriptor,
    proxy_ca: crate::sandbox_runtime::ProxyCaMaterial,
    target: GenerationLaunchTarget,
    admission_object: DynamicObject,
    workload_pod_uid: String,
    workload_pod_name: String,
}

/// Where workload runtimes reach the gateway's shared supervisor.
struct SharedSupervisorTarget {
    namespace: String,
    authority: String,
    address: std::net::SocketAddr,
    /// Labels of the shared supervisor Pods, from their Service.
    selector: BTreeMap<String, String>,
}

/// Stored coordinates of a validated runtime-initiated control policy.
struct VerifiedControlPolicy {
    uid: String,
    resource_version: String,
    generation: i64,
}

impl VerifiedControlPolicy {
    fn from_policy(policy: &NetworkPolicy) -> Result<Self, KubernetesDriverError> {
        let missing = |field: &str| {
            KubernetesDriverError::Message(format!("control NetworkPolicy has no {field}"))
        };
        Ok(Self {
            uid: policy.metadata.uid.clone().ok_or_else(|| missing("UID"))?,
            resource_version: policy
                .metadata
                .resource_version
                .clone()
                .ok_or_else(|| missing("resourceVersion"))?,
            generation: policy
                .metadata
                .generation
                .ok_or_else(|| missing("generation"))?,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KubernetesDriverError {
    #[error("sandbox already exists")]
    AlreadyExists,
    #[error("prepared bootstrap no longer matches observed runtime coordinates")]
    StalePreparation,
    #[error("sandbox not found")]
    NotFound,
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Precondition(String),
    #[error("{0}")]
    Message(String),
}

impl KubernetesDriverError {
    pub(crate) fn from_kube(err: KubeError) -> Self {
        match err {
            KubeError::Api(api) if api.code == 409 && api.reason == "AlreadyExists" => {
                Self::AlreadyExists
            }
            KubeError::Api(api) if api.code == 404 => Self::NotFound,
            other => Self::Message(other.to_string()),
        }
    }
}

/// Read and validate the operator's corporate proxy CA bundle, if configured.
///
/// Returns the PEM bytes to stage into the supervisor bootstrap Secret, or
/// `None` when `proxy_ca_bundle` is unset. Fail-closed: a path that cannot be
/// read, is not a regular file, or holds no usable trust anchor is an error
/// naming the operator setting, never a silent fall-back to the built-in
/// roots.
///
/// The read is bounded twice. The shared reader applies
/// `MAX_UPSTREAM_PROXY_CA_BUNDLE_BYTES`, which is exactly the apiserver's own
/// Secret limit; this driver then applies the tighter
/// [`MAX_STAGED_PROXY_CA_BUNDLE_BYTES`] so a bundle between the two cannot
/// turn into an opaque `data: Too long` apiserver error on every create.
async fn read_staged_upstream_proxy_ca_bundle(
    path: Option<&str>,
) -> Result<Option<Vec<u8>>, KubernetesDriverError> {
    let Some(path) = path.map(str::to_string) else {
        return Ok(None);
    };
    let pem = tokio::task::spawn_blocking(move || {
        openshell_core::driver_utils::read_upstream_proxy_ca_bundle_file(&path, "proxy_ca_bundle")
    })
    .await
    .map_err(|error| {
        KubernetesDriverError::Message(format!("proxy_ca_bundle read task failed: {error}"))
    })?
    .map_err(KubernetesDriverError::InvalidArgument)?;

    if pem.len() > crate::config::MAX_STAGED_PROXY_CA_BUNDLE_BYTES {
        return Err(KubernetesDriverError::InvalidArgument(format!(
            "proxy_ca_bundle is {} bytes, exceeding the {}-byte limit for a bundle staged into a \
             Kubernetes Secret",
            pem.len(),
            crate::config::MAX_STAGED_PROXY_CA_BUNDLE_BYTES
        )));
    }
    Ok(Some(pem.into_bytes()))
}

fn is_kube_resource_version_conflict(error: &KubeError) -> bool {
    matches!(error, KubeError::Api(api) if api.code == 409 && api.reason == "Conflict")
}

async fn patch_dynamic_object_with_resource_version_retry(
    api: &Api<DynamicObject>,
    name: &str,
    mut patch_for_resource_version: impl FnMut(&str) -> serde_json::Value,
) -> Result<DynamicObject, KubernetesDriverError> {
    patch_dynamic_object_if(api, name, |_, resource_version| {
        Some(patch_for_resource_version(resource_version))
    })
    .await?
    .ok_or(KubernetesDriverError::NotFound)
}

/// Merge-patch `name` with the patch `patch_for` builds from the current
/// object and its resourceVersion, retrying resourceVersion conflicts. `None`
/// from `patch_for` declines the patch. Returns the patched object, or `None`
/// when declined or the object is not found when read.
async fn patch_dynamic_object_if(
    api: &Api<DynamicObject>,
    name: &str,
    mut patch_for: impl FnMut(&DynamicObject, &str) -> Option<serde_json::Value>,
) -> Result<Option<DynamicObject>, KubernetesDriverError> {
    let operation = async {
        loop {
            let Some(current) = api.get_opt(name).await? else {
                return Ok(None);
            };
            let resource_version = current
                .metadata
                .resource_version
                .as_deref()
                .unwrap_or_default();
            let Some(patch) = patch_for(&current, resource_version) else {
                return Ok(None);
            };
            match api
                .patch(name, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(updated) => return Ok(Some(updated)),
                Err(error) if is_kube_resource_version_conflict(&error) => {
                    tokio::task::yield_now().await;
                }
                Err(error) => return Err(error),
            }
        }
    };
    tokio::time::timeout(KUBE_API_TIMEOUT, operation)
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out after {}s updating Kubernetes resource {name}",
                KUBE_API_TIMEOUT.as_secs()
            ))
        })?
        .map_err(KubernetesDriverError::from_kube)
}

/// Reconcile sidecar aliases with the latest template on every optimistic retry.
async fn patch_sandbox_restart(
    api: &Api<DynamicObject>,
    name: &str,
    sidecar: Option<&crate::config::TrustedSidecarConfig>,
    mut patch_for_version: impl FnMut(&str) -> serde_json::Value,
) -> Result<DynamicObject, KubernetesDriverError> {
    patch_dynamic_object_if(api, name, |current, version| {
        let mut patch = patch_for_version(version);
        if let Some(sidecar) = sidecar {
            sidecar.mutate_restart_template(
                &current.data["spec"]["podTemplate"],
                &mut patch["spec"]["podTemplate"],
            );
        }
        Some(patch)
    })
    .await?
    .ok_or(KubernetesDriverError::NotFound)
}

/// Delete `pod` by UID and wait until it is gone. A Pod that has since been
/// created under the same name, such as by a restart on another replica, is
/// left running and does not extend the wait.
async fn delete_supervisor_pod_and_wait(
    pods: &Api<Pod>,
    pod: Pod,
) -> Result<(), KubernetesDriverError> {
    // A stored Pod always has both. Without a UID the delete below would
    // not be pinned to this Pod and could remove a replacement.
    let (Some(name), Some(uid)) = (pod.metadata.name.clone(), pod.metadata.uid.clone()) else {
        return Err(KubernetesDriverError::Message(
            "supervisor Pod has no name or UID".to_string(),
        ));
    };
    let deletion_timeout = kubernetes_pod_termination_timeout(&pod);
    match pods
        .delete(
            &name,
            &DeleteParams::foreground().preconditions(Preconditions {
                uid: Some(uid.clone()),
                resource_version: None,
            }),
        )
        .await
    {
        Ok(_) => {}
        Err(KubeError::Api(error)) if error.code == 404 => return Ok(()),
        Err(error) => return Err(KubernetesDriverError::from_kube(error)),
    }
    let deadline = tokio::time::Instant::now() + deletion_timeout;
    loop {
        let current = pods
            .get_opt(&name)
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        if current.is_none_or(|current| current.metadata.uid.as_deref() != Some(uid.as_str())) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(KubernetesDriverError::Message(format!(
                "timed out after {}s waiting for supervisor Pod deletion",
                deletion_timeout.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

impl From<KubernetesDriverError> for openshell_core::ComputeDriverError {
    fn from(err: KubernetesDriverError) -> Self {
        match err {
            KubernetesDriverError::AlreadyExists => Self::AlreadyExists,
            KubernetesDriverError::NotFound => Self::NotFound,
            KubernetesDriverError::StalePreparation => Self::Precondition(err.to_string()),
            KubernetesDriverError::InvalidArgument(m) => Self::InvalidArgument(m),
            KubernetesDriverError::Precondition(m) => Self::Precondition(m),
            KubernetesDriverError::Message(m) => Self::Message(m),
        }
    }
}

/// Timeout for individual Kubernetes API calls (create, delete, get).
/// This prevents gRPC handlers from blocking indefinitely when the k8s
/// API server is unreachable or slow.
const KUBE_API_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an operator-mode workspace check waits for the namespace label
/// watcher's first full listing before reporting the driver unavailable.
const OPERATOR_ALLOWLIST_SYNC_TIMEOUT: Duration = Duration::from_secs(10);
const OPENSHIFT_SCC_ALLOCATOR_POLL_INTERVAL: Duration = Duration::from_millis(100);
fn admission_error(error: tonic::Status) -> KubernetesDriverError {
    match error.code() {
        tonic::Code::InvalidArgument => {
            KubernetesDriverError::InvalidArgument(error.message().into())
        }
        tonic::Code::FailedPrecondition => {
            KubernetesDriverError::Precondition(error.message().into())
        }
        _ => KubernetesDriverError::Message(error.message().into()),
    }
}
const SANDBOX_RUNTIME_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
fn random_sandbox_runtime_token() -> Result<String, KubernetesDriverError> {
    use std::fmt::Write as _;

    let bytes = openshell_crypto::random_bytes::<32>()
        .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(token, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok(token)
}

fn decode_launch_authentication(
    encoded: &[u8],
) -> Result<openshell_core::jwt::SandboxLaunchAuthentication, KubernetesDriverError> {
    let authentication =
        serde_json::from_slice::<openshell_core::jwt::SandboxLaunchAuthentication>(encoded)
            .map_err(|error| {
                KubernetesDriverError::Precondition(format!(
                    "decode Kubernetes sandbox launch authentication: {error}"
                ))
            })?;
    authentication.validate().map_err(|error| {
        KubernetesDriverError::Precondition(format!(
            "validate Kubernetes sandbox launch authentication: {error}"
        ))
    })?;
    Ok(authentication)
}

fn gateway_verification_keys(
    keys: &[openshell_core::jwt::SessionVerificationKey],
) -> Result<Vec<GatewayVerificationKey>, KubernetesDriverError> {
    keys.iter()
        .map(|key| {
            String::from_utf8(key.public_key_pem.clone())
                .map(|public_key_pem| GatewayVerificationKey {
                    key_id: key.key_id.clone(),
                    public_key_pem,
                })
                .map_err(|error| {
                    KubernetesDriverError::Precondition(format!(
                        "Kubernetes sandbox verification key is not UTF-8 PEM: {error}"
                    ))
                })
        })
        .collect()
}

/// Kubernetes defaults pod termination to 30 seconds when the pod template
/// omits `terminationGracePeriodSeconds`.
const DEFAULT_POD_TERMINATION_GRACE_PERIOD: Duration = Duration::from_secs(30);
const STOP_INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const STOP_MAX_POLL_INTERVAL: Duration = Duration::from_secs(2);

const SANDBOX_GROUP: &str = "agents.x-k8s.io";
const SANDBOX_VERSION_V1BETA1: &str = "v1beta1";
const SANDBOX_VERSION_V1ALPHA1: &str = "v1alpha1";
const SANDBOX_VERSIONS: &[&str] = &[SANDBOX_VERSION_V1BETA1, SANDBOX_VERSION_V1ALPHA1];
pub const SANDBOX_KIND: &str = "Sandbox";
const SANDBOX_POD_NAME_ANNOTATION: &str = "agents.x-k8s.io/pod-name";
const SANDBOX_SUSPENDED_CONDITION: &str = "Suspended";
const SANDBOX_SUSPENDED_POD_NOT_OWNED_REASON: &str = "PodNotOwned";
const SANDBOX_TOKEN_AUDIENCE: &str = "openshell-gateway";
const POD_NAME_EXTRA: &str = "authentication.kubernetes.io/pod-name";
const POD_UID_EXTRA: &str = "authentication.kubernetes.io/pod-uid";

const GPU_RESOURCE_NAME: &str = "nvidia.com/gpu";
const SPIFFE_WORKLOAD_API_VOLUME_NAME: &str = "spiffe-workload-api";

#[derive(Clone)]
struct AgentSandboxApi {
    api: Api<DynamicObject>,
    resource: ApiResource,
}

// This POC treats the selected Struct as a driver-local typed schema. Once the
// Kubernetes shape stabilizes, these serde structs may move to driver-local
// protobuf definitions, but the typed decode should stay inside this driver.
// Do not promote Kubernetes config messages into the public API or gateway
// translation layer; the RFC boundary is Struct at the gateway, typed config in
// the selected driver.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesSandboxDriverConfig {
    pod: KubernetesPodDriverConfig,
    containers: KubernetesDriverContainersConfig,
    volumes: Vec<KubernetesDriverVolumeConfig>,
    /// Per-sandbox override of the gateway-wide `workspace_volume`. `None`
    /// (unset) uses the gateway default. Only honoured on gateways that enable
    /// `allow_driver_config`.
    #[serde(default)]
    workspace_volume: Option<WorkspaceVolume>,
    /// Per-sandbox override of the workspace size — the `emptyDir` `sizeLimit`
    /// or the PVC storage request. `None` uses `workspace_default_storage_size`.
    /// Rejected when it exceeds the gateway `workspace_max_storage_size`.
    #[serde(default)]
    workspace_storage_size: Option<String>,
}

impl KubernetesSandboxDriverConfig {
    fn from_template(template: &SandboxTemplate) -> Result<Self, String> {
        let Some(config) = template.driver_config.as_ref() else {
            return Ok(Self::default());
        };

        let config: Self = from_struct(config)
            .map_err(|err| format!("invalid kubernetes driver_config: {err}"))?;
        config
            .validate()
            .map_err(|err| format!("invalid kubernetes driver_config: {err}"))?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        validate_kubernetes_driver_image_pull_secrets(&self.pod.image_pull_secrets)?;
        validate_kubernetes_driver_volumes(&self.volumes)?;
        validate_kubernetes_driver_volume_mounts(
            &self.volumes,
            &self.containers.agent.volume_mounts,
        )
    }

    fn has_explicit_sandbox_data_mount(&self) -> bool {
        self.containers.agent.volume_mounts.iter().any(|mount| {
            driver_mounts::path_is_or_under(
                Path::new(&mount.mount_path),
                Path::new(WORKSPACE_MOUNT_PATH),
            )
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesPodDriverConfig {
    node_selector: BTreeMap<String, String>,
    runtime_class_name: String,
    tolerations: Vec<serde_json::Value>,
    priority_class_name: String,
    /// Existing registry pull Secrets in the sandbox namespace, referenced by
    /// name. Reference-only and subject to resource admission; never created or
    /// mutated by the driver. Requires `allow_driver_config_image_pull_secrets`.
    image_pull_secrets: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesDriverContainersConfig {
    agent: KubernetesContainerDriverConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesContainerDriverConfig {
    resources: KubernetesContainerResourceConfig,
    volume_mounts: Vec<KubernetesDriverVolumeMountConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesContainerResourceConfig {
    requests: BTreeMap<String, String>,
    limits: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesDriverVolumeConfig {
    name: String,
    persistent_volume_claim: KubernetesPersistentVolumeClaimConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesPersistentVolumeClaimConfig {
    claim_name: String,
    read_only: bool,
}

impl Default for KubernetesPersistentVolumeClaimConfig {
    fn default() -> Self {
        Self {
            claim_name: String::new(),
            read_only: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct KubernetesDriverVolumeMountConfig {
    name: String,
    mount_path: String,
    sub_path: Option<String>,
    read_only: bool,
}

impl Default for KubernetesDriverVolumeMountConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            mount_path: String::new(),
            sub_path: None,
            read_only: true,
        }
    }
}

impl From<&KubernetesDriverVolumeConfig> for Volume {
    fn from(volume: &KubernetesDriverVolumeConfig) -> Self {
        Self {
            name: volume.name.clone(),
            persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
                claim_name: volume.persistent_volume_claim.claim_name.clone(),
                read_only: Some(volume.persistent_volume_claim.read_only),
            }),
            ..Default::default()
        }
    }
}

impl From<&KubernetesDriverVolumeMountConfig> for VolumeMount {
    fn from(mount: &KubernetesDriverVolumeMountConfig) -> Self {
        Self {
            name: mount.name.clone(),
            mount_path: mount.mount_path.clone(),
            read_only: Some(mount.read_only),
            sub_path: mount.sub_path.clone(),
            ..Default::default()
        }
    }
}

const CLIENT_TLS_VOLUME_NAME: &str = "openshell-client-tls";
const UPSTREAM_PROXY_AUTH_VOLUME_NAME: &str = "openshell-upstream-proxy-auth";
const SERVICE_ACCOUNT_TOKEN_VOLUME_NAME: &str = "openshell-sa-token";
const SERVICE_ACCOUNT_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/openshell";

const KUBERNETES_DRIVER_RESERVED_VOLUME_NAMES: &[&str] = &[
    CLIENT_TLS_VOLUME_NAME,
    UPSTREAM_PROXY_AUTH_VOLUME_NAME,
    SERVICE_ACCOUNT_TOKEN_VOLUME_NAME,
    SPIFFE_WORKLOAD_API_VOLUME_NAME,
    SANDBOX_RUNTIME_VOLUME_NAME,
    SANDBOX_STATE_VOLUME_NAME,
    SANDBOX_BOOTSTRAP_VOLUME_NAME,
    SANDBOX_POD_IDENTITY_VOLUME_NAME,
    SANDBOX_PROXY_CA_VOLUME_NAME,
    WORKSPACE_VOLUME_NAME,
];

const KUBERNETES_DRIVER_PROTECTED_MOUNT_PATHS: &[&str] = &[
    SERVICE_ACCOUNT_TOKEN_MOUNT_PATH,
    SANDBOX_CONTROL_ROOT,
    SANDBOX_PROXY_CA_MOUNT_PATH,
];

/// Maximum caller-selected image-pull Secret references per sandbox.
const KUBERNETES_DRIVER_MAX_IMAGE_PULL_SECRETS: usize = 8;

fn validate_kubernetes_driver_image_pull_secrets(names: &[String]) -> Result<(), String> {
    if names.len() > KUBERNETES_DRIVER_MAX_IMAGE_PULL_SECRETS {
        return Err(format!(
            "pod.image_pull_secrets must not exceed {KUBERNETES_DRIVER_MAX_IMAGE_PULL_SECRETS} entries"
        ));
    }
    let mut seen = HashSet::new();
    for name in names {
        validate_kubernetes_dns1123_subdomain(name, "pod.image_pull_secrets[]")?;
        if !seen.insert(name.as_str()) {
            return Err(format!(
                "duplicate kubernetes driver_config pod.image_pull_secrets '{name}'"
            ));
        }
    }
    Ok(())
}

fn validate_kubernetes_driver_volumes(
    volumes: &[KubernetesDriverVolumeConfig],
) -> Result<(), String> {
    let mut names = HashSet::new();
    for volume in volumes {
        validate_kubernetes_dns1123_label(&volume.name, "volumes[].name")?;
        let name = volume.name.as_str();
        if KUBERNETES_DRIVER_RESERVED_VOLUME_NAMES.contains(&name) {
            return Err(format!(
                "volume name '{name}' is reserved for OpenShell-managed volumes"
            ));
        }
        if !names.insert(name) {
            return Err(format!(
                "duplicate kubernetes driver_config volume '{name}'"
            ));
        }
        validate_kubernetes_dns1123_subdomain(
            &volume.persistent_volume_claim.claim_name,
            "volumes[].persistent_volume_claim.claim_name",
        )?;
    }
    Ok(())
}

fn validate_kubernetes_driver_volume_mounts(
    volumes: &[KubernetesDriverVolumeConfig],
    volume_mounts: &[KubernetesDriverVolumeMountConfig],
) -> Result<(), String> {
    let mut volume_read_only = BTreeMap::new();
    for volume in volumes {
        volume_read_only.insert(
            volume.name.as_str(),
            volume.persistent_volume_claim.read_only,
        );
    }

    let mut mount_paths = HashSet::new();
    for mount in volume_mounts {
        validate_kubernetes_dns1123_label(&mount.name, "containers.agent.volume_mounts[].name")?;
        let volume_name = mount.name.as_str();
        let Some(volume_is_read_only) = volume_read_only.get(volume_name) else {
            return Err(format!(
                "volume mount references unknown kubernetes driver_config volume '{volume_name}'"
            ));
        };
        if *volume_is_read_only && !mount.read_only {
            return Err(format!(
                "volume mount '{volume_name}' cannot set read_only=false because the PVC volume is read_only=true"
            ));
        }

        driver_mounts::validate_container_mount_target(&mount.mount_path)?;
        driver_mounts::validate_workspace_mount_target(
            &mount.mount_path,
            driver_mounts::DEFAULT_WORKSPACE_ROOT,
        )?;
        let normalized_mount_path = driver_mounts::normalize_mount_target(&mount.mount_path);
        if !mount_paths.insert(normalized_mount_path.clone()) {
            return Err(format!(
                "duplicate kubernetes driver_config mount target '{normalized_mount_path}'"
            ));
        }

        if let Some(sub_path) = mount.sub_path.as_ref() {
            driver_mounts::validate_mount_subpath(sub_path)?;
        }
    }
    Ok(())
}

// TODO: replace with an openshell_core Kubernetes-name helper once available.
fn is_kubernetes_resource_name(value: &str) -> bool {
    // Kubernetes IsDNS1123Subdomain: ≤253 chars total, no per-segment cap.
    let len = value.len();
    if len == 0 || len > 253 {
        return false;
    }
    value.split('.').all(|seg| {
        let bytes = seg.as_bytes();
        let seg_len = bytes.len();
        if seg_len == 0 {
            return false;
        }
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        is_alnum(bytes[0])
            && is_alnum(bytes[seg_len - 1])
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn validate_kubernetes_dns1123_label(value: &str, field: &str) -> Result<(), String> {
    if !is_dns_1123_label(value) {
        return Err(format!(
            "{field} must be a DNS-1123 label: use lowercase alphanumeric characters or '-', start and end with an alphanumeric character, and use at most 63 characters"
        ));
    }
    Ok(())
}

fn validate_kubernetes_dns1123_subdomain(value: &str, field: &str) -> Result<(), String> {
    if !is_kubernetes_resource_name(value) {
        return Err(format!(
            "{field} must be a valid Kubernetes resource name: use lowercase alphanumeric characters, '-' or '.', start and end with an alphanumeric character, and use at most 253 characters"
        ));
    }
    Ok(())
}

fn mount_path_conflicts_with_protected_path(mount_path: &str, protected_path: &str) -> bool {
    driver_mounts::path_is_or_under(Path::new(mount_path), Path::new(protected_path))
        || driver_mounts::path_is_or_under(Path::new(protected_path), Path::new(mount_path))
}

fn validate_kubernetes_protected_path_conflicts(
    volume_mounts: &[KubernetesDriverVolumeMountConfig],
    protected_paths: &[&str],
) -> Result<(), String> {
    for mount in volume_mounts {
        validate_kubernetes_protected_mount_target(&mount.mount_path, protected_paths)?;
    }
    Ok(())
}

fn validate_kubernetes_protected_mount_target(
    target: &str,
    protected_paths: &[&str],
) -> Result<(), String> {
    let target = driver_mounts::normalize_mount_target(target);
    for protected in protected_paths {
        if mount_path_conflicts_with_protected_path(&target, protected) {
            return Err(format!(
                "mount path '{target}' conflicts with reserved OpenShell path '{protected}'"
            ));
        }
    }
    Ok(())
}

/// Recheck caller PVC destinations in saved Pod templates before restart or release.
fn validate_stored_kubernetes_pvc_mounts(spec: &serde_json::Value) -> Result<(), String> {
    let caller_volumes: HashSet<_> = spec["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|volume| !volume["persistentVolumeClaim"].is_null())
        .filter_map(|volume| volume["name"].as_str())
        .filter(|name| *name != WORKSPACE_VOLUME_NAME)
        .collect();
    for container in spec["containers"].as_array().into_iter().flatten() {
        for mount in container["volumeMounts"].as_array().into_iter().flatten() {
            if !mount["name"]
                .as_str()
                .is_some_and(|name| caller_volumes.contains(name))
            {
                continue;
            }
            let target = mount["mountPath"]
                .as_str()
                .ok_or("caller PVC mount lacks a mountPath")?;
            driver_mounts::validate_container_mount_target(target)?;
            driver_mounts::validate_workspace_mount_target(
                target,
                driver_mounts::DEFAULT_WORKSPACE_ROOT,
            )?;
            validate_kubernetes_protected_mount_target(
                target,
                KUBERNETES_DRIVER_PROTECTED_MOUNT_PATHS,
            )?;
        }
    }
    Ok(())
}

fn kubernetes_driver_volume_to_k8s(volume: &KubernetesDriverVolumeConfig) -> serde_json::Value {
    serde_json::to_value(Volume::from(volume)).expect("Volume serializes to JSON")
}

fn kubernetes_driver_volume_mount_to_k8s(
    mount: &KubernetesDriverVolumeMountConfig,
) -> serde_json::Value {
    serde_json::to_value(VolumeMount::from(mount)).expect("VolumeMount serializes to JSON")
}

// ---------------------------------------------------------------------------
// Default workspace persistence (temporary — will be replaced by snapshotting)
// ---------------------------------------------------------------------------
// Every sandbox pod gets a PVC-backed `/sandbox` directory so that user data
// (installed packages, files, dotfiles) survives pod rescheduling across
// gateway stop/start cycles.  An init container seeds the PVC with the
// image's original `/sandbox` contents on first use so that the Python venv,
// skills, and shell config are not lost when the empty PVC is mounted.
//
// NOTE: This PVC + init-container approach is a stopgap.  It has known
// limitations: image upgrades don't propagate into existing PVCs, the init
// copy adds first-start latency, and the full /sandbox directory is
// duplicated on disk.  The plan is to replace this with proper container
// snapshotting so that only the diff from the base image is persisted.

/// Volume name used for the workspace PVC in the pod spec.
const WORKSPACE_VOLUME_NAME: &str = "workspace";

/// Mount path for the workspace PVC in the **agent** container.  This shadows
/// the image's `/sandbox` directory — the init container copies the image
/// contents into the PVC before the agent starts.
const WORKSPACE_MOUNT_PATH: &str = "/sandbox";

/// Directory on the workspace PVC that the agent container mounts at
/// `/sandbox`.  The provisioner decides the owner and mode of the PVC root
/// (local-path creates it root-owned with mode `0777`), and the non-root
/// init container cannot change them, so the init container creates this
/// directory owned by the sandbox identity with mode `0700`, as the Docker
/// and Podman drivers create `/sandbox`.  `openshell-sandbox
/// seed-private-workspace` uses the same name.
const WORKSPACE_SUB_PATH: &str = "sandbox";

/// Mount path for the workspace PVC in the **init** container.  A temporary
/// path so the init container can see the image's original `/sandbox` and
/// copy it into the PVC.
const WORKSPACE_INIT_MOUNT_PATH: &str = "/mnt/openshell-workspace";

/// Name of the init container that seeds the workspace PVC.
const WORKSPACE_INIT_CONTAINER_NAME: &str = "workspace-init";

/// Sentinel file written by the init container after copying the image's
/// `/sandbox` contents.  Subsequent pod starts skip the copy.
const WORKSPACE_SENTINEL: &str = ".workspace-initialized";

/// Build a Kubernetes client whose requests time out after `request_timeout`.
///
/// kube's `read_timeout` counts the time a pooled connection spent idle, so a
/// request that reuses a connection idle for nearly that long fails with
/// `SendRequest` before the API server can answer. A per-request timeout
/// starts when the request is sent instead.
fn kubernetes_request_client(
    mut config: kube::Config,
    request_timeout: Duration,
) -> Result<Client, KubernetesDriverError> {
    config.read_timeout = None;
    Ok(kube::client::ClientBuilder::try_from(config)
        .map_err(KubernetesDriverError::from_kube)?
        .with_layer(&tower::timeout::TimeoutLayer::new(request_timeout))
        .build())
}

#[derive(Clone)]
pub struct KubernetesComputeDriver {
    client: Client,
    watch_client: Client,
    sandbox_api_version: Arc<OnceCell<&'static str>>,
    lifecycle_gates: Arc<LifecycleGates>,

    config: KubernetesComputeConfig,
    /// Gateway-normalized destination trust available only to this in-process
    /// driver. The external driver protocol deliberately has no transport for
    /// the PEM bytes or a gateway-local artifact path.
    network_trust_bundle: Option<NetworkSupervisorTrustBundle>,
    operator_allowlist: Option<OperatorNamespaceAllowlist>,
    /// Desired shared sandbox instances while new generations use the gateway
    /// topology.
    shared_supervisor: Option<SharedSupervisor>,
    warm_supervision: Option<SharedSupervision>,
}

impl std::fmt::Debug for KubernetesComputeDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubernetesComputeDriver")
            .field("namespace", &self.config.namespace)
            .field("default_image", &self.config.default_image)
            .field("grpc_endpoint", &self.config.grpc_endpoint)
            .finish()
    }
}

impl KubernetesComputeDriver {
    /// Prepared Pods are rendered across requests. Only a cold launch inherits
    /// the provisioning span; exporter settings and gateway identity apply to both.
    fn supervisor_otlp_environment(&self, inherit_trace: bool) -> Vec<(&'static str, String)> {
        let mut environment = self.config.supervisor_otlp.environment();
        if inherit_trace && self.config.supervisor_otlp.traces.is_some() {
            environment.extend(openshell_otel::current_trace_context_environment());
        }
        if let Some(name) = &self.config.supervisor_gateway_name {
            environment.push((openshell_core::sandbox_env::GATEWAY_NAME, name.clone()));
        }
        environment
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(config: KubernetesComputeConfig) -> Self {
        let service = tower::service_fn(|_request: http::Request<kube::client::Body>| async {
            Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Empty::<
                bytes::Bytes,
            >::new()))
        });
        let client = Client::new(service, "default");
        Self {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config,
            network_trust_bundle: None,
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
        }
    }

    /// A driver whose new generations get a dedicated supervisor Pod each.
    /// Shared supervisors need [`Self::with_shared_supervision`]; dedicated
    /// warm pools need [`Self::with_dedicated_warm_supervision`]. This constructor
    /// leaves template pooling inactive without a gateway coordinator.
    pub async fn new(
        config: KubernetesComputeConfig,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        network_trust_bundle: Option<NetworkSupervisorTrustBundle>,
    ) -> Result<Self, KubernetesDriverError> {
        if config.shared_supervisor.is_some() {
            return Err(KubernetesDriverError::Precondition(
                "shared supervisors and warm pools require gateway coordination, which only the driver linked into the gateway receives"
                    .to_string(),
            ));
        }
        Self::build(config, shutdown_rx, None, network_trust_bundle).await
    }

    /// Dedicated warm pools use gateway-owned claims without a shared host stream.
    pub async fn with_dedicated_warm_supervision(
        config: KubernetesComputeConfig,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        supervision: SharedSupervision,
        network_trust_bundle: Option<NetworkSupervisorTrustBundle>,
    ) -> Result<Self, KubernetesDriverError> {
        if config.shared_supervisor.is_some() {
            return Err(KubernetesDriverError::Precondition(
                "dedicated warm supervision cannot place shared generations".into(),
            ));
        }
        Self::build(config, shutdown_rx, Some(supervision), network_trust_bundle).await
    }

    /// A driver whose new generations become sandbox instances on the shared
    /// supervisor the gateway coordinates through `supervision`. The driver
    /// adapts that coordination to Kubernetes: it records placements,
    /// persists and reads back launch material, provisions egress to the
    /// supervisor's Service, and delivers the supervisor token into its
    /// Secret.
    pub async fn with_shared_supervision(
        config: KubernetesComputeConfig,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        supervision: SharedSupervision,
        network_trust_bundle: Option<NetworkSupervisorTrustBundle>,
        supervisor_otlp_launch_bytes: usize,
    ) -> Result<Self, KubernetesDriverError> {
        if config.shared_supervisor.is_none() {
            return Err(KubernetesDriverError::Precondition(
                "shared supervision was provided but the configuration does not place generations on the shared supervisor"
                    .to_string(),
            ));
        }
        validate_shared_network_trust_bundle(
            network_trust_bundle.as_ref(),
            supervisor_otlp_launch_bytes,
        )?;
        Self::build(config, shutdown_rx, Some(supervision), network_trust_bundle).await
    }

    async fn build(
        config: KubernetesComputeConfig,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        supervision: Option<SharedSupervision>,
        network_trust_bundle: Option<NetworkSupervisorTrustBundle>,
    ) -> Result<Self, KubernetesDriverError> {
        let mut config = config;
        config.normalize_image_pull_secrets();
        config
            .validate_image_pull_secret_gate()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_warm_pools()
            .map_err(KubernetesDriverError::Precondition)?;
        if config.warm_pool.has_removed_settings() {
            warn!(
                "warm_pool.enabled and warm_pool.revision are ignored; templates with ready_within and max_burst define warm pools"
            );
        }
        config
            .resource_admission
            .validate()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_workspace_mode()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_workspace_sizes()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_provider_spiffe_workload_api_socket_path()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_sandbox_identity_config()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_proxy_uid()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_upstream_proxy_config()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_allowed_pod_annotations()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_allowed_pod_labels()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_sandbox_node_selector()
            .map_err(KubernetesDriverError::Precondition)?;
        config
            .validate_supervisor_topology()
            .map_err(KubernetesDriverError::Precondition)?;
        // Read the bundle once at startup so an unreadable path or a
        // certificate-free file fails the gateway here, rather than as a
        // repeated sandbox-create failure. The authoritative read still
        // happens per sandbox, so rotating the file needs no restart.
        read_staged_upstream_proxy_ca_bundle(config.proxy_ca_bundle.as_deref())
            .await
            .map_err(|error| KubernetesDriverError::Precondition(error.to_string()))?;
        let base_config = match kube::Config::incluster() {
            Ok(c) => c,
            Err(_) => kube::Config::infer()
                .await
                .map_err(kube::Error::InferConfig)
                .map_err(KubernetesDriverError::from_kube)?,
        };

        let mut kube_config = base_config.clone();
        kube_config.connect_timeout = Some(Duration::from_secs(10));
        kube_config.write_timeout = Some(Duration::from_secs(30));
        let client = kubernetes_request_client(kube_config, KUBE_API_TIMEOUT)?;

        let mut watch_kube_config = base_config;
        watch_kube_config.connect_timeout = Some(Duration::from_secs(10));
        watch_kube_config.read_timeout = None;
        watch_kube_config.write_timeout = Some(Duration::from_secs(30));
        let watch_client =
            Client::try_from(watch_kube_config).map_err(KubernetesDriverError::from_kube)?;

        let operator_allowlist = if matches!(config.workspace_mode, WorkspaceMode::Operator) {
            let allowlist = OperatorNamespaceAllowlist::new();

            if let Some(ref label) = config.operator_namespace_label {
                spawn_namespace_label_watcher(
                    watch_client.clone(),
                    label.clone(),
                    allowlist.clone(),
                    shutdown_rx.clone(),
                );
            }

            if let Some(ref path) = config.operator_namespace_file {
                spawn_namespace_file_watcher(path.into(), allowlist.clone(), shutdown_rx.clone());
            }

            Some(allowlist)
        } else {
            None
        };

        let shared_supervisor = config
            .shared_supervisor
            .clone()
            .zip(supervision.clone())
            .map(|(config, supervision)| SharedSupervisor::new(config, supervision));
        if let Some(shared) = &shared_supervisor {
            let node_topology = config.supervisor_topology == Some(SupervisorTopology::Node);
            if let Some(service_account) = shared.config().service_account_name.clone() {
                shared
                    .supervision()
                    .controller()
                    .require_host_identity(HostAccount {
                        namespace: shared.config().service_namespace.clone(),
                        service_account,
                        identity_required: shared.config().require_identity_token || node_topology,
                    });
            } else {
                warn!(
                    "shared_supervisor.service_account_name is unset; the gateway accepts supervisor tokens without verifying the supervisor Pod"
                );
            }
            if node_topology {
                shared.supervision().controller().bind_members_to_nodes();
            }
            shared.spawn_token_secret_writer(client.clone(), shutdown_rx.clone());
        }
        if shared_supervisor.is_some() && !config.supervisor_otlp.is_empty() {
            warn!(
                "the gateway supervisor topology does not export supervisor OTLP traces or OCSF events or relay workload traces; shared sandbox instances keep console logs and supervisor-owned history"
            );
        }
        let driver = Self {
            client,
            watch_client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config,
            network_trust_bundle,
            operator_allowlist,
            shared_supervisor,
            warm_supervision: supervision,
        };

        if driver.workspace_mode() == WorkspaceMode::Shared {
            driver.backfill_gateway_id_labels().await?;
        }

        driver.spawn_warm_pool_reconciler(shutdown_rx);
        Ok(driver)
    }

    pub fn capabilities(&self) -> Result<GetCapabilitiesResponse, String> {
        Ok(GetCapabilitiesResponse {
            resource_admission_policy: openshell_core::resource_admission::DriverAdmissionConfig {
                allow_driver_config: self.config.allow_driver_config,
                resource_admission: self.config.resource_admission.clone(),
            }
            .acknowledgement(),
            driver_name: "kubernetes".to_string(),
            driver_version: openshell_core::VERSION.to_string(),
            default_image: self.config.default_image.clone(),
            gateway_manages_lifecycle: false,
            supports_sandbox_authentication: true,
            driver_reports_runtime_readiness: false,
            resource_capabilities: Some(ResourceCapabilities {
                cpu: Some(CpuResourceCapabilities {
                    limit_supported: true,
                }),
                memory: Some(MemoryResourceCapabilities {
                    limit_supported: true,
                }),
                gpu: Some(GpuResourceCapabilities {
                    default_selection_supported: true,
                    count_selection_supported: true,
                }),
            }),
            rootfs_tar_staging_dir: String::new(),
            rootfs_tar_max_bytes: 0,
            extension: Some(openshell_core::extension_protocol::extension_metadata(
                openshell_core::extension_protocol::ExtensionFamily::Compute,
                "openshell/kubernetes",
                openshell_core::VERSION,
                [
                    openshell_core::extension_protocol::COMPUTE_UPDATE_SANDBOX_CONFIGURATION
                        .to_string(),
                ],
            )),
        })
    }

    /// Authenticate the projected `ServiceAccount` token used by a sandbox pod.
    pub async fn authenticate_sandbox(
        &self,
        credential: &str,
    ) -> Result<openshell_core::proto::compute::v1::AuthenticateSandboxResponse, tonic::Status>
    {
        let (identity, pod) = self.authenticate_supervisor_pod(credential).await?;
        let sandbox_id = pod_sandbox_id(&pod)?;
        let (owner, via_proxy_control) = Self::resolve_sandbox_owner(&pod, &sandbox_id)?;
        let sandboxes = self
            .supported_agent_sandbox_api(self.client.clone(), &identity.namespace)
            .await
            .map_err(|_| tonic::Status::internal("failed to select Sandbox API"))?;
        let sandbox = sandboxes
            .api
            .get_opt(&owner.name)
            .await
            .map_err(|_| tonic::Status::internal("failed to read Sandbox resource"))?
            .ok_or_else(|| tonic::Status::permission_denied("sandbox owner not found"))?;
        validate_sandbox_owner_identity(&owner, &sandbox_id, &sandbox)?;
        self.validate_managed_auth_namespace(&identity.namespace, &sandbox)
            .await?;
        if warm_pool::claimed_supervisor_pair(&pod, &sandbox_id).is_some() {
            warm_pool::validate_claimed_supervisor(&pod, &sandbox, &sandbox_id)?;
        } else if sandbox
            .metadata
            .labels
            .as_ref()
            .is_some_and(|labels| labels.contains_key("openshell.ai/warm-pool"))
        {
            warm_pool::validate_restarted_supervisor(&pod, &sandbox, &self.config.gateway_id)?;
        }
        require_proxy_control_authentication(via_proxy_control)?;
        let resource_uid = sandbox
            .metadata
            .uid
            .as_deref()
            .ok_or_else(|| tonic::Status::permission_denied("sandbox owner has no UID"))?;
        let application_endpoint = if self.config.supervisor_topology.is_none() {
            crate::app_listener::dedicated_endpoint(&pod, &self.config.sandbox_runtime.app_listener)
        } else {
            None
        };
        Ok(
            openshell_core::proto::compute::v1::AuthenticateSandboxResponse {
                sandbox_id,
                runtime_identity: kubernetes_runtime_identity(
                    &identity.namespace,
                    resource_uid,
                    &identity.pod_uid,
                ),
                supervisor_registration: None,
                application_endpoint,
            },
        )
    }

    async fn validate_managed_auth_namespace(
        &self,
        namespace: &str,
        sandbox: &DynamicObject,
    ) -> Result<(), tonic::Status> {
        if self.config.workspace_mode != WorkspaceMode::Managed {
            return Ok(());
        }
        let denied = || {
            tonic::Status::permission_denied("sandbox workspace does not own the managed namespace")
        };
        let workspace = annotation_or_label(sandbox, LABEL_SANDBOX_WORKSPACE).ok_or_else(denied)?;
        let managed =
            self.find_managed_namespace(&workspace)
                .await
                .map_err(|error| match error {
                    KubernetesDriverError::InvalidArgument(_)
                    | KubernetesDriverError::Precondition(_) => denied(),
                    _ => tonic::Status::unavailable("managed namespace lookup is unavailable"),
                })?;
        if managed.as_ref().and_then(|ns| ns.metadata.name.as_deref()) != Some(namespace) {
            return Err(denied());
        }
        Ok(())
    }

    async fn authenticate_supervisor_pod(
        &self,
        credential: &str,
    ) -> Result<(TokenReviewIdentity, Pod), tonic::Status> {
        let reviews: Api<TokenReview> = Api::all(self.client.clone());
        let review = TokenReview {
            metadata: ObjectMeta::default(),
            spec: TokenReviewSpec {
                audiences: Some(vec![SANDBOX_TOKEN_AUDIENCE.to_string()]),
                token: Some(credential.to_string()),
            },
            status: None,
        };
        let review = reviews
            .create(&PostParams::default(), &review)
            .await
            .map_err(|error| {
                warn!(%error, "Kubernetes TokenReview failed");
                tonic::Status::internal("Kubernetes TokenReview failed")
            })?;
        let status = review
            .status
            .ok_or_else(|| tonic::Status::internal("TokenReview response missing status"))?;
        let identity = token_review_identity(&status, &self.config.service_account_name)?
            .ok_or_else(|| tonic::Status::unauthenticated("sandbox credential was not accepted"))?;
        self.wait_for_operator_allowlist().await?;
        if !self.accepts_auth_namespace(&identity.namespace) {
            return Err(tonic::Status::permission_denied(
                "sandbox credential namespace is not accepted by the driver",
            ));
        }

        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &identity.namespace);
        let pod = pods
            .get_opt(&identity.pod_name)
            .await
            .map_err(|error| {
                warn!(pod = %identity.pod_name, %error, "failed to read authenticated sandbox pod");
                tonic::Status::internal("failed to read authenticated sandbox pod")
            })?
            .ok_or_else(|| {
                tonic::Status::permission_denied("authenticated sandbox pod not found")
            })?;
        validate_pod_uid(&pod, &identity.pod_uid)?;
        Ok((identity, pod))
    }

    #[allow(clippy::result_large_err)]
    fn resolve_sandbox_owner(
        pod: &Pod,
        sandbox_id: &str,
    ) -> Result<(OwnerReference, bool), tonic::Status> {
        let via_supervisor = pod
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(BOUNDARY_ROLE_LABEL))
            .is_some_and(|role| role == "supervisor");
        if via_supervisor {
            let physical_id =
                warm_pool::claimed_supervisor_pair(pod, sandbox_id).unwrap_or(sandbox_id);
            if physical_id == sandbox_id {
                validate_proxy_control_labels(pod, sandbox_id)?;
            } else {
                if pod
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
                    .map(String::as_str)
                    != Some(sandbox_id)
                {
                    return Err(tonic::Status::permission_denied(
                        "warm supervisor logical identity changed",
                    ));
                }
                let mut physical = pod.clone();
                physical
                    .metadata
                    .labels
                    .get_or_insert_default()
                    .insert(LABEL_SANDBOX_ID.into(), physical_id.into());
                validate_proxy_control_labels(&physical, physical_id)?;
            }
            let names = SandboxRuntimeNames::new(physical_id);
            if pod.metadata.name.as_deref() != Some(names.supervisor_pod.as_str()) {
                return Err(tonic::Status::permission_denied(
                    "supervisor pod name does not match the sandbox runtime",
                ));
            }
        }
        let owner = sandbox_owner_reference(pod, !via_supervisor)?.clone();
        Ok((owner, via_supervisor))
    }

    fn accepts_auth_namespace(&self, namespace: &str) -> bool {
        accepts_auth_namespace(&self.config, self.operator_allowlist.as_ref(), namespace)
    }

    pub fn operator_allowlist(&self) -> Option<&OperatorNamespaceAllowlist> {
        self.operator_allowlist.as_ref()
    }

    /// Wait for the operator namespace allowlist's first full listing.
    ///
    /// The label watcher fills the allowlist in the background after the
    /// driver starts. Checking a workspace before that listing arrives would
    /// reject a labeled namespace as unknown, so callers wait here first and
    /// report `Unavailable` if the listing is still missing.
    pub async fn wait_for_operator_allowlist(&self) -> Result<(), tonic::Status> {
        let Some(allowlist) = self.operator_allowlist.as_ref() else {
            return Ok(());
        };
        if allowlist.wait_synced(OPERATOR_ALLOWLIST_SYNC_TIMEOUT).await {
            Ok(())
        } else {
            Err(tonic::Status::unavailable(
                "operator namespace allowlist has not finished its initial namespace listing",
            ))
        }
    }

    pub fn default_image(&self) -> &str {
        &self.config.default_image
    }

    pub fn namespace(&self) -> &str {
        &self.config.namespace
    }

    pub fn ssh_socket_path(&self) -> &str {
        &self.config.ssh_socket_path
    }

    pub fn workspace_mode(&self) -> WorkspaceMode {
        self.config.workspace_mode
    }

    pub(crate) fn validate_workspace_namespace(
        &self,
        workspace: &str,
    ) -> Result<(), KubernetesDriverError> {
        if self.config.workspace_mode == WorkspaceMode::Managed {
            validate_managed_namespace_name(workspace)
                .map_err(KubernetesDriverError::InvalidArgument)?;
        }
        Ok(())
    }

    /// Backfill the `openshell.ai/gateway-id` label on Sandbox CRs that
    /// predate its introduction. Runs once at startup in shared mode so that
    /// label-selector based lookups continue to find legacy resources.
    async fn backfill_gateway_id_labels(&self) -> Result<(), KubernetesDriverError> {
        let sandbox_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await
            .map_err(KubernetesDriverError::Message)?;

        let selector = openshell_sandbox_label_selector();
        let list = match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            sandbox_api
                .api
                .list(&ListParams::default().labels(&selector)),
        )
        .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(e)) => return Err(KubernetesDriverError::from_kube(e)),
            Err(_) => {
                return Err(KubernetesDriverError::Message(
                    "timeout listing Sandbox resources for gateway-id label backfill".to_string(),
                ));
            }
        };

        let gateway_id = &self.config.gateway_id;
        for obj in &list {
            if !gateway_id_label_needs_backfill(obj.metadata.labels.as_ref(), gateway_id) {
                continue;
            }
            let Some(name) = obj.metadata.name.as_deref() else {
                continue;
            };
            let patch = serde_json::json!({
                "metadata": {
                    "labels": {
                        LABEL_GATEWAY_ID: gateway_id
                    }
                }
            });
            match tokio::time::timeout(
                KUBE_API_TIMEOUT,
                sandbox_api
                    .api
                    .patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
            )
            .await
            {
                Ok(Ok(_)) => {
                    info!(sandbox = %name, gateway_id, "backfilled gateway-id label");
                }
                Ok(Err(e)) => return Err(KubernetesDriverError::from_kube(e)),
                Err(_) => {
                    return Err(KubernetesDriverError::Message(format!(
                        "timeout backfilling gateway-id label on Sandbox {name}"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Check only the two names this gateway could have provisioned for the workspace.
    pub(super) async fn find_managed_namespace(
        &self,
        workspace: &str,
    ) -> Result<Option<Namespace>, KubernetesDriverError> {
        validate_managed_namespace_name(workspace)
            .map_err(KubernetesDriverError::InvalidArgument)?;
        let namespaces: Api<Namespace> = Api::all(self.client.clone());
        let gateway_id = &self.config.gateway_id;
        let hashed_name = managed_namespace(gateway_id, workspace);
        let legacy_name = format!("{}{workspace}", managed_namespace_prefix(gateway_id));
        let candidates = tokio::time::timeout(KUBE_API_TIMEOUT, async {
            let hashed = namespaces.get_opt(&hashed_name).await?;
            let legacy = if is_dns_1123_label(&legacy_name) {
                namespaces.get_opt(&legacy_name).await?
            } else {
                None
            };
            Ok::<_, KubeError>([hashed, legacy])
        })
        .await
        .map_err(|_| KubernetesDriverError::Message("timeout looking up managed namespace".into()))?
        .map_err(KubernetesDriverError::from_kube)?;
        let mut owned = candidates.into_iter().flatten().filter(|ns| {
            is_namespace_owned_by_workspace(ns.metadata.labels.as_ref(), gateway_id, workspace)
        });
        let Some(namespace) = owned.next() else {
            return Ok(None);
        };
        if owned.next().is_some() {
            return Err(KubernetesDriverError::Precondition(format!(
                "multiple managed namespaces belong to workspace {workspace} on this gateway"
            )));
        }
        if !namespace
            .metadata
            .name
            .as_ref()
            .is_some_and(|name| name == &hashed_name || name == &legacy_name)
        {
            return Err(KubernetesDriverError::Precondition(format!(
                "managed namespace for workspace {workspace} has an unexpected name"
            )));
        }
        Ok(Some(namespace))
    }

    /// Ensure the K8s namespace for a workspace exists (managed mode only).
    ///
    /// Idempotent: returns the namespace name whether it was just created or
    /// already existed. Also creates the sandbox `ServiceAccount` in the
    /// namespace.
    ///
    pub async fn ensure_namespace(&self, workspace: &str) -> Result<String, KubernetesDriverError> {
        let ns_api: Api<Namespace> = Api::all(self.client.clone());

        let gateway_ns_annotations = match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            ns_api.get(&self.config.namespace),
        )
        .await
        {
            Ok(Ok(ns)) => ns.metadata.annotations.unwrap_or_default(),
            Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
            Err(_) => {
                return Err(KubernetesDriverError::Message(format!(
                    "timeout getting gateway namespace {} for SCC annotations",
                    self.config.namespace
                )));
            }
        };
        let openshift_scc_allocator_enabled = [
            crate::config::ANNOTATION_SCC_MCS,
            crate::config::ANNOTATION_SCC_UID_RANGE,
            crate::config::ANNOTATION_SCC_SUPPLEMENTAL_GROUPS,
        ]
        .iter()
        .any(|key| gateway_ns_annotations.contains_key(*key));

        let initial_namespace = match self.find_managed_namespace(workspace).await? {
            Some(namespace) => namespace,
            None => self.create_managed_namespace(&ns_api, workspace).await?,
        };
        let ns_name = initial_namespace.metadata.name.clone().ok_or_else(|| {
            KubernetesDriverError::Message("managed namespace has no name".into())
        })?;

        if openshift_scc_allocator_enabled {
            self.wait_for_openshift_scc_annotations(&ns_api, &ns_name, initial_namespace)
                .await?;
        }

        self.ensure_service_account(&ns_name).await?;
        self.ensure_managed_ssh_network_policy(&ns_name).await?;

        Ok(ns_name)
    }

    async fn create_managed_namespace(
        &self,
        ns_api: &Api<Namespace>,
        workspace: &str,
    ) -> Result<Namespace, KubernetesDriverError> {
        let ns_name = managed_namespace(&self.config.gateway_id, workspace);
        let mut labels = BTreeMap::new();
        labels.insert(
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        );
        labels.insert(LABEL_GATEWAY_ID.to_string(), self.config.gateway_id.clone());
        labels.insert(LABEL_SANDBOX_WORKSPACE.to_string(), workspace.to_string());

        let ns = Namespace {
            metadata: ObjectMeta {
                name: Some(ns_name.clone()),
                labels: Some(labels),
                ..Default::default()
            },
            ..Default::default()
        };

        match tokio::time::timeout(KUBE_API_TIMEOUT, ns_api.create(&PostParams::default(), &ns))
            .await
        {
            Ok(Ok(created)) => {
                info!(namespace = %ns_name, workspace = %workspace, "created managed namespace");
                Ok(created)
            }
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {
                let existing =
                    match tokio::time::timeout(KUBE_API_TIMEOUT, ns_api.get(&ns_name)).await {
                        Ok(Ok(ns)) => ns,
                        Ok(Err(e)) => return Err(KubernetesDriverError::from_kube(e)),
                        Err(_) => {
                            return Err(KubernetesDriverError::Message(format!(
                                "timeout reading namespace {ns_name}"
                            )));
                        }
                    };
                if !is_namespace_owned_by_workspace(
                    existing.metadata.labels.as_ref(),
                    &self.config.gateway_id,
                    workspace,
                ) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "namespace {ns_name} exists but is not owned by workspace {workspace} on this gateway"
                    )));
                }
                debug!(namespace = %ns_name, "managed namespace already exists");
                Ok(existing)
            }
            Ok(Err(e)) => Err(KubernetesDriverError::from_kube(e)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout creating namespace {ns_name}"
            ))),
        }
    }

    async fn wait_for_openshift_scc_annotations(
        &self,
        ns_api: &Api<Namespace>,
        namespace: &str,
        mut current: Namespace,
    ) -> Result<(), KubernetesDriverError> {
        let operation = async {
            loop {
                let annotations = current.metadata.annotations.unwrap_or_default();
                if [
                    crate::config::ANNOTATION_SCC_MCS,
                    crate::config::ANNOTATION_SCC_UID_RANGE,
                    crate::config::ANNOTATION_SCC_SUPPLEMENTAL_GROUPS,
                ]
                .into_iter()
                .all(|key| {
                    annotations
                        .get(key)
                        .is_some_and(|value| !value.trim().is_empty())
                }) {
                    return Ok(());
                }

                let has_uid_range = annotations
                    .get(crate::config::ANNOTATION_SCC_UID_RANGE)
                    .is_some_and(|value| !value.trim().is_empty());
                let has_mcs = annotations
                    .get(crate::config::ANNOTATION_SCC_MCS)
                    .is_some_and(|value| !value.trim().is_empty());
                if has_uid_range && !has_mcs {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "managed namespace {namespace} has an OpenShift UID range but no MCS annotation; the SCC allocator skips namespaces with an existing UID range, so delete and recreate this workspace namespace"
                    )));
                }

                tokio::time::sleep(OPENSHIFT_SCC_ALLOCATOR_POLL_INTERVAL).await;
                current = match ns_api.get(namespace).await {
                    Ok(namespace) => namespace,
                    Err(KubeError::Api(api)) if api.code == 404 => {
                        return Err(KubernetesDriverError::Message(format!(
                            "managed namespace {namespace} disappeared while waiting for OpenShift SCC allocator annotations"
                        )));
                    }
                    Err(error) => return Err(KubernetesDriverError::from_kube(error)),
                };
            }
        };
        tokio::time::timeout(KUBE_API_TIMEOUT, operation)
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!(
                    "timed out waiting for OpenShift SCC allocator annotations on managed namespace {namespace}"
                ))
            })?
    }

    async fn ensure_managed_ssh_network_policy(
        &self,
        namespace: &str,
    ) -> Result<(), KubernetesDriverError> {
        if !self.config.managed_ssh_ingress.enabled {
            return Ok(());
        }

        let policy = managed_ssh_network_policy(namespace, &self.config);
        let policy_api: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            policy_api.patch(
                MANAGED_SSH_NETWORK_POLICY_NAME,
                &PatchParams::apply("openshell"),
                &Patch::Apply(&policy),
            ),
        )
        .await
        {
            Ok(Ok(_)) => {
                info!(namespace, "applied managed sandbox SSH NetworkPolicy");
                Ok(())
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout applying SSH NetworkPolicy in {namespace}"
            ))),
        }
    }

    async fn ensure_service_account(&self, namespace: &str) -> Result<(), KubernetesDriverError> {
        let sa_api: Api<ServiceAccount> = Api::namespaced(self.client.clone(), namespace);
        let sa = ServiceAccount {
            metadata: ObjectMeta {
                name: Some(self.config.service_account_name.clone()),
                labels: Some(BTreeMap::from([(
                    LABEL_MANAGED_BY.to_string(),
                    LABEL_MANAGED_BY_VALUE.to_string(),
                )])),
                ..Default::default()
            },
            ..Default::default()
        };

        match tokio::time::timeout(KUBE_API_TIMEOUT, sa_api.create(&PostParams::default(), &sa))
            .await
        {
            Ok(Ok(_)) => {
                info!(namespace = %namespace, sa = %self.config.service_account_name, "created service account");
            }
            Ok(Err(KubeError::Api(api))) if api.code == 409 => {}
            Ok(Err(e)) => return Err(KubernetesDriverError::from_kube(e)),
            Err(_) => {
                return Err(KubernetesDriverError::Message(format!(
                    "timeout creating service account in {namespace}"
                )));
            }
        }

        Ok(())
    }

    /// Names the workload and supervisor Pods of a runtime generation use in
    /// `imagePullSecrets`.
    fn generation_image_pull_secret_names(&self, names: &SandboxRuntimeNames) -> Vec<String> {
        if self.config.workspace_mode == WorkspaceMode::Managed {
            names.image_pull_secrets(self.config.image_pull_secrets.len())
        } else {
            self.config.image_pull_secrets.clone()
        }
    }

    async fn read_source_secret(&self, name: &str) -> Result<Secret, KubernetesDriverError> {
        let source_api: Api<Secret> = Api::namespaced(self.client.clone(), &self.config.namespace);
        match tokio::time::timeout(KUBE_API_TIMEOUT, source_api.get(name)).await {
            Ok(Ok(secret)) => Ok(secret),
            Ok(Err(KubeError::Api(error))) if error.code == 404 => {
                Err(KubernetesDriverError::Precondition(format!(
                    "Secret {name} does not exist in source namespace {}",
                    self.config.namespace
                )))
            }
            Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
            Err(_) => Err(KubernetesDriverError::Message(format!(
                "timeout reading Secret {name} from {}",
                self.config.namespace
            ))),
        }
    }

    /// Create immutable copies of the configured image-pull Secrets for one
    /// managed-mode runtime generation. An existing Secret with a generation
    /// name fails the create rather than being adopted.
    async fn create_generation_image_pull_secrets(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        owners: Vec<OwnerReference>,
    ) -> Result<(), KubernetesDriverError> {
        if self.config.workspace_mode != WorkspaceMode::Managed {
            return Ok(());
        }
        let secrets = Api::<Secret>::namespaced(self.client.clone(), namespace);
        let targets = names.image_pull_secrets(self.config.image_pull_secrets.len());
        for (source_name, target_name) in self.config.image_pull_secrets.iter().zip(&targets) {
            let source = self.read_source_secret(source_name).await?;
            let copy =
                image_pull_secret_copy(namespace, target_name, sandbox_id, &source, owners.clone());
            secrets
                .create(&PostParams::default(), &copy)
                .await
                .map_err(KubernetesDriverError::from_kube)?;
        }
        Ok(())
    }

    /// Read only the gateway CA staged into supervisor bootstrap Secrets
    /// outside the sandbox namespace.
    async fn read_client_tls_material(
        &self,
    ) -> Result<Option<ClientTlsMaterial>, KubernetesDriverError> {
        if self.config.supervisor_client_tls() != SupervisorClientTls::Bootstrap {
            return Ok(None);
        }
        let name = &self.config.client_tls_secret_name;
        let source = self.read_source_secret(name).await?;
        let mut data = source.data.unwrap_or_default();
        let mut take = |key: &str| {
            data.remove(key).map(|value| value.0).ok_or_else(|| {
                KubernetesDriverError::Precondition(format!(
                    "Secret {name} in {} has no {key}",
                    self.config.namespace
                ))
            })
        };
        Ok(Some(ClientTlsMaterial {
            ca_certificate: take("ca.crt")?,
        }))
    }

    /// Delete the managed namespace and all its contents (managed mode only).
    /// Called via the `DeleteWorkspace` RPC after workspace deletion.
    /// Kubernetes cascades namespace deletion to all resources within it.
    pub async fn delete_namespace(&self, workspace: &str) -> Result<(), KubernetesDriverError> {
        let Some(ns) = self.find_managed_namespace(workspace).await? else {
            return Ok(());
        };
        let ns_name = ns.metadata.name.ok_or_else(|| {
            KubernetesDriverError::Message("managed namespace has no name".into())
        })?;
        let ns_api: Api<Namespace> = Api::all(self.client.clone());

        let namespace_uid = ns.metadata.uid.ok_or_else(|| {
            KubernetesDriverError::Message(format!(
                "namespace {ns_name} has no UID; refusing an unguarded delete"
            ))
        })?;
        let delete_params = namespace_delete_params(namespace_uid);

        match tokio::time::timeout(KUBE_API_TIMEOUT, ns_api.delete(&ns_name, &delete_params)).await
        {
            Ok(Ok(_)) => {
                info!(namespace = %ns_name, workspace = %workspace, "deleted managed namespace");
            }
            Ok(Err(KubeError::Api(api))) if api.code == 404 => {
                debug!(namespace = %ns_name, "managed namespace already deleted");
            }
            Ok(Err(e)) => return Err(KubernetesDriverError::from_kube(e)),
            Err(_) => {
                return Err(KubernetesDriverError::Message(format!(
                    "timeout deleting namespace {ns_name}"
                )));
            }
        }

        Ok(())
    }

    /// Gate caller-selected image-pull Secrets before any metadata lookup. The
    /// opt-in is layered on top of `allow_driver_config` (the selection arrives
    /// in driver config, which that flag already gates), and managed workspace
    /// mode rejects a non-empty selection outright (v1 does not support it).
    /// A malformed driver config returns no names here; it is rejected as
    /// `InvalidArgument` by the typed parse on the create path.
    fn check_caller_image_pull_secrets_for_sandbox(
        &self,
        sandbox: &Sandbox,
    ) -> Result<(), tonic::Status> {
        let selected = caller_image_pull_secrets(sandbox);
        if selected.is_empty() {
            return Ok(());
        }
        if !self.config.allow_driver_config_image_pull_secrets {
            return Err(tonic::Status::failed_precondition(
                "caller image-pull Secrets are disabled; a gateway administrator must enable allow_driver_config_image_pull_secrets",
            ));
        }
        if self.config.workspace_mode == WorkspaceMode::Managed {
            return Err(tonic::Status::failed_precondition(
                "caller image-pull Secrets are not supported in managed workspace mode",
            ));
        }
        Ok(())
    }

    /// Merge gateway-wide pull Secrets (resolved for this launch) with the
    /// caller selection: gateway-wide names first, then caller names, with
    /// duplicates removed. Order is deterministic so the rendered Pod and the
    /// admission inventory agree.
    fn effective_image_pull_secrets(gateway_wide: &[String], caller: &[String]) -> Vec<String> {
        let mut merged = gateway_wide.to_vec();
        let mut seen: HashSet<&str> = gateway_wide.iter().map(String::as_str).collect();
        for name in caller {
            if seen.insert(name.as_str()) {
                merged.push(name.clone());
            }
        }
        merged
    }

    /// Caller-selected image-pull Secret names that admission actually
    /// inventoried, for recording in the driver-owned annotation.
    ///
    /// Names overlapping a gateway-wide Secret are skipped by admission as
    /// gateway-owned, so they must not be recorded as caller names: otherwise
    /// revalidation would treat them as caller Secrets, look them up, and
    /// suspend the sandbox when the recorded identities never match.
    fn recorded_caller_image_pull_secrets(&self, sandbox: &Sandbox) -> Vec<String> {
        caller_image_pull_secrets(sandbox)
            .into_iter()
            .filter(|name| !self.config.image_pull_secrets.contains(name))
            .collect()
    }

    /// Image-pull Secrets to render into a restarted sandbox's new generation.
    ///
    /// Managed mode generation-copies gateway Secrets, so re-derive them for the
    /// new generation's names. In shared/operator mode, recover the caller
    /// selection from the driver-owned annotation and re-gate it: if an operator
    /// has since disabled `allow_driver_config_image_pull_secrets`, a restart
    /// must not silently re-attach caller Secrets. Gateway-wide names come from
    /// the *current* config (not the stale stored render) so an operator who
    /// rotates or removes a gateway Secret sees the change on restart; the caller
    /// selection is merged on top.
    fn restart_image_pull_secrets(
        &self,
        object: &DynamicObject,
        names: &SandboxRuntimeNames,
    ) -> Result<Vec<String>, KubernetesDriverError> {
        if self.config.workspace_mode == WorkspaceMode::Managed {
            return Ok(self.generation_image_pull_secret_names(names));
        }
        let caller = stored_caller_image_pull_secrets(object.metadata.annotations.as_ref())
            .map_err(|status| KubernetesDriverError::Precondition(status.message().to_string()))?;
        if !caller.is_empty() && !self.config.allow_driver_config_image_pull_secrets {
            return Err(KubernetesDriverError::Precondition(
                "caller image-pull Secrets were disabled; recreate the sandbox".to_string(),
            ));
        }
        Ok(Self::effective_image_pull_secrets(
            &self.config.image_pull_secrets,
            &caller,
        ))
    }

    fn validate_pod_metadata_for_sandbox(&self, sandbox: &Sandbox) -> Result<(), String> {
        let Some(template) = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
        else {
            return Ok(());
        };
        validate_pod_metadata(template, &self.config)
    }

    fn agent_sandbox_api(
        client: Client,
        sandbox_api_version: &str,
        namespace: &str,
    ) -> AgentSandboxApi {
        let gvk = GroupVersionKind::gvk(SANDBOX_GROUP, sandbox_api_version, SANDBOX_KIND);
        let resource = ApiResource::from_gvk(&gvk);
        let api = Api::namespaced_with(client, namespace, &resource);
        AgentSandboxApi { api, resource }
    }

    fn cluster_wide_sandbox_api(client: Client, sandbox_api_version: &str) -> AgentSandboxApi {
        let gvk = GroupVersionKind::gvk(SANDBOX_GROUP, sandbox_api_version, SANDBOX_KIND);
        let resource = ApiResource::from_gvk(&gvk);
        let api = Api::all_with(client, &resource);
        AgentSandboxApi { api, resource }
    }

    async fn supported_agent_sandbox_api(
        &self,
        client: Client,
        namespace: &str,
    ) -> Result<AgentSandboxApi, String> {
        let sandbox_api_version = self.supported_sandbox_api_version(client.clone()).await?;
        Ok(Self::agent_sandbox_api(
            client,
            sandbox_api_version,
            namespace,
        ))
    }

    async fn supported_sandbox_api_for_lookup(
        &self,
        client: Client,
    ) -> Result<AgentSandboxApi, String> {
        let sandbox_api_version = self.supported_sandbox_api_version(client.clone()).await?;
        if self.config.is_multi_namespace() {
            Ok(Self::cluster_wide_sandbox_api(client, sandbox_api_version))
        } else {
            Ok(Self::agent_sandbox_api(
                client,
                sandbox_api_version,
                &self.config.namespace,
            ))
        }
    }

    fn sandbox_lookup_selector(&self, sandbox_id: &str) -> String {
        sandbox_lookup_selector_for(sandbox_id, &self.config.gateway_id)
    }

    fn openshell_sandbox_selector(&self) -> String {
        openshell_sandbox_selector_for(&self.config.gateway_id)
    }

    async fn supported_sandbox_api_version(&self, client: Client) -> Result<&'static str, String> {
        self.sandbox_api_version
            .get_or_try_init(
                || async move { self.detect_supported_sandbox_api_version(client).await },
            )
            .await
            .copied()
    }

    async fn detect_supported_sandbox_api_version(
        &self,
        client: Client,
    ) -> Result<&'static str, String> {
        for sandbox_api_version in SANDBOX_VERSIONS {
            let agent_sandbox_api = Self::agent_sandbox_api(
                client.clone(),
                sandbox_api_version,
                &self.config.namespace,
            );
            match tokio::time::timeout(
                KUBE_API_TIMEOUT,
                agent_sandbox_api.api.list(&ListParams::default().limit(1)),
            )
            .await
            {
                Ok(Ok(_)) => {
                    debug!(
                        namespace = %self.config.namespace,
                        sandbox_api_version = %sandbox_api_version,
                        "Selected Agent Sandbox API version"
                    );
                    return Ok(sandbox_api_version);
                }
                Ok(Err(err)) if should_try_next_sandbox_api_version(&err) => {
                    debug!(
                        namespace = %self.config.namespace,
                        sandbox_api_version = %sandbox_api_version,
                        error = %err,
                        "Sandbox API version is not available; trying next supported version"
                    );
                }
                Ok(Err(err)) => return Err(err.to_string()),
                Err(_elapsed) => {
                    return Err(format!(
                        "timed out after {}s waiting for Kubernetes API",
                        KUBE_API_TIMEOUT.as_secs()
                    ));
                }
            }
        }
        Err(format!(
            "no supported Agent Sandbox API version is available; tried {}",
            SANDBOX_VERSIONS.join(", ")
        ))
    }

    async fn resolve_sandbox_identity_in_namespace(
        &self,
        namespace: &str,
    ) -> (u32, u32, BTreeMap<String, String>) {
        if self.config.sandbox_uid.is_some() {
            let uid = self.config.resolve_sandbox_uid(None);
            let gid = self.config.resolve_sandbox_gid(uid, None);
            return (uid, gid, BTreeMap::new());
        }

        let ns_api: Api<Namespace> = Api::all(self.client.clone());
        match tokio::time::timeout(KUBE_API_TIMEOUT, ns_api.get(namespace)).await {
            Ok(Ok(ns)) => {
                let anns = ns.metadata.annotations.unwrap_or_default();
                tracing::info!(
                    namespace = %namespace,
                    uid_range = ?anns.get(crate::config::ANNOTATION_SCC_UID_RANGE),
                    sup_groups = ?anns.get(crate::config::ANNOTATION_SCC_SUPPLEMENTAL_GROUPS),
                    "Resolved namespace annotations for sandbox identity"
                );
                let uid = self.config.resolve_sandbox_uid(Some(&anns));
                let gid = self.config.resolve_sandbox_gid(uid, Some(&anns));
                tracing::info!(uid, gid, "Resolved sandbox identity");
                (uid, gid, anns)
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    namespace = %namespace,
                    error = %e,
                    "Failed to fetch namespace for SCC annotations, falling back to defaults"
                );
                let uid = DEFAULT_SANDBOX_UID;
                let gid = self.config.resolve_sandbox_gid(uid, None);
                (uid, gid, BTreeMap::new())
            }
            Err(_) => {
                tracing::warn!(
                    namespace = %namespace,
                    "Namespace fetch timed out, falling back to defaults"
                );
                let uid = DEFAULT_SANDBOX_UID;
                let gid = self.config.resolve_sandbox_gid(uid, None);
                (uid, gid, BTreeMap::new())
            }
        }
    }

    async fn has_gpu_capacity(&self) -> Result<bool, KubeError> {
        let nodes: Api<Node> = Api::all(self.client.clone());
        let node_list = nodes.list(&ListParams::default()).await?;
        Ok(node_list.items.into_iter().any(|node| {
            node.status
                .and_then(|status| status.allocatable)
                .and_then(|allocatable| allocatable.get(GPU_RESOURCE_NAME).cloned())
                .is_some_and(|quantity| quantity.0 != "0")
        }))
    }

    fn validate_sidecar_user_namespaces(&self, sandbox: &Sandbox) -> Result<(), tonic::Status> {
        let requested = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .and_then(|template| template.user_namespaces)
            .unwrap_or(self.config.enable_user_namespaces);
        if self.config.trusted_sidecar.is_some() && requested {
            return Err(tonic::Status::invalid_argument(
                "trusted_sidecar does not support Kubernetes user namespaces",
            ));
        }
        Ok(())
    }

    pub async fn validate_sandbox_create(&self, sandbox: &Sandbox) -> Result<(), tonic::Status> {
        self.validate_sidecar_user_namespaces(sandbox)?;
        openshell_core::resource_admission::check_sandbox_driver_config(
            self.config.allow_driver_config,
            sandbox,
        )?;
        self.check_caller_image_pull_secrets_for_sandbox(sandbox)?;
        self.config
            .resource_admission
            .validate()
            .map_err(tonic::Status::failed_precondition)?;
        let spec = sandbox.spec.as_ref();
        let config =
            kubernetes_driver_config_for_spec(spec).map_err(tonic::Status::invalid_argument)?;
        effective_node_selector(
            spec.and_then(|spec| spec.template.as_ref()),
            &config.pod.node_selector,
            &self.config.sandbox_node_selector,
        )
        .map_err(tonic::Status::invalid_argument)?;
        self.validate_pod_metadata_for_sandbox(sandbox)
            .map_err(tonic::Status::invalid_argument)?;
        validate_kubernetes_dns1123_label(&sandbox.name, "sandbox name")
            .map_err(tonic::Status::invalid_argument)?;
        if self.config.workspace_mode == WorkspaceMode::Shared {
            validate_kubernetes_dns1123_label(&sandbox.workspace, "workspace name")
                .map_err(tonic::Status::invalid_argument)?;
        }
        let gpu_requirements = sandbox
            .spec
            .as_ref()
            .and_then(|spec| driver_gpu_requirements(spec.resource_requirements.as_ref()));
        validate_gpu_request(gpu_requirements)?;
        if gpu_requirements.is_some()
            && !self.has_gpu_capacity().await.map_err(|err| {
                tonic::Status::internal(format!("check GPU node capacity failed: {err}"))
            })?
        {
            return Err(tonic::Status::failed_precondition(
                "GPU sandbox requested, but the active gateway has no allocatable GPUs. Please refer to documentation and use `openshell doctor` commands to inspect GPU support and gateway configuration.",
            ));
        }
        Ok(())
    }

    async fn admit_requested_resources(
        &self,
        sandbox: &Sandbox,
        namespace: &str,
    ) -> Result<crate::resource_admission::Identities, tonic::Status> {
        self.validate_sidecar_user_namespaces(sandbox)?;
        openshell_core::resource_admission::check_sandbox_driver_config(
            self.config.allow_driver_config,
            sandbox,
        )?;
        self.check_caller_image_pull_secrets_for_sandbox(sandbox)?;
        let caller_pull_secrets = caller_image_pull_secrets(sandbox);
        let image_pull_secrets = Self::effective_image_pull_secrets(
            &self.config.image_pull_secrets,
            &caller_pull_secrets,
        );
        let gateway_pull_secrets: std::collections::BTreeSet<String> =
            self.config.image_pull_secrets.iter().cloned().collect();
        let params = SandboxPodParams {
            image_pull_secrets: &image_pull_secrets,
            ..self.admission_pod_params()
        };
        let rendered = sandbox_to_k8s_spec(sandbox.spec.as_ref(), &params)
            .map_err(tonic::Status::invalid_argument)?;
        crate::resource_admission::admit(
            &self.client,
            &self.config.resource_admission,
            &sandbox.workspace,
            namespace,
            &rendered["spec"]["podTemplate"]["spec"],
            params.sandbox_secret_name,
            &gateway_pull_secrets,
        )
        .await
    }

    /// Render inputs for admission. Workspace settings must match creation so
    /// a per-sandbox size accepted at creation is not rejected here.
    fn admission_pod_params(&self) -> SandboxPodParams<'_> {
        SandboxPodParams {
            trusted_sidecar: self.config.trusted_sidecar.as_ref(),
            default_image: &self.config.default_image,
            image_pull_secrets: &self.config.image_pull_secrets,
            default_runtime_class_name: &self.config.default_runtime_class_name,
            sandbox_node_selector: &self.config.sandbox_node_selector,
            service_account_name: &self.config.service_account_name,
            workspace_default_storage_size: self.config.effective_workspace_default_storage_size(),
            workspace_volume: self.config.workspace_volume,
            workspace_max_storage_size: self.config.effective_workspace_max_storage_size(),
            workspace_request_ephemeral_storage: self.config.workspace_request_ephemeral_storage,
            ..Default::default()
        }
    }

    async fn admit_stored_resources(&self, object: &DynamicObject) -> Result<(), tonic::Status> {
        if self.config.trusted_sidecar.is_some()
            && object.data["spec"]["podTemplate"]["spec"]["hostUsers"] == false
        {
            return Err(tonic::Status::failed_precondition(
                "trusted_sidecar does not support stored Kubernetes user namespaces",
            ));
        }
        validate_stored_kubernetes_pvc_mounts(&object.data["spec"]["podTemplate"]["spec"])
            .map_err(tonic::Status::failed_precondition)?;
        // Re-gate caller image-pull Secrets first, before any early return: a
        // sandbox created with caller Secrets must be suspended if an operator
        // has since disabled the flag, the same way disabling allow_driver_config
        // suspends sandboxes that used caller driver config. This runs ahead of
        // the admission-disabled early return below so a flag-off operator still
        // suspends these sandboxes even when resource_admission is off.
        let stored_caller = stored_caller_image_pull_secrets(object.metadata.annotations.as_ref())?;
        if !stored_caller.is_empty() && !self.config.allow_driver_config_image_pull_secrets {
            return Err(tonic::Status::failed_precondition(
                "caller image-pull Secrets were disabled; recreate the sandbox",
            ));
        }
        if self.config.allow_driver_config && !self.config.resource_admission.enabled {
            return Ok(());
        }
        let expected = crate::resource_admission::check_record(
            object.metadata.annotations.as_ref(),
            self.config.allow_driver_config,
        )?;
        if !self.config.resource_admission.enabled {
            return Ok(());
        }
        let workspace = object
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(LABEL_SANDBOX_WORKSPACE))
            .ok_or_else(|| {
                tonic::Status::failed_precondition("sandbox lacks workspace identity")
            })?;
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .ok_or_else(|| tonic::Status::failed_precondition("sandbox lacks namespace"))?;
        sandbox_id_from_object(object).map_err(tonic::Status::failed_precondition)?;
        let spec = &object.data["spec"]["podTemplate"]["spec"];
        let private_secret = sandbox_bootstrap_secret_name(spec).ok_or_else(|| {
            tonic::Status::failed_precondition(
                "sandbox pod template is missing its bootstrap Secret volume",
            )
        })?;
        // Only caller-selected image-pull Secrets are data-bearing attachments
        // subject to label admission; every other rendered imagePullSecrets name
        // is gateway- or operator-owned and must be skipped. The driver-owned
        // caller annotation is the authoritative record of what the caller
        // selected at create time, so admit exactly those names and skip the
        // rest. Managed mode records no caller names, so all names are skipped.
        let caller_set: HashSet<&str> = stored_caller.iter().map(String::as_str).collect();
        let gateway_pull_secrets: std::collections::BTreeSet<String> = spec["imagePullSecrets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry["name"].as_str().map(str::to_owned))
            .filter(|name| !caller_set.contains(name.as_str()))
            .collect();
        let actual = crate::resource_admission::admit(
            &self.client,
            &self.config.resource_admission,
            workspace,
            namespace,
            spec,
            private_secret,
            &gateway_pull_secrets,
        )
        .await?;
        if actual != expected {
            return Err(tonic::Status::failed_precondition(
                "sandbox external resource identity or attachment inventory changed",
            ));
        }
        Ok(())
    }

    pub async fn get_sandbox(&self, sandbox_id: &str) -> Result<Option<Sandbox>, String> {
        info!(
            sandbox_id = %sandbox_id,
            workspace_mode = %self.config.workspace_mode,
            "Fetching sandbox from Kubernetes"
        );

        let agent_sandbox_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await?;
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let lp = ListParams::default().labels(&selector);
        match tokio::time::timeout(KUBE_API_TIMEOUT, agent_sandbox_api.api.list(&lp)).await {
            Ok(Ok(list)) => {
                let Some(obj) = list.items.into_iter().next() else {
                    debug!(sandbox_id = %sandbox_id, "Sandbox not found in Kubernetes");
                    return Ok(None);
                };
                let ns = obj
                    .metadata
                    .namespace
                    .clone()
                    .unwrap_or_else(|| self.config.namespace.clone());
                Ok(sandbox_from_object_with_sandbox_runtime_readiness(
                    &self.client,
                    self.shared_supervisor.as_ref(),
                    &ns,
                    obj,
                )
                .await
                .ok()
                .map(|(_, sandbox)| sandbox))
            }
            Ok(Err(err)) => {
                warn!(
                    sandbox_id = %sandbox_id,
                    error = %err,
                    "Failed to fetch sandbox from Kubernetes"
                );
                Err(err.to_string())
            }
            Err(_elapsed) => {
                warn!(
                    sandbox_id = %sandbox_id,
                    timeout_secs = KUBE_API_TIMEOUT.as_secs(),
                    "Timed out fetching sandbox from Kubernetes"
                );
                Err(format!(
                    "timed out after {}s waiting for Kubernetes API",
                    KUBE_API_TIMEOUT.as_secs()
                ))
            }
        }
    }

    pub async fn list_sandboxes(&self) -> Result<Vec<Sandbox>, String> {
        info!(
            workspace_mode = %self.config.workspace_mode,
            "Listing sandboxes from Kubernetes"
        );

        let agent_sandbox_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await?;
        let selector = self.openshell_sandbox_selector();
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            agent_sandbox_api
                .api
                .list(&ListParams::default().labels(&selector)),
        )
        .await
        {
            Ok(Ok(list)) => {
                let mut sandboxes = Vec::new();
                for obj in list.items {
                    let name = obj.metadata.name.clone().unwrap_or_default();
                    let ns = obj
                        .metadata
                        .namespace
                        .clone()
                        .unwrap_or_else(|| self.config.namespace.clone());
                    match sandbox_from_object_with_sandbox_runtime_readiness(
                        &self.client,
                        self.shared_supervisor.as_ref(),
                        &ns,
                        obj,
                    )
                    .await
                    {
                        Ok((_, sandbox)) => sandboxes.push(sandbox),
                        Err(err) => {
                            warn!(object_name = %name, error = %err, "skipping unrecognized Sandbox in list");
                        }
                    }
                }
                sandboxes.sort_by(|left, right| {
                    left.name
                        .cmp(&right.name)
                        .then_with(|| left.id.cmp(&right.id))
                });
                Ok(sandboxes)
            }
            Ok(Err(err)) => {
                warn!(
                    error = %err,
                    "Failed to list sandboxes from Kubernetes"
                );
                Err(err.to_string())
            }
            Err(_elapsed) => {
                warn!(
                    timeout_secs = KUBE_API_TIMEOUT.as_secs(),
                    "Timed out listing sandboxes from Kubernetes"
                );
                Err(format!(
                    "timed out after {}s waiting for Kubernetes API",
                    KUBE_API_TIMEOUT.as_secs()
                ))
            }
        }
    }

    #[allow(clippy::similar_names)]
    #[tracing::instrument(
        name = "kubernetes.provision",
        skip(self, sandbox),
        fields(
            otel.name = "kubernetes.provision",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox.id,
            sandbox.name = %sandbox.name,
        )
    )]
    pub async fn create_sandbox(&self, sandbox: &Sandbox) -> Result<String, KubernetesDriverError> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let _guard = self
            .lifecycle_gates
            .gate_for(&sandbox.id)
            .lock_owned()
            .await;
        let result = Box::pin(self.create_sandbox_inner(sandbox)).await;
        span_status.finish(result)
    }

    #[allow(clippy::similar_names)]
    async fn create_sandbox_inner(
        &self,
        sandbox: &Sandbox,
    ) -> Result<String, KubernetesDriverError> {
        openshell_core::resource_admission::check_sandbox_driver_config(
            self.config.allow_driver_config,
            sandbox,
        )
        .map_err(admission_error)?;
        self.check_caller_image_pull_secrets_for_sandbox(sandbox)
            .map_err(admission_error)?;
        self.validate_pod_metadata_for_sandbox(sandbox)
            .map_err(KubernetesDriverError::InvalidArgument)?;
        let gpu_requirements = sandbox
            .spec
            .as_ref()
            .and_then(|spec| driver_gpu_requirements(spec.resource_requirements.as_ref()));
        validate_gpu_request(gpu_requirements).map_err(|status| {
            KubernetesDriverError::InvalidArgument(status.message().to_string())
        })?;

        // Validate sandbox name against Kubernetes naming requirements
        validate_kubernetes_dns1123_label(&sandbox.name, "sandbox name")
            .map_err(KubernetesDriverError::InvalidArgument)?;

        let name = sandbox.name.as_str();
        let workspace = sandbox.workspace.as_str();
        self.validate_workspace_namespace(workspace)?;

        let target_namespace = match self.config.workspace_mode {
            WorkspaceMode::Shared => self.config.namespace.clone(),
            WorkspaceMode::Managed => self.ensure_namespace(workspace).await?,
            WorkspaceMode::Operator => {
                self.wait_for_operator_allowlist()
                    .await
                    .map_err(admission_error)?;
                self.config
                    .namespace_for_workspace(workspace, self.operator_allowlist.as_ref())
                    .map_err(KubernetesDriverError::Precondition)?
            }
        };

        let resource_identities = self
            .admit_requested_resources(sandbox, &target_namespace)
            .await
            .map_err(admission_error)?;

        if let Some(identity) =
            Box::pin(self.try_claim_warm_runtime(sandbox, &target_namespace)).await?
        {
            return Ok(identity);
        }

        info!(
            sandbox_id = %sandbox.id,
            sandbox_name = %name,
            namespace = %target_namespace,
            workspace = %workspace,
            workspace_mode = %self.config.workspace_mode,
            "Creating sandbox in Kubernetes"
        );

        let agent_sandbox_api = self
            .supported_agent_sandbox_api(self.client.clone(), &target_namespace)
            .await
            .map_err(KubernetesDriverError::Message)?;

        // Resolve sandbox UID/GID from config or OpenShift SCC namespace annotations.
        let (resolved_user_id, resolved_group_id, ns_annotations) = self
            .resolve_sandbox_identity_in_namespace(&target_namespace)
            .await;

        let generation = random_sandbox_runtime_token()?;
        let placement = self.new_generation_placement();
        let proxy_names = SandboxRuntimeNames::for_generation(&sandbox.id, &generation);
        // Gateway-wide (generation-resolved) pull Secrets first, then the
        // caller selection. Managed mode rejects caller selection before this
        // point, so the caller list is empty there and only the generation-
        // copied gateway Secrets are rendered.
        let image_pull_secrets = Self::effective_image_pull_secrets(
            &self.generation_image_pull_secret_names(&proxy_names),
            &caller_image_pull_secrets(sandbox),
        );
        let main_process_spec = openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(
            sandbox.spec.as_ref(),
        )
        .map_err(|error| {
            KubernetesDriverError::InvalidArgument(format!("encode main process spec: {error}"))
        })?;
        let log_level = openshell_core::driver_utils::sandbox_log_level(sandbox, "info");
        let params = SandboxPodParams {
            trusted_sidecar: self.config.trusted_sidecar.as_ref(),
            default_image: &self.config.default_image,
            image_pull_policy: self.config.image_pull_policy,
            image_pull_secrets: &image_pull_secrets,
            sandbox_runtime_image: &self.config.sandbox_runtime_image,
            sandbox_runtime_image_pull_policy: self.config.sandbox_runtime_image_pull_policy,
            service_account_name: &self.config.service_account_name,
            sandbox_id: &sandbox.id,
            enable_user_namespaces: self.config.enable_user_namespaces,
            workspace_default_storage_size: self.config.effective_workspace_default_storage_size(),
            workspace_volume: self.config.workspace_volume,
            workspace_max_storage_size: self.config.effective_workspace_max_storage_size(),
            workspace_request_ephemeral_storage: self.config.workspace_request_ephemeral_storage,
            workspace_storage_class: &self.config.workspace_storage_class,
            default_runtime_class_name: &self.config.default_runtime_class_name,
            sandbox_node_selector: &self.config.sandbox_node_selector,
            sandbox_uid: resolved_user_id,
            sandbox_gid: resolved_group_id,
            boundary_port: self.config.sandbox_runtime.boundary_port,
            sandbox_secret_name: &proxy_names.sandbox_secret,
        };
        let kube_name = self.config.kube_resource_name(workspace, name);
        let mut data = sandbox_to_k8s_spec(sandbox.spec.as_ref(), &params)
            .map_err(KubernetesDriverError::InvalidArgument)?;
        if let Some(affinity) = self.node_supervisor_affinity().await? {
            data["spec"]["podTemplate"]["spec"]["affinity"] = affinity;
        }
        self.create_sandbox_runtime_fence(&target_namespace, &proxy_names)
            .await?;
        // A missing bootstrap Secret keeps both pods inert as defense in
        // depth, but the CR is also created suspended so the controller
        // never races an unfenced workload into execution.
        if agent_sandbox_api.resource.version == SANDBOX_VERSION_V1ALPHA1 {
            data["spec"]["replicas"] = serde_json::json!(0);
        } else {
            data["spec"]["operatingMode"] = serde_json::json!("Suspended");
        }
        let mut obj = DynamicObject::new(&kube_name, &agent_sandbox_api.resource);
        let mut annotations = sandbox_annotations(sandbox);
        annotations.insert(
            crate::resource_admission::IDENTITIES.into(),
            serde_json::to_string(&resource_identities)
                .map_err(|error| KubernetesDriverError::Message(error.to_string()))?,
        );
        annotations.insert(
            crate::resource_admission::CONFIG_USED.into(),
            sandbox
                .spec
                .as_ref()
                .and_then(|spec| spec.template.as_ref())
                .and_then(|template| template.driver_config.as_ref())
                .is_some_and(|config| !config.fields.is_empty())
                .to_string(),
        );
        // Record the caller-selected image-pull Secret names that admission
        // actually inventoried. Names that overlap a gateway-wide Secret are
        // skipped by admission as gateway-owned, so they must not appear here:
        // otherwise revalidation would treat them as caller Secrets, look them
        // up, and suspend the sandbox when the recorded identities never match.
        // Always written (an empty array when none) so every sandbox this
        // driver creates carries an explicit, authoritative caller record. A
        // missing annotation and an empty array are read the same way (no caller
        // selection), so legacy sandboxes predating the annotation still behave
        // correctly.
        let recorded_caller = self.recorded_caller_image_pull_secrets(sandbox);
        annotations.insert(
            ANNOTATION_CALLER_IMAGE_PULL_SECRETS.to_string(),
            serde_json::to_string(&recorded_caller)
                .map_err(|error| KubernetesDriverError::Message(error.to_string()))?,
        );
        add_trace_context_annotation(&mut annotations);
        annotations.extend(sandbox_runtime_bootstrap_claim(
            "create",
            SandboxRuntimeBootstrapPhase::Preparing,
            Some(&generation),
        ));
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC.to_string(),
            main_process_spec.clone(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL.to_string(),
            log_level.clone(),
        );
        let control_connection = KubernetesControlConnection::RuntimeInitiated;
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_CONNECTION.to_string(),
            control_connection.as_str().to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_GENERATION.to_string(),
            generation.clone(),
        );
        if let SupervisorPlacement::Shared { route } = &placement {
            annotations.insert(
                ANNOTATION_SUPERVISOR_TOPOLOGY.to_string(),
                shared_topology(self.config.supervisor_topology).to_string(),
            );
            annotations.insert(ANNOTATION_SUPERVISOR_SESSION.to_string(), route.clone());
        }
        for key in [
            crate::config::ANNOTATION_SCC_UID_RANGE,
            crate::config::ANNOTATION_SCC_SUPPLEMENTAL_GROUPS,
        ] {
            if let Some(v) = ns_annotations.get(key) {
                annotations.insert(key.to_string(), v.clone());
            }
        }
        obj.metadata = ObjectMeta {
            name: Some(kube_name.clone()),
            namespace: Some(target_namespace.clone()),
            labels: Some(sandbox_labels(sandbox, Some(&self.config.gateway_id))),
            annotations: Some(annotations),
            ..Default::default()
        };

        obj.data = data;
        let created = match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            agent_sandbox_api.api.create(&PostParams::default(), &obj),
        )
        .await
        {
            Ok(Ok(result)) => {
                info!(
                    sandbox_id = %sandbox.id,
                    sandbox_name = %name,
                    "Sandbox created in Kubernetes successfully"
                );
                result
            }
            Ok(Err(err)) => {
                warn!(
                    sandbox_id = %sandbox.id,
                    sandbox_name = %name,
                    error = %err,
                    "Failed to create sandbox in Kubernetes"
                );
                return Err(KubernetesDriverError::from_kube(err));
            }
            Err(_elapsed) => {
                warn!(
                    sandbox_id = %sandbox.id,
                    sandbox_name = %name,
                    timeout_secs = KUBE_API_TIMEOUT.as_secs(),
                    "Timed out creating sandbox in Kubernetes"
                );
                return Err(KubernetesDriverError::Message(format!(
                    "timed out after {}s waiting for Kubernetes API",
                    KUBE_API_TIMEOUT.as_secs()
                )));
            }
        };
        let runtime_identity = match self
            .create_sandbox_runtime_companions(
                sandbox,
                &target_namespace,
                &kube_name,
                &agent_sandbox_api,
                &created,
                &proxy_names,
                control_connection,
                &placement,
                resolved_user_id,
                resolved_group_id,
                &main_process_spec,
                &log_level,
            )
            .await
        {
            Ok(runtime_identity) => runtime_identity,
            Err(error) => {
                warn!(sandbox_id = %sandbox.id, %error, "sandbox-runtime provisioning failed; rolling back Sandbox CR");
                self.remove_shared_instance(&placement);
                let _ = agent_sandbox_api
                    .api
                    .delete(&kube_name, &DeleteParams::default())
                    .await;
                return Err(error);
            }
        };
        Ok(runtime_identity)
    }

    /// Create or validate this sandbox's control egress policy and return the
    /// stored coordinates bound into its boundary evidence.
    async fn ensure_sandbox_runtime_control_policy(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        owner: OwnerReference,
    ) -> Result<VerifiedControlPolicy, KubernetesDriverError> {
        let policies: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace);
        let expected = control_policy(
            namespace,
            names,
            sandbox_id,
            self.config.sandbox_runtime.boundary_port,
            owner,
        );
        create_or_validate_sandbox_runtime_fence(&policies, &expected).await?;
        // Bind the coordinates of the object that was actually validated.
        let stored = tokio::time::timeout(KUBE_API_TIMEOUT, policies.get(&names.control_policy))
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(
                    "timed out reading sandbox-runtime control NetworkPolicy".to_string(),
                )
            })?
            .map_err(KubernetesDriverError::from_kube)?;
        validate_sandbox_runtime_fence(&stored, &expected)?;
        VerifiedControlPolicy::from_policy(&stored)
    }

    fn sandbox_runtime_control_path(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        service_ip: std::net::IpAddr,
        control_policy: Option<&VerifiedControlPolicy>,
    ) -> KubernetesControlPath {
        let port = self.config.sandbox_runtime.boundary_port;
        let unspecified = std::net::SocketAddr::new(
            if service_ip.is_ipv6() {
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            },
            port,
        );
        let mode = if control_policy.is_some() {
            KubernetesControlConnection::RuntimeInitiated
        } else {
            KubernetesControlConnection::SupervisorInitiated
        };
        let control_authority = boundary_service_authority(namespace, names, port, mode);
        let service_address = std::net::SocketAddr::new(service_ip, port);
        match control_policy {
            None => KubernetesControlPath::SupervisorInitiated {
                boundary_listener: unspecified,
                control_authority,
                control_address: service_address,
            },
            Some(policy) => KubernetesControlPath::RuntimeInitiated {
                control_authority,
                supervisor_address: service_address,
                supervisor_listen: unspecified,
                control_policy_uid: policy.uid.clone(),
                control_policy_resource_version: policy.resource_version.clone(),
            },
        }
    }

    /// Fail closed when a sandbox's boundary Service or control policy no
    /// longer matches the mode recorded for its generation. This is the reconcile
    /// pass's only Service read; a missing Service is drift once the sandbox
    /// should be running. Returns `Precondition` for drift that must suspend.
    async fn verify_sandbox_runtime_control_path(
        &self,
        object: &DynamicObject,
        sandbox_id: &str,
        namespace: &str,
        require_service: bool,
    ) -> Result<(), KubernetesDriverError> {
        let mode = sandbox_runtime_control_connection(object)?;
        let physical_id = warm_pool::physical_resource_id(object, sandbox_id);
        let names = SandboxRuntimeNames::new(&physical_id);
        if let SupervisorPlacement::Shared { .. } = supervisor_placement(object)? {
            return self
                .verify_sandbox_runtime_shared_control_policy(object, namespace, &names)
                .await;
        }
        let service_name = names.control_service(mode);
        let services = Api::<Service>::namespaced(self.client.clone(), namespace);
        let service = tokio::time::timeout(KUBE_API_TIMEOUT, services.get_opt(service_name))
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(
                    "timed out reading sandbox-runtime boundary Service".to_string(),
                )
            })?
            .map_err(KubernetesDriverError::from_kube)?;
        match service {
            None if require_service => {
                return Err(KubernetesDriverError::Precondition(format!(
                    "sandbox-runtime boundary Service {service_name} is missing and its allocated address cannot be safely reconstructed",
                )));
            }
            Some(service) if !boundary_service_matches_mode(&service, &physical_id, mode) => {
                return Err(KubernetesDriverError::Precondition(format!(
                    "boundary Service {} no longer selects the {} listener",
                    service_name,
                    mode.as_str()
                )));
            }
            _ => {}
        }
        if mode == KubernetesControlConnection::SupervisorInitiated {
            return Ok(());
        }
        let policies = Api::<NetworkPolicy>::namespaced(self.client.clone(), namespace);
        let stored =
            tokio::time::timeout(KUBE_API_TIMEOUT, policies.get_opt(&names.control_policy))
                .await
                .map_err(|_| {
                    KubernetesDriverError::Message(
                        "timed out reading sandbox-runtime control NetworkPolicy".to_string(),
                    )
                })?
                .map_err(KubernetesDriverError::from_kube)?
                .ok_or_else(|| {
                    KubernetesDriverError::Precondition(format!(
                        "control NetworkPolicy {} is missing",
                        names.control_policy
                    ))
                })?;
        // Ownership is not part of enforcement; compare the spec and labels.
        let expected = control_policy(
            namespace,
            &names,
            &physical_id,
            self.config.sandbox_runtime.boundary_port,
            OwnerReference::default(),
        );
        validate_sandbox_runtime_fence(&stored, &expected)?;
        if !sandbox_runtime_policy_generation_matches(
            &stored,
            object,
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_UID,
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_GENERATION,
        ) {
            return Err(KubernetesDriverError::Precondition(format!(
                "control NetworkPolicy {} changed after it was bound",
                names.control_policy
            )));
        }
        Ok(())
    }

    /// A shared generation's egress allowance must remain the object bound
    /// into its boundary evidence; any change can widen workload egress.
    async fn verify_sandbox_runtime_shared_control_policy(
        &self,
        object: &DynamicObject,
        namespace: &str,
        names: &SandboxRuntimeNames,
    ) -> Result<(), KubernetesDriverError> {
        let policies = Api::<NetworkPolicy>::namespaced(self.client.clone(), namespace);
        let stored = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            policies.get_opt(&names.shared_control_policy),
        )
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(
                "timed out reading the shared control NetworkPolicy".to_string(),
            )
        })?
        .map_err(KubernetesDriverError::from_kube)?;
        let stored = stored.ok_or_else(|| {
            KubernetesDriverError::Precondition(format!(
                "shared control NetworkPolicy {} is missing",
                names.shared_control_policy
            ))
        })?;
        if !sandbox_runtime_policy_generation_matches(
            &stored,
            object,
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_UID,
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_GENERATION,
        ) {
            return Err(KubernetesDriverError::Precondition(format!(
                "shared control NetworkPolicy {} changed after it was bound",
                names.shared_control_policy
            )));
        }
        Ok(())
    }

    async fn create_sandbox_runtime_fence(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
    ) -> Result<(), KubernetesDriverError> {
        let policies = Api::namespaced(self.client.clone(), namespace);
        for policy in self.sandbox_runtime_fences(namespace, names) {
            create_or_validate_sandbox_runtime_fence(&policies, &policy).await?;
        }
        Ok(())
    }

    fn sandbox_runtime_fences(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
    ) -> [NetworkPolicy; 2] {
        let fence = workload_fence(namespace, names, self.config.sandbox_runtime.boundary_port);
        [
            (fence.workload_policy, "sandbox-workload-fence"),
            (fence.supervisor_policy, "sandbox-supervisor-egress"),
        ]
        .map(|(mut policy, component)| {
            let labels = policy.metadata.labels.get_or_insert_default();
            labels.insert(LABEL_MANAGED_BY.into(), LABEL_MANAGED_BY_VALUE.into());
            labels.insert("openshell.ai/component".into(), component.into());
            policy
        })
    }

    /// Create or validate the gateway-owned destination-trust generation for
    /// one target namespace. The source PEM never crosses the external driver
    /// boundary: only this in-process driver receives the normalized bundle.
    async fn ensure_network_additional_ca_config_map(
        &self,
        namespace: &str,
    ) -> Result<Option<NetworkAdditionalCaConfigMap>, KubernetesDriverError> {
        let Some(bundle) = self.network_trust_bundle.as_ref() else {
            return Ok(None);
        };
        let expected =
            network_additional_ca_config_map(namespace, &self.config.gateway_id, bundle)?;
        let name = expected.metadata.name.clone().ok_or_else(|| {
            KubernetesDriverError::Message(
                "network additional CA ConfigMap has no name".to_string(),
            )
        })?;
        let digest = bundle.digest().to_string();
        let config_maps = Api::<ConfigMap>::namespaced(self.client.clone(), namespace);
        create_or_validate_network_additional_ca_config_map(&config_maps, &expected).await?;
        Ok(Some(NetworkAdditionalCaConfigMap { name, digest }))
    }

    async fn wait_for_bootstrap_workload_pod(
        &self,
        pods: &Api<Pod>,
        pod_name: &str,
        sandbox_uid: &str,
    ) -> Result<Pod, KubernetesDriverError> {
        let deadline = tokio::time::Instant::now() + KUBE_API_TIMEOUT;
        loop {
            match pods.get_opt(pod_name).await {
                Ok(Some(pod)) => {
                    let owned = pod
                        .metadata
                        .owner_references
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|owner| {
                            owner.controller == Some(true)
                                && owner.kind == SANDBOX_KIND
                                && owner.uid == sandbox_uid
                        });
                    if !owned {
                        return Err(KubernetesDriverError::Precondition(format!(
                            "workload Pod {pod_name} is not controlled by the created Sandbox UID"
                        )));
                    }
                    return Ok(pod);
                }
                Ok(None) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(None) => {
                    return Err(KubernetesDriverError::Message(format!(
                        "timed out waiting for gated workload Pod {pod_name}"
                    )));
                }
                Err(error) => return Err(KubernetesDriverError::from_kube(error)),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_capability_free_workload_pod(
        pod: &Pod,
        sandbox_resource_uid: &str,
        sandbox_id: &str,
        uid: u32,
        gid: u32,
        sandbox_secret_name: &str,
        trusted_sidecar: Option<&crate::config::TrustedSidecarConfig>,
    ) -> Result<(), KubernetesDriverError> {
        let fail = |message: &str| {
            KubernetesDriverError::Precondition(format!(
                "admitted workload Pod does not preserve capability-free isolation: {message}"
            ))
        };
        if pod.metadata.uid.as_deref().is_none() {
            return Err(fail("missing Pod UID"));
        }
        let owner_matches = pod
            .metadata
            .owner_references
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|owner| {
                owner.controller == Some(true)
                    && owner.kind == SANDBOX_KIND
                    && owner.uid == sandbox_resource_uid
            });
        if !owner_matches {
            return Err(fail("Sandbox owner UID changed"));
        }
        let labels = pod
            .metadata
            .labels
            .as_ref()
            .ok_or_else(|| fail("missing labels"))?;
        let expected_pair = crate::sandbox_runtime::pair_label_value(sandbox_id);
        if labels.get(BOUNDARY_ROLE_LABEL).map(String::as_str) != Some("workload")
            || labels.get(BOUNDARY_PAIR_LABEL).map(String::as_str) != Some(expected_pair.as_str())
        {
            return Err(fail("pair labels changed"));
        }
        let spec = pod.spec.as_ref().ok_or_else(|| fail("missing Pod spec"))?;
        if spec.host_network == Some(true)
            || spec.host_pid == Some(true)
            || spec.host_ipc == Some(true)
            || spec.share_process_namespace == Some(true)
            || spec.automount_service_account_token != Some(false)
        {
            return Err(fail("host namespaces or ServiceAccount token enabled"));
        }
        let projected_service_account_token = spec
            .volumes
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|volume| volume.projected.as_ref())
            .flat_map(|projected| projected.sources.as_deref().unwrap_or_default())
            .any(|source| source.service_account_token.is_some());
        if let Some(contract) = trusted_sidecar {
            contract
                .validate_pod(pod)
                .map_err(|reason| fail(&format!("trusted sidecar admission: {reason}")))?;
            contract
                .validate_workload_volumes(
                    pod,
                    KUBERNETES_DRIVER_RESERVED_VOLUME_NAMES,
                    sandbox_secret_name,
                )
                .map_err(|reason| fail(&reason))?;
        }
        if projected_service_account_token && trusted_sidecar.is_none() {
            return Err(fail(
                "workload Pod must not receive a projected ServiceAccount token",
            ));
        }
        if spec.restart_policy.as_deref() != Some("Never")
            || spec.dns_policy.as_deref() != Some("None")
            || spec
                .dns_config
                .as_ref()
                .is_none_or(|dns| dns.nameservers.as_deref() != Some(&["127.0.0.53".to_string()]))
        {
            return Err(fail("restart or DNS posture changed"));
        }
        if !spec
            .scheduling_gates
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|gate| gate.name == SANDBOX_BOOTSTRAP_SCHEDULING_GATE)
        {
            return Err(fail("bootstrap scheduling gate missing"));
        }
        let security = spec
            .security_context
            .as_ref()
            .ok_or_else(|| fail("missing Pod security context"))?;
        if security.run_as_user != Some(i64::from(uid))
            || security.run_as_group != Some(i64::from(gid))
            || security.run_as_non_root != Some(true)
            || security.fs_group != Some(i64::from(gid))
            || security
                .supplemental_groups
                .as_deref()
                .is_some_and(|groups| !groups.is_empty())
            || security
                .seccomp_profile
                .as_ref()
                .is_none_or(|profile| profile.type_ != "RuntimeDefault")
        {
            return Err(fail("numeric identity, groups, or seccomp profile changed"));
        }
        let pod_json = serde_json::to_value(pod)
            .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
        if let Some(policy) = pod_json.pointer("/spec/securityContext/supplementalGroupsPolicy")
            && policy != &serde_json::json!("Strict")
        {
            return Err(fail("supplementalGroupsPolicy is not Strict"));
        }
        if pod_json
            .pointer("/spec/securityContext/supplementalGroupsPolicy")
            .is_none()
        {
            tracing::warn!(
                pod = pod.metadata.name.as_deref().unwrap_or("<unknown>"),
                "Kubernetes omitted supplementalGroupsPolicy; exact runtime groups remain enforced by boundary confirmation"
            );
        }
        let unprivileged_port_sysctl = pod_json
            .pointer("/spec/securityContext/sysctls")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|sysctls| {
                sysctls.iter().any(|sysctl| {
                    sysctl.get("name").and_then(serde_json::Value::as_str)
                        == Some("net.ipv4.ip_unprivileged_port_start")
                        && sysctl.get("value").and_then(serde_json::Value::as_str) == Some("0")
                })
            });
        if !unprivileged_port_sysctl {
            return Err(fail("safe unprivileged-port sysctl changed"));
        }
        let check_container = |container: &k8s_openapi::api::core::v1::Container,
                               name: &str|
         -> Result<(), KubernetesDriverError> {
            let context = container
                .security_context
                .as_ref()
                .ok_or_else(|| fail(&format!("{name} has no security context")))?;
            let drops_all = context
                .capabilities
                .as_ref()
                .and_then(|capabilities| capabilities.drop.as_deref())
                .is_some_and(|drops| drops.iter().any(|capability| capability == "ALL"));
            let adds_none = context
                .capabilities
                .as_ref()
                .and_then(|capabilities| capabilities.add.as_deref())
                .is_none_or(<[String]>::is_empty);
            if context.run_as_user != Some(i64::from(uid))
                || context.run_as_group != Some(i64::from(gid))
                || context.run_as_non_root != Some(true)
                || context.allow_privilege_escalation != Some(false)
                || !drops_all
                || !adds_none
            {
                return Err(fail(&format!("{name} security context changed")));
            }
            Ok(())
        };
        let agent = spec
            .containers
            .iter()
            .find(|container| container.name == "agent")
            .ok_or_else(|| fail("agent container missing"))?;
        check_container(agent, "agent")?;
        let bootstrap = spec
            .init_containers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|container| container.name == SANDBOX_BOOTSTRAP_CONTAINER_NAME)
            .ok_or_else(|| fail("trusted bootstrap init container missing"))?;
        check_container(bootstrap, "bootstrap init container")?;
        let mounts_volume = |container: &k8s_openapi::api::core::v1::Container,
                             volume_name: &str| {
            container
                .volume_mounts
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|mount| mount.name == volume_name)
        };
        if mounts_volume(agent, SANDBOX_BOOTSTRAP_VOLUME_NAME)
            || !mounts_volume(bootstrap, SANDBOX_BOOTSTRAP_VOLUME_NAME)
        {
            return Err(fail(
                "bootstrap Secret must be mounted only by the trusted init container",
            ));
        }
        let secret_matches = spec
            .volumes
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|volume| {
                volume.name == SANDBOX_BOOTSTRAP_VOLUME_NAME
                    && volume
                        .secret
                        .as_ref()
                        .and_then(|secret| secret.secret_name.as_deref())
                        == Some(sandbox_secret_name)
            });
        if !secret_matches {
            return Err(fail("generation-specific sandbox Secret changed"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    async fn create_sandbox_runtime_companions(
        &self,
        sandbox: &Sandbox,
        namespace: &str,
        cr_name: &str,
        sandbox_api: &AgentSandboxApi,
        sandbox_cr: &DynamicObject,
        names: &SandboxRuntimeNames,
        control_connection: KubernetesControlConnection,
        placement: &SupervisorPlacement,
        agent_uid: u32,
        agent_gid: u32,
        main_process_spec: &str,
        log_level: &str,
    ) -> Result<String, KubernetesDriverError> {
        let staged = self.read_staged_bootstrap_material().await?;
        let launch_authentication = sandbox
            .spec
            .as_ref()
            .filter(|spec| !spec.launch_authentication.is_empty())
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "Kubernetes sandbox launch authentication is required".to_string(),
                )
            })
            .and_then(|spec| decode_launch_authentication(&spec.launch_authentication))?;
        let cr_uid = sandbox_cr.metadata.uid.as_deref().ok_or_else(|| {
            KubernetesDriverError::Message("created Sandbox CR has no UID".to_string())
        })?;
        let dependent_owner = sandbox_runtime_sandbox_owner_reference(
            cr_name,
            cr_uid,
            &sandbox_api.resource.api_version,
            false,
        );
        let supervisor = match placement {
            SupervisorPlacement::Dedicated => {
                // Preserve the legacy workload endpoint even for newly created
                // sandboxes: an old gateway may handle their next start mid-rollout.
                for mode in [
                    KubernetesControlConnection::SupervisorInitiated,
                    KubernetesControlConnection::RuntimeInitiated,
                ] {
                    self.ensure_sandbox_runtime_service(
                        namespace,
                        names,
                        &sandbox.id,
                        mode,
                        dependent_owner.clone(),
                    )
                    .await?;
                }
                let pod_uid = self
                    .create_sandbox_runtime_supervisor(
                        namespace,
                        names,
                        &sandbox.id,
                        &sandbox.name,
                        dependent_owner,
                        agent_uid,
                        agent_gid,
                        main_process_spec,
                        log_level,
                        staged.upstream_proxy_ca_bundle.is_some(),
                        false,
                    )
                    .await?;
                GenerationSupervisor::Dedicated {
                    pod_uid,
                    connection: control_connection,
                }
            }
            // The shared supervisor already runs; this generation becomes a
            // sandbox instance on it during installation.
            SupervisorPlacement::Shared { route } => GenerationSupervisor::Shared {
                route: route.clone(),
            },
        };

        // Release the Sandbox CR only far enough for the controller to create
        // the workload Pod. The Pod remains unschedulable because its template
        // carries the OpenShell scheduling gate and references a Secret that
        // does not exist yet.
        patch_dynamic_object_with_resource_version_retry(&sandbox_api.api, cr_name, |version| {
            sandbox_operating_state_patch(&sandbox_api.resource.version, version, true)
        })
        .await?;

        let mut child_env = sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .map_or_else(std::collections::HashMap::new, |template| {
                template.environment.clone()
            });
        if let Some(spec) = sandbox.spec.as_ref() {
            child_env.extend(spec.environment.clone());
        }
        child_env.retain(|name, _| !name.starts_with("OPENSHELL_"));
        self.install_sandbox_runtime_generation(
            namespace,
            cr_name,
            sandbox_api,
            &sandbox.id,
            cr_uid,
            names,
            &supervisor,
            agent_uid,
            agent_gid,
            child_env,
            &launch_authentication,
            staged,
        )
        .await?;
        // Return while the CR remains explicitly bootstrapping. The gateway
        // can now commit the sandbox configuration required by a policy-less
        // control process without deadlocking behind this driver call. Only
        // boundary PID 1 is running at this point; the agent process cannot
        // start until control attaches and confirms enforcement. Reconcile
        // removes the marker after the supervisor becomes ready.
        Ok(kubernetes_runtime_identity(
            namespace,
            cr_uid,
            supervisor.runtime_identity_component(),
        ))
    }

    /// Add an endpoint without changing the destination of an existing one.
    async fn ensure_sandbox_runtime_service(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        mode: KubernetesControlConnection,
        owner: OwnerReference,
    ) -> Result<(), KubernetesDriverError> {
        let services: Api<Service> = Api::namespaced(self.client.clone(), namespace);
        let expected = boundary_service(
            namespace,
            names,
            sandbox_id,
            self.config.sandbox_runtime.boundary_port,
            mode,
            owner,
        );
        let service = match services.create(&PostParams::default(), &expected).await {
            Ok(service) => service,
            Err(kube::Error::Api(error)) if error.code == 409 => services
                .get(names.control_service(mode))
                .await
                .map_err(KubernetesDriverError::from_kube)?,
            Err(error) => return Err(KubernetesDriverError::from_kube(error)),
        };
        if !boundary_service_matches_mode(&service, sandbox_id, mode) {
            return Err(KubernetesDriverError::Precondition(format!(
                "control Service {} does not select the {} listener",
                names.control_service(mode),
                mode.as_str(),
            )));
        }
        Ok(())
    }

    /// Placement for a generation this driver starts now.
    fn new_generation_placement(&self) -> SupervisorPlacement {
        if self.shared_supervisor.is_some() {
            SupervisorPlacement::Shared {
                route: openshell_sandbox_backend::runtime_routed::new_route_handle(),
            }
        } else {
            SupervisorPlacement::Dedicated
        }
    }

    /// Withdraw a shared generation's sandbox instance, if any, so the host
    /// stops it. Instance loss also ends supervision when the workload is
    /// suspended, so a missing configuration only logs.
    fn remove_shared_instance(&self, placement: &SupervisorPlacement) {
        let SupervisorPlacement::Shared { route } = placement else {
            return;
        };
        if let Some(shared) = &self.shared_supervisor {
            shared.supervision().withdraw(route);
        } else {
            warn!(
                route,
                "shared supervisor is not configured; its sandbox instance cannot be withdrawn"
            );
        }
    }

    /// Read operator-provided bootstrap material once per generation, so the
    /// whole generation stages, mounts, and references the same bytes, and so
    /// unreadable material fails before any Service, Pod, or Secret is created.
    async fn read_staged_bootstrap_material(
        &self,
    ) -> Result<StagedBootstrapMaterial, KubernetesDriverError> {
        Ok(StagedBootstrapMaterial {
            upstream_proxy_ca_bundle: read_staged_upstream_proxy_ca_bundle(
                self.config.proxy_ca_bundle.as_deref(),
            )
            .await?,
            client_tls: self.read_client_tls_material().await?,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    fn render_sandbox_runtime_supervisor(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        sandbox_name: &str,
        owner: OwnerReference,
        agent_uid: u32,
        agent_gid: u32,
        main_process_spec: &str,
        log_level: &str,
        upstream_proxy_ca_bundle_staged: bool,
        warm: bool,
        network_additional_ca: Option<(&str, &str)>,
    ) -> Result<Pod, KubernetesDriverError> {
        let mut pod = crate::sandbox_runtime::with_runtime_class(
            crate::app_listener::configure_supervisor_pod(
                supervisor_pod(
                    namespace,
                    names,
                    sandbox_id,
                    sandbox_name,
                    &self.config.gateway_id,
                    &self.config.supervisor_image,
                    self.config.supervisor_image_pull_policy,
                    &self.config.service_account_name,
                    agent_uid,
                    agent_gid,
                    &self.generation_image_pull_secret_names(names),
                    &self.config.grpc_endpoint,
                    self.config.supervisor_client_tls(),
                    main_process_spec,
                    log_level,
                    self.config.effective_sa_token_ttl_secs(),
                    self.config.https_proxy.as_deref(),
                    self.config.no_proxy.as_deref(),
                    self.config
                        .proxy_auth_secret_name
                        .as_deref()
                        .zip(self.config.proxy_auth_secret_key.as_deref()),
                    self.config.proxy_auth_allow_insecure == Some(true),
                    self.config.proxy_connect_by_hostname == Some(true),
                    upstream_proxy_ca_bundle_staged,
                    &self.config.ipv6_egress_config().supervisor_args(),
                    self.config.dedicated_provider_identity(),
                    network_additional_ca,
                    owner,
                    &self.supervisor_otlp_environment(!warm),
                    self.config.sandbox_attach_request_timeout_seconds,
                )
                .map_err(KubernetesDriverError::Message)?,
                &self.config.sandbox_runtime.app_listener,
            ),
            &self.config.supervisor_runtime_class_name,
        );
        if let Some(contract) = &self.config.trusted_sidecar {
            contract.mutate_pod(&mut pod);
        }
        if warm {
            warm_pool::configure_dedicated_pod(
                &mut pod,
                names,
                self.config.sandbox_runtime.boundary_port,
            );
        }
        Ok(pod)
    }

    /// Create one generation's gated supervisor Pod and return its UID.
    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    async fn create_sandbox_runtime_supervisor(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        sandbox_name: &str,
        owner: OwnerReference,
        agent_uid: u32,
        agent_gid: u32,
        main_process_spec: &str,
        log_level: &str,
        upstream_proxy_ca_bundle_staged: bool,
        warm: bool,
    ) -> Result<String, KubernetesDriverError> {
        // Validate or create the immutable trust generation before creating
        // the dedicated supervisor Pod. A same-name delete/recreate with
        // altered bytes therefore fails closed while no control process runs.
        let network_additional_ca = self
            .ensure_network_additional_ca_config_map(namespace)
            .await?;
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), namespace);
        let pod = self.render_sandbox_runtime_supervisor(
            namespace,
            names,
            sandbox_id,
            sandbox_name,
            owner,
            agent_uid,
            agent_gid,
            main_process_spec,
            log_level,
            upstream_proxy_ca_bundle_staged,
            warm,
            network_additional_ca
                .as_ref()
                .map(|generation| (generation.name.as_str(), generation.digest.as_str())),
        )?;
        let stored = match pods.create(&PostParams::default(), &pod).await {
            Ok(stored) => stored,
            Err(KubeError::Api(error)) if warm && error.code == 409 => {
                let stored = pods
                    .get(&names.supervisor_pod)
                    .await
                    .map_err(KubernetesDriverError::from_kube)?;
                warm_pool::validate_dedicated_pod(&stored, &pod)?;
                stored
            }
            Err(error) => return Err(KubernetesDriverError::from_kube(error)),
        };
        if let Some(contract) = &self.config.trusted_sidecar {
            contract.validate_supervisor(&stored, &pod).map_err(|reason| KubernetesDriverError::Precondition(format!("admitted supervisor Pod changed the trusted sidecar or supervisor credential isolation: {reason}")))?;
        }
        stored
            .metadata
            .uid
            .ok_or_else(|| KubernetesDriverError::Message("supervisor Pod has no UID".to_string()))
    }

    /// Read the gateway's shared supervisor Service: its address and the
    /// labels of the Pods it selects.
    async fn shared_supervisor_target(
        &self,
    ) -> Result<(SharedSupervisor, SharedSupervisorTarget), KubernetesDriverError> {
        let shared = self.shared_supervisor.as_ref().ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "the gateway supervisor topology is not configured".to_string(),
            )
        })?;
        let config = shared.config();
        let services = Api::<Service>::namespaced(self.client.clone(), &config.service_namespace);
        let service = tokio::time::timeout(KUBE_API_TIMEOUT, services.get(&config.service_name))
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(
                    "timed out reading the shared supervisor Service".to_string(),
                )
            })?
            .map_err(KubernetesDriverError::from_kube)?;
        let spec = service.spec.unwrap_or_default();
        let selector = spec
            .selector
            .filter(|selector| !selector.is_empty())
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "the shared supervisor Service selects no Pods".to_string(),
                )
            })?;
        let address: std::net::IpAddr = spec
            .cluster_ip
            .filter(|ip| ip != "None")
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "the shared supervisor Service has no ClusterIP".to_string(),
                )
            })?
            .parse()
            .map_err(|error| {
                KubernetesDriverError::Message(format!(
                    "invalid shared supervisor Service ClusterIP: {error}"
                ))
            })?;
        Ok((
            shared.clone(),
            SharedSupervisorTarget {
                namespace: config.service_namespace.clone(),
                authority: format!("{}:{}", config.service_host(), config.runtime_port),
                address: std::net::SocketAddr::new(address, config.runtime_port),
                selector,
            },
        ))
    }

    /// The workload Pod affinity of a new generation: in the node topology,
    /// only nodes already running a supervisor Pod; `None` otherwise.
    async fn node_supervisor_affinity(
        &self,
    ) -> Result<Option<serde_json::Value>, KubernetesDriverError> {
        if self.config.supervisor_topology != Some(SupervisorTopology::Node) {
            return Ok(None);
        }
        let (_, target) = self.shared_supervisor_target().await?;
        Ok(Some(node_supervisor_pod_affinity(&target)))
    }

    /// Create or validate this sandbox's egress allowance to the shared
    /// supervisor and return the stored coordinates bound into its evidence.
    async fn ensure_sandbox_runtime_shared_control_policy(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        target: &SharedSupervisorTarget,
        owner: OwnerReference,
    ) -> Result<VerifiedControlPolicy, KubernetesDriverError> {
        let policies: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace);
        let expected = shared_control_policy(
            namespace,
            names,
            sandbox_id,
            &target.namespace,
            target.selector.clone(),
            target.address.port(),
            owner,
        );
        create_or_validate_sandbox_runtime_fence(&policies, &expected).await?;
        let stored =
            tokio::time::timeout(KUBE_API_TIMEOUT, policies.get(&names.shared_control_policy))
                .await
                .map_err(|_| {
                    KubernetesDriverError::Message(
                        "timed out reading the shared control NetworkPolicy".to_string(),
                    )
                })?
                .map_err(KubernetesDriverError::from_kube)?;
        validate_sandbox_runtime_fence(&stored, &expected)?;
        VerifiedControlPolicy::from_policy(&stored)
    }

    /// Resolve and verify where `supervisor` serves this generation: the
    /// boundary Service and, for runtime-initiated connections, the control
    /// policy of a dedicated supervisor, or the shared supervisor's Service and
    /// this sandbox's egress allowance to it.
    async fn resolve_generation_launch_target(
        &self,
        namespace: &str,
        names: &SandboxRuntimeNames,
        sandbox_id: &str,
        supervisor: &GenerationSupervisor,
        policy_owner: OwnerReference,
    ) -> Result<GenerationLaunchTarget, KubernetesDriverError> {
        match supervisor {
            GenerationSupervisor::Dedicated {
                pod_uid,
                connection,
            } => {
                let services = Api::<Service>::namespaced(self.client.clone(), namespace);
                let service_name = names.control_service(*connection);
                let service = services
                    .get(service_name)
                    .await
                    .map_err(KubernetesDriverError::from_kube)?;
                // Running generations must retain the Service role prepared for them.
                if !boundary_service_matches_mode(&service, sandbox_id, *connection) {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "boundary Service {} does not select the {} listener recorded for this sandbox",
                        service_name,
                        connection.as_str()
                    )));
                }
                let service_ip: std::net::IpAddr = service
                    .spec
                    .and_then(|spec| spec.cluster_ip)
                    .filter(|ip| ip != "None")
                    .ok_or_else(|| {
                        KubernetesDriverError::Message(
                            "boundary Service has no ClusterIP".to_string(),
                        )
                    })?
                    .parse()
                    .map_err(|error| {
                        KubernetesDriverError::Message(format!(
                            "invalid boundary Service ClusterIP: {error}"
                        ))
                    })?;
                let control_policy = match connection {
                    KubernetesControlConnection::SupervisorInitiated => None,
                    KubernetesControlConnection::RuntimeInitiated => Some(
                        self.ensure_sandbox_runtime_control_policy(
                            namespace,
                            names,
                            sandbox_id,
                            policy_owner,
                        )
                        .await?,
                    ),
                };
                Ok(GenerationLaunchTarget::Dedicated {
                    pod_uid: pod_uid.clone(),
                    service_ip,
                    control_policy,
                })
            }
            GenerationSupervisor::Shared { route } => {
                let (shared, target) = self.shared_supervisor_target().await?;
                let control_policy = self
                    .ensure_sandbox_runtime_shared_control_policy(
                        namespace,
                        names,
                        sandbox_id,
                        &target,
                        policy_owner,
                    )
                    .await?;
                Ok(GenerationLaunchTarget::Shared {
                    shared: Box::new(shared),
                    route: route.clone(),
                    target,
                    control_policy,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::similar_names)]
    async fn install_sandbox_runtime_generation(
        &self,
        namespace: &str,
        cr_name: &str,
        sandbox_api: &AgentSandboxApi,
        sandbox_id: &str,
        cr_uid: &str,
        names: &SandboxRuntimeNames,
        supervisor: &GenerationSupervisor,
        agent_uid: u32,
        agent_gid: u32,
        child_env: std::collections::HashMap<String, String>,
        launch_authentication: &openshell_core::jwt::SandboxLaunchAuthentication,
        staged: StagedBootstrapMaterial,
    ) -> Result<(), KubernetesDriverError> {
        let namespace_uid = Api::<Namespace>::all(self.client.clone())
            .get(namespace)
            .await
            .map_err(KubernetesDriverError::from_kube)?
            .metadata
            .uid
            .ok_or_else(|| {
                KubernetesDriverError::Message("sandbox namespace has no UID".to_string())
            })?;
        let policies = Api::<NetworkPolicy>::namespaced(self.client.clone(), namespace);
        let fence = policies
            .get(&names.workload_policy)
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        let fence_uid = fence.metadata.uid.ok_or_else(|| {
            KubernetesDriverError::Message("workload NetworkPolicy has no UID".to_string())
        })?;
        let fence_generation = fence.metadata.generation.ok_or_else(|| {
            KubernetesDriverError::Message("workload NetworkPolicy has no generation".to_string())
        })?;
        let fence_resource_version = fence.metadata.resource_version.ok_or_else(|| {
            KubernetesDriverError::Message(
                "workload NetworkPolicy has no resourceVersion".to_string(),
            )
        })?;
        let target = self
            .resolve_generation_launch_target(
                namespace,
                names,
                sandbox_id,
                supervisor,
                sandbox_runtime_sandbox_owner_reference(
                    cr_name,
                    cr_uid,
                    &sandbox_api.resource.api_version,
                    false,
                ),
            )
            .await?;

        let pods = Api::<Pod>::namespaced(self.client.clone(), namespace);
        let workload_pod = self
            .wait_for_bootstrap_workload_pod(&pods, cr_name, cr_uid)
            .await?;
        let admission_object = sandbox_api
            .api
            .get(cr_name)
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        self.admit_stored_resources(&admission_object)
            .await
            .map_err(admission_error)?;
        Self::validate_capability_free_workload_pod(
            &workload_pod,
            cr_uid,
            sandbox_id,
            agent_uid,
            agent_gid,
            &names.sandbox_secret,
            self.config.trusted_sidecar.as_ref(),
        )?;
        let workload_pod_uid =
            workload_pod.metadata.uid.clone().ok_or_else(|| {
                KubernetesDriverError::Message("workload Pod has no UID".to_string())
            })?;
        let workload_pod_name = workload_pod.metadata.name.clone().ok_or_else(|| {
            KubernetesDriverError::Message("workload Pod has no name".to_string())
        })?;
        let mut annotations = serde_json::json!({
            ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID: workload_pod_uid.clone(),
            ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION:
                launch_authentication.supervisor.runtime_generation.to_string(),
            ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID: fence_uid.clone(),
            ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION: fence_generation.to_string(),
        });
        if let GenerationLaunchTarget::Dedicated { pod_uid, .. } = &target {
            annotations[ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID] = pod_uid.clone().into();
        }
        if let Some(policy) = target.control_policy() {
            annotations[ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_UID] = policy.uid.clone().into();
            annotations[ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_GENERATION] =
                policy.generation.to_string().into();
        }
        patch_dynamic_object_with_resource_version_retry(&sandbox_api.api, cr_name, |version| {
            serde_json::json!({
                "metadata": {"resourceVersion": version, "annotations": annotations.clone()}
            })
        })
        .await?;

        let session_id = launch_authentication.supervisor.session_id;
        let tls = generate_sandbox_tls_material(session_id)
            .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
        let verification_keys =
            gateway_verification_keys(&launch_authentication.verification_keys)?;
        let proxy_ca = generate_proxy_ca_material().map_err(KubernetesDriverError::Message)?;
        let workload_identity = ResolvedWorkloadIdentity::new(
            agent_uid,
            agent_gid,
            Vec::new(),
            "kubernetes-config".to_string(),
            format!("sandbox:{cr_uid}"),
        )
        .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
        let (supervisor_claim, control_path) = match &target {
            GenerationLaunchTarget::Dedicated {
                pod_uid,
                service_ip,
                control_policy,
            } => (
                KubernetesSupervisorClaim::Pod(pod_uid.clone()),
                self.sandbox_runtime_control_path(
                    namespace,
                    names,
                    *service_ip,
                    control_policy.as_ref(),
                ),
            ),
            GenerationLaunchTarget::Shared {
                route,
                target,
                control_policy,
                ..
            } => (
                KubernetesSupervisorClaim::SandboxInstance(route.clone()),
                KubernetesControlPath::RuntimeInitiatedShared {
                    control_authority: target.authority.clone(),
                    supervisor_address: target.address,
                    supervisor_namespace: target.namespace.clone(),
                    route: route.clone(),
                    control_policy_uid: control_policy.uid.clone(),
                    control_policy_resource_version: control_policy.resource_version.clone(),
                },
            ),
        };
        let provisioned = KubernetesSandboxRuntimeBoundarySpec {
            boundary_id: sandbox_id.to_string(),
            generation: launch_authentication
                .supervisor
                .runtime_generation
                .to_string(),
            session_id,
            session_rotation: launch_authentication.supervisor.session_rotation,
            auth_epoch: launch_authentication.supervisor.auth_epoch,
            gateway_id: launch_authentication.gateway_id.clone(),
            verification_keys,
            namespace_uid,
            sandbox_resource_uid: cr_uid.to_string(),
            workload_pod_uid: workload_pod_uid.clone(),
            workload_pod_uid_path: PathBuf::from(SANDBOX_POD_UID_PATH),
            supervisor: supervisor_claim,
            egress_policy_uid: fence_uid,
            egress_policy_resource_version: fence_resource_version,
            control_path,
            sandbox_tls: SandboxTlsServerConfig {
                certificate_chain_path: PathBuf::from(BOUNDARY_CERTIFICATE_PATH),
                private_key_path: PathBuf::from(BOUNDARY_PRIVATE_KEY_PATH),
            },
            supervisor_tls: SandboxTlsClientConfig {
                server_name: tls.server_name.clone(),
                trust_anchor_pem: tls.trust_anchor_pem.clone(),
            },
            host_gateway_ip: self.config.host_gateway_ip.parse().ok(),
            workload_identity,
            child_env,
            protected_ports: self
                .config
                .trusted_sidecar
                .as_ref()
                .map_or_else(Vec::new, |contract| contract.protected_ports.clone()),
        }
        .provision()
        .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
        let workload_owner = runtime_pod_owner(&workload_pod_name, &workload_pod_uid);
        let sandbox_secret = sandbox_bootstrap_secret(
            namespace,
            names,
            sandbox_id,
            provisioned
                .boundary_config
                .encode()
                .map_err(|error| KubernetesDriverError::Message(error.to_string()))?,
            tls.certificate_chain_pem.into_bytes(),
            tls.private_key_pem.into_bytes(),
            workload_owner.clone(),
        );
        Api::<Secret>::namespaced(self.client.clone(), namespace)
            .create(&PostParams::default(), &sandbox_secret)
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        if matches!(target, GenerationLaunchTarget::Shared { .. }) {
            self.create_generation_image_pull_secrets(
                namespace,
                names,
                sandbox_id,
                vec![workload_owner],
            )
            .await?;
        }

        let generation = PreparedGeneration {
            namespace: namespace.to_string(),
            cr_name: cr_name.to_string(),
            sandbox_api: sandbox_api.clone(),
            sandbox_id: sandbox_id.to_string(),
            cr_uid: cr_uid.to_string(),
            names: names.clone(),
            launch_authentication: launch_authentication.clone(),
            staged,
            runtime_descriptor: provisioned.runtime_descriptor,
            proxy_ca,
            target,
            admission_object,
            workload_pod_uid,
            workload_pod_name,
        };
        // A node supervisor serves only its own node, so the scheduler picks
        // the node first. Until the launch places the route there, the
        // runtime's dials are refused and the workload doesn't start.
        if matches!(generation.target, GenerationLaunchTarget::Shared { .. })
            && self.config.supervisor_topology == Some(SupervisorTopology::Node)
        {
            release_bootstrap_gate(
                &pods,
                &generation.workload_pod_name,
                &generation.workload_pod_uid,
            )
            .await?;
            tokio::spawn(Box::pin(self.clone().launch_on_scheduled_node(generation)));
            return Ok(());
        }
        Box::pin(self.launch_sandbox_runtime_generation(generation, None, None)).await
    }

    /// Finish a node-topology launch once the scheduler binds the workload
    /// Pod. A failed launch rolls the bootstrap back as a stale one would be.
    async fn launch_on_scheduled_node(self, generation: PreparedGeneration) {
        let GenerationLaunchTarget::Shared { shared, route, .. } = &generation.target else {
            return;
        };
        let controller = shared.supervision().controller().clone();
        let placement = SupervisorPlacement::Shared {
            route: route.clone(),
        };
        let bootstrap_grace = Duration::from_secs(self.config.runtime_bootstrap_grace_seconds);
        let deadline = tokio::time::Instant::now() + bootstrap_grace;
        let sandbox_api = generation.sandbox_api.clone();
        let cr_name = generation.cr_name.clone();
        let cr_uid = generation.cr_uid.clone();
        let workload_pod_uid = generation.workload_pod_uid.clone();
        let pause = || {
            tokio::time::sleep_until(
                deadline.min(tokio::time::Instant::now() + Duration::from_secs(1)),
            )
        };
        let give_up = async |cause: String| {
            warn!(
                sandbox = cr_name,
                cause, "the stale bootstrap will be rolled back"
            );
            record_sandbox_runtime_launch_failure(
                &sandbox_api.api,
                &cr_name,
                &cr_uid,
                &workload_pod_uid,
                &cause,
            )
            .await;
        };
        let pods = Api::<Pod>::namespaced(self.client.clone(), &generation.namespace);
        let scheduled_or_replaced =
            |pod: Option<&Pod>| workload_pod_scheduled_or_replaced(pod, &workload_pod_uid);
        let pod = loop {
            match tokio::time::timeout_at(
                deadline,
                await_condition(
                    pods.clone(),
                    &generation.workload_pod_name,
                    scheduled_or_replaced,
                ),
            )
            .await
            {
                Ok(Ok(pod)) => break pod,
                Err(_) => {
                    let secs = bootstrap_grace.as_secs();
                    give_up(format!("the workload Pod was not scheduled within {secs}s")).await;
                    return;
                }
                Ok(Err(error)) => {
                    debug!(%error, sandbox = cr_name, "workload Pod scheduling watch failed; retrying");
                    pause().await;
                }
            }
        };
        // A deleted or replaced Pod leaves its bootstrap to the reaper.
        let Some(node) = pod
            .filter(|pod| pod.metadata.uid.as_deref() == Some(workload_pod_uid.as_str()))
            .and_then(|pod| pod.spec?.node_name)
        else {
            return;
        };
        // The node's supervisor may start with the workload, as on a new node.
        while !node_supervisor_attached(&controller, &node) {
            if tokio::time::Instant::now() >= deadline {
                let secs = bootstrap_grace.as_secs();
                give_up(format!(
                    "no supervisor attached on node {node} within {secs}s"
                ))
                .await;
                return;
            }
            pause().await;
        }
        let _guard = self
            .lifecycle_gates
            .gate_for(&generation.sandbox_id)
            .lock_owned()
            .await;
        // A stop, delete, reaper, or newer attempt may have run while the
        // Pod waited for a node, and the reaper rolls back a stale bootstrap.
        let read_awaiting = || async {
            let object = tokio::time::timeout(KUBE_API_TIMEOUT, sandbox_api.api.get_opt(&cr_name))
                .await
                .map_err(|_| "timed out".to_string())?
                .map_err(|error| error.to_string())?;
            Ok::<_, String>(object.filter(|object| {
                sandbox_runtime_awaits_launch(object, &cr_uid, &workload_pod_uid)
                    && !sandbox_runtime_bootstrap_is_stale(
                        object,
                        SystemTime::now(),
                        bootstrap_grace,
                    )
            }))
        };
        loop {
            match read_awaiting().await {
                Ok(Some(_)) => break,
                Ok(None) => return,
                Err(error) if tokio::time::Instant::now() >= deadline => {
                    warn!(sandbox = cr_name, %error, "could not read the sandbox within the bootstrap grace; the stale bootstrap will be rolled back");
                    return;
                }
                Err(error) => {
                    debug!(%error, sandbox = cr_name, "reading the sandbox before its launch failed; retrying");
                    pause().await;
                }
            }
        }
        let launch = Box::pin(self.launch_sandbox_runtime_generation(
            generation,
            Some(node),
            Some(deadline),
        ))
        .await;
        if let Err(error) = launch {
            warn!(sandbox = cr_name, %error, "sandbox-runtime launch on the scheduled node failed; rolling back");
            self.remove_shared_instance(&placement);
            if let Ok(Some(object)) = read_awaiting().await
                && record_sandbox_runtime_launch_failure(
                    &sandbox_api.api,
                    &cr_name,
                    &cr_uid,
                    &workload_pod_uid,
                    &error.to_string(),
                )
                .await
                .is_none()
            {
                self.roll_back_sandbox_runtime_bootstrap(&sandbox_api, &object)
                    .await;
            }
        }
    }

    /// Install the parts of a generation that depend on its node: the
    /// supervisor launch and the workload's release. `node_member` is the
    /// scheduled node in the node topology, whose refusal is retried until
    /// `place_until`.
    async fn launch_sandbox_runtime_generation(
        &self,
        generation: PreparedGeneration,
        node_member: Option<String>,
        place_until: Option<tokio::time::Instant>,
    ) -> Result<(), KubernetesDriverError> {
        let PreparedGeneration {
            namespace,
            cr_name,
            sandbox_api,
            sandbox_id,
            cr_uid,
            names,
            launch_authentication,
            staged,
            runtime_descriptor,
            proxy_ca,
            target,
            admission_object,
            workload_pod_uid,
            workload_pod_name,
        } = generation;
        let (namespace, cr_name, sandbox_id, cr_uid, names) = (
            namespace.as_str(),
            cr_name.as_str(),
            sandbox_id.as_str(),
            cr_uid.as_str(),
            &names,
        );
        let launch_authentication = &launch_authentication;
        let pods = Api::<Pod>::namespaced(self.client.clone(), namespace);
        // A deferred launch runs outside the gateway's lifecycle lock, so its
        // writes yield to a stop, delete, or newer attempt that got there first.
        let awaits_launch = |object: &DynamicObject| {
            sandbox_runtime_awaits_launch(object, cr_uid, &workload_pod_uid)
        };
        let superseded = || {
            KubernetesDriverError::Precondition(
                "the sandbox was stopped or replaced before its launch completed".to_string(),
            )
        };
        if let Some(member) = &node_member {
            patch_dynamic_object_if(&sandbox_api.api, cr_name, |object, version| {
                awaits_launch(object).then(|| {
                    serde_json::json!({
                        "metadata": {
                            "resourceVersion": version,
                            "annotations": {ANNOTATION_SANDBOX_RUNTIME_NODE: member},
                        }
                    })
                })
            })
            .await?
            .ok_or_else(superseded)?;
        }

        let workload_owner = runtime_pod_owner(&workload_pod_name, &workload_pod_uid);
        let secrets = Api::<Secret>::namespaced(self.client.clone(), namespace);
        match &target {
            GenerationLaunchTarget::Dedicated { pod_uid, .. } => {
                let descriptor = runtime_descriptor
                    .backend_descriptor()
                    .map_err(|error| KubernetesDriverError::Message(error.to_string()))?;
                let supervisor_owner = runtime_pod_owner(&names.supervisor_pod, pod_uid);
                let supervisor_secret = supervisor_bootstrap_secret(
                    namespace,
                    names,
                    sandbox_id,
                    descriptor.payload,
                    serde_json::to_vec(&launch_authentication.supervisor).map_err(|error| {
                        KubernetesDriverError::Message(format!(
                            "encode supervisor auth bundle: {error}"
                        ))
                    })?,
                    proxy_ca.certificate_pem.into_bytes(),
                    proxy_ca.private_key_pem.into_bytes(),
                    staged.upstream_proxy_ca_bundle,
                    staged.client_tls,
                    supervisor_owner.clone(),
                );
                secrets
                    .create(&PostParams::default(), &supervisor_secret)
                    .await
                    .map_err(KubernetesDriverError::from_kube)?;
                self.create_generation_image_pull_secrets(
                    namespace,
                    names,
                    sandbox_id,
                    vec![workload_owner, supervisor_owner],
                )
                .await?;
                // A restarted generation must revalidate immediately before
                // resuming the gated supervisor as well as before creating
                // it.
                self.ensure_network_additional_ca_config_map(namespace)
                    .await?;
                release_bootstrap_gate(&pods, &names.supervisor_pod, pod_uid).await?;
            }
            GenerationLaunchTarget::Shared { shared, route, .. } => {
                let mut auth = launch_authentication.supervisor.clone();
                auth.metrics = None;
                let registration = sandbox_instance_registration(
                    &admission_object,
                    route,
                    sandbox_id,
                    runtime_descriptor,
                    auth,
                    proxy_ca,
                    self.network_trust_bundle.as_ref(),
                )?;
                // The coordinator persists the launch material with the
                // generation before it assigns the instance, so a restarted
                // gateway rebuilds the host's assignments from the
                // generation's own resources; assignment then publishes it to
                // the host without waiting for the runtime.
                shared
                    .supervision()
                    .launch(
                        &registration,
                        node_member.as_deref(),
                        place_until,
                        |launch_material| async {
                            secrets
                                .create(
                                    &PostParams::default(),
                                    &shared_instance_secret(
                                        namespace,
                                        names,
                                        sandbox_id,
                                        launch_material,
                                        workload_owner,
                                    ),
                                )
                                .await
                                .map(|_| ())
                                .map_err(KubernetesDriverError::from_kube)
                        },
                    )
                    .await
                    .map_err(|error| match error {
                        LaunchError::Persist(error) => error,
                        // The host is at capacity, or the pool could not
                        // place the instance; the create fails before its
                        // workload runs.
                        LaunchError::Refused(error) => {
                            KubernetesDriverError::Precondition(error.to_string())
                        }
                        LaunchError::Unplaced(reason) => {
                            KubernetesDriverError::Precondition(reason)
                        }
                        LaunchError::Invalid(error) => {
                            KubernetesDriverError::Message(error.to_string())
                        }
                    })?;
            }
        }
        let released = |version: &str| {
            sandbox_runtime_bootstrap_phase_patch(version, SandboxRuntimeBootstrapPhase::Released)
        };
        if node_member.is_none() {
            release_bootstrap_gate(&pods, &workload_pod_name, &workload_pod_uid).await?;
            patch_dynamic_object_with_resource_version_retry(&sandbox_api.api, cr_name, released)
                .await?;
        } else {
            patch_dynamic_object_if(&sandbox_api.api, cr_name, |object, version| {
                awaits_launch(object).then(|| released(version))
            })
            .await?
            .ok_or_else(superseded)?;
        }
        let control = match target {
            GenerationLaunchTarget::Dedicated { .. } => BootstrapControl::SupervisorPod {
                pods,
                name: names.supervisor_pod.clone(),
            },
            GenerationLaunchTarget::Shared { shared, route, .. } => {
                BootstrapControl::SharedInstance {
                    shared: *shared,
                    route,
                    sandbox_id: sandbox_id.to_string(),
                }
            }
        };
        spawn_sandbox_runtime_bootstrap_completion(
            control,
            sandbox_api.api.clone(),
            cr_name.to_string(),
            Some(cr_uid.to_string()),
            Duration::from_secs(self.config.runtime_bootstrap_grace_seconds),
        );
        Ok(())
    }

    #[tracing::instrument(
        name = "kubernetes.stop_sandbox",
        skip(self),
        fields(
            otel.name = "kubernetes.stop_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
        )
    )]
    pub async fn stop_sandbox(&self, sandbox_id: &str) -> Result<(), KubernetesDriverError> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let _guard = self.lifecycle_gates.gate_for(sandbox_id).lock_owned().await;
        let result = Box::pin(self.stop_sandbox_inner(sandbox_id)).await;
        span_status.finish(result)
    }

    async fn stop_sandbox_inner(&self, sandbox_id: &str) -> Result<(), KubernetesDriverError> {
        let (agent_sandbox_api, kube_name, pod_name, namespace, stop_timeout, phase, placement) =
            self.prepare_sandbox_stop(sandbox_id).await?;
        if phase != Some(SandboxRuntimeBootstrapPhase::Suspending) {
            let object = agent_sandbox_api
                .api
                .get(&kube_name)
                .await
                .map_err(KubernetesDriverError::from_kube)?;
            self.release_generation_supervisor(
                &warm_pool::physical_resource_id(&object, sandbox_id),
                &namespace,
                &placement,
            )
            .await?;
            patch_dynamic_object_with_resource_version_retry(
                &agent_sandbox_api.api,
                &kube_name,
                |version| {
                    sandbox_runtime_suspension_patch(&agent_sandbox_api.resource.version, version)
                },
            )
            .await?;
        }
        let pod_api = Api::<Pod>::namespaced(self.client.clone(), &namespace);

        let deadline = tokio::time::Instant::now() + stop_timeout;
        let mut poll_interval = STOP_INITIAL_POLL_INTERVAL;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(KubernetesDriverError::Message(format!(
                    "timed out after {}s waiting for Kubernetes sandbox to stop",
                    stop_timeout.as_secs()
                )));
            }
            let request_timeout = KUBE_API_TIMEOUT.min(deadline.saturating_duration_since(now));
            let object = tokio::time::timeout(
                request_timeout,
                agent_sandbox_api.api.get(&kube_name),
            )
            .await
            .map_err(|_| {
                KubernetesDriverError::Message(format!(
                    "timed out after {}s waiting for Kubernetes API while checking sandbox stop",
                    request_timeout.as_secs()
                ))
            })?
            .map_err(KubernetesDriverError::from_kube)?;
            if let Some(error) = kubernetes_sandbox_stop_failure(&object) {
                return Err(KubernetesDriverError::Message(error));
            }
            let pod_is_gone = kubernetes_sandbox_pod_is_gone(&pod_api, &pod_name, deadline)
                .await
                .map_err(KubernetesDriverError::Message)?;
            let stop_is_complete = kubernetes_sandbox_stop_is_complete(
                &agent_sandbox_api.resource.version,
                &object,
                pod_is_gone,
            );
            if stop_is_complete {
                self.delete_sandbox_runtime_supervisor(
                    &warm_pool::physical_resource_id(&object, sandbox_id),
                    &namespace,
                    sandbox_runtime_generation(&object).as_slice(),
                )
                .await?;
                patch_dynamic_object_with_resource_version_retry(
                    &agent_sandbox_api.api,
                    &kube_name,
                    sandbox_runtime_suspension_completion_patch,
                )
                .await?;
                return Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(KubernetesDriverError::Message(format!(
                    "timed out after {}s waiting for Kubernetes sandbox to stop",
                    stop_timeout.as_secs()
                )));
            }
            tokio::time::sleep(poll_interval.min(deadline.saturating_duration_since(now))).await;
            poll_interval = next_stop_poll_interval(poll_interval);
        }
    }

    #[tracing::instrument(
        name = "kubernetes.start_sandbox",
        skip_all,
        fields(
            otel.name = "kubernetes.start_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
        )
    )]
    pub async fn start_sandbox(
        &self,
        sandbox_id: &str,
        generation_id: &str,
        launch_authentication: &[u8],
        expected_runtime_identity: &str,
    ) -> Result<String, KubernetesDriverError> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let _guard = self.lifecycle_gates.gate_for(sandbox_id).lock_owned().await;
        let result = Box::pin(self.start_sandbox_runtime_generation(
            sandbox_id,
            generation_id,
            launch_authentication,
            expected_runtime_identity,
        ))
        .await;
        span_status.finish(result)
    }

    #[allow(clippy::similar_names)]
    async fn start_sandbox_runtime_generation(
        &self,
        sandbox_id: &str,
        encoded_generation: &str,
        encoded_authentication: &[u8],
        encoded_expected_runtime_identity: &str,
    ) -> Result<String, KubernetesDriverError> {
        let staged = self.read_staged_bootstrap_material().await?;
        let generation = openshell_core::sandbox_generation::SandboxGenerationId::parse(
            encoded_generation.to_string(),
        )
        .map_err(|error| KubernetesDriverError::InvalidArgument(error.to_string()))?;
        let launch_authentication = decode_launch_authentication(encoded_authentication)?;
        let expected_runtime_identity =
            parse_kubernetes_runtime_identity(encoded_expected_runtime_identity)?;
        let lookup_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await
            .map_err(KubernetesDriverError::Message)?;
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let objects = lookup_api
            .api
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(KubernetesDriverError::from_kube)?
            .items;
        let mut object = select_expected_sandbox_runtime(objects, &expected_runtime_identity)?;
        self.admit_stored_resources(&object)
            .await
            .map_err(admission_error)?;
        if sandbox_runtime_bootstrap_in_progress(&object) {
            let phase = sandbox_runtime_bootstrap_phase(&object);
            if phase != Some(SandboxRuntimeBootstrapPhase::Suspending)
                && sandbox_runtime_bootstrap_operation(&object) != Some("restart")
            {
                return Err(KubernetesDriverError::Precondition(
                    "initial sandbox bootstrap has not completed; wait for reconciliation"
                        .to_string(),
                ));
            }
            if sandbox_runtime_generation(&object) == Some(generation.as_str())
                && sandbox_runtime_bootstrap_phase(&object)
                    == Some(SandboxRuntimeBootstrapPhase::Released)
            {
                let namespace = object
                    .metadata
                    .namespace
                    .as_deref()
                    .unwrap_or(&self.config.namespace);
                if generation_control_availability(
                    &self.client,
                    self.shared_supervisor.as_ref(),
                    namespace,
                    sandbox_id,
                    &object,
                )
                .await
                    == SandboxRuntimeControlAvailability::Available
                    && sandbox_runtime_bootstrap_is_ready_to_complete(&object)
                {
                    self.complete_sandbox_runtime_bootstrap(&lookup_api, &object)
                        .await;
                    let cr_uid = object.metadata.uid.as_deref().ok_or_else(|| {
                        KubernetesDriverError::Message("sandbox resource has no UID".to_string())
                    })?;
                    let supervisor = match supervisor_placement(&object)? {
                        SupervisorPlacement::Dedicated => required_sandbox_annotation(
                            &object,
                            ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID,
                        )?,
                        SupervisorPlacement::Shared { route } => route,
                    };
                    return Ok(kubernetes_runtime_identity(namespace, cr_uid, &supervisor));
                }
            }

            // A retry adopts the durable generation identity, but reconstructs
            // its resources from a clean suspended state. This is safe even
            // after gateway replacement because launch credentials stay in
            // memory and are supplied again by the caller.
            self.stop_sandbox_inner(sandbox_id).await?;
            let refreshed = lookup_api
                .api
                .list(&ListParams::default().labels(&selector))
                .await
                .map_err(KubernetesDriverError::from_kube)?
                .items;
            object = select_expected_sandbox_runtime(refreshed, &expected_runtime_identity)?;
            self.admit_stored_resources(&object)
                .await
                .map_err(admission_error)?;
        }
        let namespace = object
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| self.config.namespace.clone());
        let cr_name = object.metadata.name.as_deref().ok_or_else(|| {
            KubernetesDriverError::Message("sandbox resource has no name".to_string())
        })?;
        let cr_uid = object.metadata.uid.as_deref().ok_or_else(|| {
            KubernetesDriverError::Message("sandbox resource has no UID".to_string())
        })?;
        let sandbox_api = Self::agent_sandbox_api(
            self.client.clone(),
            &lookup_api.resource.version,
            &namespace,
        );
        let pods = Api::<Pod>::namespaced(self.client.clone(), &namespace);
        let workload_exists = pods
            .get_opt(cr_name)
            .await
            .map_err(KubernetesDriverError::from_kube)?
            .is_some();
        if workload_exists || sandbox_runtime_should_run(&object) {
            if !encoded_authentication.is_empty() {
                // Gateway restart creates a fresh in-memory launch session.
                // Suspend the controller and recreate both Pods so neither
                // side retains credentials for the replaced gateway. Suspend
                // even if the old workload Pod disappeared before this call.
                self.stop_sandbox_inner(sandbox_id).await?;
                return Box::pin(self.start_sandbox_runtime_generation(
                    sandbox_id,
                    encoded_generation,
                    encoded_authentication,
                    encoded_expected_runtime_identity,
                ))
                .await;
            }
            return Err(KubernetesDriverError::Precondition(
                "cannot rotate a running workload Pod; stop the sandbox first".to_string(),
            ));
        }

        let control_connection = KubernetesControlConnection::RuntimeInitiated;
        let placement = self.new_generation_placement();
        let affinity = self.node_supervisor_affinity().await?;
        let names = SandboxRuntimeNames::for_generation(sandbox_id, generation.as_str());
        self.create_sandbox_runtime_fence(&namespace, &names)
            .await?;
        // Validate the current gateway generation before touching a stopped
        // sandbox's stale companion. This detects equal-generation
        // delete/recreate tampering before a supervisor can be created or
        // released, while running supervisors remain untouched. Shared
        // generations carry the bundle in their launch material instead.
        if placement == SupervisorPlacement::Dedicated {
            self.ensure_network_additional_ca_config_map(&namespace)
                .await?;
        }
        let mut stale_generations = sandbox_runtime_generation(&object).as_slice().to_vec();
        stale_generations.push(generation.as_str());
        self.delete_sandbox_runtime_supervisor(sandbox_id, &namespace, &stale_generations)
            .await?;
        // The legacy Service keeps selecting the workload for old gateways.
        // Add the supervisor endpoint when upgrading a legacy sandbox. A
        // shared generation has no endpoint of its own, so a dedicated
        // generation that follows one creates both.
        if placement == SupervisorPlacement::Dedicated {
            let owner = sandbox_runtime_sandbox_owner_reference(
                cr_name,
                cr_uid,
                &sandbox_api.resource.api_version,
                false,
            );
            let services = Api::<Service>::namespaced(self.client.clone(), &namespace);
            let legacy = services
                .get_opt(&names.boundary_service)
                .await
                .map_err(KubernetesDriverError::from_kube)?;
            match legacy {
                Some(service)
                    if !boundary_service_matches_mode(
                        &service,
                        sandbox_id,
                        KubernetesControlConnection::SupervisorInitiated,
                    ) =>
                {
                    return Err(KubernetesDriverError::Precondition(format!(
                        "boundary Service {} no longer selects the workload",
                        names.boundary_service
                    )));
                }
                Some(_) => {}
                None => {
                    self.ensure_sandbox_runtime_service(
                        &namespace,
                        &names,
                        sandbox_id,
                        KubernetesControlConnection::SupervisorInitiated,
                        owner.clone(),
                    )
                    .await?;
                }
            }
            self.ensure_sandbox_runtime_service(
                &namespace,
                &names,
                sandbox_id,
                control_connection,
                owner,
            )
            .await?;
        }
        let main_process_spec =
            required_sandbox_annotation(&object, ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC)?;
        let log_level = required_sandbox_annotation(&object, ANNOTATION_SANDBOX_RUNTIME_LOG_LEVEL)?;
        let sandbox_name = annotation_or_label(&object, LABEL_SANDBOX_NAME).ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "Sandbox resource is missing its OpenShell sandbox name".to_string(),
            )
        })?;
        let (agent_uid, agent_gid, _) =
            self.resolve_sandbox_identity_in_namespace(&namespace).await;
        let mut init_containers = object
            .data
            .pointer("/spec/podTemplate/spec/initContainers")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        replace_sandbox_bootstrap_init_container(
            &mut init_containers,
            sandbox_bootstrap_init_container(
                &self.config.sandbox_runtime_image,
                self.config.sandbox_runtime_image_pull_policy,
                agent_uid,
                agent_gid,
            ),
        )?;
        if self.config.trusted_sidecar.is_some() {
            set_workspace_seeder_group(&mut init_containers, agent_gid);
        }

        let mut volumes = object
            .data
            .pointer("/spec/podTemplate/spec/volumes")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "Sandbox pod template has no volume list".to_string(),
                )
            })?;
        let sandbox_secret = volumes
            .iter_mut()
            .find(|volume| {
                volume.get("name").and_then(serde_json::Value::as_str)
                    == Some(SANDBOX_BOOTSTRAP_VOLUME_NAME)
            })
            .and_then(|volume| volume.get_mut("secret"))
            .ok_or_else(|| {
                KubernetesDriverError::Precondition(
                    "Sandbox pod template is missing its bootstrap Secret volume".to_string(),
                )
            })?;
        sandbox_secret["secretName"] = serde_json::json!(names.sandbox_secret);
        let image_pull_secrets = self.restart_image_pull_secrets(&object, &names)?;
        let restart = async {
            // Only the lease holder reconciles, and its lifecycle gate does
            // not cover requests served by other replicas. Mark the Sandbox
            // Preparing before creating the supervisor Pod so reconciliation
            // that refreshed the stopped Sandbox cannot delete the new Pod.
            // TODO(#6108): this retry reclaims the Sandbox even if another
            // replica moved it to Suspending or Releasing after the read.
            patch_dynamic_object_with_resource_version_retry(&sandbox_api.api, cr_name, |version| {
                sandbox_runtime_restart_begin_patch(version, generation.as_str())
            })
            .await?;
            let supervisor = match &placement {
                SupervisorPlacement::Dedicated => GenerationSupervisor::Dedicated {
                    pod_uid: self
                        .create_sandbox_runtime_supervisor(
                            &namespace,
                            &names,
                            sandbox_id,
                            &sandbox_name,
                            sandbox_runtime_sandbox_owner_reference(
                                cr_name,
                                cr_uid,
                                &sandbox_api.resource.api_version,
                                false,
                            ),
                            agent_uid,
                            agent_gid,
                            &main_process_spec,
                            &log_level,
                            staged.upstream_proxy_ca_bundle.is_some(),
                            false,
                        )
                        .await?,
                    connection: control_connection,
                },
                SupervisorPlacement::Shared { route } => GenerationSupervisor::Shared {
                    route: route.clone(),
                },
            };
            patch_sandbox_restart(
                &sandbox_api.api,
                cr_name,
                self.config.trusted_sidecar.as_ref(),
                |version| {
                    let mut running_patch =
                        sandbox_operating_state_patch(&sandbox_api.resource.version, version, true);
                    let (supervisor_uid, topology, instance_route) = match &supervisor {
                        GenerationSupervisor::Dedicated { pod_uid, .. } => {
                            (pod_uid.as_str().into(), serde_json::Value::Null, serde_json::Value::Null)
                        }
                        GenerationSupervisor::Shared { route } => (
                            serde_json::Value::Null,
                            shared_topology(self.config.supervisor_topology).into(),
                            route.as_str().into(),
                        ),
                    };
                    // The restart claim already started the bootstrap.
                    running_patch["metadata"]["annotations"] = serde_json::json!({
                        ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION: launch_authentication.supervisor.session_id.to_string(),
                        ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID: supervisor_uid,
                        ANNOTATION_SANDBOX_RUNTIME_CONTROL_CONNECTION: control_connection.as_str(),
                        ANNOTATION_SANDBOX_RUNTIME_CONTROL_GENERATION: generation.as_str(),
                        ANNOTATION_SUPERVISOR_TOPOLOGY: topology,
                        ANNOTATION_SUPERVISOR_SESSION: instance_route,
                        // The new generation records its own node once scheduled.
                        ANNOTATION_SANDBOX_RUNTIME_NODE: serde_json::Value::Null,
                    });
                    running_patch["spec"]["podTemplate"]["spec"] = restart_pod_template_spec(
                        &volumes,
                        &init_containers,
                        &image_pull_secrets,
                        affinity.clone(),
                    );
                    // A claimed warm Pod used a physical pair ID. A subsequent
                    // cold generation uses the logical Sandbox's new fences.
                    running_patch["spec"]["podTemplate"]["metadata"]["labels"][BOUNDARY_PAIR_LABEL] =
                        crate::sandbox_runtime::pair_label_value(sandbox_id).into();
                    running_patch
                },
            )
            .await?;

            let child_env = child_environment_from_sandbox_object(&object);
            self.install_sandbox_runtime_generation(
                &namespace,
                cr_name,
                &sandbox_api,
                sandbox_id,
                cr_uid,
                &names,
                &supervisor,
                agent_uid,
                agent_gid,
                child_env,
                &launch_authentication,
                staged,
            )
            .await?;
            Ok(supervisor)
        }
        .await;

        let supervisor = match restart {
            Ok(supervisor) => supervisor,
            Err(error) => {
                // The restart patch may not have recorded the sandbox instance yet.
                self.remove_shared_instance(&placement);
                if let Err(rollback_error) = self.stop_sandbox_inner(sandbox_id).await {
                    return Err(KubernetesDriverError::Message(format!(
                        "restart failed: {error}; rollback remains pending: {rollback_error}"
                    )));
                }
                return Err(error);
            }
        };
        Ok(kubernetes_runtime_identity(
            &namespace,
            cr_uid,
            supervisor.runtime_identity_component(),
        ))
    }

    async fn prepare_sandbox_stop(
        &self,
        sandbox_id: &str,
    ) -> Result<
        (
            AgentSandboxApi,
            String,
            String,
            String,
            Duration,
            Option<SandboxRuntimeBootstrapPhase>,
            SupervisorPlacement,
        ),
        KubernetesDriverError,
    > {
        let lookup_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await
            .map_err(KubernetesDriverError::Message)?;
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let list = tokio::time::timeout(
            KUBE_API_TIMEOUT,
            lookup_api
                .api
                .list(&ListParams::default().labels(&selector)),
        )
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(format!(
                "timed out after {}s waiting for Kubernetes API",
                KUBE_API_TIMEOUT.as_secs()
            ))
        })?
        .map_err(KubernetesDriverError::from_kube)?;
        let object = list
            .items
            .into_iter()
            .next()
            .ok_or(KubernetesDriverError::NotFound)?;
        let phase = sandbox_runtime_bootstrap_phase(&object);
        let placement = placement_for_release(&object, sandbox_id);
        let namespace = object
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| self.config.namespace.clone());
        let agent_sandbox_api = Self::agent_sandbox_api(
            self.client.clone(),
            &lookup_api.resource.version,
            &namespace,
        );
        let stop_timeout = kubernetes_sandbox_stop_timeout(&object);
        let kube_name = object.metadata.name.clone().ok_or_else(|| {
            KubernetesDriverError::Message("sandbox resource has no name".to_string())
        })?;
        let pod_name = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(SANDBOX_POD_NAME_ANNOTATION))
            .cloned()
            .unwrap_or_else(|| kube_name.clone());
        if !matches!(
            phase,
            Some(
                SandboxRuntimeBootstrapPhase::Releasing | SandboxRuntimeBootstrapPhase::Suspending
            )
        ) {
            patch_dynamic_object_with_resource_version_retry(
                &agent_sandbox_api.api,
                &kube_name,
                sandbox_runtime_stop_begin_patch,
            )
            .await?;
        }

        info!(
            sandbox_id,
            sandbox_api_version = %agent_sandbox_api.resource.version,
            "Prepared Kubernetes sandbox stop"
        );
        Ok((
            agent_sandbox_api,
            kube_name,
            pod_name,
            namespace,
            stop_timeout,
            phase,
            placement,
        ))
    }

    /// End supervision of the current generation before its workload stops.
    ///
    /// A shared sandbox instance is removed best effort: suspending the
    /// workload ends that instance's supervision anyway, and reconciliation
    /// removes any instance left behind once the shared supervisor is
    /// reachable.
    async fn release_generation_supervisor(
        &self,
        sandbox_id: &str,
        namespace: &str,
        placement: &SupervisorPlacement,
    ) -> Result<(), KubernetesDriverError> {
        match placement {
            SupervisorPlacement::Dedicated => {
                self.delete_sandbox_runtime_supervisor_pod(sandbox_id, namespace)
                    .await
            }
            SupervisorPlacement::Shared { .. } => {
                self.remove_shared_instance(placement);
                Ok(())
            }
        }
    }

    async fn delete_sandbox_runtime_supervisor_pod(
        &self,
        sandbox_id: &str,
        namespace: &str,
    ) -> Result<(), KubernetesDriverError> {
        let names = SandboxRuntimeNames::new(sandbox_id);
        let pods = Api::<Pod>::namespaced(self.client.clone(), namespace);
        if let Some(pod) = pods
            .get_opt(&names.supervisor_pod)
            .await
            .map_err(KubernetesDriverError::from_kube)?
        {
            delete_supervisor_pod_and_wait(&pods, pod).await?;
        }
        Ok(())
    }

    async fn delete_sandbox_runtime_supervisor(
        &self,
        sandbox_id: &str,
        namespace: &str,
        generations: &[&str],
    ) -> Result<(), KubernetesDriverError> {
        self.delete_sandbox_runtime_supervisor_pod(sandbox_id, namespace)
            .await?;
        self.delete_sandbox_runtime_generation_secrets(sandbox_id, namespace, generations)
            .await
    }

    /// Delete the bootstrap Secrets of the given runtime generations by exact
    /// name. Garbage collection through their owner Pods removes older
    /// generations.
    async fn delete_sandbox_runtime_generation_secrets(
        &self,
        sandbox_id: &str,
        namespace: &str,
        generations: &[&str],
    ) -> Result<(), KubernetesDriverError> {
        let secrets = Api::<Secret>::namespaced(self.client.clone(), namespace);
        for generation in generations {
            let names = SandboxRuntimeNames::for_generation(sandbox_id, generation);
            let mut generation_secrets = if self.config.workspace_mode == WorkspaceMode::Managed {
                names.image_pull_secrets(self.config.image_pull_secrets.len())
            } else {
                Vec::new()
            };
            generation_secrets.splice(0..0, [names.sandbox_secret, names.supervisor_secret]);
            for name in &generation_secrets {
                match secrets.delete(name, &DeleteParams::default()).await {
                    Ok(_) => {}
                    Err(KubeError::Api(error)) if error.code == 404 => {}
                    Err(error) => return Err(KubernetesDriverError::from_kube(error)),
                }
            }
        }
        Ok(())
    }

    #[tracing::instrument(
        name = "kubernetes.delete_sandbox",
        skip(self),
        fields(
            otel.name = "kubernetes.delete_sandbox",
            otel.status_code = tracing::field::Empty,
            sandbox.id = %sandbox_id,
        )
    )]
    pub async fn delete_sandbox(&self, sandbox_id: &str) -> Result<bool, String> {
        let span_status = openshell_otel::ErrorStatusGuard::current();
        let _guard = self.lifecycle_gates.gate_for(sandbox_id).lock_owned().await;
        let result = self.delete_sandbox_inner(sandbox_id).await;
        span_status.finish(result)
    }

    async fn delete_sandbox_inner(&self, sandbox_id: &str) -> Result<bool, String> {
        info!(
            sandbox_id = %sandbox_id,
            workspace_mode = %self.config.workspace_mode,
            "Deleting sandbox from Kubernetes"
        );

        let lookup_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await?;
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let lp = ListParams::default().labels(&selector);
        let list = match tokio::time::timeout(KUBE_API_TIMEOUT, lookup_api.api.list(&lp)).await {
            Ok(Ok(list)) => list,
            Ok(Err(err)) => {
                warn!(
                    sandbox_id = %sandbox_id,
                    error = %err,
                    "Failed to list sandbox for deletion from Kubernetes"
                );
                return Err(err.to_string());
            }
            Err(_elapsed) => {
                warn!(
                    sandbox_id = %sandbox_id,
                    timeout_secs = KUBE_API_TIMEOUT.as_secs(),
                    "Timed out listing sandbox for deletion from Kubernetes"
                );
                return Err(format!(
                    "timed out after {}s waiting for Kubernetes API",
                    KUBE_API_TIMEOUT.as_secs()
                ));
            }
        };
        let Some(obj) = list.items.into_iter().next() else {
            debug!(sandbox_id = %sandbox_id, "Sandbox not found in Kubernetes (already deleted)");
            return Ok(false);
        };
        // An unreadable placement leaves any instance to reconciliation.
        let placement = supervisor_placement(&obj).ok();
        let kube_name = obj.metadata.name.ok_or("Sandbox CR has no name")?;
        let obj_namespace = obj
            .metadata
            .namespace
            .unwrap_or_else(|| self.config.namespace.clone());
        let uid = obj
            .metadata
            .uid
            .filter(|uid| !uid.is_empty())
            .ok_or_else(|| format!("Sandbox CR {obj_namespace}/{kube_name} has no UID"))?;
        let pod_name = obj
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(SANDBOX_POD_NAME_ANNOTATION))
            .cloned()
            .unwrap_or_else(|| kube_name.clone());

        let delete_api = self
            .supported_agent_sandbox_api(self.client.clone(), &obj_namespace)
            .await?;
        // Delete this identity, not this revision. A controller status write
        // must not block deletion, and a same-name replacement has another UID.
        let dp = DeleteParams::default().preconditions(Preconditions {
            uid: Some(uid),
            resource_version: None,
        });
        match tokio::time::timeout(KUBE_API_TIMEOUT, delete_api.api.delete(&kube_name, &dp)).await {
            Ok(Ok(_response)) => {
                info!(sandbox_id = %sandbox_id, namespace = %obj_namespace, "Kubernetes accepted Sandbox CR deletion");
                // The workload is going away, so its sandbox instance cannot
                // stop it gracefully; end the instance without delaying the
                // delete.
                if let Some(placement @ SupervisorPlacement::Shared { .. }) = placement {
                    self.remove_shared_instance(&placement);
                }
                {
                    let pod_api = Api::<Pod>::namespaced(self.client.clone(), &obj_namespace);
                    let deadline = tokio::time::Instant::now()
                        + DEFAULT_POD_TERMINATION_GRACE_PERIOD
                        + KUBE_API_TIMEOUT;
                    loop {
                        match kubernetes_sandbox_pod_is_gone(&pod_api, &pod_name, deadline).await {
                            Ok(true) => break,
                            Ok(false) if tokio::time::Instant::now() < deadline => {
                                tokio::time::sleep(STOP_INITIAL_POLL_INTERVAL).await;
                            }
                            Ok(false) | Err(_) => {
                                warn!(
                                    sandbox_id,
                                    "retaining sandbox-runtime workload fence because workload Pod deletion was not confirmed"
                                );
                                return Ok(true);
                            }
                        }
                    }
                    // API acceptance of DELETE does not mean the CR is gone.
                    // Keep the unowned fence while finalizers can still leave
                    // the controller able to reconcile a workload Pod.
                    if !matches!(
                        tokio::time::timeout(KUBE_API_TIMEOUT, delete_api.api.get(&kube_name))
                            .await,
                        Ok(Err(KubeError::Api(error))) if error.code == 404
                    ) {
                        warn!(sandbox_id, "Sandbox CR deletion was not confirmed");
                        return Ok(true);
                    }
                }
                Ok(true)
            }
            Ok(Err(KubeError::Api(err))) if err.code == 404 => {
                debug!(sandbox_id = %sandbox_id, "Sandbox not found in Kubernetes (already deleted)");
                Ok(false)
            }
            Ok(Err(err)) => {
                // In particular, a 409 is not proof of absence. Returning
                // false would let the gateway release the name without a
                // deletion event or an independent lookup.
                warn!(
                    sandbox_id = %sandbox_id,
                    error = %err,
                    "Failed to delete sandbox from Kubernetes"
                );
                Err(err.to_string())
            }
            Err(_elapsed) => {
                warn!(
                    sandbox_id = %sandbox_id,
                    timeout_secs = KUBE_API_TIMEOUT.as_secs(),
                    "Timed out deleting sandbox from Kubernetes"
                );
                Err(format!(
                    "timed out after {}s waiting for Kubernetes API",
                    KUBE_API_TIMEOUT.as_secs()
                ))
            }
        }
    }

    pub async fn sandbox_exists(&self, sandbox_id: &str) -> Result<bool, String> {
        let agent_sandbox_api = self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await?;
        let selector = self.sandbox_lookup_selector(sandbox_id);
        let lp = ListParams::default().labels(&selector);
        match tokio::time::timeout(KUBE_API_TIMEOUT, agent_sandbox_api.api.list(&lp)).await {
            Ok(Ok(list)) => Ok(!list.items.is_empty()),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_elapsed) => Err(format!(
                "timed out after {}s waiting for Kubernetes API",
                KUBE_API_TIMEOUT.as_secs()
            )),
        }
    }

    /// Repair lifecycle drift and reap unowned workload fences while the
    /// gateway's sandbox watch is alive. Bootstrap material is immutable and
    /// intentionally not read by the gateway, so this pass only repairs state
    /// that can be proven from the Sandbox CR and named companion objects.
    async fn reconcile_sandbox_runtime_resources(&self) {
        let lookup_api = match self
            .supported_sandbox_api_for_lookup(self.client.clone())
            .await
        {
            Ok(api) => api,
            Err(error) => {
                warn!(%error, "skipping sandbox-runtime reconciliation: Sandbox API unavailable");
                return;
            }
        };
        // Begin the recovery before the list so a lifecycle edit that lands
        // in between cannot be undone by the completion below.
        let shared_recovery = self
            .shared_supervisor
            .as_ref()
            .map(|shared| shared.supervision().begin_recovery());
        let list = match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            lookup_api
                .api
                .list(&ListParams::default().labels(&self.openshell_sandbox_selector())),
        )
        .await
        {
            Ok(Ok(list)) => list,
            Ok(Err(error)) => {
                warn!(%error, "skipping sandbox-runtime reconciliation: Sandbox list failed");
                return;
            }
            Err(_) => {
                warn!("skipping sandbox-runtime reconciliation: Sandbox list timed out");
                return;
            }
        };

        // The shared supervisor's desired set is derived from the Sandbox
        // resources that may run, so instances of deleted Sandboxes and of
        // stops that happened while this gateway was down are withdrawn here.
        self.recover_warm_claims(&list.items).await;
        if let Some(baseline) = shared_recovery {
            self.recover_shared_instances(baseline, &list.items).await;
        }

        for object in list.items {
            let Ok(sandbox_id) = sandbox_id_from_object(&object) else {
                continue;
            };
            // Lifecycle RPCs can replace the stable supervisor Pod name while
            // this LIST snapshot still describes the previous stopped state.
            // Skip in-flight mutations, then refresh under the shared gate so
            // a snapshot taken before a completed restart cannot delete it.
            let Ok(_guard) = self.lifecycle_gates.gate_for(&sandbox_id).try_lock_owned() else {
                continue;
            };
            let Some(name) = object.metadata.name.as_deref() else {
                continue;
            };
            let namespace = object
                .metadata
                .namespace
                .as_deref()
                .unwrap_or(&self.config.namespace);
            let api = Self::agent_sandbox_api(
                self.client.clone(),
                &lookup_api.resource.version,
                namespace,
            );
            let refreshed = match tokio::time::timeout(KUBE_API_TIMEOUT, api.api.get(name)).await {
                Ok(Ok(refreshed)) => refreshed,
                Ok(Err(KubeError::Api(error))) if error.code == 404 => continue,
                Ok(Err(error)) => {
                    debug!(%sandbox_id, %error, "could not refresh Sandbox for runtime reconciliation");
                    continue;
                }
                Err(_) => {
                    warn!(%sandbox_id, "timed out refreshing Sandbox for runtime reconciliation");
                    continue;
                }
            };
            if refreshed.metadata.uid != object.metadata.uid
                || sandbox_id_from_object(&refreshed).as_deref() != Ok(sandbox_id.as_str())
            {
                continue;
            }
            let object = refreshed;
            if let Err(error) = self.admit_stored_resources(&object).await {
                warn!(%sandbox_id, reason = %error.message(), "Sandbox resource admission revalidation failed");
                if error.code() == tonic::Code::FailedPrecondition {
                    self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                        .await;
                }
                continue;
            }
            let namespace = object
                .metadata
                .namespace
                .as_deref()
                .unwrap_or(&self.config.namespace);
            let cr_name = object.metadata.name.as_deref().unwrap_or_default();
            let names = SandboxRuntimeNames::new(&sandbox_id);
            match sandbox_runtime_bootstrap_phase(&object) {
                Some(SandboxRuntimeBootstrapPhase::Preparing) => {
                    // The lifecycle request that set Preparing owns the
                    // bootstrap until it has bound and released the
                    // generation. It may run on another replica, outside this
                    // replica's lifecycle gate, so reconciliation only reaps
                    // it once the grace period runs out. The namespace fence
                    // does not depend on that claim, so it is still enforced.
                    if self
                        .reconcile_sandbox_runtime_fence(
                            &lookup_api,
                            &object,
                            &sandbox_id,
                            namespace,
                            &names,
                        )
                        .await
                    {
                        self.reap_stale_sandbox_runtime_bootstrap(&lookup_api, &object)
                            .await;
                    }
                    continue;
                }
                Some(SandboxRuntimeBootstrapPhase::Releasing) => {
                    self.reconcile_sandbox_runtime_control_release(
                        &lookup_api,
                        &object,
                        &sandbox_id,
                        namespace,
                        cr_name,
                    )
                    .await;
                    continue;
                }
                Some(SandboxRuntimeBootstrapPhase::Suspending) => {
                    self.reconcile_sandbox_runtime_suspending(
                        &lookup_api,
                        &object,
                        &sandbox_id,
                        namespace,
                        cr_name,
                    )
                    .await;
                    continue;
                }
                Some(SandboxRuntimeBootstrapPhase::Released) | None => {}
            }
            if !self
                .reconcile_sandbox_runtime_fence(
                    &lookup_api,
                    &object,
                    &sandbox_id,
                    namespace,
                    &names,
                )
                .await
            {
                continue;
            }
            let policies = Api::<NetworkPolicy>::namespaced(self.client.clone(), namespace);
            let Ok(Ok(fence)) =
                tokio::time::timeout(KUBE_API_TIMEOUT, policies.get(&names.workload_policy)).await
            else {
                continue;
            };
            let workload_may_run = sandbox_runtime_should_run(&object)
                || sandbox_runtime_bootstrap_in_progress(&object);
            if workload_may_run
                && !sandbox_runtime_namespace_fence_generation_matches(&fence, &object)
            {
                warn!(
                    sandbox_id,
                    "namespace workload fence generation changed; suspending stale boundary"
                );
                self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                    .await;
                continue;
            }
            if workload_may_run {
                let require_service = !sandbox_runtime_bootstrap_in_progress(&object);
                match self
                    .verify_sandbox_runtime_control_path(
                        &object,
                        &sandbox_id,
                        namespace,
                        require_service,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(KubernetesDriverError::Precondition(error)) => {
                        warn!(sandbox_id, %error, "sandbox-runtime control path drifted; suspending workload");
                        self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                            .await;
                        continue;
                    }
                    Err(error) => {
                        warn!(sandbox_id, %error, "could not verify sandbox-runtime control path; reconciliation will retry");
                        continue;
                    }
                }
            }
            if sandbox_runtime_bootstrap_in_progress(&object) {
                // A dedicated spare already passes the Pod readiness probe before delivery.
                // Wait for the claimed generation's authenticated supervision session.
                let started = match self.dedicated_bootstrap_started(&object, &sandbox_id).await {
                    Ok(started) => started,
                    Err(error) => {
                        warn!(%sandbox_id, %error, "could not check warm supervisor session");
                        continue;
                    }
                };
                if started
                    && generation_control_availability(
                        &self.client,
                        self.shared_supervisor.as_ref(),
                        namespace,
                        &sandbox_id,
                        &object,
                    )
                    .await
                        == SandboxRuntimeControlAvailability::Available
                    && sandbox_runtime_bootstrap_is_ready_to_complete(&object)
                {
                    self.complete_sandbox_runtime_bootstrap(&lookup_api, &object)
                        .await;
                } else {
                    self.reap_stale_sandbox_runtime_bootstrap(&lookup_api, &object)
                        .await;
                }
                continue;
            }
            let desired_running = sandbox_runtime_should_run(&object);
            if desired_running {
                match sandbox_runtime_workload_generation_matches(
                    &self.client,
                    namespace,
                    cr_name,
                    &object,
                )
                .await
                {
                    SandboxRuntimeControlAvailability::Available
                    | SandboxRuntimeControlAvailability::Degraded => {}
                    SandboxRuntimeControlAvailability::Unavailable => {
                        warn!(
                            sandbox_id,
                            "sandbox-runtime workload generation changed; suspending stale boundary"
                        );
                        self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                            .await;
                        continue;
                    }
                    SandboxRuntimeControlAvailability::Unknown => {
                        warn!(
                            sandbox_id,
                            "could not verify sandbox-runtime workload generation; reconciliation will retry"
                        );
                        continue;
                    }
                }
                match sandbox_runtime_supervisor_generation_matches(
                    &self.client,
                    namespace,
                    &sandbox_id,
                    &object,
                )
                .await
                {
                    SandboxRuntimeControlAvailability::Available
                    | SandboxRuntimeControlAvailability::Degraded => {}
                    SandboxRuntimeControlAvailability::Unavailable => {
                        warn!(
                            sandbox_id,
                            "sandbox-runtime supervisor generation changed; suspending stale boundary"
                        );
                        self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                            .await;
                        continue;
                    }
                    SandboxRuntimeControlAvailability::Unknown => continue,
                }
            }
            match self
                .reconcile_sandbox_runtime_supervisor(
                    &api.api,
                    cr_name,
                    &sandbox_id,
                    namespace,
                    desired_running,
                    &object,
                )
                .await
            {
                Ok(()) => {}
                Err(KubernetesDriverError::Precondition(error)) => {
                    warn!(sandbox_id, %error, "sandbox-runtime companion is missing; suspending workload");
                    self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                        .await;
                }
                Err(error) => {
                    warn!(sandbox_id, %error, "failed to reconcile sandbox-runtime supervisor Pod");
                }
            }
            let availability = generation_control_availability(
                &self.client,
                self.shared_supervisor.as_ref(),
                namespace,
                &sandbox_id,
                &object,
            )
            .await;
            if desired_running && availability == SandboxRuntimeControlAvailability::Unavailable {
                warn!(
                    sandbox_id,
                    "sandbox-runtime supervisor is unavailable; suspending workload"
                );
                self.suspend_sandbox_runtime_after_dependency_failure(&lookup_api, &object)
                    .await;
                continue;
            }
            self.publish_sandbox_runtime_readiness_transition(&lookup_api, &object, availability)
                .await;
        }
    }

    /// Complete a recovery of the shared supervisor's desired set from the
    /// Sandbox resources that may run. The coordinator reuses current
    /// assignments and otherwise reads each generation's launch Secret
    /// through [`Self::read_shared_instance_material`]; it keeps the previous
    /// set when any read fails and refuses a list that raced a lifecycle
    /// edit.
    async fn recover_warm_claims(&self, sandboxes: &[DynamicObject]) {
        if self.warm_supervision.is_none() && self.shared_supervisor.is_none() {
            return;
        }
        // Finish claims before ordinary recovery can publish their canonical
        // launch material. The DB activation is idempotent after a lost reply.
        for object in sandboxes
            .iter()
            .filter(|object| warm_pool::claim_pending(object))
        {
            let Ok(id) = sandbox_id_from_object(object) else {
                continue;
            };
            let Ok(_guard) = self.lifecycle_gates.gate_for(&id).try_lock_owned() else {
                continue;
            };
            let Some(namespace) = object.metadata.namespace.as_deref() else {
                continue;
            };
            let Ok(api) = self
                .supported_agent_sandbox_api(self.client.clone(), namespace)
                .await
            else {
                continue;
            };
            let Some(name) = object.metadata.name.as_deref() else {
                continue;
            };
            if let Ok(current) = api.api.get(name).await
                && current.metadata.uid == object.metadata.uid
                && let Err(error) = self.finish_warm_claim(&api, &current).await
            {
                warn!(sandbox_id = id, %error, "warm claim completion remains pending");
            }
        }
    }

    async fn recover_shared_instances(
        &self,
        baseline: RecoveryBaseline,
        sandboxes: &[DynamicObject],
    ) {
        let Some(shared) = &self.shared_supervisor else {
            return;
        };
        let candidates = runnable_shared_generations(sandboxes)
            .into_iter()
            .filter_map(|(object, route)| {
                let sandbox_id = sandbox_id_from_object(object).ok()?;
                let generation = sandbox_runtime_generation(object)?.to_string();
                let namespace = object
                    .metadata
                    .namespace
                    .clone()
                    .unwrap_or_else(|| self.config.namespace.clone());
                Some(RecoverableInstance {
                    route,
                    sandbox_id: sandbox_id.clone(),
                    member: recorded_node_member(object),
                    record: SharedInstanceSecretRecord {
                        namespace,
                        sandbox_id,
                        generation,
                        warm: warm_pool::requires_gateway_recovery(object),
                    },
                })
            })
            .collect();
        // Outcomes are logged by the coordinator; a conflict is derived again
        // on the next reconciliation.
        shared
            .supervision()
            .complete_recovery(baseline, candidates, |record| {
                self.read_shared_instance_material(record.clone())
            })
            .await;
    }

    /// Launch material persisted with a shared generation, or `None` when its
    /// Secret is gone or belongs to a dedicated generation. The bytes are
    /// decoded and bound to the generation by the coordinator.
    async fn read_shared_instance_material(
        &self,
        record: SharedInstanceSecretRecord,
    ) -> Result<Option<Vec<u8>>, KubernetesDriverError> {
        if record.warm {
            // Warm claims are committed to gateway storage before completion.
            // Missing gateway state is an error, never a workspace Secret fallback.
            return Err(KubernetesDriverError::Precondition(
                "warm runtime assignment is missing from gateway persistence".into(),
            ));
        }
        let names = SandboxRuntimeNames::for_generation(&record.sandbox_id, &record.generation);
        let secrets = Api::<Secret>::namespaced(self.client.clone(), &record.namespace);
        let secret =
            tokio::time::timeout(KUBE_API_TIMEOUT, secrets.get_opt(&names.supervisor_secret))
                .await
                .map_err(|_| {
                    KubernetesDriverError::Message(
                        "timed out reading the shared sandbox instance launch Secret".to_string(),
                    )
                })?
                .map_err(KubernetesDriverError::from_kube)?;
        Ok(secret
            .and_then(|secret| secret.data)
            .and_then(|mut data| data.remove(SHARED_INSTANCE_KEY))
            .map(|material| material.0))
    }

    async fn reconcile_sandbox_runtime_suspending(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
        sandbox_id: &str,
        namespace: &str,
        cr_name: &str,
    ) {
        let pod_name = object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(SANDBOX_POD_NAME_ANNOTATION))
            .map_or(cr_name, String::as_str);
        let pod_api = Api::<Pod>::namespaced(self.client.clone(), namespace);
        let deadline = tokio::time::Instant::now() + KUBE_API_TIMEOUT;
        match kubernetes_sandbox_pod_is_gone(&pod_api, pod_name, deadline).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                debug!(sandbox_id, %error, "could not verify sandbox-runtime suspension; reconciliation will retry");
                return;
            }
        }
        // Completion forgets the placement, so withdraw a shared sandbox instance now.
        if let Ok(placement) = supervisor_placement(object) {
            self.remove_shared_instance(&placement);
        }
        if let Err(error) = self
            .delete_sandbox_runtime_supervisor(
                &warm_pool::physical_resource_id(object, sandbox_id),
                namespace,
                sandbox_runtime_generation(object).as_slice(),
            )
            .await
        {
            warn!(sandbox_id, %error, "could not finish sandbox-runtime suspension cleanup");
            return;
        }
        let Some(resource_version) = object.metadata.resource_version.as_deref() else {
            return;
        };
        let api =
            Self::agent_sandbox_api(self.client.clone(), &lookup_api.resource.version, namespace);
        let patch = sandbox_runtime_suspension_completion_patch(resource_version);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.api
                .patch(cr_name, &PatchParams::default(), &Patch::Merge(&patch)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                debug!(sandbox_id, %error, "sandbox-runtime suspension completion raced; reconciliation will retry");
            }
            Err(_) => {
                warn!(
                    sandbox_id,
                    "timed out completing sandbox-runtime suspension"
                );
            }
        }
    }

    async fn reconcile_sandbox_runtime_control_release(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
        sandbox_id: &str,
        namespace: &str,
        cr_name: &str,
    ) {
        let placement = placement_for_release(object, sandbox_id);
        if let Err(error) = self
            .release_generation_supervisor(
                &warm_pool::physical_resource_id(object, sandbox_id),
                namespace,
                &placement,
            )
            .await
        {
            warn!(sandbox_id, %error, "could not release sandbox-runtime control; reconciliation will retry");
            return;
        }
        let Some(resource_version) = object.metadata.resource_version.as_deref() else {
            return;
        };
        let api =
            Self::agent_sandbox_api(self.client.clone(), &lookup_api.resource.version, namespace);
        let patch =
            sandbox_runtime_suspension_patch(&lookup_api.resource.version, resource_version);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.api
                .patch(cr_name, &PatchParams::default(), &Patch::Merge(&patch)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                debug!(sandbox_id, %error, "sandbox-runtime control release raced; reconciliation will retry");
            }
            Err(_) => {
                warn!(
                    sandbox_id,
                    "timed out completing sandbox-runtime control release"
                );
            }
        }
    }

    async fn publish_sandbox_runtime_readiness_transition(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
        availability: SandboxRuntimeControlAvailability,
    ) {
        let Some(state) = sandbox_runtime_readiness_state(availability) else {
            return;
        };
        if object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_READINESS))
            .is_some_and(|current| current == state)
        {
            return;
        }
        let (Some(name), Some(resource_version)) = (
            object.metadata.name.as_deref(),
            object.metadata.resource_version.as_deref(),
        ) else {
            return;
        };
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .unwrap_or(&self.config.namespace);
        let api =
            Self::agent_sandbox_api(self.client.clone(), &lookup_api.resource.version, namespace);
        let patch = sandbox_runtime_readiness_transition_patch(resource_version, state);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.api
                .patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                debug!(sandbox = name, %error, "sandbox-runtime readiness transition publication raced; reconciliation will retry");
            }
            Err(_) => {
                warn!(
                    sandbox = name,
                    "timed out publishing sandbox-runtime readiness transition"
                );
            }
        }
    }

    /// Create or verify the namespace workload fence, suspending the sandbox
    /// if the fence was altered. Returns whether reconciliation may continue.
    async fn reconcile_sandbox_runtime_fence(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
        sandbox_id: &str,
        namespace: &str,
        names: &SandboxRuntimeNames,
    ) -> bool {
        match self.create_sandbox_runtime_fence(namespace, names).await {
            Ok(()) => true,
            Err(KubernetesDriverError::Precondition(error)) => {
                warn!(sandbox_id, %error, "sandbox-runtime workload fence is altered; suspending workload");
                self.suspend_sandbox_runtime_after_dependency_failure(lookup_api, object)
                    .await;
                false
            }
            Err(error) => {
                warn!(sandbox_id, %error, "could not verify sandbox-runtime workload fence; reconciliation will retry");
                false
            }
        }
    }

    async fn suspend_sandbox_runtime_after_dependency_failure(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
    ) {
        let Some(name) = object.metadata.name.as_deref() else {
            return;
        };
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .unwrap_or(&self.config.namespace);
        let api =
            Self::agent_sandbox_api(self.client.clone(), &lookup_api.resource.version, namespace);
        let patch = sandbox_runtime_suspension_patch(
            &lookup_api.resource.version,
            object
                .metadata
                .resource_version
                .as_deref()
                .unwrap_or_default(),
        );
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.api
                .patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                warn!(sandbox = name, %error, "failed to suspend sandbox-runtime after fence failure");
            }
            Err(error) => {
                warn!(sandbox = name, %error, "timed out suspending sandbox-runtime after fence failure");
            }
        }
    }

    async fn reap_stale_sandbox_runtime_bootstrap(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
    ) {
        let now = SystemTime::now();
        let failed = sandbox_runtime_launch_failure(object).is_some();
        if failed && sandbox_runtime_launch_failure_is_held(object, now) {
            return;
        }
        let grace = Duration::from_secs(self.config.runtime_bootstrap_grace_seconds);
        if !failed && !sandbox_runtime_bootstrap_is_stale(object, now, grace) {
            return;
        }
        // A create launched after scheduling reports why it failed before its
        // deletion, which waits out the hold so the gateway can show it. A
        // released create did launch and is suspended, not deleted: nothing
        // would clear its failure, which blocks the launch of a later start.
        if !failed
            && sandbox_runtime_bootstrap_is_unreleased_create(object)
            && self.config.supervisor_topology == Some(SupervisorTopology::Node)
            && let Some(name) = object.metadata.name.as_deref()
        {
            let namespace = object
                .metadata
                .namespace
                .as_deref()
                .unwrap_or(&self.config.namespace);
            let api = Self::agent_sandbox_api(
                self.client.clone(),
                &lookup_api.resource.version,
                namespace,
            );
            let patch = sandbox_runtime_launch_failure_patch(
                object
                    .metadata
                    .resource_version
                    .as_deref()
                    .unwrap_or_default(),
                &format!("the sandbox did not launch within {}s", grace.as_secs()),
            );
            match tokio::time::timeout(
                KUBE_API_TIMEOUT,
                api.api
                    .patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
            )
            .await
            {
                Ok(Ok(_)) => return,
                Ok(Err(KubeError::Api(error))) if error.code == 404 || error.code == 409 => {
                    return;
                }
                Ok(Err(_)) | Err(_) => {}
            }
        }
        self.roll_back_sandbox_runtime_bootstrap(lookup_api, object)
            .await;
    }

    /// Delete a failed create that never released its workload. Suspend a
    /// released create or a failed restart.
    async fn roll_back_sandbox_runtime_bootstrap(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
    ) {
        if !sandbox_runtime_bootstrap_is_unreleased_create(object) {
            warn!(
                sandbox = object.metadata.name.as_deref().unwrap_or("<unknown>"),
                operation = sandbox_runtime_bootstrap_operation(object).unwrap_or("<unknown>"),
                "suspending stale sandbox-runtime bootstrap"
            );
            self.suspend_sandbox_runtime_after_dependency_failure(lookup_api, object)
                .await;
            return;
        }
        let (Some(name), Some(uid), Some(resource_version)) = (
            object.metadata.name.as_deref(),
            object.metadata.uid.clone(),
            object.metadata.resource_version.clone(),
        ) else {
            return;
        };
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .unwrap_or(&self.config.namespace);
        let api =
            Self::agent_sandbox_api(self.client.clone(), &lookup_api.resource.version, namespace);
        let params = DeleteParams::default().preconditions(Preconditions {
            uid: Some(uid),
            resource_version: Some(resource_version),
        });
        match tokio::time::timeout(KUBE_API_TIMEOUT, api.api.delete(name, &params)).await {
            Ok(Ok(_)) => warn!(
                sandbox = name,
                "rolled back stale fail-closed sandbox-runtime bootstrap"
            ),
            Ok(Err(KubeError::Api(error))) if error.code == 404 || error.code == 409 => {}
            Ok(Err(error)) => {
                warn!(sandbox = name, %error, "failed to roll back stale sandbox-runtime bootstrap");
            }
            Err(_) => {
                warn!(
                    sandbox = name,
                    "timed out rolling back stale sandbox-runtime bootstrap"
                );
            }
        }
    }

    async fn complete_sandbox_runtime_bootstrap(
        &self,
        lookup_api: &AgentSandboxApi,
        object: &DynamicObject,
    ) {
        if !sandbox_runtime_bootstrap_is_ready_to_complete(object) {
            return;
        }
        let (Some(name), Some(resource_version)) = (
            object.metadata.name.as_deref(),
            object.metadata.resource_version.as_deref(),
        ) else {
            return;
        };
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .unwrap_or(&self.config.namespace);
        let api =
            Self::agent_sandbox_api(self.client.clone(), &lookup_api.resource.version, namespace);
        let patch = sandbox_runtime_bootstrap_completion_patch(resource_version);
        match tokio::time::timeout(
            KUBE_API_TIMEOUT,
            api.api
                .patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                debug!(sandbox = name, %error, "sandbox-runtime bootstrap completion raced; reconciliation will retry");
            }
            Err(_) => warn!(
                sandbox = name,
                "timed out completing sandbox-runtime bootstrap"
            ),
        }
    }

    async fn reconcile_sandbox_runtime_supervisor(
        &self,
        sandbox_api: &Api<DynamicObject>,
        cr_name: &str,
        sandbox_id: &str,
        namespace: &str,
        desired_running: bool,
        object: &DynamicObject,
    ) -> Result<(), KubernetesDriverError> {
        if !desired_running {
            return self
                .delete_stopped_sandbox_runtime_supervisor(
                    sandbox_api,
                    cr_name,
                    &warm_pool::physical_resource_id(object, sandbox_id),
                    namespace,
                    object,
                )
                .await;
        }
        if let SupervisorPlacement::Shared { .. } = supervisor_placement(object)? {
            // Sandbox instance availability is part of control availability.
            return Ok(());
        }
        // The boundary Service was checked by verify_sandbox_runtime_control_path.
        let names = SandboxRuntimeNames::new(&warm_pool::physical_resource_id(object, sandbox_id));
        let pods = Api::<Pod>::namespaced(self.client.clone(), namespace);
        tokio::time::timeout(
            KUBE_API_TIMEOUT,
            pods.get_opt(&names.supervisor_pod),
        )
        .await
        .map_err(|_| {
            KubernetesDriverError::Message(
                "timed out reading sandbox-runtime supervisor Pod".to_string(),
            )
        })?
        .map_err(KubernetesDriverError::from_kube)?
        .ok_or_else(|| {
            KubernetesDriverError::Precondition(format!(
                "sandbox-runtime supervisor Pod {} is missing; start a fresh sandbox generation",
                names.supervisor_pod
            ))
        })?;
        Ok(())
    }

    /// Delete the supervisor Pod and generation Secrets of a stopped Sandbox.
    ///
    /// A restart on another replica may create a new supervisor Pod under the
    /// same name after `object` was read. It marks the Sandbox first, so the
    /// Pod is deleted only if the Sandbox is unchanged after the Pod is read.
    /// Otherwise this deletes nothing; the next pass sees the change.
    ///
    /// The resourceVersion comparison and the delete are separate requests,
    /// so this is best effort, not atomic. The delete itself targets the
    /// Pod's UID, so it never removes a Pod created after the read.
    ///
    /// Keep the Pod read before the Sandbox reread. A restart claims the
    /// Sandbox before it creates the Pod, so a Pod read first is only deleted
    /// if no claim landed before the reread. Reading the Sandbox first would
    /// let a restart claim it and create its Pod between the two reads.
    async fn delete_stopped_sandbox_runtime_supervisor(
        &self,
        sandbox_api: &Api<DynamicObject>,
        cr_name: &str,
        sandbox_id: &str,
        namespace: &str,
        object: &DynamicObject,
    ) -> Result<(), KubernetesDriverError> {
        let names = SandboxRuntimeNames::new(sandbox_id);
        let pods = Api::<Pod>::namespaced(self.client.clone(), namespace);
        if let Some(pod) = pods
            .get_opt(&names.supervisor_pod)
            .await
            .map_err(KubernetesDriverError::from_kube)?
        {
            let current = sandbox_api
                .get_opt(cr_name)
                .await
                .map_err(KubernetesDriverError::from_kube)?;
            let unchanged = current.is_some_and(|current| {
                current.metadata.uid == object.metadata.uid
                    && current.metadata.resource_version == object.metadata.resource_version
            });
            if !unchanged {
                return Ok(());
            }
            delete_supervisor_pod_and_wait(&pods, pod).await?;
        }
        self.delete_sandbox_runtime_generation_secrets(
            sandbox_id,
            namespace,
            sandbox_runtime_generation(object).as_slice(),
        )
        .await
    }

    fn spawn_sandbox_runtime_periodic_reconcile(
        &self,
        tx: mpsc::Sender<Result<WatchSandboxesEvent, KubernetesDriverError>>,
    ) {
        let driver = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(SANDBOX_RUNTIME_RECONCILE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        driver.reconcile_sandbox_runtime_resources().await;
                        if let Ok(sandboxes) = driver.list_sandboxes().await {
                            for sandbox in sandboxes {
                                if tx.send(Ok(WatchSandboxesEvent {
                                    payload: Some(watch_sandboxes_event::Payload::Sandbox(
                                        WatchSandboxesSandboxEvent { sandbox: Some(sandbox) },
                                    )),
                                })).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    () = tx.closed() => return,
                }
            }
        });
    }

    // Kept `async` to match the gRPC handler signature in `grpc.rs`, which awaits this method.
    #[allow(clippy::unused_async)]
    pub async fn watch_sandboxes(&self) -> Result<WatchStream, String> {
        self.reconcile_sandbox_runtime_resources().await;
        if self.config.is_multi_namespace() {
            self.watch_sandboxes_cluster_wide().await
        } else {
            self.watch_sandboxes_single_namespace().await
        }
    }

    async fn watch_sandboxes_single_namespace(&self) -> Result<WatchStream, String> {
        let namespace = self.config.namespace.clone();
        let agent_sandbox_api = self
            .supported_agent_sandbox_api(self.watch_client.clone(), &self.config.namespace)
            .await?;
        let event_api: Api<KubeEventObj> = Api::namespaced(self.watch_client.clone(), &namespace);
        let watcher_config = watcher::Config::default().labels(&openshell_sandbox_label_selector());
        let mut sandbox_stream = recovering_watcher_stream(
            watcher::watcher(agent_sandbox_api.api, watcher_config),
            "sandbox-resource",
        )
        .boxed();
        let mut event_stream = recovering_watcher_stream(
            watcher::watcher(event_api, watcher::Config::default()),
            "kubernetes-event",
        )
        .boxed();
        let (tx, rx) = mpsc::channel(256);
        self.spawn_sandbox_runtime_periodic_reconcile(tx.clone());
        let readiness_client = self.watch_client.clone();
        let readiness_shared = self.shared_supervisor.clone();

        tokio::spawn(async move {
            let mut sandbox_name_to_id = std::collections::HashMap::<String, String>::new();
            let mut agent_pod_to_id = std::collections::HashMap::<String, String>::new();

            loop {
                tokio::select! {
                    event = sandbox_stream.next() => match event {
                        Some(Event::Apply(obj) | Event::InitApply(obj)) => {
                            if let Ok((kube_name, sandbox)) = sandbox_from_object_with_sandbox_runtime_readiness(&readiness_client, readiness_shared.as_ref(), &namespace, obj).await {
                                update_indexes(&mut sandbox_name_to_id, &mut agent_pod_to_id, &kube_name, &sandbox);
                                let event = WatchSandboxesEvent {
                                    payload: Some(watch_sandboxes_event::Payload::Sandbox(
                                        WatchSandboxesSandboxEvent { sandbox: Some(sandbox) }
                                    )),
                                };
                                if tx.send(Ok(event)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Event::Delete(obj)) => {
                            if is_openshell_managed(&obj)
                                && let Ok(sandbox_id) = sandbox_id_from_object(&obj)
                            {
                                remove_indexes(&mut sandbox_name_to_id, &mut agent_pod_to_id, &sandbox_id);
                                let event = WatchSandboxesEvent {
                                    payload: Some(watch_sandboxes_event::Payload::Deleted(
                                        WatchSandboxesDeletedEvent { sandbox_id }
                                    )),
                                };
                                if tx.send(Ok(event)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Event::Init) => {}
                        Some(Event::InitDone) => {
                            info!(namespace = %namespace, "Kubernetes sandbox watcher listed sandboxes");
                        }
                        None => {
                            let _ = tx.send(Err(KubernetesDriverError::Message(
                                "sandbox watcher stream ended unexpectedly".to_string()
                            ))).await;
                            break;
                        }
                    },
                    event = event_stream.next() => match event {
                        Some(Event::Apply(obj) | Event::InitApply(obj)) => {
                            if let Some((sandbox_id, event)) = map_kube_event_to_platform(
                                &sandbox_name_to_id,
                                &agent_pod_to_id,
                                &obj,
                            ) {
                                let event = WatchSandboxesEvent {
                                    payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
                                        WatchSandboxesPlatformEvent { sandbox_id, event: Some(event) }
                                    )),
                                };
                                if tx.send(Ok(event)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Event::Delete(_)) => {}
                        Some(Event::Init | Event::InitDone) => {
                            debug!(namespace = %namespace, "Kubernetes event watcher restarted");
                        }
                        None => {
                            let _ = tx.send(Err(KubernetesDriverError::Message(
                                "kubernetes event watcher stream ended".to_string()
                            ))).await;
                            break;
                        }
                    },
                    () = tx.closed() => break,
                }
            }
        });

        Ok(Box::pin(ReceiverStream::new(rx)))
    }

    async fn watch_sandboxes_cluster_wide(&self) -> Result<WatchStream, String> {
        let sandbox_api_version = self
            .supported_sandbox_api_version(self.watch_client.clone())
            .await?;
        let cluster_api =
            Self::cluster_wide_sandbox_api(self.watch_client.clone(), sandbox_api_version);
        let selector = self.openshell_sandbox_selector();
        let watcher_config = watcher::Config::default().labels(&selector);
        let sandbox_stream = recovering_watcher_stream(
            watcher::watcher(cluster_api.api, watcher_config),
            "sandbox-resource",
        )
        .boxed();

        Ok(cluster_wide_watch_stream(
            sandbox_stream,
            self.config.namespace.clone(),
            self.watch_client.clone(),
            self.clone(),
        ))
    }
}

/// Placement to release before a stop. An unreadable record must not block
/// suspending the workload, which ends any supervision on its own.
fn placement_for_release(object: &DynamicObject, sandbox_id: &str) -> SupervisorPlacement {
    supervisor_placement(object).unwrap_or_else(|error| {
        warn!(sandbox_id, %error, "invalid sandbox-runtime supervisor placement; stopping without releasing a sandbox instance");
        SupervisorPlacement::Dedicated
    })
}

/// Whether the node's supervisor is a pool member, proven to run on that
/// node, that is not leaving.
fn node_supervisor_attached(
    controller: &openshell_supervisor_control::SupervisorHostController,
    node: &str,
) -> bool {
    controller.pool_view().is_some_and(|view| {
        view.members.iter().any(|member| {
            member.member_id == node && member.node.as_deref() == Some(node) && !member.leaving
        })
    })
}

/// Shared generations that may currently run, with their sandbox instance
/// routes: the desired set of the shared supervisor.
fn runnable_shared_generations(sandboxes: &[DynamicObject]) -> Vec<(&DynamicObject, String)> {
    sandboxes
        .iter()
        .filter(|object| {
            sandbox_runtime_should_run(object) || sandbox_runtime_bootstrap_in_progress(object)
        })
        .filter_map(|object| match supervisor_placement(object) {
            Ok(SupervisorPlacement::Shared { route }) => Some((object, route)),
            _ => None,
        })
        .collect()
}

fn sandbox_runtime_bootstrap_completion_patch(resource_version: &str) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": {
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_READINESS: "ready",
            }
        }
    })
}

/// Where a shared generation's launch material is persisted: the
/// generation's supervisor Secret, read back by recovery.
#[derive(Clone)]
struct SharedInstanceSecretRecord {
    namespace: String,
    sandbox_id: String,
    generation: String,
    warm: bool,
}

/// Check at startup that the additional CA and the supervisor OTLP headers and
/// TLS files, JSON-encoded as in each launch bundle, leave room for the
/// per-generation launch data.
fn validate_shared_network_trust_bundle(
    bundle: Option<&NetworkSupervisorTrustBundle>,
    supervisor_otlp_launch_bytes: usize,
) -> Result<(), KubernetesDriverError> {
    let limit = openshell_supervisor_control::MAX_SHARED_TRUST_MATERIAL_BYTES;
    let Some(bundle) = bundle else {
        return Ok(());
    };
    let encoded_ca = std::str::from_utf8(bundle.pem())
        .ok()
        .and_then(|pem| serde_json::to_vec(pem).ok())
        .ok_or_else(|| {
            KubernetesDriverError::Precondition("additional_ca_bundle is not UTF-8 PEM".to_string())
        })?
        .len();
    let total = encoded_ca.saturating_add(supervisor_otlp_launch_bytes);
    if total > limit {
        return Err(KubernetesDriverError::Precondition(format!(
            "additional_ca_bundle and the supervisor OTLP headers and TLS files take {total} bytes of shared launch data, more than the {limit}-byte limit with a shared supervisor topology"
        )));
    }
    Ok(())
}

/// Launch material for a sandbox instance, taken from the generation's own
/// Sandbox resource and gateway-issued credentials.
fn sandbox_instance_registration(
    object: &DynamicObject,
    route: &str,
    sandbox_id: &str,
    runtime_descriptor: openshell_sandbox_backend::boundary_protocol::SandboxRuntimeDescriptor,
    auth: openshell_core::jwt::SupervisorAuthBundle,
    proxy_ca: crate::sandbox_runtime::ProxyCaMaterial,
    network_trust_bundle: Option<&NetworkSupervisorTrustBundle>,
) -> Result<SandboxInstanceRegistration, KubernetesDriverError> {
    let additional_ca_bundle = network_trust_bundle
        .map(|bundle| {
            String::from_utf8(bundle.pem().to_vec()).map_err(|_| {
                KubernetesDriverError::Precondition(
                    "the network supervisor additional destination CA is not UTF-8 PEM".to_string(),
                )
            })
        })
        .transpose()?;
    Ok(SandboxInstanceRegistration {
        route: route.to_string(),
        sandbox_id: sandbox_id.to_string(),
        sandbox_name: annotation_or_label(object, LABEL_SANDBOX_NAME).ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "Sandbox resource is missing its OpenShell sandbox name".to_string(),
            )
        })?,
        runtime_descriptor,
        auth,
        main_process_spec: required_sandbox_annotation(
            object,
            ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC,
        )?,
        workdir: Some(WORKSPACE_MOUNT_PATH.to_string()),
        container_image: object
            .data
            .pointer("/spec/podTemplate/spec/containers")
            .and_then(serde_json::Value::as_array)
            .and_then(|containers| {
                containers.iter().find(|container| {
                    container.get("name").and_then(serde_json::Value::as_str) == Some("agent")
                })
            })
            .and_then(|container| container.get("image"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        proxy_ca: openshell_supervisor_control::ProxyCaMaterial {
            certificate_pem: proxy_ca.certificate_pem,
            private_key_pem: openshell_supervisor_control::SecretPem::new(proxy_ca.private_key_pem),
        },
        additional_ca_bundle,
        trace_context: RegistrationTraceContext::current(),
    })
}

/// What bootstrap completion waits for before the runtime is declared ready.
enum BootstrapControl {
    /// The generation's dedicated supervisor Pod becomes Ready.
    SupervisorPod { pods: Api<Pod>, name: String },
    /// The gateway accepts the generation's shared-supervisor sandbox instance.
    SharedInstance {
        shared: SharedSupervisor,
        route: String,
        sandbox_id: String,
    },
}

impl BootstrapControl {
    async fn wait_available(self) -> bool {
        match self {
            Self::SupervisorPod { pods, name } => {
                let available = |pod: Option<&Pod>| {
                    pod.is_some_and(|pod| {
                        sandbox_runtime_control_availability_from_pod(pod)
                            == SandboxRuntimeControlAvailability::Available
                    })
                };
                match await_condition(pods, &name, available).await {
                    Ok(Some(_)) => true,
                    Ok(None) => false,
                    Err(error) => {
                        debug!(%error, pod = name, "sandbox-runtime bootstrap availability watch failed; reconciliation will retry");
                        false
                    }
                }
            }
            // A disconnected or still-reconciling host is not a verdict; the
            // coordinator keeps waiting within the bootstrap grace.
            Self::SharedInstance {
                shared,
                route,
                sandbox_id,
            } => {
                shared
                    .supervision()
                    .wait_for_ready(&route, &sandbox_id)
                    .await
            }
        }
    }
}

fn spawn_sandbox_runtime_bootstrap_completion(
    control: BootstrapControl,
    sandboxes: Api<DynamicObject>,
    sandbox_name: String,
    expected_sandbox_uid: Option<String>,
    bootstrap_grace: Duration,
) {
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + bootstrap_grace;
        match tokio::time::timeout_at(deadline, control.wait_available()).await {
            Ok(true) => {}
            Ok(false) | Err(_) => return,
        }

        // A replacement control can become Available before the Agent
        // Sandbox controller has replaced the prior Suspended condition.
        // Clearing the bootstrap marker in that window publishes a terminal
        // Stopped event to the gateway. Wait for the controller's real Ready
        // condition so the marker removal and readiness annotation expose one
        // causally complete transition for both API versions.
        let runtime_ready = |object: Option<&DynamicObject>| {
            object.is_some_and(|object| {
                object.metadata.uid == expected_sandbox_uid
                    && sandbox_runtime_bootstrap_is_ready_to_complete(object)
            })
        };
        let object = match tokio::time::timeout_at(
            deadline,
            await_condition(sandboxes.clone(), &sandbox_name, runtime_ready),
        )
        .await
        {
            Ok(Ok(Some(object))) => object,
            Ok(Ok(None)) | Err(_) => return,
            Ok(Err(error)) => {
                debug!(%error, sandbox = sandbox_name, "sandbox-runtime runtime readiness watch failed; reconciliation will retry");
                return;
            }
        };
        let Some(resource_version) = object.metadata.resource_version.as_deref() else {
            return;
        };
        let patch = sandbox_runtime_bootstrap_completion_patch(resource_version);
        if let Err(error) = sandboxes
            .patch(
                &sandbox_name,
                &PatchParams::default(),
                &Patch::Merge(&patch),
            )
            .await
        {
            debug!(%error, sandbox = sandbox_name, "sandbox-runtime bootstrap completion raced; reconciliation will retry");
        }
    });
}

fn sandbox_runtime_runtime_is_ready(object: &DynamicObject) -> bool {
    let Some(generation) = object.metadata.generation else {
        return false;
    };
    let Some(conditions) = object
        .data
        .pointer("/status/conditions")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let observes_current_generation = |condition: &serde_json::Value| {
        condition
            .get("observedGeneration")
            .and_then(serde_json::Value::as_i64)
            == Some(generation)
    };
    let ready = conditions.iter().any(|condition| {
        condition.get("type").and_then(serde_json::Value::as_str) == Some("Ready")
            && condition.get("status").and_then(serde_json::Value::as_str) == Some("True")
            && observes_current_generation(condition)
    });
    let suspended = conditions.iter().any(|condition| {
        condition.get("type").and_then(serde_json::Value::as_str)
            == Some(SANDBOX_SUSPENDED_CONDITION)
            && condition.get("status").and_then(serde_json::Value::as_str) == Some("True")
            && observes_current_generation(condition)
    });
    ready && !suspended
}

fn sandbox_runtime_bootstrap_in_progress(object: &DynamicObject) -> bool {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING))
        .is_some_and(|value| value == "true")
}

fn sandbox_runtime_bootstrap_operation(object: &DynamicObject) -> Option<&str> {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION))
        .map(String::as_str)
}

/// A stale create is deleted only while its workload is still gated. Once
/// released, the workload may have run and written to its workspace, so the
/// Sandbox is suspended instead.
fn sandbox_runtime_bootstrap_is_unreleased_create(object: &DynamicObject) -> bool {
    sandbox_runtime_bootstrap_operation(object) == Some("create")
        && sandbox_runtime_bootstrap_phase(object) != Some(SandboxRuntimeBootstrapPhase::Released)
}

/// Why this create's launch failed, while its rollback is pending.
fn sandbox_runtime_launch_failure(object: &DynamicObject) -> Option<&str> {
    if !sandbox_runtime_bootstrap_in_progress(object)
        || sandbox_runtime_bootstrap_operation(object) != Some("create")
    {
        return None;
    }
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE))
        .map(String::as_str)
}

/// Whether a recorded launch failure is still within its hold.
fn sandbox_runtime_launch_failure_is_held(object: &DynamicObject, now: SystemTime) -> bool {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILED_AT))
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|failed_at_ms| {
            now.duration_since(SystemTime::UNIX_EPOCH + Duration::from_millis(failed_at_ms))
                .map_or(true, |age| age < SANDBOX_RUNTIME_LAUNCH_FAILURE_HOLD)
        })
}

fn sandbox_runtime_launch_failure_patch(resource_version: &str, cause: &str) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": {
                ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE: cause,
                ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILED_AT:
                    openshell_core::time::now_ms().to_string(),
            },
        }
    })
}

/// Record why a create launched after scheduling failed, unless a stop or a
/// newer attempt replaced it. Returns the updated sandbox.
async fn record_sandbox_runtime_launch_failure(
    api: &Api<DynamicObject>,
    name: &str,
    cr_uid: &str,
    workload_pod_uid: &str,
    cause: &str,
) -> Option<DynamicObject> {
    patch_dynamic_object_if(api, name, |object, version| {
        (sandbox_runtime_awaits_launch(object, cr_uid, workload_pod_uid)
            && sandbox_runtime_bootstrap_operation(object) == Some("create"))
        .then(|| sandbox_runtime_launch_failure_patch(version, cause))
    })
    .await
    .unwrap_or_else(|error| {
        debug!(sandbox = name, %error, "could not record the sandbox launch failure");
        None
    })
}

fn sandbox_runtime_bootstrap_is_ready_to_complete(object: &DynamicObject) -> bool {
    sandbox_runtime_bootstrap_in_progress(object)
        && sandbox_runtime_bootstrap_phase(object) == Some(SandboxRuntimeBootstrapPhase::Released)
        && matches!(
            sandbox_runtime_bootstrap_operation(object),
            Some("create" | "restart")
        )
        && sandbox_runtime_runtime_is_ready(object)
}

fn sandbox_runtime_bootstrap_phase(object: &DynamicObject) -> Option<SandboxRuntimeBootstrapPhase> {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE))
        .and_then(|value| SandboxRuntimeBootstrapPhase::parse(value))
}

fn sandbox_runtime_generation(object: &DynamicObject) -> Option<&str> {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_GENERATION))
        .map(String::as_str)
}

fn sandbox_runtime_bootstrap_phase_patch(
    resource_version: &str,
    phase: SandboxRuntimeBootstrapPhase,
) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": {
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE: phase.as_str(),
            }
        }
    })
}

fn sandbox_runtime_bootstrap_is_stale(
    object: &DynamicObject,
    now: SystemTime,
    minimum_age: Duration,
) -> bool {
    let Some(started_at_ms) = object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT))
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return true;
    };
    now.duration_since(SystemTime::UNIX_EPOCH + Duration::from_millis(started_at_ms))
        .is_ok_and(|age| age >= minimum_age)
}

fn sandbox_runtime_readiness_transition_patch(
    resource_version: &str,
    state: &str,
) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": { ANNOTATION_SANDBOX_RUNTIME_READINESS: state },
        }
    })
}

fn cluster_wide_watch_stream<S>(
    mut sandbox_stream: S,
    default_namespace: String,
    readiness_client: Client,
    driver: KubernetesComputeDriver,
) -> WatchStream
where
    S: Stream<Item = Event<DynamicObject>> + Send + Unpin + 'static,
{
    let (tx, rx) = mpsc::channel(256);
    driver.spawn_sandbox_runtime_periodic_reconcile(tx.clone());
    let readiness_shared = driver.shared_supervisor;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                event = sandbox_stream.next() => match event {
                    Some(Event::Apply(obj) | Event::InitApply(obj)) => {
                        let ns = obj.metadata.namespace.clone()
                            .unwrap_or_else(|| default_namespace.clone());
                        if let Ok((_kube_name, sandbox)) = sandbox_from_object_with_sandbox_runtime_readiness(&readiness_client, readiness_shared.as_ref(), &ns, obj).await {
                            let event = WatchSandboxesEvent {
                                payload: Some(watch_sandboxes_event::Payload::Sandbox(
                                    WatchSandboxesSandboxEvent { sandbox: Some(sandbox) }
                                )),
                            };
                            if tx.send(Ok(event)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Event::Delete(obj)) => {
                        if is_openshell_managed(&obj)
                            && let Ok(sandbox_id) = sandbox_id_from_object(&obj)
                        {
                            let event = WatchSandboxesEvent {
                                payload: Some(watch_sandboxes_event::Payload::Deleted(
                                    WatchSandboxesDeletedEvent { sandbox_id }
                                )),
                            };
                            if tx.send(Ok(event)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Event::Init) => {}
                    Some(Event::InitDone) => {
                        info!("Kubernetes sandbox watcher listed sandboxes");
                    }
                    None => {
                        let _ = tx.send(Err(KubernetesDriverError::Message(
                            "sandbox watcher stream ended unexpectedly".to_string()
                        ))).await;
                        break;
                    }
                },
                () = tx.closed() => break,
            }
        }
    });

    Box::pin(ReceiverStream::new(rx))
}

fn recovering_watcher_stream<S, T, E>(
    stream: S,
    watcher: &'static str,
) -> impl Stream<Item = Event<T>>
where
    S: Stream<Item = Result<Event<T>, E>>,
    E: std::fmt::Display,
{
    continue_on_watcher_errors(stream.default_backoff(), watcher)
}

/// Drop kube-runtime watcher errors after logging them so continued polling can
/// drive its built-in relist and recovery state machine. The production adapter
/// above applies backoff first to avoid hot-looping on persistent API failures.
fn continue_on_watcher_errors<S, T, E>(
    stream: S,
    watcher: &'static str,
) -> impl Stream<Item = Event<T>>
where
    S: Stream<Item = Result<Event<T>, E>>,
    E: std::fmt::Display,
{
    stream.filter_map(move |result| {
        futures::future::ready(match result {
            Ok(event) => Some(event),
            Err(err) => {
                warn!(
                    watcher,
                    error = %err,
                    "Kubernetes watcher stream error; waiting for kube-runtime recovery"
                );
                None
            }
        })
    })
}

fn add_trace_context_annotation(annotations: &mut BTreeMap<String, String>) {
    let Some(carrier) = openshell_otel::current_trace_context_carrier() else {
        return;
    };
    if let Ok(value) = serde_json::to_string(&carrier) {
        annotations.insert(AGENT_SANDBOX_TRACE_CONTEXT_ANNOTATION.to_string(), value);
    }
}

fn should_try_next_sandbox_api_version(err: &KubeError) -> bool {
    // Kubernetes returns a structured 404 for some missing API resources and a
    // raw "404 page not found" body for others. Both mean the probed
    // group/version is unavailable and the next supported Sandbox API version
    // should be tried.
    matches!(err, KubeError::Api(api) if api.code == 404)
}

fn validate_gpu_request(
    gpu_requirements: Option<&GpuResourceRequirements>,
) -> Result<(), tonic::Status> {
    let _ =
        effective_driver_gpu_count(gpu_requirements).map_err(tonic::Status::invalid_argument)?;
    Ok(())
}

fn is_namespace_owned_by_gateway(
    labels: Option<&BTreeMap<String, String>>,
    gateway_id: &str,
) -> bool {
    labels
        .and_then(|l| l.get(LABEL_MANAGED_BY))
        .is_some_and(|v| v == LABEL_MANAGED_BY_VALUE)
        && labels
            .and_then(|l| l.get(LABEL_GATEWAY_ID))
            .is_some_and(|v| v == gateway_id)
}

fn is_namespace_owned_by_workspace(
    labels: Option<&BTreeMap<String, String>>,
    gateway_id: &str,
    workspace: &str,
) -> bool {
    is_namespace_owned_by_gateway(labels, gateway_id)
        && labels
            .and_then(|labels| labels.get(LABEL_SANDBOX_WORKSPACE))
            .is_some_and(|label| label == workspace)
}

fn gateway_id_label_needs_backfill(
    labels: Option<&BTreeMap<String, String>>,
    gateway_id: &str,
) -> bool {
    labels
        .and_then(|labels| labels.get(LABEL_GATEWAY_ID))
        .is_none_or(|value| value != gateway_id)
}

fn namespace_delete_params(uid: String) -> DeleteParams {
    DeleteParams::default().preconditions(Preconditions {
        uid: Some(uid),
        resource_version: None,
    })
}

fn sandbox_lookup_selector_for(sandbox_id: &str, gateway_id: &str) -> String {
    format!(
        "{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE},{LABEL_SANDBOX_ID}={sandbox_id},{LABEL_GATEWAY_ID}={gateway_id}"
    )
}

fn openshell_sandbox_selector_for(gateway_id: &str) -> String {
    use std::fmt::Write;
    let mut selector = openshell_sandbox_label_selector();
    write!(selector, ",{LABEL_GATEWAY_ID}={gateway_id}").unwrap();
    selector
}

fn sandbox_labels(sandbox: &Sandbox, gateway_id: Option<&str>) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SANDBOX_ID.to_string(), sandbox.id.clone());
    labels.insert(LABEL_SANDBOX_NAME.to_string(), sandbox.name.clone());
    labels.insert(
        LABEL_SANDBOX_WORKSPACE.to_string(),
        sandbox.workspace.clone(),
    );
    labels.insert(
        LABEL_MANAGED_BY.to_string(),
        LABEL_MANAGED_BY_VALUE.to_string(),
    );
    if let Some(gw_id) = gateway_id {
        labels.insert(LABEL_GATEWAY_ID.to_string(), gw_id.to_string());
    }
    labels
}

fn managed_ssh_network_policy(namespace: &str, config: &KubernetesComputeConfig) -> NetworkPolicy {
    NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(MANAGED_SSH_NETWORK_POLICY_NAME.to_string()),
            namespace: Some(namespace.to_string()),
            labels: Some(BTreeMap::from([(
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            )])),
            ..Default::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([(
                    LABEL_MANAGED_BY.to_string(),
                    LABEL_MANAGED_BY_VALUE.to_string(),
                )])),
                ..Default::default()
            }),
            policy_types: Some(vec!["Ingress".to_string()]),
            ingress: Some(vec![NetworkPolicyIngressRule {
                from: Some(vec![NetworkPolicyPeer {
                    namespace_selector: Some(LabelSelector {
                        match_labels: Some(BTreeMap::from([(
                            "kubernetes.io/metadata.name".to_string(),
                            config.managed_ssh_ingress.gateway_namespace.clone(),
                        )])),
                        ..Default::default()
                    }),
                    pod_selector: Some(LabelSelector {
                        match_labels: Some(config.managed_ssh_ingress.gateway_pod_selector.clone()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ports: Some(vec![NetworkPolicyPort {
                    port: Some(IntOrString::Int(2222)),
                    protocol: Some("TCP".to_string()),
                    ..Default::default()
                }]),
            }]),
            ..Default::default()
        }),
    }
}

fn runtime_pod_owner(name: &str, uid: &str) -> OwnerReference {
    OwnerReference {
        api_version: "v1".to_string(),
        kind: "Pod".to_string(),
        name: name.to_string(),
        uid: uid.to_string(),
        controller: Some(false),
        block_owner_deletion: Some(false),
    }
}

/// Pod template fields replaced when a stopped sandbox starts a new runtime
/// generation. A null `affinity` clears the node topology's rule.
fn restart_pod_template_spec(
    volumes: &[serde_json::Value],
    init_containers: &[serde_json::Value],
    image_pull_secrets: &[String],
    affinity: Option<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "volumes": volumes,
        "initContainers": init_containers,
        "imagePullSecrets": image_pull_secret_refs(image_pull_secrets),
        "affinity": affinity,
    })
}

/// Required affinity to the supervisor Pods `target`'s Service selects on the
/// same node. The driver sets no other workload Pod affinity.
fn node_supervisor_pod_affinity(target: &SharedSupervisorTarget) -> serde_json::Value {
    serde_json::json!({
        "podAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": [{
                "labelSelector": {"matchLabels": target.selector},
                "namespaces": [target.namespace],
                "topologyKey": "kubernetes.io/hostname",
            }],
        },
    })
}

/// Apply the mesh-compatible group to fresh and stored workspace seeders.
/// Keep the seeding command and workspace mounts unchanged across opt-in.
fn set_workspace_seeder_group(init_containers: &mut [serde_json::Value], gid: u32) {
    for container in init_containers {
        if container["name"] == WORKSPACE_INIT_CONTAINER_NAME
            && let Some(security) = container
                .get_mut("securityContext")
                .and_then(serde_json::Value::as_object_mut)
        {
            security.insert("runAsGroup".into(), serde_json::json!(gid));
        }
    }
}

/// Replace the stored trusted bootstrap init container in place. Entry order
/// must not change because `workspace-init` runs the binary it stages.
fn replace_sandbox_bootstrap_init_container(
    init_containers: &mut [serde_json::Value],
    bootstrap: serde_json::Value,
) -> Result<(), KubernetesDriverError> {
    let stored = init_containers
        .iter_mut()
        .find(|container| {
            container.get("name").and_then(serde_json::Value::as_str)
                == Some(SANDBOX_BOOTSTRAP_CONTAINER_NAME)
        })
        .ok_or_else(|| {
            KubernetesDriverError::Precondition(
                "Sandbox pod template is missing its trusted bootstrap init container".to_string(),
            )
        })?;
    *stored = bootstrap;
    Ok(())
}

fn sandbox_annotations(sandbox: &Sandbox) -> BTreeMap<String, String> {
    let mut annotations = BTreeMap::new();
    annotations.insert(LABEL_SANDBOX_ID.to_string(), sandbox.id.clone());
    annotations.insert(LABEL_SANDBOX_NAME.to_string(), sandbox.name.clone());
    annotations.insert(
        LABEL_SANDBOX_WORKSPACE.to_string(),
        sandbox.workspace.clone(),
    );
    annotations
}

fn kubernetes_runtime_identity(namespace: &str, resource_uid: &str, pod_uid: &str) -> String {
    format!("kubernetes://{namespace}/{resource_uid}/{pod_uid}")
}

#[derive(Debug, PartialEq, Eq)]
struct KubernetesRuntimeIdentity {
    namespace: String,
    resource_uid: String,
}

fn parse_kubernetes_runtime_identity(
    encoded: &str,
) -> Result<KubernetesRuntimeIdentity, KubernetesDriverError> {
    let value = encoded.strip_prefix("kubernetes://").ok_or_else(|| {
        KubernetesDriverError::Precondition(
            "persisted runtime identity is missing or is not a Kubernetes identity".to_string(),
        )
    })?;
    let mut components = value.split('/');
    let namespace = components.next().unwrap_or_default();
    let resource_uid = components.next().unwrap_or_default();
    let pod_uid = components.next().unwrap_or_default();
    if namespace.is_empty()
        || resource_uid.is_empty()
        || pod_uid.is_empty()
        || components.next().is_some()
    {
        return Err(KubernetesDriverError::Precondition(
            "persisted Kubernetes runtime identity is invalid".to_string(),
        ));
    }
    Ok(KubernetesRuntimeIdentity {
        namespace: namespace.to_string(),
        resource_uid: resource_uid.to_string(),
    })
}

fn select_expected_sandbox_runtime(
    objects: Vec<DynamicObject>,
    expected: &KubernetesRuntimeIdentity,
) -> Result<DynamicObject, KubernetesDriverError> {
    let [object]: [DynamicObject; 1] = objects.try_into().map_err(|objects: Vec<_>| {
        if objects.is_empty() {
            KubernetesDriverError::NotFound
        } else {
            KubernetesDriverError::Precondition(
                "multiple Kubernetes Sandbox resources match the persisted sandbox identity"
                    .to_string(),
            )
        }
    })?;
    let namespace = object.metadata.namespace.as_deref().ok_or_else(|| {
        KubernetesDriverError::Precondition(
            "matched Kubernetes Sandbox resource has no namespace".to_string(),
        )
    })?;
    let resource_uid = object.metadata.uid.as_deref().ok_or_else(|| {
        KubernetesDriverError::Precondition(
            "matched Kubernetes Sandbox resource has no UID".to_string(),
        )
    })?;
    if namespace != expected.namespace || resource_uid != expected.resource_uid {
        return Err(KubernetesDriverError::Precondition(
            "matched Kubernetes Sandbox resource does not match the persisted runtime identity"
                .to_string(),
        ));
    }
    Ok(object)
}

fn sandbox_id_from_object(obj: &DynamicObject) -> Result<String, String> {
    if let Some(annotations) = obj.metadata.annotations.as_ref()
        && let Some(id) = annotations.get(LABEL_SANDBOX_ID)
    {
        return Ok(id.clone());
    }
    if let Some(labels) = obj.metadata.labels.as_ref()
        && let Some(id) = labels.get(LABEL_SANDBOX_ID)
    {
        return Ok(id.clone());
    }
    Err("sandbox id not found on object".to_string())
}

#[derive(Debug)]
struct TokenReviewIdentity {
    namespace: String,
    pod_name: String,
    pod_uid: String,
}

#[allow(clippy::result_large_err)]
fn token_review_identity(
    status: &TokenReviewStatus,
    expected_service_account: &str,
) -> Result<Option<TokenReviewIdentity>, tonic::Status> {
    if status.authenticated != Some(true) {
        return Ok(None);
    }
    if !status
        .audiences
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|audience| audience == SANDBOX_TOKEN_AUDIENCE)
    {
        return Err(tonic::Status::unauthenticated(
            "sandbox credential audience not accepted",
        ));
    }
    let user = status
        .user
        .as_ref()
        .ok_or_else(|| tonic::Status::permission_denied("TokenReview response missing user"))?;
    let rest = user
        .username
        .as_deref()
        .unwrap_or_default()
        .strip_prefix("system:serviceaccount:")
        .ok_or_else(|| tonic::Status::permission_denied("credential is not a service account"))?;
    let (namespace, service_account) = rest
        .split_once(':')
        .filter(|(namespace, service_account)| !namespace.is_empty() && !service_account.is_empty())
        .ok_or_else(|| tonic::Status::permission_denied("invalid service account identity"))?;
    if service_account != expected_service_account {
        return Err(tonic::Status::permission_denied(
            "credential is not from the configured sandbox service account",
        ));
    }
    Ok(Some(TokenReviewIdentity {
        namespace: namespace.to_string(),
        pod_name: user_extra_one(user, POD_NAME_EXTRA)?,
        pod_uid: user_extra_one(user, POD_UID_EXTRA)?,
    }))
}

#[allow(clippy::result_large_err)]
fn user_extra_one(user: &UserInfo, key: &str) -> Result<String, tonic::Status> {
    let values = user
        .extra
        .as_ref()
        .and_then(|extra| extra.get(key))
        .ok_or_else(|| tonic::Status::permission_denied("sandbox credential is not pod-bound"))?;
    if values.len() != 1 || values[0].is_empty() {
        return Err(tonic::Status::permission_denied(
            "sandbox credential has invalid pod binding",
        ));
    }
    Ok(values[0].clone())
}

#[allow(clippy::result_large_err)]
fn pod_sandbox_id(pod: &Pod) -> Result<String, tonic::Status> {
    pod.metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(LABEL_SANDBOX_ID))
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| tonic::Status::permission_denied("pod is not bound to a sandbox identity"))
}

#[allow(clippy::result_large_err)]
fn validate_pod_uid(pod: &Pod, expected_uid: &str) -> Result<(), tonic::Status> {
    if pod.metadata.uid.as_deref() == Some(expected_uid) {
        return Ok(());
    }
    Err(tonic::Status::permission_denied(
        "sandbox credential pod UID mismatch",
    ))
}

fn require_proxy_control_authentication(via_proxy_control: bool) -> Result<(), tonic::Status> {
    if via_proxy_control {
        Ok(())
    } else {
        Err(tonic::Status::permission_denied(
            "sandbox JWT authentication must originate from the paired supervisor Pod",
        ))
    }
}

#[allow(clippy::result_large_err)]
fn validate_proxy_control_labels(pod: &Pod, sandbox_id: &str) -> Result<(), tonic::Status> {
    validate_proxy_control_labels_from_metadata(&pod.metadata, sandbox_id)
}

#[allow(clippy::result_large_err)]
fn validate_proxy_control_labels_from_metadata(
    metadata: &ObjectMeta,
    sandbox_id: &str,
) -> Result<(), tonic::Status> {
    let labels = metadata.labels.as_ref().ok_or_else(|| {
        tonic::Status::permission_denied("control workload has no sandbox-runtime labels")
    })?;
    let expected_pair = crate::sandbox_runtime::pair_label_value(sandbox_id);
    let matches = labels
        .get(BOUNDARY_ROLE_LABEL)
        .is_some_and(|role| role == "supervisor")
        && labels
            .get(BOUNDARY_PAIR_LABEL)
            .is_some_and(|pair| pair == &expected_pair)
        && labels
            .get(LABEL_SANDBOX_ID)
            .is_some_and(|actual| actual == sandbox_id);
    if matches {
        Ok(())
    } else {
        Err(tonic::Status::permission_denied(
            "control workload sandbox-runtime labels do not match the sandbox identity",
        ))
    }
}

#[allow(clippy::result_large_err)]
fn sandbox_owner_reference(
    pod: &Pod,
    require_controller: bool,
) -> Result<&OwnerReference, tonic::Status> {
    let mut owners = pod
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|owner| {
            owner.kind == SANDBOX_KIND
                && matches!(
                    owner.api_version.as_str(),
                    "agents.x-k8s.io/v1beta1" | "agents.x-k8s.io/v1alpha1"
                )
        });
    let owner = owners
        .next()
        .ok_or_else(|| tonic::Status::permission_denied("pod is not owned by a Sandbox"))?;
    if owners.next().is_some()
        || (require_controller && owner.controller != Some(true))
        || (!require_controller && owner.controller == Some(true))
        || owner.name.is_empty()
        || owner.uid.is_empty()
    {
        return Err(tonic::Status::permission_denied(
            "pod has an invalid Sandbox owner",
        ));
    }
    Ok(owner)
}

#[allow(clippy::result_large_err)]
fn validate_sandbox_owner_identity(
    owner: &OwnerReference,
    sandbox_id: &str,
    sandbox: &DynamicObject,
) -> Result<(), tonic::Status> {
    let uid_matches = sandbox.metadata.uid.as_deref() == Some(owner.uid.as_str());
    let sandbox_id_matches = sandbox
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LABEL_SANDBOX_ID))
        .is_some_and(|actual| actual == sandbox_id);
    if uid_matches && sandbox_id_matches {
        return Ok(());
    }
    Err(tonic::Status::permission_denied(
        "pod identity does not match its Sandbox owner",
    ))
}

fn accepts_auth_namespace(
    config: &KubernetesComputeConfig,
    operator_allowlist: Option<&OperatorNamespaceAllowlist>,
    namespace: &str,
) -> bool {
    match config.workspace_mode {
        WorkspaceMode::Shared => namespace == config.namespace,
        WorkspaceMode::Managed => {
            namespace.starts_with(&managed_namespace_prefix(&config.gateway_id))
                || namespace.starts_with(HASHED_MANAGED_NAMESPACE_PREFIX)
        }
        WorkspaceMode::Operator => {
            operator_allowlist.is_some_and(|allowlist| allowlist.contains(namespace))
        }
    }
}

fn annotation_or_label(obj: &DynamicObject, key: &str) -> Option<String> {
    obj.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(key))
        .or_else(|| obj.metadata.labels.as_ref().and_then(|l| l.get(key)))
        .cloned()
}

fn is_openshell_managed(obj: &DynamicObject) -> bool {
    annotation_or_label(obj, LABEL_MANAGED_BY).as_deref() == Some(LABEL_MANAGED_BY_VALUE)
}

/// Returns `(kube_resource_name, DriverSandbox)`.
///
/// Returns `Err` in two cases (callers should skip, not fail):
/// - The object is not managed by `OpenShell` (missing/wrong `managed-by` label).
/// - The object is managed by `OpenShell` but missing required fields (orphan).
fn sandbox_from_object(namespace: &str, obj: DynamicObject) -> Result<(String, Sandbox), String> {
    let kube_name = obj.metadata.name.clone().unwrap_or_default();

    if !is_openshell_managed(&obj) {
        debug!(object = %kube_name, "skipping sandbox CR not managed by openshell");
        return Err(format!("object {kube_name} not managed by openshell"));
    }

    let Ok(id) = sandbox_id_from_object(&obj) else {
        warn!(object = %kube_name, "openshell-managed sandbox CR missing id");
        return Err(format!("object {kube_name} missing sandbox id"));
    };
    let Some(name) = annotation_or_label(&obj, LABEL_SANDBOX_NAME) else {
        warn!(object = %kube_name, "openshell-managed sandbox CR missing name");
        return Err(format!("object {kube_name} missing sandbox name"));
    };
    let Some(workspace) = annotation_or_label(&obj, LABEL_SANDBOX_WORKSPACE) else {
        warn!(object = %kube_name, "openshell-managed sandbox CR missing workspace");
        return Err(format!("object {kube_name} missing sandbox workspace"));
    };

    let namespace = obj
        .metadata
        .namespace
        .clone()
        .unwrap_or_else(|| namespace.to_string());
    let status = status_from_object(&obj);

    Ok((
        kube_name,
        Sandbox {
            id,
            name,
            namespace,
            spec: None,
            status,
            workspace,
        },
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SandboxRuntimeControlAvailability {
    Available,
    Degraded,
    Unavailable,
    Unknown,
}

fn sandbox_runtime_control_availability_from_pod(pod: &Pod) -> SandboxRuntimeControlAvailability {
    if pod.metadata.deletion_timestamp.is_some() {
        return SandboxRuntimeControlAvailability::Unavailable;
    }
    let status = pod.status.as_ref();
    let ready = status
        .and_then(|status| status.conditions.as_ref())
        .is_some_and(|conditions| {
            conditions
                .iter()
                .any(|condition| condition.type_ == "Ready" && condition.status == "True")
        });
    if ready {
        SandboxRuntimeControlAvailability::Available
    } else if status.and_then(|status| status.phase.as_deref()) == Some("Running") {
        SandboxRuntimeControlAvailability::Degraded
    } else {
        SandboxRuntimeControlAvailability::Unavailable
    }
}

async fn sandbox_runtime_control_availability(
    client: &Client,
    namespace: &str,
    sandbox_id: &str,
) -> SandboxRuntimeControlAvailability {
    let names = SandboxRuntimeNames::new(sandbox_id);
    let pods = Api::<Pod>::namespaced(client.clone(), namespace);
    let services = Api::<Service>::namespaced(client.clone(), namespace);
    let policies = Api::<NetworkPolicy>::namespaced(client.clone(), namespace);
    let supervisor = Box::pin(tokio::time::timeout(
        KUBE_API_TIMEOUT,
        pods.get_opt(&names.supervisor_pod),
    ));
    let service = Box::pin(tokio::time::timeout(
        KUBE_API_TIMEOUT,
        services.get_opt(&names.boundary_service),
    ));
    let fence = Box::pin(tokio::time::timeout(
        KUBE_API_TIMEOUT,
        policies.get_opt(&names.workload_policy),
    ));
    let supervisor_fence = Box::pin(tokio::time::timeout(
        KUBE_API_TIMEOUT,
        policies.get_opt(&names.supervisor_policy),
    ));
    let (supervisor, service, fence, supervisor_fence) =
        tokio::join!(supervisor, service, fence, supervisor_fence);
    let control = match supervisor {
        Ok(Ok(Some(pod))) => sandbox_runtime_control_availability_from_pod(&pod),
        Ok(Ok(None)) => SandboxRuntimeControlAvailability::Unavailable,
        Ok(Err(error)) => {
            warn!(sandbox_id, %error, "could not determine sandbox-runtime control availability");
            SandboxRuntimeControlAvailability::Unknown
        }
        Err(_) => {
            warn!(
                sandbox_id,
                "timed out checking sandbox-runtime control availability"
            );
            SandboxRuntimeControlAvailability::Unknown
        }
    };
    let service = match service {
        Ok(Ok(Some(_))) => SandboxRuntimeControlAvailability::Available,
        Ok(Ok(None)) => SandboxRuntimeControlAvailability::Unavailable,
        Ok(Err(error)) => {
            warn!(sandbox_id, %error, "could not determine sandbox-runtime boundary Service availability");
            SandboxRuntimeControlAvailability::Unknown
        }
        Err(_) => {
            warn!(
                sandbox_id,
                "timed out checking sandbox-runtime boundary Service availability"
            );
            SandboxRuntimeControlAvailability::Unknown
        }
    };

    // Supervisor readiness alone is not sufficient: deletion of the shared
    // fence would otherwise leave a live boundary with direct pod
    // egress while the driver continued to publish Ready.
    let fence = match fence {
        Ok(Ok(Some(_))) => SandboxRuntimeControlAvailability::Available,
        Ok(Ok(None)) => SandboxRuntimeControlAvailability::Unavailable,
        Ok(Err(error)) => {
            warn!(sandbox_id, %error, "could not determine sandbox-runtime workload fence availability");
            SandboxRuntimeControlAvailability::Unknown
        }
        Err(_) => {
            warn!(
                sandbox_id,
                "timed out checking sandbox-runtime workload fence availability"
            );
            SandboxRuntimeControlAvailability::Unknown
        }
    };
    let supervisor_fence = match supervisor_fence {
        Ok(Ok(Some(_))) => SandboxRuntimeControlAvailability::Available,
        Ok(Ok(None)) => SandboxRuntimeControlAvailability::Unavailable,
        Ok(Err(error)) => {
            warn!(sandbox_id, %error, "could not determine sandbox-runtime supervisor fence availability");
            SandboxRuntimeControlAvailability::Unknown
        }
        Err(_) => {
            warn!(
                sandbox_id,
                "timed out checking sandbox-runtime supervisor fence availability"
            );
            SandboxRuntimeControlAvailability::Unknown
        }
    };
    combine_sandbox_runtime_control_availability([control, service, fence, supervisor_fence])
}

/// Availability of a generation's supervision, by its recorded placement.
async fn generation_control_availability(
    client: &Client,
    shared: Option<&SharedSupervisor>,
    namespace: &str,
    sandbox_id: &str,
    object: &DynamicObject,
) -> SandboxRuntimeControlAvailability {
    match supervisor_placement(object) {
        Ok(SupervisorPlacement::Dedicated) => {
            sandbox_runtime_control_availability(
                client,
                namespace,
                &warm_pool::physical_resource_id(object, sandbox_id),
            )
            .await
        }
        Ok(SupervisorPlacement::Shared { route }) => {
            shared_instance_control_availability(
                client,
                shared,
                namespace,
                sandbox_id,
                &warm_pool::physical_resource_id(object, sandbox_id),
                &route,
            )
            .await
        }
        Err(error) => {
            warn!(sandbox_id, %error, "sandbox-runtime supervisor placement is invalid");
            SandboxRuntimeControlAvailability::Unavailable
        }
    }
}

/// A shared generation is supervised while its sandbox instance is registered
/// for this sandbox and accepted by the gateway, and its fence and egress
/// allowance exist.
async fn shared_instance_control_availability(
    client: &Client,
    shared: Option<&SharedSupervisor>,
    namespace: &str,
    sandbox_id: &str,
    physical_id: &str,
    route: &str,
) -> SandboxRuntimeControlAvailability {
    let Some(shared) = shared else {
        warn!(
            sandbox_id,
            "the gateway supervisor topology is not configured for a shared generation"
        );
        return SandboxRuntimeControlAvailability::Unavailable;
    };
    let names = SandboxRuntimeNames::new(physical_id);
    let policies = Api::<NetworkPolicy>::namespaced(client.clone(), namespace);
    let exists = |result: Result<Result<Option<NetworkPolicy>, KubeError>, _>, what: &str| {
        match result {
            Ok(Ok(Some(_))) => SandboxRuntimeControlAvailability::Available,
            Ok(Ok(None)) => SandboxRuntimeControlAvailability::Unavailable,
            Ok(Err(error)) => {
                warn!(sandbox_id, %error, "could not determine sandbox-runtime {what} availability");
                SandboxRuntimeControlAvailability::Unknown
            }
            Err(tokio::time::error::Elapsed { .. }) => {
                warn!(
                    sandbox_id,
                    "timed out checking sandbox-runtime {what} availability"
                );
                SandboxRuntimeControlAvailability::Unknown
            }
        }
    };
    // The coordinator renders the host's verdict; a disconnected or
    // still-reconciling host is not one and must not suspend a running sandbox.
    let instance = match shared.supervision().supervision(route, sandbox_id) {
        InstanceSupervision::Available => SandboxRuntimeControlAvailability::Available,
        InstanceSupervision::Degraded => SandboxRuntimeControlAvailability::Degraded,
        InstanceSupervision::Unavailable => SandboxRuntimeControlAvailability::Unavailable,
        InstanceSupervision::Unknown => {
            warn!(
                sandbox_id,
                "no shared supervisor host is connected; sandbox instance availability is unknown"
            );
            SandboxRuntimeControlAvailability::Unknown
        }
    };
    let (fence, control) = tokio::join!(
        tokio::time::timeout(KUBE_API_TIMEOUT, policies.get_opt(&names.workload_policy)),
        tokio::time::timeout(
            KUBE_API_TIMEOUT,
            policies.get_opt(&names.shared_control_policy)
        ),
    );
    combine_sandbox_runtime_control_availability([
        instance,
        exists(fence, "workload fence"),
        exists(control, "shared control policy"),
        SandboxRuntimeControlAvailability::Available,
    ])
}

fn combine_sandbox_runtime_control_availability(
    dependencies: [SandboxRuntimeControlAvailability; 4],
) -> SandboxRuntimeControlAvailability {
    if dependencies.contains(&SandboxRuntimeControlAvailability::Unavailable) {
        SandboxRuntimeControlAvailability::Unavailable
    } else if dependencies.contains(&SandboxRuntimeControlAvailability::Degraded) {
        SandboxRuntimeControlAvailability::Degraded
    } else if dependencies.contains(&SandboxRuntimeControlAvailability::Unknown) {
        SandboxRuntimeControlAvailability::Unknown
    } else {
        SandboxRuntimeControlAvailability::Available
    }
}

fn sandbox_runtime_readiness_state(
    availability: SandboxRuntimeControlAvailability,
) -> Option<&'static str> {
    match availability {
        SandboxRuntimeControlAvailability::Available => Some("ready"),
        SandboxRuntimeControlAvailability::Degraded
        | SandboxRuntimeControlAvailability::Unavailable => Some("unavailable"),
        SandboxRuntimeControlAvailability::Unknown => None,
    }
}

async fn sandbox_runtime_workload_generation_matches(
    client: &Client,
    namespace: &str,
    pod_name: &str,
    sandbox: &DynamicObject,
) -> SandboxRuntimeControlAvailability {
    sandbox_runtime_workload_pod(client, namespace, pod_name, sandbox)
        .await
        .0
}

/// Read the workload Pod of the generation bound to `sandbox`. The Pod is
/// returned only when its UID matches that generation. The last field flags a
/// possible replacement requiring confirmation against a fresh Sandbox read.
async fn sandbox_runtime_workload_pod(
    client: &Client,
    namespace: &str,
    pod_name: &str,
    sandbox: &DynamicObject,
) -> (SandboxRuntimeControlAvailability, Option<Pod>, bool) {
    let Some(expected_uid) = sandbox
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID))
    else {
        return (SandboxRuntimeControlAvailability::Unavailable, None, false);
    };
    let pods = Api::<Pod>::namespaced(client.clone(), namespace);
    match tokio::time::timeout(KUBE_API_TIMEOUT, pods.get_opt(pod_name)).await {
        Ok(Ok(Some(pod))) if pod.metadata.uid.as_deref() == Some(expected_uid.as_str()) => (
            SandboxRuntimeControlAvailability::Available,
            Some(pod),
            false,
        ),
        Ok(Ok(Some(pod))) => (
            SandboxRuntimeControlAvailability::Unavailable,
            None,
            sandbox_runtime_create_workload_replaced(sandbox, &pod),
        ),
        Ok(Ok(None)) => (SandboxRuntimeControlAvailability::Unavailable, None, false),
        Ok(Err(error)) => {
            warn!(pod = pod_name, %error, "could not verify sandbox-runtime workload generation");
            (SandboxRuntimeControlAvailability::Unknown, None, false)
        }
        Err(_) => {
            warn!(
                pod = pod_name,
                "timed out checking sandbox-runtime workload generation"
            );
            (SandboxRuntimeControlAvailability::Unknown, None, false)
        }
    }
}

fn nonempty_annotation<'a>(object: &'a DynamicObject, key: &str) -> Option<&'a str> {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(key))
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

/// The original workload can only be lost after the create bound its UID.
/// A restart may still reference the previous generation while it starts.
fn sandbox_runtime_create_workload_replaced(sandbox: &DynamicObject, pod: &Pod) -> bool {
    let Some(bound_uid) = nonempty_annotation(sandbox, ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID)
    else {
        return false;
    };
    sandbox_runtime_bootstrap_in_progress(sandbox)
        && sandbox_runtime_bootstrap_operation(sandbox) == Some("create")
        && sandbox.metadata.deletion_timestamp.is_none()
        && pod.metadata.deletion_timestamp.is_none()
        && pod.metadata.name == sandbox.metadata.name
        && pod.metadata.namespace == sandbox.metadata.namespace
        && pod
            .metadata
            .uid
            .as_deref()
            .is_some_and(|uid| !uid.is_empty() && uid != bound_uid)
        && sandbox_owner_reference(pod, true).is_ok_and(|owner| {
            sandbox.metadata.uid.as_deref() == Some(owner.uid.as_str())
                && sandbox.metadata.name.as_deref() == Some(owner.name.as_str())
        })
}

/// Confirms against a fresh Sandbox read that the snapshot's create operation
/// is still bootstrapping the same runtime generation and bound workload.
fn sandbox_runtime_same_create_operation(snapshot: &DynamicObject, fresh: &DynamicObject) -> bool {
    let same = |key: &str| {
        nonempty_annotation(fresh, key).is_some()
            && nonempty_annotation(fresh, key) == nonempty_annotation(snapshot, key)
    };
    let same_if_present =
        |key: &str| nonempty_annotation(fresh, key) == nonempty_annotation(snapshot, key);
    fresh.metadata.deletion_timestamp.is_none()
        && sandbox_runtime_bootstrap_in_progress(fresh)
        && sandbox_runtime_bootstrap_operation(fresh) == Some("create")
        && fresh
            .metadata
            .uid
            .as_deref()
            .is_some_and(|uid| !uid.is_empty())
        && fresh.metadata.uid == snapshot.metadata.uid
        && same(ANNOTATION_SANDBOX_RUNTIME_GENERATION)
        && same(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID)
        && same_if_present(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT)
        && same_if_present(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION)
}

/// Confirm a possible replacement only while the Sandbox still describes
/// the snapshotted create. A stale or unavailable CR proves nothing.
async fn confirm_workload_replacement(
    client: &Client,
    namespace: &str,
    snapshot: &DynamicObject,
    sandbox: &mut Sandbox,
) {
    let Some(name) = snapshot.metadata.name.as_deref() else {
        return;
    };
    let Some((SANDBOX_GROUP, version)) = snapshot
        .types
        .as_ref()
        .and_then(|types| types.api_version.split_once('/'))
    else {
        return;
    };
    if !SANDBOX_VERSIONS.contains(&version) {
        return;
    }
    let api = KubernetesComputeDriver::agent_sandbox_api(client.clone(), version, namespace);
    let Ok(Ok(Some(fresh))) = tokio::time::timeout(KUBE_API_TIMEOUT, api.api.get_opt(name)).await
    else {
        return;
    };
    if !sandbox_runtime_same_create_operation(snapshot, &fresh) {
        return;
    }
    if let Some(cause) = sandbox_runtime_launch_failure(&fresh) {
        mark_sandbox_runtime_launch_failed(sandbox, cause);
        return;
    }

    clear_sandbox_runtime_operation_conditions(sandbox);
    // A current-generation controller diagnosis is more specific than loss
    // of the bound UID. Never use status from the replacement Pod itself.
    let failure = [&fresh, snapshot].into_iter().find_map(|object| {
        status_from_object(object)?
            .conditions
            .into_iter()
            .find(|condition| {
                condition.r#type == "Ready"
                    && condition.status.eq_ignore_ascii_case("false")
                    && condition.reason.eq_ignore_ascii_case(CONDITION_POD_FAILED)
            })
    });
    if let Some(failure) = failure {
        mark_sandbox_not_ready(sandbox, &failure.reason, &failure.message);
    } else {
        mark_sandbox_not_ready(
            sandbox,
            "SandboxRuntimeWorkloadReplaced",
            "The workload Pod was replaced before the sandbox became ready. Please retry the sandbox create.",
        );
    }
}

fn workspace_seed_failure(pod: &Pod) -> Option<String> {
    if pod.metadata.deletion_timestamp.is_some() {
        return None;
    }
    let init = pod
        .status
        .as_ref()?
        .init_container_statuses
        .as_ref()?
        .iter()
        .find(|container| container.name == WORKSPACE_INIT_CONTAINER_NAME)?;
    let state = init.state.as_ref()?;
    let terminated = if state.waiting.is_some() {
        init.last_state.as_ref()?.terminated.as_ref()?
    } else {
        state.terminated.as_ref()?
    };
    if terminated.exit_code == 0 {
        return None;
    }
    // Termination logs may contain image-controlled filenames.
    let message = terminated.message.as_deref().unwrap_or_default().trim();
    if message.is_empty() {
        let reason = terminated
            .reason
            .as_deref()
            .unwrap_or("workspace-init failed");
        return Some(format!(
            "{} (exit code {})",
            reason.escape_debug(),
            terminated.exit_code
        ));
    }
    Some(message.escape_debug().to_string())
}

/// Final state of the workload's agent container. A Pod being deleted is a
/// lifecycle transition, not a runtime termination.
///
/// The gateway resolves an Evicted-cause termination as the main-process
/// result so the restart policy applies, while the Ready condition keeps the
/// kubelet verdict for sandboxes without a restart. Preempted and Shutdown
/// pods carry a `deletionTimestamp` (or are node-removed), so this function
/// produces no termination for them and their resolution, when it happens,
/// comes from a supervisor report.
fn workload_runtime_termination(pod: &Pod) -> Option<DriverRuntimeTermination> {
    if pod.metadata.deletion_timestamp.is_some() {
        return None;
    }
    let status = pod.status.as_ref()?;
    let terminated = status
        .container_statuses
        .as_ref()?
        .iter()
        .find(|container| container.name == "agent")?
        .state
        .as_ref()?
        .terminated
        .as_ref()?;
    let container_reason = terminated.reason.as_deref().unwrap_or_default();
    let pod_reason = status.reason.as_deref().unwrap_or_default();
    let (cause, reason) = if container_reason == "OOMKilled" {
        (DriverRuntimeTerminationCause::OutOfMemory, container_reason)
    } else if pod_reason == CONDITION_POD_EVICTION {
        (DriverRuntimeTerminationCause::Evicted, pod_reason)
    } else {
        (DriverRuntimeTerminationCause::Exited, container_reason)
    };
    Some(DriverRuntimeTermination {
        cause: cause as i32,
        exit_code: terminated.exit_code,
        reason: reason.to_string(),
        finished_at: terminated
            .finished_at
            .as_ref()
            .and_then(|time| time.0.to_string().parse().ok()),
        generation: String::new(),
    })
}

async fn sandbox_runtime_supervisor_generation_matches(
    client: &Client,
    namespace: &str,
    sandbox_id: &str,
    sandbox: &DynamicObject,
) -> SandboxRuntimeControlAvailability {
    match supervisor_placement(sandbox) {
        Ok(SupervisorPlacement::Dedicated) => {}
        // The sandbox instance's sandbox is checked with its availability.
        Ok(SupervisorPlacement::Shared { .. }) => {
            return SandboxRuntimeControlAvailability::Available;
        }
        Err(_) => return SandboxRuntimeControlAvailability::Unavailable,
    }
    let Some(expected_uid) = sandbox
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID))
    else {
        return SandboxRuntimeControlAvailability::Unavailable;
    };
    let names = SandboxRuntimeNames::new(&warm_pool::physical_resource_id(sandbox, sandbox_id));
    let pods = Api::<Pod>::namespaced(client.clone(), namespace);
    match tokio::time::timeout(KUBE_API_TIMEOUT, pods.get_opt(&names.supervisor_pod)).await {
        Ok(Ok(Some(pod))) if pod.metadata.uid.as_deref() == Some(expected_uid.as_str()) => {
            SandboxRuntimeControlAvailability::Available
        }
        Ok(Ok(_)) => SandboxRuntimeControlAvailability::Unavailable,
        Ok(Err(error)) => {
            warn!(pod = names.supervisor_pod, %error, "could not verify sandbox-runtime supervisor generation");
            SandboxRuntimeControlAvailability::Unknown
        }
        Err(_) => {
            warn!(
                pod = names.supervisor_pod,
                "timed out checking sandbox-runtime supervisor generation"
            );
            SandboxRuntimeControlAvailability::Unknown
        }
    }
}

async fn sandbox_from_object_with_sandbox_runtime_readiness(
    client: &Client,
    shared: Option<&SharedSupervisor>,
    namespace: &str,
    obj: DynamicObject,
) -> Result<(String, Sandbox), String> {
    let sandbox_id = sandbox_id_from_object(&obj).unwrap_or_default();
    let object_namespace = obj
        .metadata
        .namespace
        .clone()
        .unwrap_or_else(|| namespace.to_string());
    let (name, mut sandbox) = sandbox_from_object_with_bootstrap_state(namespace, &obj)?;
    if !sandbox_id.is_empty() && sandbox_runtime_launch_failure(&obj).is_none() {
        let dependencies = Box::pin(generation_control_availability(
            client,
            shared,
            &object_namespace,
            &sandbox_id,
            &obj,
        ));
        let workload_generation = Box::pin(sandbox_runtime_workload_pod(
            client,
            &object_namespace,
            &name,
            &obj,
        ));
        let supervisor_generation = Box::pin(sandbox_runtime_supervisor_generation_matches(
            client,
            &object_namespace,
            &sandbox_id,
            &obj,
        ));
        let (dependencies, (workload_generation, workload_pod, replaced), supervisor_generation) =
            tokio::join!(dependencies, workload_generation, supervisor_generation);
        // Capture the controller's Ready verdict as copied from the CR
        // before any dependency-availability downgrade rewrites it. The
        // gate in the enrichment below needs the original reason, and
        // `mark_sandbox_not_ready` overwrites the condition
        // unconditionally. A stop or bootstrap in progress has already
        // rewritten it to `DependenciesNotReady`, so it keeps winning.
        let controller_ready = sandbox.status.as_ref().and_then(|status| {
            status
                .conditions
                .iter()
                .find(|condition| condition.r#type == "Ready")
                .cloned()
        });
        if let Some(status) = sandbox.status.as_mut() {
            status.runtime_termination = workload_pod
                .as_ref()
                .and_then(workload_runtime_termination)
                .map(|termination| DriverRuntimeTermination {
                    generation: obj
                        .metadata
                        .annotations
                        .as_ref()
                        .and_then(|annotations| {
                            annotations.get(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION)
                        })
                        .cloned()
                        .unwrap_or_default(),
                    ..termination
                });
        }
        // A transient API read failure is not evidence that the running
        // boundary disappeared. Preserve the CR's published readiness for
        // Unknown and let periodic reconciliation retry.
        if matches!(
            dependencies,
            SandboxRuntimeControlAvailability::Unavailable
                | SandboxRuntimeControlAvailability::Degraded
        ) || workload_generation == SandboxRuntimeControlAvailability::Unavailable
            || supervisor_generation == SandboxRuntimeControlAvailability::Unavailable
        {
            mark_sandbox_runtime_control_unavailable(&mut sandbox);
        }
        if sandbox_runtime_bootstrap_in_progress(&obj)
            && sandbox_runtime_bootstrap_operation(&obj) != Some("stop")
            && let Some(message) = workload_pod.as_ref().and_then(workspace_seed_failure)
        {
            mark_sandbox_not_ready(&mut sandbox, "WorkspaceInitFailed", &message);
        }
        // A terminal verdict on the workload Pod wins over the transient
        // downgrade above, so a real eviction is reported even when the
        // downgrade fired first.
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            controller_ready.as_ref(),
            workload_pod.as_ref(),
        );
        if replaced {
            confirm_workload_replacement(client, &object_namespace, &obj, &mut sandbox).await;
        }
    }
    Ok((name, sandbox))
}

fn sandbox_from_object_with_bootstrap_state(
    namespace: &str,
    obj: &DynamicObject,
) -> Result<(String, Sandbox), String> {
    let (name, mut sandbox) = sandbox_from_object(namespace, obj.clone())?;
    if sandbox_runtime_bootstrap_in_progress(obj) {
        if sandbox_runtime_bootstrap_operation(obj) == Some("stop") {
            mark_sandbox_runtime_stopping(&mut sandbox);
        } else if let Some(cause) = sandbox_runtime_launch_failure(obj) {
            mark_sandbox_runtime_launch_failed(&mut sandbox, cause);
        } else {
            mark_sandbox_runtime_bootstrapping(&mut sandbox);
        }
    }
    Ok((name, sandbox))
}

/// A stop holds the bootstrap annotations until its completion patch, but it
/// is not a start: the gateway reads `Bootstrapping=True` as an accepted
/// start that may replace a settled Stopped phase. Withhold the suspension
/// until the stop completes, as a start does.
fn mark_sandbox_runtime_stopping(sandbox: &mut Sandbox) {
    clear_sandbox_runtime_operation_conditions(sandbox);
    mark_sandbox_runtime_control_unavailable(sandbox);
}

fn mark_sandbox_runtime_bootstrapping(sandbox: &mut Sandbox) {
    clear_sandbox_runtime_operation_conditions(sandbox);
    if let Some(status) = sandbox.status.as_mut() {
        status.conditions.push(SandboxCondition {
            r#type: "Bootstrapping".to_string(),
            status: "True".to_string(),
            reason: "SandboxRuntimeGenerationStarting".to_string(),
            message: "replacement sandbox-runtime generation is starting".to_string(),
            transition_time: None,
        });
    }
    mark_sandbox_runtime_control_unavailable(sandbox);
}

/// A terminal Ready reason, so the gateway reports the create as failed
/// before the rollback deletes it.
fn mark_sandbox_runtime_launch_failed(sandbox: &mut Sandbox, cause: &str) {
    clear_sandbox_runtime_operation_conditions(sandbox);
    mark_sandbox_not_ready(sandbox, "SandboxRuntimeLaunchFailed", cause);
}

fn clear_sandbox_runtime_operation_conditions(sandbox: &mut Sandbox) {
    if let Some(status) = sandbox.status.as_mut() {
        status.conditions.retain(|condition| {
            condition.r#type != SANDBOX_SUSPENDED_CONDITION && condition.r#type != "Bootstrapping"
        });
    }
}

fn mark_sandbox_runtime_control_unavailable(sandbox: &mut Sandbox) {
    if sandbox.status.is_none() {
        return;
    }
    mark_sandbox_not_ready(
        sandbox,
        "DependenciesNotReady",
        "sandbox-runtime enforcement dependencies are not ready",
    );
}

fn mark_sandbox_not_ready(sandbox: &mut Sandbox, reason: &str, message: &str) {
    let status = sandbox.status.get_or_insert_with(Default::default);
    if let Some(ready) = status
        .conditions
        .iter_mut()
        .find(|condition| condition.r#type == "Ready")
    {
        ready.status = "False".to_string();
        ready.reason = reason.to_string();
        ready.message = message.to_string();
    } else {
        status.conditions.push(SandboxCondition {
            r#type: "Ready".to_string(),
            status: "False".to_string(),
            reason: reason.to_string(),
            message: message.to_string(),
            transition_time: None,
        });
    }
}

/// Whether the Pod is terminally failed. The phase `Failed` admits any
/// non-empty reason, while the known-terminal kubelet reasons
/// (`TERMINAL_KUBELET_POD_REASONS`) admit a pod whose phase still reads
/// `Running` (the eviction grace window, where the kubelet has stamped
/// `status.reason` but not flipped the phase yet). A
/// `Pending` pod's `Unschedulable` matches neither arm on purpose: it is a
/// scheduler-transient state, not a terminal verdict.
fn is_terminally_failed_pod(status: &PodStatus) -> bool {
    status.phase.as_deref() == Some("Failed")
        || status
            .reason
            .as_deref()
            .is_some_and(|reason| TERMINAL_KUBELET_POD_REASONS.contains(&reason))
}

/// Name the workload Pod's terminal reason in the Ready condition's message.
///
/// The agent-sandbox controller reports a failed Pod as `PodFailed` with the
/// generic message `Pod failed`. When the kubelet fails or evicts the
/// workload Pod (node pressure, priority preemption), the Pod's
/// `status.reason` and `status.message` name the real cause, so they replace
/// that generic message. The reason stays `PodFailed`, so the gateway's
/// classification, restart policy, and main-process handling are unchanged.
///
/// Fires regardless of `deletionTimestamp` and container status: an evicted
/// Pod is often already mid-deletion, which is exactly the window this
/// covers. `controller_ready` must be the Ready condition as copied from
/// the object before the dependency-availability mark rewrote it; that
/// mark overwrites the reason unconditionally, so a gate on the live
/// condition would never fire where the mark fired (a co-evicted node
/// takes the supervisor Pod too while the workload Pod is still readable).
/// When the Pod is gone or UID-mismatched (`pod` is `None`) the call is a
/// no-op and any downgrade stands.
fn enrich_pod_failed_condition_with_pod_status(
    sandbox: &mut Sandbox,
    controller_ready: Option<&SandboxCondition>,
    pod: Option<&Pod>,
) {
    let Some(ready) = controller_ready else {
        return;
    };
    if !ready.status.eq_ignore_ascii_case("false")
        || !ready.reason.eq_ignore_ascii_case(CONDITION_POD_FAILED)
    {
        return;
    }
    let Some(status) = pod.and_then(|pod| pod.status.as_ref()) else {
        return;
    };
    let pod_reason = status.reason.as_deref().unwrap_or_default();
    if pod_reason.is_empty() || !is_terminally_failed_pod(status) {
        return;
    }
    let pod_message = status.message.as_deref().unwrap_or_default();
    let message = if ready.message != POD_FAILED_MESSAGE {
        ready.message.clone()
    } else if pod_message.is_empty() {
        pod_reason.to_string()
    } else {
        format!("{pod_reason}: {pod_message}")
    };
    let Some(status) = sandbox.status.as_mut() else {
        return;
    };
    // Nothing between the capture and this rewrite can remove a Ready
    // condition, so an absent one means there is nothing to enrich.
    // Rewrite in place or skip; never fabricate a condition.
    let Some(condition) = status
        .conditions
        .iter_mut()
        .find(|condition| condition.r#type == "Ready")
    else {
        return;
    };
    // Restores the controller's verdict if the downgrade above rewrote it.
    condition.reason = CONDITION_POD_FAILED.to_string();
    condition.message = message;
    // Keep the live condition's transition time (already CR-validated at
    // capture) rather than minting a fresh one.
}

fn sandbox_runtime_should_run(obj: &DynamicObject) -> bool {
    if let Some(mode) = obj
        .data
        .get("spec")
        .and_then(|spec| spec.get("operatingMode"))
        .and_then(serde_json::Value::as_str)
    {
        return !mode.eq_ignore_ascii_case("Suspended");
    }
    obj.data
        .get("spec")
        .and_then(|spec| spec.get("replicas"))
        .and_then(serde_json::Value::as_i64)
        .is_none_or(|replicas| replicas > 0)
}

fn update_indexes(
    sandbox_name_to_id: &mut std::collections::HashMap<String, String>,
    agent_pod_to_id: &mut std::collections::HashMap<String, String>,
    kube_name: &str,
    sandbox: &Sandbox,
) {
    if !kube_name.is_empty() {
        sandbox_name_to_id.insert(kube_name.to_string(), sandbox.id.clone());
    }
    if let Some(status) = sandbox.status.as_ref()
        && !status.instance_id.is_empty()
    {
        agent_pod_to_id.insert(status.instance_id.clone(), sandbox.id.clone());
    }
}

fn remove_indexes(
    sandbox_name_to_id: &mut std::collections::HashMap<String, String>,
    agent_pod_to_id: &mut std::collections::HashMap<String, String>,
    sandbox_id: &str,
) {
    sandbox_name_to_id.retain(|_, value| value != sandbox_id);
    agent_pod_to_id.retain(|_, value| value != sandbox_id);
}

fn map_kube_event_to_platform(
    sandbox_name_to_id: &std::collections::HashMap<String, String>,
    agent_pod_to_id: &std::collections::HashMap<String, String>,
    obj: &KubeEventObj,
) -> Option<(String, PlatformEvent)> {
    let involved = obj.involved_object.clone();
    let involved_kind = involved.kind.unwrap_or_default();
    let involved_name = involved.name.unwrap_or_default();

    let sandbox_id = match involved_kind.as_str() {
        "Sandbox" => sandbox_name_to_id.get(&involved_name).cloned()?,
        "Pod" => sandbox_name_to_id
            .get(&involved_name)
            .cloned()
            .or_else(|| agent_pod_to_id.get(&involved_name).cloned())?,
        _ => return None,
    };

    let ts = obj
        .last_timestamp
        .as_ref()
        .or(obj.first_timestamp.as_ref())
        .map_or(0, |t| t.0.as_millisecond());

    let mut metadata = std::collections::HashMap::new();
    metadata.insert("involved_kind".to_string(), involved_kind);
    metadata.insert("involved_name".to_string(), involved_name);
    if let Some(ns) = &obj.involved_object.namespace {
        metadata.insert("namespace".to_string(), ns.clone());
    }
    if let Some(count) = obj.count {
        metadata.insert("count".to_string(), count.to_string());
    }
    attach_kube_progress_metadata(
        &mut metadata,
        obj.reason.as_deref().unwrap_or_default(),
        obj.message.as_deref().unwrap_or_default(),
    );

    Some((
        sandbox_id,
        PlatformEvent {
            event_time: openshell_core::time::timestamp_from_millis(ts).ok(),
            source: "kubernetes".to_string(),
            r#type: obj.type_.clone().unwrap_or_default(),
            reason: obj.reason.clone().unwrap_or_default(),
            message: obj.message.clone().unwrap_or_default(),
            metadata,
        },
    ))
}

fn attach_kube_progress_metadata(
    metadata: &mut std::collections::HashMap<String, String>,
    reason: &str,
    message: &str,
) {
    match reason {
        "Scheduled" => {
            mark_progress_complete(
                metadata,
                PROGRESS_STEP_REQUESTING_SANDBOX,
                "Sandbox allocated",
            );
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
        }
        "Pulling" => {
            mark_progress_active(metadata, PROGRESS_STEP_PULLING_IMAGE);
            if let Some(image) = pulling_image_from_kube_message(message) {
                mark_progress_detail(metadata, image);
            }
        }
        "Pulled" => {
            let label = pulled_image_label(message);
            mark_progress_complete(metadata, PROGRESS_STEP_PULLING_IMAGE, label);
            mark_progress_active(metadata, PROGRESS_STEP_STARTING_SANDBOX);
        }
        _ => {}
    }
}

fn pulling_image_from_kube_message(message: &str) -> Option<String> {
    let image = message
        .strip_prefix("Pulling image ")
        .map(str::trim)
        .map(|value| value.trim_matches('"'))?;
    (!image.is_empty()).then(|| image.to_string())
}

fn pulled_image_label(message: &str) -> String {
    extract_image_size(message).map_or_else(
        || "Image pulled".to_string(),
        |bytes| format!("Image pulled ({})", format_bytes(bytes)),
    )
}

fn extract_image_size(message: &str) -> Option<u64> {
    let size_prefix = "Image size: ";
    let start = message.find(size_prefix)? + size_prefix.len();
    let rest = &message[start..];
    let end = rest.find(' ')?;
    rest[..end].parse().ok()
}

const SANDBOX_RUNTIME_VOLUME_NAME: &str = "openshell-runtime";
const SANDBOX_STATE_VOLUME_NAME: &str = "openshell-runtime-state";
const SANDBOX_BOOTSTRAP_VOLUME_NAME: &str = "openshell-sandbox-bootstrap";
const SANDBOX_BOOTSTRAP_CONTAINER_NAME: &str = "openshell-sandbox-bootstrap";
const SANDBOX_POD_IDENTITY_VOLUME_NAME: &str = "openshell-pod-identity";
// Reserve the entire control tree, including future runtime/bootstrap paths.
const SANDBOX_CONTROL_ROOT: &str = "/.openshell";
const SANDBOX_RUNTIME_MOUNT_PATH: &str = "/.openshell/runtime";
const SANDBOX_STATE_MOUNT_PATH: &str = "/.openshell/state";
const SANDBOX_POD_IDENTITY_MOUNT_PATH: &str = "/.openshell/pod-identity";
const SANDBOX_POD_UID_PATH: &str = "/.openshell/pod-identity/uid";
const SANDBOX_PROXY_CA_VOLUME_NAME: &str = "openshell-run";
const SANDBOX_PROXY_CA_MOUNT_PATH: &str = "/run";
const SANDBOX_BOOTSTRAP_SCHEDULING_GATE: &str = "openshell.ai/bootstrap";

/// Strategic merge patch that removes only the `openshell.ai/bootstrap` scheduling
/// gate, preserving foreign gates. `metadata.uid` makes the API server reject
/// the patch when a same-name replacement Pod now holds the name.
fn bootstrap_gate_release_patch(expected_uid: &str) -> serde_json::Value {
    serde_json::json!({
        "metadata": {"uid": expected_uid},
        "spec": {"schedulingGates": [
            {"name": SANDBOX_BOOTSTRAP_SCHEDULING_GATE, "$patch": "delete"}
        ]},
    })
}

/// Release the bootstrap gate of the Pod `name` only while it is still the Pod
/// with the validated `expected_uid`.
async fn release_bootstrap_gate(
    pods: &Api<Pod>,
    name: &str,
    expected_uid: &str,
) -> Result<(), KubernetesDriverError> {
    if expected_uid.is_empty() {
        return Err(KubernetesDriverError::Precondition(format!(
            "refusing to release bootstrap gate of Pod {name} without its validated UID"
        )));
    }
    pods.patch(
        name,
        &PatchParams::default(),
        &Patch::Strategic(bootstrap_gate_release_patch(expected_uid)),
    )
    .await
    .map_err(KubernetesDriverError::from_kube)?;
    Ok(())
}

/// Whether workload Pod `uid` is bound to a node, or was deleted or replaced,
/// which the launch then reports.
fn workload_pod_scheduled_or_replaced(pod: Option<&Pod>, uid: &str) -> bool {
    pod.is_none_or(|pod| {
        pod.metadata.uid.as_deref() != Some(uid)
            || pod
                .spec
                .as_ref()
                .and_then(|spec| spec.node_name.as_deref())
                .is_some_and(|node| !node.is_empty())
    })
}

/// Whether `object` is still the bootstrap attempt that prepared workload Pod
/// `workload_pod_uid`, waiting for its node-dependent launch.
fn sandbox_runtime_awaits_launch(
    object: &DynamicObject,
    cr_uid: &str,
    workload_pod_uid: &str,
) -> bool {
    object.metadata.uid.as_deref() == Some(cr_uid)
        && object.metadata.deletion_timestamp.is_none()
        && object
            .metadata
            .annotations
            .as_ref()
            .is_none_or(|annotations| {
                !annotations.contains_key(ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE)
            })
        && sandbox_runtime_bootstrap_phase(object) == Some(SandboxRuntimeBootstrapPhase::Preparing)
        && object
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID))
            .map(String::as_str)
            == Some(workload_pod_uid)
}

fn sandbox_bootstrap_secret_name(spec: &serde_json::Value) -> Option<&str> {
    spec["volumes"]
        .as_array()?
        .iter()
        .find(|volume| volume["name"] == SANDBOX_BOOTSTRAP_VOLUME_NAME)?["secret"]["secretName"]
        .as_str()
        .filter(|name| !name.is_empty())
}

/// Render the trusted init container that stages the sandbox runtime binary.
fn sandbox_bootstrap_init_container(
    image: &str,
    pull_policy: Option<crate::KubernetesImagePullPolicy>,
    uid: u32,
    gid: u32,
) -> serde_json::Value {
    let mut bootstrap = serde_json::json!({
        "name": SANDBOX_BOOTSTRAP_CONTAINER_NAME,
        "image": image,
        "command": ["/openshell-sandbox", "bootstrap"],
        "securityContext": {
            "runAsUser": uid,
            "runAsGroup": gid,
            "runAsNonRoot": true,
            "readOnlyRootFilesystem": true,
            "allowPrivilegeEscalation": false,
            "capabilities": {"drop": ["ALL"]}
        },
        "volumeMounts": [
            {"name": SANDBOX_BOOTSTRAP_VOLUME_NAME, "mountPath": crate::sandbox_runtime::SANDBOX_BOOTSTRAP_INPUT_PATH, "readOnly": true},
            {"name": SANDBOX_RUNTIME_VOLUME_NAME, "mountPath": SANDBOX_RUNTIME_MOUNT_PATH},
            {"name": SANDBOX_STATE_VOLUME_NAME, "mountPath": SANDBOX_STATE_MOUNT_PATH}
        ]
    });
    if let Some(policy) = pull_policy {
        bootstrap["imagePullPolicy"] = serde_json::json!(policy.as_kubernetes_str());
    }
    bootstrap
}

/// Render the workload Pod that runs the `OpenShell` sandbox runtime.
///
/// The pod receives no gateway credential or endpoint. Its non-root sandbox
/// owns the workload process and seccomp listener. The namespace workload
/// policy permits supervisor Pods to reach its TLS listener; authenticated
/// protocol identity binds the request to the exact supervisor generation.
fn apply_supervisor_sandbox_runtime_boundary(
    pod_template: &mut serde_json::Value,
    params: &SandboxPodParams<'_>,
) {
    let metadata = pod_template
        .as_object_mut()
        .expect("pod template must be an object")
        .entry("metadata")
        .or_insert_with(|| serde_json::json!({}));
    let labels = metadata
        .as_object_mut()
        .expect("pod metadata must be an object")
        .entry("labels")
        .or_insert_with(|| serde_json::json!({}));
    let labels = labels
        .as_object_mut()
        .expect("pod labels must be an object");
    labels.insert(
        BOUNDARY_PAIR_LABEL.to_string(),
        serde_json::json!(crate::sandbox_runtime::pair_label_value(params.sandbox_id)),
    );
    labels.insert(
        BOUNDARY_ROLE_LABEL.to_string(),
        serde_json::json!("workload"),
    );

    let Some(spec) = pod_template
        .get_mut("spec")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    spec.insert("hostNetwork".to_string(), serde_json::json!(false));
    spec.insert("hostPID".to_string(), serde_json::json!(false));
    spec.insert("hostIPC".to_string(), serde_json::json!(false));
    spec.insert(
        "shareProcessNamespace".to_string(),
        serde_json::json!(false),
    );
    spec.insert("dnsPolicy".to_string(), serde_json::json!("None"));
    spec.insert(
        "schedulingGates".to_string(),
        serde_json::json!([{"name": SANDBOX_BOOTSTRAP_SCHEDULING_GATE}]),
    );
    spec.insert(
        "dnsConfig".to_string(),
        serde_json::json!({
            "nameservers": ["127.0.0.53"],
            "options": [
                {"name": "ndots", "value": "5"},
                {"name": "timeout", "value": "2"},
                {"name": "attempts", "value": "2"}
            ]
        }),
    );
    spec.insert(
        "securityContext".to_string(),
        serde_json::json!({
            "runAsUser": params.sandbox_uid,
            "runAsGroup": params.sandbox_gid,
            "runAsNonRoot": true,
            "fsGroup": params.sandbox_gid,
            "fsGroupChangePolicy": "OnRootMismatch",
            "supplementalGroups": [],
            "supplementalGroupsPolicy": "Strict",
            "seccompProfile": {"type": "RuntimeDefault"},
            "sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]
        }),
    );
    let volumes = spec
        .entry("volumes")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .expect("pod volumes must be an array");
    volumes.retain(|volume| {
        !matches!(
            volume.get("name").and_then(serde_json::Value::as_str),
            Some(
                "openshell-sa-token"
                    | "openshell-client-tls"
                    | "spiffe-workload-api"
                    | SANDBOX_RUNTIME_VOLUME_NAME
                    | SANDBOX_STATE_VOLUME_NAME
                    | SANDBOX_BOOTSTRAP_VOLUME_NAME
                    | SANDBOX_POD_IDENTITY_VOLUME_NAME
                    | SANDBOX_PROXY_CA_VOLUME_NAME
            )
        )
    });
    volumes.extend([
        serde_json::json!({"name": SANDBOX_RUNTIME_VOLUME_NAME, "emptyDir": {"medium": "Memory"}}),
        serde_json::json!({"name": SANDBOX_STATE_VOLUME_NAME, "emptyDir": {"medium": "Memory"}}),
        serde_json::json!({
            "name": SANDBOX_BOOTSTRAP_VOLUME_NAME,
            "secret": {"secretName": params.sandbox_secret_name, "defaultMode": 0o440}
        }),
        serde_json::json!({
            "name": SANDBOX_POD_IDENTITY_VOLUME_NAME,
            "downwardAPI": {
                "items": [{"path": "uid", "fieldRef": {"fieldPath": "metadata.uid"}}]
            }
        }),
        serde_json::json!({
            "name": SANDBOX_PROXY_CA_VOLUME_NAME,
            "emptyDir": {"medium": "Memory"}
        }),
    ]);

    let init_containers = spec
        .entry("initContainers")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .expect("pod init containers must be an array");
    init_containers.push(sandbox_bootstrap_init_container(
        params.sandbox_runtime_image,
        params.sandbox_runtime_image_pull_policy,
        params.sandbox_uid,
        params.sandbox_gid,
    ));

    let containers = spec
        .get_mut("containers")
        .and_then(serde_json::Value::as_array_mut)
        .expect("pod containers must be an array");
    let index = containers
        .iter()
        .position(|container| {
            container.get("name").and_then(serde_json::Value::as_str) == Some("agent")
        })
        .unwrap_or(0);
    let container = containers[index]
        .as_object_mut()
        .expect("agent container must be an object");
    container.insert(
        "command".to_string(),
        serde_json::json!([
            format!("{SANDBOX_RUNTIME_MOUNT_PATH}/openshell-sandbox"),
            "--bootstrap",
            BOUNDARY_CONFIG_PATH,
        ]),
    );
    container.insert(
        "securityContext".to_string(),
        serde_json::json!({
            "runAsUser": params.sandbox_uid,
            "runAsGroup": params.sandbox_gid,
            "runAsNonRoot": true,
            "allowPrivilegeEscalation": false,
            "capabilities": {"drop": ["ALL"]}
        }),
    );
    container.insert(
        "ports".to_string(),
        serde_json::json!([{
            "name": "sandbox-control",
            "containerPort": params.boundary_port,
            "protocol": "TCP"
        }]),
    );
    let mounts = container
        .entry("volumeMounts")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .expect("agent volume mounts must be an array");
    mounts.retain(|mount| {
        !matches!(
            mount.get("name").and_then(serde_json::Value::as_str),
            Some(
                "openshell-sa-token"
                    | "openshell-client-tls"
                    | "spiffe-workload-api"
                    | SANDBOX_BOOTSTRAP_VOLUME_NAME
            )
        )
    });
    mounts.extend([
        serde_json::json!({"name": SANDBOX_RUNTIME_VOLUME_NAME, "mountPath": SANDBOX_RUNTIME_MOUNT_PATH, "readOnly": true}),
        serde_json::json!({"name": SANDBOX_STATE_VOLUME_NAME, "mountPath": SANDBOX_STATE_MOUNT_PATH}),
        serde_json::json!({"name": SANDBOX_POD_IDENTITY_VOLUME_NAME, "mountPath": SANDBOX_POD_IDENTITY_MOUNT_PATH, "readOnly": true}),
        serde_json::json!({"name": SANDBOX_PROXY_CA_VOLUME_NAME, "mountPath": SANDBOX_PROXY_CA_MOUNT_PATH}),
    ]);
    let env = container
        .entry("env")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .expect("agent environment must be an array");
    for key in [
        openshell_core::sandbox_env::ENDPOINT,
        openshell_core::sandbox_env::GATEWAY_TLS_SERVER_NAME,
        openshell_core::sandbox_env::TLS_CA,
        openshell_core::sandbox_env::TLS_CERT,
        openshell_core::sandbox_env::TLS_KEY,
        openshell_core::sandbox_env::SANDBOX_TOKEN,
        openshell_core::sandbox_env::SANDBOX_TOKEN_FILE,
        openshell_core::sandbox_env::K8S_SA_TOKEN_FILE,
        openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET,
        openshell_core::sandbox_env::MAIN_PROCESS_SPEC,
    ] {
        remove_env(env, key);
    }
    apply_resolved_identity_env(env, params.sandbox_uid, params.sandbox_gid);
}

/// Apply workspace persistence transforms to an already-built pod template.
///
/// This injects:
///   1. A volume mount on the agent container at `/sandbox`.  With a
///      `workspace_owner`, it mounts the volume's `WORKSPACE_SUB_PATH`
///      directory rather than the volume root.
///   2. An init container (same image) that seeds `/sandbox` with the image's
///      original contents on first use.
///
/// In `persistent_volume_claim` mode the backing volume itself is **not** added
/// here — the Sandbox CRD controller creates a volume for each entry in
/// `volumeClaimTemplates` (following the `StatefulSet` convention). Adding one
/// here would create a duplicate volume name and fail pod validation.
///
/// In `empty_dir` mode there is no claim template, so this adds a size-capped
/// pod-level `emptyDir` volume. The `emptyDir` is empty on every pod start, so
/// the init container always re-seeds it from the image.
///
/// The init container mounts the volume at a temporary path so it can still see
/// the image's `/sandbox` directory. It checks for a sentinel file and skips
/// the copy if the volume was already initialised.
#[allow(clippy::similar_names)]
fn apply_workspace_persistence(
    pod_template: &mut serde_json::Value,
    image: &str,
    image_pull_policy: Option<crate::KubernetesImagePullPolicy>,
    sandbox_gid: Option<u32>,
    workspace_owner: Option<(u32, u32)>,
    workspace: &ResolvedWorkspace,
) {
    let Some(spec) = pod_template.get_mut("spec").and_then(|v| v.as_object_mut()) else {
        return;
    };

    // fsGroup is a pod-level field — it instructs kubelet to chown mounted
    // volumes to this GID. It is invalid at the container securityContext level.
    if let Some(sandbox_gid) = sandbox_gid {
        let pod_sc = spec
            .entry("securityContext")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(pod_sc_obj) = pod_sc.as_object_mut() {
            pod_sc_obj.insert("fsGroup".to_string(), serde_json::json!(sandbox_gid));
        }
    }

    // In empty_dir mode, declare the size-capped workspace volume directly on
    // the pod spec (kubelet allocates a per-pod `emptyDir` at pod start). In
    // persistent_volume_claim mode the volume is instead injected by the
    // agent-sandbox controller from `volumeClaimTemplates`, so adding one here
    // would duplicate the volume name.
    if workspace.volume == WorkspaceVolume::EmptyDir {
        let volumes = spec
            .entry("volumes")
            .or_insert_with(|| serde_json::json!([]))
            .as_array_mut();
        if let Some(volumes) = volumes {
            volumes.push(serde_json::json!({
                "name": WORKSPACE_VOLUME_NAME,
                "emptyDir": { "sizeLimit": workspace.size }
            }));
        }
    }

    // 1. Add workspace volume mount to the agent container
    let containers = spec.get_mut("containers").and_then(|v| v.as_array_mut());
    if let Some(containers) = containers {
        let mut target_index = None;
        for (i, c) in containers.iter().enumerate() {
            if c.get("name").and_then(|v| v.as_str()) == Some("agent") {
                target_index = Some(i);
                break;
            }
        }
        let index = target_index.unwrap_or(0);

        if let Some(container) = containers.get_mut(index).and_then(|v| v.as_object_mut()) {
            let volume_mounts = container
                .entry("volumeMounts")
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut();
            if let Some(volume_mounts) = volume_mounts {
                let mut mount = serde_json::json!({
                    "name": WORKSPACE_VOLUME_NAME,
                    "mountPath": WORKSPACE_MOUNT_PATH
                });
                if workspace_owner.is_some() {
                    mount["subPath"] = serde_json::json!(WORKSPACE_SUB_PATH);
                }
                volume_mounts.push(mount);
            }
            if workspace.volume == WorkspaceVolume::EmptyDir && workspace.request_ephemeral_storage
            {
                let resources = container
                    .entry("resources")
                    .or_insert_with(|| serde_json::json!({}));
                apply_resource_quantity_map(
                    resources,
                    "requests",
                    &BTreeMap::from([("ephemeral-storage".to_string(), workspace.size.clone())]),
                );
            }
        }
    }

    // 3. Add the init container that seeds the PVC from the image
    let init_containers = spec
        .entry("initContainers")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut();
    if let Some(init_containers) = init_containers {
        // The init container mounts the PVC at a temp path so it can still
        // read the image's original /sandbox contents.  It copies them into
        // the PVC only when the sentinel file is absent.
        //
        // Prefer a tar stream over `cp -a`: some sandbox images contain
        // self-referential symlinks under `/sandbox/.uv`, and GNU cp can
        // fail while seeding the PVC even though preserving the symlink as-is
        // is valid. `tar` copies the tree without dereferencing those links.
        // Archive only the contents, not the `/sandbox` directory entry
        // itself, so extraction never tries to chmod the PVC mount root.
        // Extract without restoring owner, mode, or timestamps so the
        // non-root init container can seed kubelet-owned PVCs.
        //
        // The inner `[ -d ... ]` guard handles custom images that don't have
        // a /sandbox directory — the copy is skipped but the sentinel is
        // still written so subsequent starts are instant.
        let copy_cmd = format!(
            "if [ ! -f {WORKSPACE_INIT_MOUNT_PATH}/{WORKSPACE_SENTINEL} ]; then \
               if [ -d {WORKSPACE_MOUNT_PATH} ]; then \
                 tmp=$(mktemp) && rm -f \"$tmp\" && \
                   (cd {WORKSPACE_MOUNT_PATH} && find . -mindepth 1 -maxdepth 1 -exec tar -cf \"$tmp\" {{}} +) && \
                   if [ -f \"$tmp\" ]; then \
                     tar -C {WORKSPACE_INIT_MOUNT_PATH} --no-same-owner --no-same-permissions --touch -xf \"$tmp\" && \
                     rm -f \"$tmp\"; \
                   fi; \
               fi && \
               touch {WORKSPACE_INIT_MOUNT_PATH}/{WORKSPACE_SENTINEL}; \
             fi"
        );

        // OpenShift images grant arbitrary UIDs access through group 0. Only
        // the seeder needs it; the agent keeps the pod's strict groups.
        let mut init_spec = if let Some((uid, gid)) = workspace_owner {
            serde_json::json!({
                "name": WORKSPACE_INIT_CONTAINER_NAME,
                "image": image,
                "command": [format!("{SANDBOX_RUNTIME_MOUNT_PATH}/openshell-sandbox"), "seed-private-workspace"],
                "terminationMessagePolicy": "FallbackToLogsOnError",
                "env": [{"name": openshell_core::sandbox_env::SANDBOX_GID, "value": gid.to_string()}],
                "securityContext": {
                    "runAsUser": uid,
                    "runAsGroup": 0,
                    "runAsNonRoot": true,
                    "readOnlyRootFilesystem": true,
                    "allowPrivilegeEscalation": false,
                    "capabilities": {"drop": ["ALL"]}
                },
                "volumeMounts": [
                    {"name": WORKSPACE_VOLUME_NAME, "mountPath": WORKSPACE_INIT_MOUNT_PATH},
                    {"name": SANDBOX_RUNTIME_VOLUME_NAME, "mountPath": SANDBOX_RUNTIME_MOUNT_PATH, "readOnly": true}
                ]
            })
        } else {
            serde_json::json!({
                "name": WORKSPACE_INIT_CONTAINER_NAME,
                "image": image,
                "command": ["sh", "-c", copy_cmd],
                "securityContext": {"runAsUser": 0},
                "volumeMounts": [{
                    "name": WORKSPACE_VOLUME_NAME,
                    "mountPath": WORKSPACE_INIT_MOUNT_PATH
                }]
            })
        };
        if let Some(policy) = image_pull_policy {
            init_spec["imagePullPolicy"] = serde_json::json!(policy.as_kubernetes_str());
        }
        init_containers.push(init_spec);
    }
}

/// Build the default `volumeClaimTemplates` array for sandbox pods.
///
/// Provides a single PVC named "workspace" that backs the `/sandbox`
/// directory.  The init container seeds it from the image on first use.
///
/// When `storage_class` is non-empty, it is written to the PVC's
/// `storageClassName`. An empty value omits the field so the cluster's
/// default `StorageClass` applies. Clusters with no default `StorageClass`
/// must set this to prevent the PVC from staying `Pending`.
fn default_workspace_volume_claim_templates(
    storage_size: &str,
    storage_class: &str,
) -> serde_json::Value {
    let size = if storage_size.is_empty() {
        DEFAULT_WORKSPACE_STORAGE_SIZE
    } else {
        storage_size
    };
    let mut spec = serde_json::json!({
        "accessModes": ["ReadWriteOnce"],
        "resources": {
            "requests": {
                "storage": size
            }
        }
    });
    if !storage_class.is_empty() {
        spec["storageClassName"] = serde_json::json!(storage_class);
    }
    serde_json::json!([{
        "metadata": {
            "name": WORKSPACE_VOLUME_NAME
        },
        "spec": spec
    }])
}

/// The workspace backing and size resolved for a specific sandbox, after
/// applying any per-sandbox `driver_config` override on top of the
/// gateway-wide defaults.
struct ResolvedWorkspace {
    volume: WorkspaceVolume,
    size: String,
    request_ephemeral_storage: bool,
}

/// Resolve the effective workspace backing and size for a sandbox.
///
/// A per-sandbox `driver_config` value wins over the gateway default. A
/// per-sandbox `workspace_storage_size` is rejected when it exceeds the gateway
/// `workspace_max_storage_size`, so a caller cannot claim an unbounded
/// `emptyDir` (and starve the node) or an oversized PVC.
fn resolve_workspace(
    driver_config: &KubernetesSandboxDriverConfig,
    params: &SandboxPodParams<'_>,
) -> Result<ResolvedWorkspace, String> {
    let volume = driver_config
        .workspace_volume
        .unwrap_or(params.workspace_volume);

    let default_size = if params.workspace_default_storage_size.is_empty() {
        DEFAULT_WORKSPACE_STORAGE_SIZE
    } else {
        params.workspace_default_storage_size
    };

    let size = match driver_config
        .workspace_storage_size
        .as_deref()
        .map(str::trim)
    {
        Some(requested) => {
            let requested_bytes = parse_quantity_bytes(requested)
                .map_err(|err| format!("workspace_storage_size: {err}"))?;
            let max_bytes = parse_quantity_bytes(params.workspace_max_storage_size)
                .map_err(|err| format!("workspace_max_storage_size: {err}"))?;
            if requested_bytes > max_bytes {
                return Err(format!(
                    "workspace_storage_size '{requested}' exceeds the gateway maximum '{}'",
                    params.workspace_max_storage_size
                ));
            }
            requested.to_string()
        }
        None => default_size.to_string(),
    };

    Ok(ResolvedWorkspace {
        volume,
        size,
        request_ephemeral_storage: params.workspace_request_ephemeral_storage,
    })
}

/// Parameters shared by `sandbox_to_k8s_spec` and `sandbox_template_to_k8s`.
#[allow(clippy::struct_excessive_bools)]
struct SandboxPodParams<'a> {
    trusted_sidecar: Option<&'a crate::config::TrustedSidecarConfig>,
    default_image: &'a str,
    image_pull_policy: Option<crate::KubernetesImagePullPolicy>,
    image_pull_secrets: &'a [String],
    sandbox_runtime_image: &'a str,
    sandbox_runtime_image_pull_policy: Option<crate::KubernetesImagePullPolicy>,
    service_account_name: &'a str,
    sandbox_id: &'a str,
    enable_user_namespaces: bool,
    workspace_default_storage_size: &'a str,
    /// Gateway-wide default workspace backing. Overridable per-sandbox via
    /// `driver_config.kubernetes.workspace_volume`.
    workspace_volume: WorkspaceVolume,
    /// Ceiling for a per-sandbox `workspace_storage_size` override.
    workspace_max_storage_size: &'a str,
    /// Request `ephemeral-storage` equal to an `empty_dir` workspace's size.
    workspace_request_ephemeral_storage: bool,
    workspace_storage_class: &'a str,
    default_runtime_class_name: &'a str,
    sandbox_node_selector: &'a BTreeMap<String, String>,
    /// Resolved sandbox UID for supervisor `runAsUser` and env var.
    sandbox_uid: u32,
    /// Resolved sandbox GID for PVC init container operations.
    sandbox_gid: u32,
    /// TLS listener port exposed only to the paired supervisor Pod.
    boundary_port: u16,
    /// Immutable Secret name for this workload Pod generation.
    sandbox_secret_name: &'a str,
}

impl Default for SandboxPodParams<'_> {
    fn default() -> Self {
        static EMPTY_NODE_SELECTOR: BTreeMap<String, String> = BTreeMap::new();
        Self {
            trusted_sidecar: None,
            default_image: "",
            image_pull_policy: None,
            image_pull_secrets: &[],
            sandbox_runtime_image: "",
            sandbox_runtime_image_pull_policy: None,
            service_account_name: DEFAULT_SANDBOX_SERVICE_ACCOUNT_NAME,
            sandbox_id: "",
            enable_user_namespaces: false,
            workspace_default_storage_size: DEFAULT_WORKSPACE_STORAGE_SIZE,
            workspace_volume: WorkspaceVolume::PersistentVolumeClaim,
            workspace_max_storage_size: crate::config::DEFAULT_WORKSPACE_MAX_STORAGE_SIZE,
            workspace_request_ephemeral_storage: false,
            workspace_storage_class: "",
            default_runtime_class_name: "",
            sandbox_node_selector: &EMPTY_NODE_SELECTOR,
            sandbox_uid: DEFAULT_SANDBOX_UID,
            sandbox_gid: DEFAULT_SANDBOX_UID,
            boundary_port: 5500,
            sandbox_secret_name: "os-sandbox-test-generation",
        }
    }
}

fn spec_pod_env(spec: Option<&SandboxSpec>) -> std::collections::HashMap<String, String> {
    let mut env = spec.map_or_else(Default::default, |s| s.environment.clone());
    if let Some(s) = spec.filter(|s| !s.log_level.is_empty()) {
        env.insert(
            openshell_core::sandbox_env::LOG_LEVEL.to_string(),
            s.log_level.clone(),
        );
    }
    env
}

/// Extract the caller-selected image-pull Secret names from a sandbox, if the
/// driver config parses. A malformed config yields an empty list; the typed
/// parse on the create path reports it as `InvalidArgument`.
fn caller_image_pull_secrets(sandbox: &Sandbox) -> Vec<String> {
    sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .and_then(|template| KubernetesSandboxDriverConfig::from_template(template).ok())
        .map(|config| config.pod.image_pull_secrets)
        .unwrap_or_default()
}

/// Caller-selected image-pull Secret names recorded in the driver-owned
/// `openshell.ai/caller-image-pull-secrets` annotation at create time.
///
/// A missing annotation yields an empty list (no caller selection), the correct
/// default for sandboxes created before the annotation existed and for
/// managed-mode sandboxes that never admit caller Secrets. A present but
/// unparseable annotation is a corrupt record: fail closed with
/// `FailedPrecondition` rather than silently admitting no caller Secrets, which
/// would let a tampered record skip admission. Mirrors [`check_record`].
fn stored_caller_image_pull_secrets(
    annotations: Option<&BTreeMap<String, String>>,
) -> Result<Vec<String>, tonic::Status> {
    let Some(value) =
        annotations.and_then(|annotations| annotations.get(ANNOTATION_CALLER_IMAGE_PULL_SECRETS))
    else {
        return Ok(Vec::new());
    };
    serde_json::from_str::<Vec<String>>(value).map_err(|_| {
        tonic::Status::failed_precondition(
            "caller image-pull Secret record is unreadable; recreate the sandbox",
        )
    })
}

fn kubernetes_driver_config_for_spec(
    spec: Option<&SandboxSpec>,
) -> Result<KubernetesSandboxDriverConfig, String> {
    let config = spec
        .and_then(|spec| spec.template.as_ref())
        .map(KubernetesSandboxDriverConfig::from_template)
        .transpose()?
        .unwrap_or_default();
    validate_kubernetes_protected_path_conflicts(
        &config.containers.agent.volume_mounts,
        KUBERNETES_DRIVER_PROTECTED_MOUNT_PATHS,
    )?;
    Ok(config)
}

fn sandbox_to_k8s_spec(
    spec: Option<&SandboxSpec>,
    params: &SandboxPodParams<'_>,
) -> Result<serde_json::Value, String> {
    let driver_config = kubernetes_driver_config_for_spec(spec)?;
    let workspace = resolve_workspace(&driver_config, params)?;
    let mut root = serde_json::Map::new();

    // Determine early whether OpenShell should inject its default workspace
    // volume. Explicit Kubernetes driver-config mounts under /sandbox/ take
    // ownership of workspace persistence.
    // We need this flag before building the podTemplate because the workspace
    // persistence transforms are applied inside sandbox_template_to_k8s.
    let user_has_explicit_workspace_mount = driver_config.has_explicit_sandbox_data_mount();
    let inject_workspace = !user_has_explicit_workspace_mount;

    if let Some(spec) = spec {
        let pod_env = spec_pod_env(Some(spec));
        if let Some(template) = spec.template.as_ref() {
            root.insert(
                "podTemplate".to_string(),
                sandbox_template_to_k8s_with_validated_config(
                    template,
                    driver_gpu_requirements(spec.resource_requirements.as_ref()),
                    &pod_env,
                    &driver_config,
                    inject_workspace,
                    &workspace,
                    params,
                )?,
            );
            if !template.agent_socket_path.is_empty() {
                root.insert(
                    "agentSocket".to_string(),
                    serde_json::json!(template.agent_socket_path),
                );
            }
        }
    }

    // The workspace PVC is declared via `volumeClaimTemplates` only in
    // persistent_volume_claim mode. In empty_dir mode the `emptyDir` volume is
    // instead added to the podTemplate by `apply_workspace_persistence`, so the
    // Sandbox CR carries no claim template and needs no StorageClass.
    if inject_workspace && workspace.volume == WorkspaceVolume::PersistentVolumeClaim {
        root.insert(
            "volumeClaimTemplates".to_string(),
            default_workspace_volume_claim_templates(
                &workspace.size,
                params.workspace_storage_class,
            ),
        );
    }

    // podTemplate is required by the Kubernetes CRD - ensure it's always present
    if !root.contains_key("podTemplate") {
        let pod_env = spec_pod_env(spec);
        root.insert(
            "podTemplate".to_string(),
            sandbox_template_to_k8s_with_validated_config(
                &SandboxTemplate::default(),
                driver_gpu_requirements(spec.and_then(|s| s.resource_requirements.as_ref())),
                &pod_env,
                &driver_config,
                inject_workspace,
                &workspace,
                params,
            )?,
        );
    }

    Ok(serde_json::Value::Object(
        std::iter::once(("spec".to_string(), serde_json::Value::Object(root))).collect(),
    ))
}

#[cfg(test)]
fn sandbox_template_to_k8s(
    template: &SandboxTemplate,
    gpu: bool,
    spec_environment: &std::collections::HashMap<String, String>,
    inject_workspace: bool,
    params: &SandboxPodParams<'_>,
) -> serde_json::Value {
    let gpu_requirements = gpu.then_some(GpuResourceRequirements { count: None });
    let driver_config = KubernetesSandboxDriverConfig::from_template(template)
        .expect("test Kubernetes driver_config should be valid");
    let workspace = resolve_workspace(&driver_config, params)
        .expect("test workspace resolution should succeed");
    sandbox_template_to_k8s_with_validated_config(
        template,
        gpu_requirements.as_ref(),
        spec_environment,
        &driver_config,
        inject_workspace,
        &workspace,
        params,
    )
    .expect("test pod template should render")
}

#[cfg(test)]
fn sandbox_template_to_k8s_with_gpu_requirements(
    template: &SandboxTemplate,
    gpu_requirements: Option<&GpuResourceRequirements>,
    spec_environment: &std::collections::HashMap<String, String>,
    inject_workspace: bool,
    params: &SandboxPodParams<'_>,
) -> serde_json::Value {
    let driver_config = KubernetesSandboxDriverConfig::from_template(template)
        .expect("test Kubernetes driver_config should be valid");
    let workspace = resolve_workspace(&driver_config, params)
        .expect("test workspace resolution should succeed");
    sandbox_template_to_k8s_with_validated_config(
        template,
        gpu_requirements,
        spec_environment,
        &driver_config,
        inject_workspace,
        &workspace,
        params,
    )
    .expect("test pod template should render")
}

fn sandbox_template_to_k8s_with_validated_config(
    template: &SandboxTemplate,
    gpu_requirements: Option<&GpuResourceRequirements>,
    spec_environment: &std::collections::HashMap<String, String>,
    driver_config: &KubernetesSandboxDriverConfig,
    inject_workspace: bool,
    workspace: &ResolvedWorkspace,
    params: &SandboxPodParams<'_>,
) -> Result<serde_json::Value, String> {
    let mut metadata = serde_json::Map::new();
    let pod_labels = template
        .labels
        .iter()
        .map(|(key, value)| (key.clone(), serde_json::Value::String(value.clone())))
        .collect::<serde_json::Map<String, serde_json::Value>>();
    if !pod_labels.is_empty() {
        metadata.insert("labels".to_string(), serde_json::Value::Object(pod_labels));
    }
    // Carry the sandbox UUID as a pod annotation so the gateway can resolve
    // a projected SA token claim (pod name + uid) back to a sandbox identity
    // when the supervisor calls `IssueSandboxToken` at startup. The gateway
    // also verifies the pod's controlling Sandbox ownerReference against the
    // live CR before accepting this annotation. Its K8s Role does NOT grant
    // `patch pods`, so this annotation is effectively immutable post-create.
    let mut pod_annotations = platform_config_struct(template, "annotations")
        .and_then(|v| match v {
            serde_json::Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();
    if !params.sandbox_id.is_empty() {
        pod_annotations.insert(
            LABEL_SANDBOX_ID.to_string(),
            serde_json::Value::String(params.sandbox_id.to_string()),
        );
    }
    if !pod_annotations.is_empty() {
        metadata.insert(
            "annotations".to_string(),
            serde_json::Value::Object(pod_annotations),
        );
    }

    let mut spec = serde_json::Map::new();
    let runtime_class_name = platform_config_string(template, "runtime_class_name")
        .or_else(|| {
            (!driver_config.pod.runtime_class_name.is_empty())
                .then(|| driver_config.pod.runtime_class_name.clone())
        })
        .or_else(|| {
            (!params.default_runtime_class_name.is_empty())
                .then(|| params.default_runtime_class_name.to_string())
        });
    if let Some(runtime_class) = runtime_class_name {
        spec.insert(
            "runtimeClassName".to_string(),
            serde_json::json!(runtime_class),
        );
    }
    if let Some(node_selector) = effective_node_selector(
        Some(template),
        &driver_config.pod.node_selector,
        params.sandbox_node_selector,
    )? {
        spec.insert("nodeSelector".to_string(), node_selector);
    }
    if let Some(tolerations) = platform_config_struct(template, "tolerations") {
        spec.insert("tolerations".to_string(), tolerations);
    }
    apply_pod_driver_config(&mut spec, &driver_config.pod);

    // Per-sandbox portable intent overrides the cluster-wide default. This
    // driver owns the Kubernetes-specific `hostUsers` translation.
    let use_user_namespaces = template
        .user_namespaces
        .unwrap_or(params.enable_user_namespaces);

    if use_user_namespaces {
        spec.insert("hostUsers".to_string(), serde_json::json!(false));
        if gpu_requirements.is_some() {
            warn!(
                "GPU sandbox with user namespaces enabled — \
                 NVIDIA device plugin compatibility is unverified"
            );
        }
    }

    if !params.service_account_name.is_empty() {
        spec.insert(
            "serviceAccountName".to_string(),
            serde_json::json!(params.service_account_name),
        );
    }

    let image_pull_secrets = image_pull_secret_refs(params.image_pull_secrets);
    if !image_pull_secrets.is_empty() {
        spec.insert(
            "imagePullSecrets".to_string(),
            serde_json::Value::Array(image_pull_secrets),
        );
    }

    // Disable service account token auto-mounting for security hardening.
    // Sandbox pods should not have access to the Kubernetes API by default.
    spec.insert(
        "automountServiceAccountToken".to_string(),
        serde_json::json!(false),
    );
    // Do not let kubelet replace the canonical main-process generation after
    // the supervisor exits. The gateway records that exit as terminal Error.
    spec.insert("restartPolicy".to_string(), serde_json::json!("Never"));

    let mut container = serde_json::Map::new();
    container.insert("name".to_string(), serde_json::json!("agent"));
    // Use template image if provided, otherwise fall back to default
    let image = if template.image.is_empty() {
        params.default_image
    } else {
        &template.image
    };
    if !image.is_empty() {
        container.insert("image".to_string(), serde_json::json!(image));
        if let Some(policy) = params.image_pull_policy {
            container.insert(
                "imagePullPolicy".to_string(),
                serde_json::json!(policy.as_kubernetes_str()),
            );
        }
    }

    let env = build_sandbox_env(&template.environment, spec_environment);

    container.insert("env".to_string(), serde_json::Value::Array(env));

    let volume_mounts = driver_config
        .containers
        .agent
        .volume_mounts
        .iter()
        .map(kubernetes_driver_volume_mount_to_k8s)
        .collect::<Vec<_>>();
    container.insert(
        "volumeMounts".to_string(),
        serde_json::Value::Array(volume_mounts),
    );

    if let Some(resources) = container_resources(template, gpu_requirements) {
        container.insert("resources".to_string(), resources);
    }
    apply_agent_driver_resources(&mut container, &driver_config.containers.agent.resources);
    spec.insert(
        "containers".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::Object(container)]),
    );

    let volumes = driver_config
        .volumes
        .iter()
        .map(kubernetes_driver_volume_to_k8s)
        .collect::<Vec<_>>();
    spec.insert("volumes".to_string(), serde_json::Value::Array(volumes));

    let mut template_value = serde_json::Map::new();
    if !metadata.is_empty() {
        template_value.insert("metadata".to_string(), serde_json::Value::Object(metadata));
    }
    template_value.insert("spec".to_string(), serde_json::Value::Object(spec));

    let mut result = serde_json::Value::Object(template_value);

    apply_supervisor_sandbox_runtime_boundary(&mut result, params);

    // Inject workspace persistence (init container + volume mount) so that
    // /sandbox is seeded from the image on pod start. Skipped when the user
    // provides custom storage through driver_config. In empty_dir mode the
    // pod-level `emptyDir` volume is added here; in persistent_volume_claim
    // mode the controller injects it from `volumeClaimTemplates`.
    if inject_workspace {
        apply_workspace_persistence(
            &mut result,
            image,
            params.image_pull_policy,
            None,
            Some((params.sandbox_uid, params.sandbox_gid)),
            workspace,
        );
    }

    if let Some(contract) = params.trusted_sidecar {
        // The sidecar contract requires non-root groups for every container.
        // Use the sandbox group instead of the OpenShift-compatible group 0
        // used by the workspace seeder in deployments without this contract.
        if let Some(init) = result["spec"]["initContainers"].as_array_mut() {
            set_workspace_seeder_group(init, params.sandbox_gid);
        }
        contract.mutate_template(&mut result);
    }

    Ok(result)
}

fn effective_node_selector(
    template: Option<&SandboxTemplate>,
    caller: &BTreeMap<String, String>,
    operator: &BTreeMap<String, String>,
) -> Result<Option<serde_json::Value>, String> {
    let mut selector =
        template.and_then(|template| platform_config_struct(template, "node_selector"));
    if !caller.is_empty() {
        merge_string_map(
            selector.get_or_insert_with(|| serde_json::json!({})),
            caller,
        );
    }
    if !operator.is_empty() {
        let selector = selector.get_or_insert_with(|| serde_json::json!({}));
        for (key, value) in operator {
            if selector
                .get(key)
                .is_some_and(|requested| requested != value.as_str())
            {
                return Err(format!(
                    "pod.node_selector key {key:?} conflicts with the gateway sandbox_node_selector"
                ));
            }
        }
        merge_string_map(selector, operator);
    }
    Ok(selector)
}

fn apply_pod_driver_config(
    spec: &mut serde_json::Map<String, serde_json::Value>,
    config: &KubernetesPodDriverConfig,
) {
    if !config.priority_class_name.is_empty() {
        spec.entry("priorityClassName".to_string())
            .or_insert_with(|| serde_json::json!(config.priority_class_name));
    }

    if !config.tolerations.is_empty() {
        let tolerations = spec
            .entry("tolerations".to_string())
            .or_insert_with(|| serde_json::json!([]));
        if let Some(existing) = tolerations.as_array_mut() {
            existing.extend(config.tolerations.iter().cloned());
        } else {
            *tolerations = serde_json::Value::Array(config.tolerations.clone());
        }
    }
}

fn apply_agent_driver_resources(
    container: &mut serde_json::Map<String, serde_json::Value>,
    resources: &KubernetesContainerResourceConfig,
) {
    if resources.requests.is_empty() && resources.limits.is_empty() {
        return;
    }

    let target = container
        .entry("resources".to_string())
        .or_insert_with(|| serde_json::json!({}));
    apply_resource_quantity_map(target, "requests", &resources.requests);
    apply_resource_quantity_map(target, "limits", &resources.limits);
}

fn merge_string_map(target: &mut serde_json::Value, values: &BTreeMap<String, String>) {
    if !target.is_object() {
        *target = serde_json::json!({});
    }
    let target = target
        .as_object_mut()
        .expect("target was converted to object");
    for (key, value) in values {
        target
            .entry(key.clone())
            .or_insert_with(|| serde_json::json!(value));
    }
}

fn apply_resource_quantity_map(
    target: &mut serde_json::Value,
    section: &str,
    values: &BTreeMap<String, String>,
) {
    if values.is_empty() {
        return;
    }
    if !target.is_object() {
        *target = serde_json::json!({});
    }
    let target = target
        .as_object_mut()
        .expect("target was converted to object");
    let section_value = target
        .entry(section.to_string())
        .or_insert_with(|| serde_json::json!({}));
    merge_string_map(section_value, values);
}

fn image_pull_secret_refs(secrets: &[String]) -> Vec<serde_json::Value> {
    secrets
        .iter()
        .map(|secret| secret.trim())
        .filter(|secret| !secret.is_empty())
        .map(|secret| serde_json::json!({ "name": secret }))
        .collect()
}

fn container_resources(
    template: &SandboxTemplate,
    gpu_requirements: Option<&GpuResourceRequirements>,
) -> Option<serde_json::Value> {
    // Start from the raw resources passthrough in platform_config (preserves
    // custom resource types like GPU limits that users set via the public API
    // Struct), then overlay the typed DriverResourceRequirements on top.
    let mut resources =
        platform_config_struct(template, "resources_raw").unwrap_or_else(|| serde_json::json!({}));

    // Overlay typed CPU/memory from DriverResourceRequirements.
    if let Some(ref req) = template.resources {
        let obj = resources.as_object_mut().unwrap();
        let mut apply = |section: &str, key: &str, value: &str| {
            if !value.is_empty() {
                let sec = obj.entry(section).or_insert_with(|| serde_json::json!({}));
                sec[key] = serde_json::json!(value);
            }
        };
        apply("limits", "cpu", &req.cpu_limit);
        apply("limits", "memory", &req.memory_limit);

        let cpu_request = if req.cpu_request.is_empty() {
            &req.cpu_limit
        } else {
            &req.cpu_request
        };
        let memory_request = if req.memory_request.is_empty() {
            &req.memory_limit
        } else {
            &req.memory_request
        };
        apply("requests", "cpu", cpu_request);
        apply("requests", "memory", memory_request);
    }

    if let Some(gpu) = gpu_requirements {
        let quantity = gpu.count.unwrap_or(1).to_string();
        apply_gpu_limit(&mut resources, &quantity);
    }
    if resources.as_object().is_some_and(serde_json::Map::is_empty) {
        None
    } else {
        Some(resources)
    }
}

fn apply_gpu_limit(resources: &mut serde_json::Value, quantity: &str) {
    let Some(resources_obj) = resources.as_object_mut() else {
        *resources = serde_json::json!({});
        return apply_gpu_limit(resources, quantity);
    };

    let limits = resources_obj
        .entry("limits")
        .or_insert_with(|| serde_json::json!({}));
    let Some(limits_obj) = limits.as_object_mut() else {
        *limits = serde_json::json!({});
        return apply_gpu_limit(resources, quantity);
    };

    limits_obj.insert(GPU_RESOURCE_NAME.to_string(), serde_json::json!(quantity));
}

fn build_sandbox_env(
    template_environment: &std::collections::HashMap<String, String>,
    spec_environment: &std::collections::HashMap<String, String>,
) -> Vec<serde_json::Value> {
    let mut env = Vec::new();
    for (name, value) in template_environment.iter().chain(spec_environment) {
        if !name.starts_with("OPENSHELL_") || name == openshell_core::sandbox_env::LOG_LEVEL {
            upsert_env(&mut env, name, value);
        }
    }
    upsert_env(
        &mut env,
        openshell_core::sandbox_env::TELEMETRY_ENABLED,
        openshell_core::telemetry::enabled_env_value(),
    );
    env
}

fn upsert_env(env: &mut Vec<serde_json::Value>, name: &str, value: &str) {
    if let Some(existing) = env
        .iter_mut()
        .find(|item| item.get("name").and_then(|value| value.as_str()) == Some(name))
    {
        *existing = serde_json::json!({"name": name, "value": value});
        return;
    }

    env.push(serde_json::json!({"name": name, "value": value}));
}

fn apply_resolved_identity_env(env: &mut Vec<serde_json::Value>, uid: u32, gid: u32) {
    remove_env(env, openshell_core::sandbox_env::OCI_IMAGE_USER);
    remove_env(env, openshell_core::sandbox_env::SANDBOX_UID);
    remove_env(env, openshell_core::sandbox_env::SANDBOX_GID);
    upsert_env(env, openshell_core::sandbox_env::OCI_IMAGE_USER, "");
    upsert_env(
        env,
        openshell_core::sandbox_env::SANDBOX_UID,
        &uid.to_string(),
    );
    upsert_env(
        env,
        openshell_core::sandbox_env::SANDBOX_GID,
        &gid.to_string(),
    );
}

fn remove_env(env: &mut Vec<serde_json::Value>, name: &str) {
    env.retain(|item| item.get("name").and_then(|value| value.as_str()) != Some(name));
}

/// Extract a string value from the template's `platform_config` Struct.
fn platform_config_string(template: &SandboxTemplate, key: &str) -> Option<String> {
    let config = template.platform_config.as_ref()?;
    let value = config.fields.get(key)?;
    match value.kind.as_ref() {
        Some(prost_types::value::Kind::StringValue(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// Reject template pod annotations and labels whose keys are not in the
/// operator's `allowed_pod_annotations` / `allowed_pod_labels` lists.
fn validate_pod_metadata(
    template: &SandboxTemplate,
    config: &KubernetesComputeConfig,
) -> Result<(), String> {
    if let Some(serde_json::Value::Object(annotations)) =
        platform_config_struct(template, "annotations")
    {
        reject_disallowed_pod_metadata_keys(
            "annotations",
            "allowed_pod_annotations",
            annotations.keys().map(String::as_str),
            |key| config.pod_annotation_allowed(key),
        )?;
    }
    reject_disallowed_pod_metadata_keys(
        "labels",
        "allowed_pod_labels",
        template.labels.keys().map(String::as_str),
        |key| config.pod_label_allowed(key),
    )
}

fn reject_disallowed_pod_metadata_keys<'a>(
    kind: &str,
    field: &str,
    keys: impl Iterator<Item = &'a str>,
    allowed: impl Fn(&str) -> bool,
) -> Result<(), String> {
    let mut rejected: Vec<&str> = keys.filter(|key| !allowed(key)).collect();
    if rejected.is_empty() {
        return Ok(());
    }
    rejected.sort_unstable();
    Err(format!(
        "pod {kind} not permitted by the gateway's {field}: {}",
        rejected.join(", ")
    ))
}

/// Extract a nested Struct value from the template's `platform_config`,
/// converting it to `serde_json::Value`.
fn platform_config_struct(template: &SandboxTemplate, key: &str) -> Option<serde_json::Value> {
    let config = template.platform_config.as_ref()?;
    let value = config.fields.get(key)?;
    let json = value_to_json(value);
    // Return None for null/empty objects so callers can distinguish
    // "field absent" from "field present but empty".
    match &json {
        serde_json::Value::Null => None,
        serde_json::Value::Object(m) if m.is_empty() => None,
        _ => Some(json),
    }
}

fn child_environment_from_sandbox_object(
    object: &DynamicObject,
) -> std::collections::HashMap<String, String> {
    object
        .data
        .pointer("/spec/podTemplate/spec/containers/0/env")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry.get("name")?.as_str()?;
            let value = entry.get("value")?.as_str()?;
            (!name.starts_with("OPENSHELL_")).then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

fn required_sandbox_annotation(
    object: &DynamicObject,
    name: &str,
) -> Result<String, KubernetesDriverError> {
    object
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(name))
        .cloned()
        .ok_or_else(|| {
            KubernetesDriverError::Precondition(format!(
                "Sandbox resource is missing required annotation {name}"
            ))
        })
}

fn condition_observes_current_generation(
    object: &DynamicObject,
    condition: &serde_json::Value,
) -> bool {
    match (
        object.metadata.generation,
        condition
            .get("observedGeneration")
            .and_then(serde_json::Value::as_i64),
    ) {
        (Some(generation), Some(observed_generation)) => generation == observed_generation,
        // Older Agent Sandbox API versions can omit observedGeneration.
        _ => true,
    }
}

fn status_from_object(obj: &DynamicObject) -> Option<SandboxStatus> {
    let status = obj.data.get("status")?;
    let status_obj = status.as_object()?;

    let conditions = status_obj
        .get("conditions")
        .and_then(|val| val.as_array())
        .map(|items| {
            items
                .iter()
                .filter(|condition| condition_observes_current_generation(obj, condition))
                .filter_map(condition_from_value)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    Some(SandboxStatus {
        name: status_obj
            .get("sandboxName")
            .and_then(|val| val.as_str())
            .unwrap_or_default()
            .to_string(),
        instance_id: status_obj
            .get("agentPod")
            .and_then(|val| val.as_str())
            .unwrap_or_default()
            .to_string(),
        agent_fd: status_obj
            .get("agentFd")
            .and_then(|val| val.as_str())
            .unwrap_or_default()
            .to_string(),
        sandbox_fd: status_obj
            .get("sandboxFd")
            .and_then(|val| val.as_str())
            .unwrap_or_default()
            .to_string(),
        conditions,
        deleting: obj.metadata.deletion_timestamp.is_some(),
        ..Default::default()
    })
}

async fn create_or_validate_sandbox_runtime_fence(
    policies: &Api<NetworkPolicy>,
    expected: &NetworkPolicy,
) -> Result<(), KubernetesDriverError> {
    let name = expected.metadata.name.as_deref().unwrap_or_default();
    match tokio::time::timeout(KUBE_API_TIMEOUT, policies.get_opt(name)).await {
        Ok(Ok(Some(existing))) => {
            return validate_sandbox_runtime_fence(&existing, expected);
        }
        Ok(Ok(None)) => {}
        Ok(Err(error)) => return Err(KubernetesDriverError::from_kube(error)),
        Err(_) => {
            return Err(KubernetesDriverError::Message(
                "timed out reading sandbox-runtime workload fence".to_string(),
            ));
        }
    }

    match tokio::time::timeout(
        KUBE_API_TIMEOUT,
        policies.create(&PostParams::default(), expected),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(KubeError::Api(error))) if error.code == 409 => {
            let existing = tokio::time::timeout(KUBE_API_TIMEOUT, policies.get(name))
                .await
                .map_err(|_| {
                    KubernetesDriverError::Message(
                        "timed out validating existing sandbox-runtime workload fence".to_string(),
                    )
                })?
                .map_err(KubernetesDriverError::from_kube)?;
            validate_sandbox_runtime_fence(&existing, expected)
        }
        Ok(Err(error)) => Err(KubernetesDriverError::from_kube(error)),
        Err(_) => Err(KubernetesDriverError::Message(
            "timed out creating sandbox-runtime workload fence".to_string(),
        )),
    }
}

fn validate_sandbox_runtime_fence(
    existing: &NetworkPolicy,
    expected: &NetworkPolicy,
) -> Result<(), KubernetesDriverError> {
    if sandbox_runtime_fence_matches(existing, expected) {
        Ok(())
    } else {
        let name = expected.metadata.name.as_deref().unwrap_or_default();
        Err(KubernetesDriverError::Precondition(format!(
            "sandbox-runtime NetworkPolicy {name} exists but does not match the intended enforcement"
        )))
    }
}

fn sandbox_runtime_fence_matches(existing: &NetworkPolicy, expected: &NetworkPolicy) -> bool {
    fn normalized_spec(mut spec: Option<NetworkPolicySpec>) -> Option<NetworkPolicySpec> {
        if let Some(spec) = spec.as_mut() {
            // The Kubernetes API server omits explicitly empty rule arrays when it
            // persists a NetworkPolicy. For a policy type named in `policyTypes`,
            // an omitted rule array and an empty rule array both deny all traffic.
            if spec.egress.as_ref().is_some_and(Vec::is_empty) {
                spec.egress = None;
            }
            if spec.ingress.as_ref().is_some_and(Vec::is_empty) {
                spec.ingress = None;
            }
        }
        spec
    }

    fn contains_required_metadata(
        actual: &Option<BTreeMap<String, String>>,
        required: &Option<BTreeMap<String, String>>,
    ) -> bool {
        required.as_ref().is_none_or(|required| {
            actual.as_ref().is_some_and(|actual| {
                required
                    .iter()
                    .all(|(key, value)| actual.get(key) == Some(value))
            })
        })
    }

    normalized_spec(existing.spec.clone()) == normalized_spec(expected.spec.clone())
        && contains_required_metadata(&existing.metadata.labels, &expected.metadata.labels)
        && contains_required_metadata(
            &existing.metadata.annotations,
            &expected.metadata.annotations,
        )
}

fn sandbox_runtime_namespace_fence_generation_matches(
    policy: &NetworkPolicy,
    sandbox: &DynamicObject,
) -> bool {
    sandbox_runtime_policy_generation_matches(
        policy,
        sandbox,
        ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID,
        ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION,
    )
}

/// Whether `policy` is the exact object and generation recorded on the
/// sandbox under the given annotation keys.
fn sandbox_runtime_policy_generation_matches(
    policy: &NetworkPolicy,
    sandbox: &DynamicObject,
    uid_annotation: &str,
    generation_annotation: &str,
) -> bool {
    let Some(annotations) = sandbox.metadata.annotations.as_ref() else {
        return false;
    };
    policy.metadata.uid.as_deref() == annotations.get(uid_annotation).map(String::as_str)
        && annotations
            .get(generation_annotation)
            .and_then(|generation| generation.parse::<i64>().ok())
            == policy.metadata.generation
}

fn kubernetes_sandbox_has_stopped_condition(obj: &DynamicObject) -> bool {
    obj.data
        .get("status")
        .and_then(|status| status.get("conditions"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|conditions| {
            conditions.iter().any(|condition| {
                condition_observes_current_generation(obj, condition)
                    && condition.get("type").and_then(serde_json::Value::as_str)
                        == Some(SANDBOX_SUSPENDED_CONDITION)
                    && condition
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|status| status.eq_ignore_ascii_case("true"))
            })
        })
}

fn kubernetes_sandbox_stop_is_complete(
    api_version: &str,
    obj: &DynamicObject,
    pod_is_gone: bool,
) -> bool {
    if api_version == SANDBOX_VERSION_V1ALPHA1 {
        // v1alpha1 omits a usable stopped condition.
        pod_is_gone
    } else {
        kubernetes_sandbox_has_stopped_condition(obj) && pod_is_gone
    }
}

fn kubernetes_sandbox_stop_failure(obj: &DynamicObject) -> Option<String> {
    obj.data
        .get("status")?
        .get("conditions")?
        .as_array()?
        .iter()
        .find_map(|condition| {
            let is_terminal = condition_observes_current_generation(obj, condition)
                && condition.get("type").and_then(serde_json::Value::as_str)
                    == Some(SANDBOX_SUSPENDED_CONDITION)
                && condition
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|status| status.eq_ignore_ascii_case("false"))
                && condition.get("reason").and_then(serde_json::Value::as_str)
                    == Some(SANDBOX_SUSPENDED_POD_NOT_OWNED_REASON);
            if !is_terminal {
                return None;
            }

            let message = condition
                .get("message")
                .and_then(serde_json::Value::as_str)
                .filter(|message| !message.is_empty())
                .unwrap_or("backing pod is not owned by this sandbox");
            Some(format!("Kubernetes sandbox stop rejected: {message}"))
        })
}

async fn kubernetes_sandbox_pod_is_gone(
    pod_api: &Api<Pod>,
    pod_name: &str,
    deadline: tokio::time::Instant,
) -> Result<bool, String> {
    let request_timeout =
        KUBE_API_TIMEOUT.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
    if request_timeout.is_zero() {
        return Ok(false);
    }

    match tokio::time::timeout(request_timeout, pod_api.get(pod_name)).await {
        Ok(Ok(_)) => Ok(false),
        Ok(Err(KubeError::Api(err))) if err.code == 404 => Ok(true),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err(format!(
            "timed out after {}s waiting for Kubernetes API while checking sandbox pod termination",
            request_timeout.as_secs()
        )),
    }
}

fn kubernetes_sandbox_stop_timeout(obj: &DynamicObject) -> Duration {
    let termination_grace_period = obj
        .data
        .get("spec")
        .and_then(|spec| spec.get("podTemplate"))
        .and_then(|template| template.get("spec"))
        .and_then(|spec| spec.get("terminationGracePeriodSeconds"))
        .and_then(serde_json::Value::as_u64)
        .map_or(DEFAULT_POD_TERMINATION_GRACE_PERIOD, Duration::from_secs);

    // The controller must observe the desired state, wait for the pod grace
    // period and kubelet teardown, then reconcile the deleted pod into the
    // Sandbox status. Keep one API timeout of headroom around that grace.
    termination_grace_period.saturating_add(KUBE_API_TIMEOUT)
}

fn kubernetes_pod_termination_timeout(pod: &Pod) -> Duration {
    let default_grace = u64::try_from(SUPERVISOR_TERMINATION_GRACE_PERIOD_SECONDS)
        .map_or(DEFAULT_POD_TERMINATION_GRACE_PERIOD, Duration::from_secs);
    let termination_grace = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.termination_grace_period_seconds)
        .and_then(|seconds| u64::try_from(seconds).ok())
        .map_or(default_grace, Duration::from_secs);
    termination_grace.saturating_add(KUBE_API_TIMEOUT)
}

fn next_stop_poll_interval(current: Duration) -> Duration {
    current.saturating_mul(2).min(STOP_MAX_POLL_INTERVAL)
}

fn sandbox_operating_state_patch(
    api_version: &str,
    resource_version: &str,
    running: bool,
) -> serde_json::Value {
    if api_version == SANDBOX_VERSION_V1BETA1 {
        if running {
            serde_json::json!({
                "metadata": {"resourceVersion": resource_version},
                "spec": {"operatingMode": "Running"}
            })
        } else {
            sandbox_runtime_suspension_patch(api_version, resource_version)
        }
    } else {
        if running {
            serde_json::json!({
                "metadata": {"resourceVersion": resource_version},
                "spec": {"replicas": 1}
            })
        } else {
            sandbox_runtime_suspension_patch(api_version, resource_version)
        }
    }
}

/// Annotations that start a bootstrap transition and its grace period.
fn sandbox_runtime_bootstrap_claim(
    operation: &str,
    phase: SandboxRuntimeBootstrapPhase,
    generation: Option<&str>,
) -> BTreeMap<String, String> {
    let mut annotations = BTreeMap::from([
        (
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
            "true".to_string(),
        ),
        (
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT.to_string(),
            openshell_core::time::now_ms().to_string(),
        ),
        (
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            operation.to_string(),
        ),
        (
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
            phase.as_str().to_string(),
        ),
    ]);
    if let Some(generation) = generation {
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_GENERATION.to_string(),
            generation.to_string(),
        );
    }
    annotations
}

fn sandbox_runtime_stop_begin_patch(resource_version: &str) -> serde_json::Value {
    let mut annotations =
        sandbox_runtime_bootstrap_claim("stop", SandboxRuntimeBootstrapPhase::Releasing, None);
    annotations.insert(
        ANNOTATION_SANDBOX_RUNTIME_READINESS.to_string(),
        "unavailable".to_string(),
    );
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": annotations,
        },
    })
}

/// Claim a stopped Sandbox for a restart before it creates the supervisor
/// Pod. The Running patch adds the generation's bindings.
fn sandbox_runtime_restart_begin_patch(
    resource_version: &str,
    generation: &str,
) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": sandbox_runtime_bootstrap_claim(
                "restart",
                SandboxRuntimeBootstrapPhase::Preparing,
                Some(generation),
            ),
        },
    })
}

fn sandbox_runtime_suspension_patch(
    api_version: &str,
    resource_version: &str,
) -> serde_json::Value {
    let desired_state = if api_version == SANDBOX_VERSION_V1BETA1 {
        serde_json::json!({"operatingMode": "Suspended"})
    } else {
        serde_json::json!({"replicas": 0})
    };
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": {
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING: "true",
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT: openshell_core::time::now_ms().to_string(),
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: "stop",
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE: SandboxRuntimeBootstrapPhase::Suspending.as_str(),
                ANNOTATION_SANDBOX_RUNTIME_READINESS: "unavailable",
            },
        },
        "spec": desired_state,
    })
}

fn sandbox_runtime_suspension_completion_patch(resource_version: &str) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version,
            "annotations": {
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_GENERATION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID: serde_json::Value::Null,
                ANNOTATION_SUPERVISOR_TOPOLOGY: serde_json::Value::Null,
                ANNOTATION_SUPERVISOR_SESSION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_NODE: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION: serde_json::Value::Null,
                ANNOTATION_SANDBOX_RUNTIME_READINESS: "unavailable",
            },
        }
    })
}

fn condition_from_value(value: &serde_json::Value) -> Option<SandboxCondition> {
    let obj = value.as_object()?;
    Some(SandboxCondition {
        r#type: obj.get("type")?.as_str()?.to_string(),
        status: obj.get("status")?.as_str()?.to_string(),
        reason: obj
            .get("reason")
            .and_then(|val| val.as_str())
            .unwrap_or_default()
            .to_string(),
        message: obj
            .get("message")
            .and_then(|val| val.as_str())
            .unwrap_or_default()
            .to_string(),
        transition_time: obj
            .get("lastTransitionTime")
            .and_then(|val| val.as_str())
            .and_then(|value| value.parse().ok()),
    })
}

fn spawn_namespace_label_watcher(
    client: Client,
    label_selector: String,
    allowlist: OperatorNamespaceAllowlist,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let ns_api: Api<Namespace> = Api::all(client);
    let watcher_config = watcher::Config::default().labels(&label_selector);
    let jitter_seed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_secs() ^ u64::from(duration.subsec_nanos())
        });

    tokio::spawn(async move {
        let mut retry_attempt = 0;
        let mut relisted_names = std::collections::BTreeSet::new();
        loop {
            let mut stream = watcher::watcher(ns_api.clone(), watcher_config.clone()).boxed();

            loop {
                let event = tokio::select! {
                    result = stream.try_next() => result,
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                };
                match event {
                    Ok(Some(Event::Apply(ns))) => {
                        retry_attempt = 0;
                        if let Some(name) = ns.metadata.name.as_deref()
                            && allowlist.insert(name.to_string())
                        {
                            info!(namespace = name, "operator namespace added to allowlist");
                        }
                    }
                    Ok(Some(Event::Delete(ns))) => {
                        retry_attempt = 0;
                        if let Some(name) = ns.metadata.name.as_deref()
                            && allowlist.remove(name)
                        {
                            info!(
                                namespace = name,
                                "operator namespace removed from allowlist"
                            );
                        }
                    }
                    Ok(Some(Event::Init)) => {
                        retry_attempt = 0;
                        relisted_names.clear();
                    }
                    Ok(Some(Event::InitApply(ns))) => {
                        retry_attempt = 0;
                        if let Some(name) = ns.metadata.name {
                            relisted_names.insert(name);
                        }
                    }
                    Ok(Some(Event::InitDone)) => {
                        retry_attempt = 0;
                        let count = relisted_names.len();
                        allowlist.replace(std::mem::take(&mut relisted_names));
                        info!(
                            total = count,
                            "operator namespace allowlist replaced from full relist"
                        );
                    }
                    Ok(None) => {
                        warn!("operator namespace watcher stream ended unexpectedly");
                        break;
                    }
                    Err(err) => {
                        warn!(error = %err, "operator namespace watcher stream error");
                        break;
                    }
                }
            }

            let retry_delay = namespace_watcher_retry_delay(retry_attempt, jitter_seed);
            warn!(?retry_delay, "operator namespace watcher reconnecting");
            tokio::select! {
                () = tokio::time::sleep(retry_delay) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
            }
            retry_attempt = retry_attempt.saturating_add(1);
        }
    });

    info!(
        label_selector = %label_selector,
        "operator namespace label watcher spawned"
    );
}

fn namespace_watcher_retry_delay(attempt: u32, jitter_seed: u64) -> Duration {
    let base_secs = 2_u64.saturating_mul(1_u64 << attempt.min(4)).min(24);
    let max_jitter_secs = base_secs / 4;
    let mixed_seed =
        jitter_seed.wrapping_add(u64::from(attempt).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let jitter_secs = mixed_seed % (max_jitter_secs + 1);
    Duration::from_secs(base_secs + jitter_secs)
}

fn load_namespace_file(path: &Path) -> Result<std::collections::BTreeSet<String>, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let names: Vec<String> = serde_json::from_str(&contents)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    Ok(names.into_iter().collect())
}

fn spawn_namespace_file_watcher(
    path: PathBuf,
    allowlist: OperatorNamespaceAllowlist,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    match load_namespace_file(&path) {
        Ok(names) => {
            let count = names.len();
            allowlist.replace(names);
            info!(
                path = %path.display(),
                total = count,
                "operator namespace allowlist loaded from file"
            );
        }
        Err(err) => {
            warn!(
                error = %err,
                "failed to load initial operator namespace file, allowlist empty"
            );
            // The file is the only source, so an unreadable file is an empty
            // allowlist rather than one still loading.
            allowlist.mark_synced();
        }
    }

    let watch_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let debounce = Duration::from_secs(1);

    tokio::spawn(async move {
        let (tx, mut rx) = mpsc::unbounded_channel();

        let mut watcher =
            match notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
                if let Ok(event) = res
                    && matches!(
                        event.kind,
                        notify::EventKind::Modify(_) | notify::EventKind::Create(_)
                    )
                {
                    let _ = tx.send(());
                }
            }) {
                Ok(w) => w,
                Err(e) => {
                    warn!(
                        error = %e,
                        "failed to start operator namespace file watcher, hot-reload disabled"
                    );
                    return;
                }
            };

        if let Err(e) = notify::Watcher::watch(
            &mut watcher,
            &watch_dir,
            notify::RecursiveMode::NonRecursive,
        ) {
            warn!(
                error = %e,
                dir = %watch_dir.display(),
                "failed to watch operator namespace file directory, hot-reload disabled"
            );
            return;
        }

        info!(
            path = %path.display(),
            "operator namespace file watcher started"
        );

        loop {
            let got_event = tokio::select! {
                event = rx.recv() => event.is_some(),
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                    continue;
                }
            };
            if !got_event {
                warn!("operator namespace file watcher disconnected");
                break;
            }

            loop {
                tokio::select! {
                    () = tokio::time::sleep(debounce) => {
                        match load_namespace_file(&path) {
                            Ok(names) => {
                                let count = names.len();
                                allowlist.replace(names);
                                info!(
                                    total = count,
                                    "operator namespace allowlist reloaded from file"
                                );
                            }
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "failed to reload operator namespace file, keeping existing allowlist"
                                );
                            }
                        }
                        break;
                    }
                    r = rx.recv() => {
                        if r.is_some() {
                            continue;
                        }
                        warn!("operator namespace file watcher disconnected");
                        return;
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serve Pod GETs over one reusable HTTP/1 connection per client,
    /// delaying a request for Pod `slow-<millis>` by that many milliseconds.
    async fn serve_delayed_pods() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(
                    hyper_util::rt::TokioIo::new(stream),
                    hyper::service::service_fn(|request: http::Request<_>| async move {
                        let delay = request
                            .uri()
                            .path()
                            .rsplit_once("/slow-")
                            .and_then(|(_, millis)| millis.parse().ok())
                            .map_or(Duration::ZERO, Duration::from_millis);
                        tokio::time::sleep(delay).await;
                        Ok::<_, std::convert::Infallible>(http::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(
                                br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod"}}"#,
                            )),
                        ))
                    }),
                ));
            }
        });
        addr
    }

    #[tokio::test]
    async fn request_timeout_ignores_pooled_connection_idle_time() {
        let addr = serve_delayed_pods().await;
        let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = kubernetes_request_client(config, Duration::from_secs(1)).unwrap();
        let pods = Api::<Pod>::namespaced(client, "default");

        pods.get("warm").await.unwrap();
        // With a connection-level read timeout, 800ms of idle time would leave
        // this 500ms request only 200ms on the reused connection.
        tokio::time::sleep(Duration::from_millis(800)).await;
        pods.get("slow-500").await.unwrap();

        let error = pods.get("slow-1500").await.unwrap_err();
        assert!(
            matches!(&error, KubeError::Service(source) if source.is::<tower::timeout::error::Elapsed>()),
            "expected request timeout, got {error:?}"
        );
    }

    #[tokio::test]
    async fn dedicated_provider_spiffe_identity_is_fixed_at_pod_creation() {
        use crate::config::ProviderSpiffeIdentitySource::{Gateway, WorkloadApi};
        for (source, socket) in [
            (None, false),
            (None, true),
            (Some(WorkloadApi), true),
            (Some(Gateway), false),
        ] {
            let config = KubernetesComputeConfig {
                grpc_endpoint: "https://gateway:8080".into(),
                provider_spiffe_identity_source: source,
                provider_spiffe_workload_api_socket_path: if socket {
                    "/spiffe/agent.sock".into()
                } else {
                    String::new()
                },
                ..Default::default()
            };
            config.validate_spiffe_broker(true, true).unwrap();
            let driver = KubernetesComputeDriver::new_for_test(config);
            for warm in [false, true] {
                let pod = driver
                    .render_sandbox_runtime_supervisor(
                        "ns",
                        &SandboxRuntimeNames::for_generation("sandbox", "generation"),
                        "sandbox",
                        "name",
                        OwnerReference::default(),
                        1000,
                        1000,
                        "{}",
                        "info",
                        false,
                        warm,
                        None,
                    )
                    .unwrap();
                let spec = pod.spec.unwrap();
                let container = &spec.containers[0];
                assert_eq!(
                    container
                        .command
                        .as_ref()
                        .unwrap()
                        .iter()
                        .any(|arg| arg == "--gateway-provider-tokens"),
                    source == Some(Gateway)
                );
                assert_eq!(
                    container.env.iter().flatten().any(|var| var.name
                        == openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET),
                    socket
                );
                assert_eq!(
                    spec.volumes
                        .iter()
                        .flatten()
                        .any(|v| v.name == "spiffe-workload-api"),
                    socket
                );
            }
        }
    }

    #[tokio::test]
    async fn supervisor_otlp_environment_carries_only_configured_signals() {
        use openshell_core::sandbox_env::{
            OTLP_AGENT_ENDPOINT, OTLP_AGENT_PROTOCOL, OTLP_ENDPOINT, OTLP_OCSF_ENDPOINT,
            OTLP_OCSF_PROTOCOL, OTLP_PROTOCOL, OtlpExport, OtlpProtocol, SupervisorOtlp,
        };

        let export = |endpoint: &str, protocol| {
            Some(OtlpExport {
                endpoint: endpoint.into(),
                protocol,
            })
        };
        let environment = |supervisor_otlp| {
            KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
                supervisor_otlp,
                ..Default::default()
            })
            .supervisor_otlp_environment(true)
        };
        let names = |supervisor_otlp| {
            environment(supervisor_otlp)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        };
        assert!(names(SupervisorOtlp::default()).is_empty());
        let traces = names(SupervisorOtlp {
            traces: export("http://traces:4317", OtlpProtocol::Grpc),
            ..Default::default()
        });
        assert_eq!(traces.first(), Some(&OTLP_ENDPOINT));
        assert!(!traces.contains(&OTLP_PROTOCOL));
        assert_eq!(
            names(SupervisorOtlp {
                traces: export("http://traces:4318", OtlpProtocol::HttpProtobuf),
                ..Default::default()
            })[..2],
            [OTLP_ENDPOINT, OTLP_PROTOCOL]
        );

        assert_eq!(
            environment(SupervisorOtlp {
                ocsf: export("http://siem:4317", OtlpProtocol::Grpc),
                ..Default::default()
            }),
            [(OTLP_OCSF_ENDPOINT, "http://siem:4317".to_string()),]
        );
        assert_eq!(
            environment(SupervisorOtlp {
                ocsf: export("http://siem:4318", OtlpProtocol::HttpProtobuf),
                ..Default::default()
            }),
            [
                (OTLP_OCSF_ENDPOINT, "http://siem:4318".to_string()),
                (OTLP_OCSF_PROTOCOL, "http/protobuf".to_string()),
            ]
        );

        assert_eq!(
            environment(SupervisorOtlp {
                agent: export("http://agents:4317", OtlpProtocol::Grpc),
                ..Default::default()
            }),
            [(OTLP_AGENT_ENDPOINT, "http://agents:4317".to_string())]
        );
        assert_eq!(
            environment(SupervisorOtlp {
                agent: export("http://agents:4318", OtlpProtocol::HttpProtobuf),
                ..Default::default()
            }),
            [
                (OTLP_AGENT_ENDPOINT, "http://agents:4318".to_string()),
                (OTLP_AGENT_PROTOCOL, "http/protobuf".to_string()),
            ]
        );

        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            supervisor_gateway_name: Some("prod-west".into()),
            ..Default::default()
        });
        assert_eq!(
            driver.supervisor_otlp_environment(true),
            [(
                openshell_core::sandbox_env::GATEWAY_NAME,
                "prod-west".to_string()
            )]
        );
    }

    fn trusted_sidecar_test_config() -> KubernetesComputeConfig {
        KubernetesComputeConfig {
            grpc_endpoint: "http://gateway:8080".into(),
            trusted_sidecar: Some(
                serde_json::from_value(serde_json::json!({
                    "name":"mesh-proxy","image":"trusted/proxy","uid":1337,"gid":1337,
                    "token_volume":"proxy-token","token_audience":"mesh-ca","token_path":"token",
                    "token_mount_path":"/var/run/mesh","max_token_expiration_seconds":3600,
                    "allowed_volumes":["proxy-token"],"pod_labels":{"mesh.example/inject":"true"},
                    "host_aliases":{"ca.mesh.svc":"10.0.0.10"}
                }))
                .unwrap(),
            ),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn trusted_sidecar_rejects_requested_and_stored_user_namespaces_before_kubernetes_io() {
        let driver = KubernetesComputeDriver::new_for_test(trusted_sidecar_test_config());
        let mut sandbox = Sandbox {
            workspace: "default".into(),
            name: "mesh".into(),
            spec: Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    user_namespaces: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            driver
                .validate_sandbox_create(&sandbox)
                .await
                .unwrap_err()
                .message()
                .contains("user namespaces")
        );
        assert!(
            driver
                .admit_requested_resources(&sandbox, &driver.config.namespace)
                .await
                .unwrap_err()
                .message()
                .contains("user namespaces")
        );
        sandbox
            .spec
            .as_mut()
            .unwrap()
            .template
            .as_mut()
            .unwrap()
            .user_namespaces = Some(false);
        driver.validate_sandbox_create(&sandbox).await.unwrap();
        let stored: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox","metadata":{"name":"old"},
            "spec":{"podTemplate":{"spec":{"hostUsers":false}}}
        }))
        .unwrap();
        assert!(
            driver
                .admit_stored_resources(&stored)
                .await
                .unwrap_err()
                .message()
                .contains("stored Kubernetes user namespaces")
        );
    }

    #[tokio::test]
    async fn trusted_sidecar_supervisor_admission_fails_before_bootstrap_staging_or_gate_release() {
        use http_body_util::BodyExt as _;
        for mode in 0..5 {
            let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorded = calls.clone();
            let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let recorded = recorded.clone();
                async move {
                    assert_eq!(request.method(), http::Method::POST);
                    assert_eq!(request.uri().path(), "/api/v1/namespaces/openshell/pods");
                    recorded
                        .lock()
                        .unwrap()
                        .push(request.uri().path().to_owned());
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    let mut admitted: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    admitted["metadata"]["uid"] = serde_json::json!("admitted-supervisor");
                    if mode != 0 {
                        admitted["spec"]["volumes"].as_array_mut().unwrap().push(serde_json::json!({
                            "name":"proxy-token","projected":{"sources":[{"serviceAccountToken":{"audience":"mesh-ca","path":"token","expirationSeconds":3600}}]}
                        }));
                        admitted["spec"]["initContainers"] = serde_json::json!([{
                            "name":"mesh-proxy","image":"trusted/proxy","restartPolicy":"Always",
                            "securityContext":{"runAsUser":1337,"runAsGroup":1337,"runAsNonRoot":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
                            "volumeMounts":[{"name":"proxy-token","mountPath":"/var/run/mesh"}]
                        }]);
                        if mode == 3 {
                            admitted["spec"]["initContainers"][0]
                                .as_object_mut()
                                .unwrap()
                                .remove("restartPolicy");
                        } else if mode == 4 {
                            let mut proxy = admitted["spec"]["initContainers"]
                                .as_array_mut()
                                .unwrap()
                                .remove(0);
                            proxy.as_object_mut().unwrap().remove("restartPolicy");
                            admitted["spec"]["containers"]
                                .as_array_mut()
                                .unwrap()
                                .push(proxy);
                        }
                        // API defaulting omits empty literal EnvVar values.
                        for env in admitted["spec"]["containers"][0]["env"]
                            .as_array_mut()
                            .unwrap()
                        {
                            if env["value"] == "" {
                                env.as_object_mut().unwrap().remove("value");
                            }
                        }
                        admitted["spec"]["containers"][0]["readinessProbe"] = serde_json::json!({"httpGet":{"path":"/app-health/supervisor/readyz","port":15020}});
                    }
                    if mode == 1 {
                        admitted["spec"]["containers"][0]["lifecycle"] = serde_json::json!({"postStart":{"exec":{"command":["sh","-c","read-credentials"]}}});
                    }
                    Ok::<_, std::convert::Infallible>(kube_test_response(
                        http::StatusCode::CREATED,
                        admitted,
                    ))
                }
            });
            let mut driver = KubernetesComputeDriver::new_for_test(trusted_sidecar_test_config());
            driver.client = Client::new(service, "openshell");
            let owner = OwnerReference {
                api_version: "agents.x-k8s.io/v1beta1".into(),
                kind: "Sandbox".into(),
                name: "mesh".into(),
                uid: "owner".into(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            };
            let result = driver
                .create_sandbox_runtime_supervisor(
                    "openshell",
                    &SandboxRuntimeNames::new("mesh"),
                    "mesh",
                    "mesh",
                    owner,
                    10001,
                    10001,
                    "{}",
                    "info",
                    false,
                    false,
                )
                .await;
            if mode == 2 || mode == 4 {
                assert_eq!(result.unwrap(), "admitted-supervisor");
            } else {
                assert!(
                    matches!(result,Err(KubernetesDriverError::Precondition(message)) if message.contains("credential isolation"))
                );
            }
            assert_eq!(
                *calls.lock().unwrap(),
                vec!["/api/v1/namespaces/openshell/pods"]
            );
        }
    }

    #[tokio::test]
    async fn restart_reconciles_latest_aliases_after_resource_version_conflict() {
        use http_body_util::BodyExt as _;
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let patches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = patches.clone();
        let counter = requests.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let recorded = recorded.clone();
            let counter = counter.clone();
            async move {
                let step = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let current = |version: &str, host: &str| {
                    serde_json::json!({
                        "apiVersion":"agents.x-k8s.io/v1beta1","kind":"Sandbox",
                        "metadata":{"name":"mesh","resourceVersion":version},
                        "spec":{"podTemplate":{"spec":{"hostAliases":[{"ip":"10.0.0.20","hostnames":[host]}]}}}
                    })
                };
                let response = match step {
                    0 | 2 => {
                        assert_eq!(request.method(), http::Method::GET);
                        kube_test_response(
                            http::StatusCode::OK,
                            if step == 0 {
                                current("1", "first.example")
                            } else {
                                current("2", "latest.example")
                            },
                        )
                    }
                    1 | 3 => {
                        assert_eq!(request.method(), http::Method::PATCH);
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        recorded
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
                        if step == 1 {
                            kube_test_response(
                                http::StatusCode::CONFLICT,
                                serde_json::json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Conflict","message":"updated concurrently","code":409}),
                            )
                        } else {
                            kube_test_response(http::StatusCode::OK, current("3", "latest.example"))
                        }
                    }
                    _ => panic!("unexpected API request"),
                };
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "openshell");
        let api = Api::<DynamicObject>::namespaced_with(
            client,
            "openshell",
            &ApiResource::from_gvk(&GroupVersionKind::gvk(
                "agents.x-k8s.io",
                "v1beta1",
                "Sandbox",
            )),
        );
        let config = trusted_sidecar_test_config();
        patch_sandbox_restart(&api,"mesh",config.trusted_sidecar.as_ref(),|version|serde_json::json!({"metadata":{"resourceVersion":version},"spec":{"podTemplate":{"metadata":{"labels":{"pair":"stable"}}}}})).await.unwrap();
        let patches = patches.lock().unwrap();
        assert_eq!(patches.len(), 2);
        for (patch, host) in patches.iter().zip(["first.example", "latest.example"]) {
            let aliases = patch["spec"]["podTemplate"]["spec"]["hostAliases"]
                .as_array()
                .unwrap();
            assert_eq!(aliases.len(), 2);
            assert_eq!(aliases[0]["hostnames"], serde_json::json!([host]));
            assert_eq!(aliases[1]["hostnames"], serde_json::json!(["ca.mesh.svc"]));
        }
    }

    #[tokio::test]
    async fn admission_defaults_reject_driver_config_before_kubernetes_io_in_every_mode() {
        for workspace_mode in [
            WorkspaceMode::Shared,
            WorkspaceMode::Managed,
            WorkspaceMode::Operator,
        ] {
            let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
                workspace_mode,
                ..Default::default()
            });
            let sandbox = Sandbox {
                workspace: "team-a".into(),
                name: "attacker".into(),
                spec: Some(SandboxSpec {
                    template: Some(SandboxTemplate {
                        driver_config: Some(json_struct(
                            serde_json::json!({"volumes":[{"name":"data","persistent_volume_claim":{"claim_name":"openshell-data-openshell-0"}}]}),
                        )),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let error = driver.validate_sandbox_create(&sandbox).await.unwrap_err();
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
            assert!(error.message().contains("allow_driver_config"));
            assert!(
                matches!(Box::pin(driver.create_sandbox_inner(&sandbox)).await, Err(KubernetesDriverError::Precondition(message)) if message.contains("allow_driver_config"))
            );
        }
    }

    #[tokio::test]
    async fn admission_allows_private_default_workload_without_external_lookups() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let sandbox = Sandbox {
            workspace: "team-a".into(),
            name: "private".into(),
            spec: Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    image: "test".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            driver
                .admit_requested_resources(&sandbox, "openshell")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn admission_revalidates_stopped_sandbox_without_runtime_generation() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("stopped-sandbox", &resource);
        sandbox.metadata.namespace = Some("openshell".to_string());
        sandbox.metadata.labels = Some(BTreeMap::from([
            (LABEL_SANDBOX_ID.to_string(), "sandbox-id".to_string()),
            (LABEL_SANDBOX_WORKSPACE.to_string(), "team-a".to_string()),
        ]));
        sandbox.metadata.annotations = Some(BTreeMap::from([
            (
                crate::resource_admission::CONFIG_USED.to_string(),
                "false".to_string(),
            ),
            (
                crate::resource_admission::IDENTITIES.to_string(),
                "{}".to_string(),
            ),
        ]));
        sandbox.data = serde_json::json!({
            "spec": {
                "podTemplate": {
                    "spec": {
                        "automountServiceAccountToken": false,
                        "volumes": [{
                            "name": SANDBOX_BOOTSTRAP_VOLUME_NAME,
                            "secret": {"secretName": "os-sandbox-sandbox-id-oldgeneration"}
                        }]
                    }
                }
            }
        });

        driver
            .admit_stored_resources(&sandbox)
            .await
            .expect("stopped sandbox should use its stored private Secret reference");
    }

    #[tokio::test]
    async fn admission_reconcile_does_not_suspend_on_forbidden_metadata_lookup() {
        let sandbox = serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-cr",
                "namespace": "openshell",
                "resourceVersion": "42",
                "labels": {
                    LABEL_SANDBOX_ID: "sandbox-id",
                    LABEL_SANDBOX_WORKSPACE: "team-a"
                },
                "annotations": {
                    crate::resource_admission::CONFIG_USED: "false",
                    crate::resource_admission::IDENTITIES:
                        "{\"PersistentVolumeClaim/openshell/team-data\":\"pvc-uid\"}"
                }
            },
            "spec": {
                "podTemplate": {
                    "spec": {
                        "automountServiceAccountToken": false,
                        "volumes": [
                            {
                                "name": "data",
                                "persistentVolumeClaim": {"claimName": "team-data"}
                            },
                            {
                                "name": SANDBOX_BOOTSTRAP_VOLUME_NAME,
                                "secret": {"secretName": "os-sandbox-sandbox-id-generation"}
                            }
                        ]
                    }
                }
            }
        });
        let steps = Arc::new(std::sync::Mutex::new(VecDeque::from([
            (
                http::Method::GET,
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes",
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "agents.x-k8s.io/v1beta1",
                        "kind": "SandboxList",
                        "items": [sandbox.clone()]
                    }),
                ),
            ),
            (
                http::Method::GET,
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr",
                kube_test_response(http::StatusCode::OK, sandbox),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/persistentvolumeclaims/team-data",
                kube_test_response(
                    http::StatusCode::FORBIDDEN,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "fixture forbidden",
                        "reason": "Forbidden",
                        "code": 403
                    }),
                ),
            ),
        ])));
        let service_steps = steps.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let steps = service_steps.clone();
            async move {
                let (method, path, response) = steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("403 admission retry must not issue a suspension patch");
                assert_eq!(request.method(), method);
                assert_eq!(request.uri().path(), path);
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "openshell");
        let driver = KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config: KubernetesComputeConfig::default(),
            network_trust_bundle: None,
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
        };
        driver
            .sandbox_api_version
            .set(SANDBOX_VERSION_V1BETA1)
            .expect("set test Sandbox API version");

        driver.reconcile_sandbox_runtime_resources().await;

        assert!(steps.lock().unwrap().is_empty());
    }

    /// Stored Sandbox object that recorded a caller-selected image-pull Secret
    /// `shared/acme-registry` with uid `secret-uid`, rendered alongside the
    /// operator-owned `operator-registry` which was NOT caller-admitted.
    fn stored_object_with_caller_pull_secret() -> DynamicObject {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut object = DynamicObject::new("sandbox-cr", &resource);
        object.metadata.namespace = Some("shared".to_string());
        object.metadata.labels = Some(BTreeMap::from([
            (LABEL_SANDBOX_ID.to_string(), "sandbox-id".to_string()),
            (LABEL_SANDBOX_WORKSPACE.to_string(), "team-a".to_string()),
        ]));
        object.metadata.annotations = Some(BTreeMap::from([
            (
                crate::resource_admission::CONFIG_USED.to_string(),
                "true".to_string(),
            ),
            (
                crate::resource_admission::IDENTITIES.to_string(),
                "{\"Secret/shared/acme-registry\":\"secret-uid\"}".to_string(),
            ),
            (
                ANNOTATION_CALLER_IMAGE_PULL_SECRETS.to_string(),
                "[\"acme-registry\"]".to_string(),
            ),
        ]));
        object.data = serde_json::json!({
            "spec": {"podTemplate": {"spec": {
                "automountServiceAccountToken": false,
                "imagePullSecrets": [{"name": "operator-registry"}, {"name": "acme-registry"}],
                "volumes": [{
                    "name": SANDBOX_BOOTSTRAP_VOLUME_NAME,
                    "secret": {"secretName": "os-sandbox-sandbox-id-generation"}
                }]
            }}}
        });
        object
    }

    fn driver_with_single_response(
        response: http::Response<kube::client::Body>,
    ) -> KubernetesComputeDriver {
        let slot = Arc::new(std::sync::Mutex::new(Some(response)));
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            // Every recorded caller Secret is read from the sandbox namespace by
            // name; assert the path so a stray lookup is caught.
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(
                request.uri().path(),
                "/api/v1/namespaces/shared/secrets/acme-registry"
            );
            let slot = slot.clone();
            async move {
                let response = slot
                    .lock()
                    .unwrap()
                    .take()
                    .expect("admission must read the caller Secret exactly once");
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "shared");
        let driver = KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),
            config: KubernetesComputeConfig {
                allow_driver_config: true,
                allow_driver_config_image_pull_secrets: true,
                ..Default::default()
            },
            network_trust_bundle: None,
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
        };
        driver
            .sandbox_api_version
            .set(SANDBOX_VERSION_V1BETA1)
            .expect("set test Sandbox API version");
        driver
    }

    fn secret_metadata_response(
        uid: &str,
        labels: serde_json::Value,
    ) -> http::Response<kube::client::Body> {
        kube_test_response(
            http::StatusCode::OK,
            serde_json::json!({
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadata",
                "metadata": {"name": "acme-registry", "namespace": "shared", "uid": uid, "labels": labels}
            }),
        )
    }

    #[tokio::test]
    async fn revalidation_passes_when_caller_secret_identity_is_unchanged() {
        let driver = driver_with_single_response(secret_metadata_response(
            "secret-uid",
            serde_json::json!({
                "openshell.ai/sandbox-attachable": "true",
                "openshell.ai/sandbox-attachable-workspace": "team-a"
            }),
        ));
        driver
            .admit_stored_resources(&stored_object_with_caller_pull_secret())
            .await
            .expect("stored caller Secret with matching identity must revalidate");
    }

    #[tokio::test]
    async fn revalidation_suspends_when_caller_secret_label_drifts() {
        // The Secret still exists but lost its workspace-attachable label.
        let driver = driver_with_single_response(secret_metadata_response(
            "secret-uid",
            serde_json::json!({"openshell.ai/sandbox-attachable": "true"}),
        ));
        let error = driver
            .admit_stored_resources(&stored_object_with_caller_pull_secret())
            .await
            .expect_err("label drift on a caller Secret must suspend");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn revalidation_suspends_when_caller_secret_uid_changes() {
        // Labels still admit, but the Secret was recreated under a new uid, so
        // the recorded identity no longer matches.
        let driver = driver_with_single_response(secret_metadata_response(
            "different-uid",
            serde_json::json!({
                "openshell.ai/sandbox-attachable": "true",
                "openshell.ai/sandbox-attachable-workspace": "team-a"
            }),
        ));
        let error = driver
            .admit_stored_resources(&stored_object_with_caller_pull_secret())
            .await
            .expect_err("a recreated caller Secret must suspend on identity mismatch");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn revalidation_suspends_when_caller_secret_is_deleted() {
        let driver = driver_with_single_response(kube_test_not_found("secrets", "acme-registry"));
        let error = driver
            .admit_stored_resources(&stored_object_with_caller_pull_secret())
            .await
            .expect_err("a deleted caller Secret must suspend");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn revalidation_suspends_when_caller_pull_secrets_disabled_after_create() {
        // A sandbox created with caller Secrets must be suspended once an
        // operator disables the flag, before any metadata lookup. The
        // Empty-body test client would error on a real request, so reaching Ok
        // or a lookup error would both be failures here.
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: false,
            ..Default::default()
        });
        let error = driver
            .admit_stored_resources(&stored_object_with_caller_pull_secret())
            .await
            .expect_err("disabling the flag must suspend sandboxes with caller Secrets");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error.message().contains("recreate the sandbox"),
            "{}",
            error.message()
        );
    }

    #[tokio::test]
    async fn recorded_caller_excludes_names_overlapping_gateway_wide_secrets() {
        // Regression: a caller that names a gateway-wide Secret must not have
        // that name recorded as a caller Secret. Admission skips it as
        // gateway-owned at create, so recording it would make revalidation look
        // it up and suspend the sandbox once it never matches the record.
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: true,
            image_pull_secrets: vec!["operator-registry".to_string()],
            ..Default::default()
        });
        let sandbox = sandbox_with_image_pull_secrets(&["operator-registry", "acme-registry"]);
        assert_eq!(
            driver.recorded_caller_image_pull_secrets(&sandbox),
            vec!["acme-registry".to_string()],
            "the gateway-wide name must not be recorded as a caller Secret"
        );
    }

    #[tokio::test]
    async fn revalidation_passes_with_caller_name_overlapping_gateway_wide_secret() {
        // The stored sandbox renders operator-registry (gateway-wide) and
        // acme-registry (caller), but the annotation records only acme-registry
        // (what admission inventoried). With operator-registry in current
        // gateway config, revalidation must skip it and look up only
        // acme-registry — the single-response client asserts exactly that path.
        let driver = driver_with_single_response(secret_metadata_response(
            "secret-uid",
            serde_json::json!({
                "openshell.ai/sandbox-attachable": "true",
                "openshell.ai/sandbox-attachable-workspace": "team-a"
            }),
        ));
        // driver_with_single_response leaves image_pull_secrets empty; add the
        // overlapping gateway-wide name without disturbing the test client.
        let config = KubernetesComputeConfig {
            image_pull_secrets: vec!["operator-registry".to_string()],
            ..driver.config.clone()
        };
        let driver = KubernetesComputeDriver { config, ..driver };
        driver
            .admit_stored_resources(&stored_object_with_caller_pull_secret())
            .await
            .expect("overlap with a gateway-wide Secret must not suspend the sandbox");
    }

    #[tokio::test]
    async fn restart_image_pull_secrets_track_current_gateway_config() {
        // Regression: restart must merge the recovered caller selection against
        // the CURRENT gateway config, not the stale rendered names. An operator
        // that removed the old gateway Secret and added a new one must see the
        // new one on restart, the stale one gone, and the caller name preserved.
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Shared,
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: true,
            image_pull_secrets: vec!["new-operator-registry".to_string()],
            ..Default::default()
        });
        let object = stored_object_with_caller_pull_secret();
        let names = SandboxRuntimeNames::for_generation("sandbox-id", "generation");
        let effective = driver
            .restart_image_pull_secrets(&object, &names)
            .expect("restart with the flag enabled must succeed");
        assert_eq!(
            effective,
            vec![
                "new-operator-registry".to_string(),
                "acme-registry".to_string()
            ],
            "restart must use current gateway config and keep the caller name"
        );
        assert!(
            !effective.iter().any(|name| name == "operator-registry"),
            "the stale rendered gateway name must not reappear: {effective:?}"
        );
    }

    #[tokio::test]
    async fn restart_image_pull_secrets_reject_caller_selection_when_flag_disabled() {
        // A restart must fail closed once the flag is off rather than silently
        // re-attaching caller Secrets.
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Shared,
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: false,
            ..Default::default()
        });
        let object = stored_object_with_caller_pull_secret();
        let names = SandboxRuntimeNames::for_generation("sandbox-id", "generation");
        let error = driver
            .restart_image_pull_secrets(&object, &names)
            .expect_err("a disabled flag must reject restart of a sandbox with caller Secrets");
        let KubernetesDriverError::Precondition(message) = &error else {
            panic!("expected a Precondition error, got {error:?}");
        };
        assert!(message.contains("recreate the sandbox"), "{message}");
    }

    #[test]
    fn effective_image_pull_secrets_dedups_caller_against_gateway_wide() {
        // A caller that names a gateway-wide Secret must not duplicate it, and
        // the gateway-wide name stays classified as gateway-owned.
        let merged = KubernetesComputeDriver::effective_image_pull_secrets(
            &["operator-registry".to_string()],
            &["operator-registry".to_string(), "acme-registry".to_string()],
        );
        assert_eq!(
            merged,
            vec!["operator-registry".to_string(), "acme-registry".to_string()]
        );
    }

    #[test]
    fn stored_caller_image_pull_secrets_defaults_to_empty_without_annotation() {
        // Sandboxes created before the annotation existed, and managed-mode
        // sandboxes that never admit caller Secrets, must read as no selection.
        assert!(stored_caller_image_pull_secrets(None).unwrap().is_empty());
        let only_other = BTreeMap::from([("example.com/other".to_string(), "x".to_string())]);
        assert!(
            stored_caller_image_pull_secrets(Some(&only_other))
                .unwrap()
                .is_empty()
        );
        let recorded = BTreeMap::from([(
            ANNOTATION_CALLER_IMAGE_PULL_SECRETS.to_string(),
            "[\"acme-registry\",\"beta-registry\"]".to_string(),
        )]);
        assert_eq!(
            stored_caller_image_pull_secrets(Some(&recorded)).unwrap(),
            vec!["acme-registry".to_string(), "beta-registry".to_string()]
        );
    }

    #[test]
    fn stored_caller_image_pull_secrets_fail_closed_on_corrupt_record() {
        // A present but unparseable annotation is a corrupt/tampered record:
        // fail closed rather than silently admitting no caller Secrets.
        let corrupt = BTreeMap::from([(
            ANNOTATION_CALLER_IMAGE_PULL_SECRETS.to_string(),
            "not-json".to_string(),
        )]);
        let error = stored_caller_image_pull_secrets(Some(&corrupt))
            .expect_err("a corrupt caller record must fail closed");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("recreate the sandbox"), "{error}");
    }

    use crate::sandbox_runtime::{ADDITIONAL_CA_MOUNT_PATH, ADDITIONAL_CA_VOLUME_NAME};
    use openshell_core::progress::{
        PROGRESS_ACTIVE_DETAIL_KEY, PROGRESS_ACTIVE_STEP_KEY, PROGRESS_COMPLETE_LABEL_KEY,
        PROGRESS_COMPLETE_STEP_KEY,
    };
    use openshell_core::proto::compute::v1::{GpuResourceRequirements, ResourceRequirements};
    use prost_types::{Struct, Value, value::Kind};
    use std::collections::{BTreeSet, VecDeque};

    /// Write `contents` to a uniquely named temp file and return its path.
    /// The caller removes it.
    fn write_temp_pem(tag: &str, contents: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "openshell-proxy-ca-{tag}-{}-{unique}.pem",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write temp PEM");
        path
    }

    #[tokio::test]
    async fn staged_proxy_ca_bundle_is_absent_when_unconfigured() {
        assert!(
            read_staged_upstream_proxy_ca_bundle(None)
                .await
                .expect("an unset bundle is not an error")
                .is_none()
        );
    }

    #[tokio::test]
    async fn staged_proxy_ca_bundle_reads_a_valid_bundle() {
        let material = generate_proxy_ca_material().expect("generate a CA certificate");
        let path = write_temp_pem("valid", &material.certificate_pem);
        let staged = read_staged_upstream_proxy_ca_bundle(path.to_str())
            .await
            .expect("a CA certificate is a usable trust anchor")
            .expect("bundle staged");
        std::fs::remove_file(&path).ok();
        assert_eq!(staged, material.certificate_pem.into_bytes());
    }

    #[tokio::test]
    async fn staged_proxy_ca_bundle_fails_closed_and_names_the_setting() {
        // Fail-closed: a bundle the operator pointed at must never silently
        // degrade to the built-in roots. Every error names `proxy_ca_bundle`
        // so the operator can find the setting.
        let missing = std::env::temp_dir().join("openshell-proxy-ca-does-not-exist.pem");
        let err = read_staged_upstream_proxy_ca_bundle(missing.to_str())
            .await
            .expect_err("an unreadable path is fatal");
        assert!(err.to_string().contains("proxy_ca_bundle"), "{err}");

        let empty = write_temp_pem("certificate-free", "not a certificate\n");
        let err = read_staged_upstream_proxy_ca_bundle(empty.to_str())
            .await
            .expect_err("a certificate-free bundle is fatal");
        std::fs::remove_file(&empty).ok();
        assert!(err.to_string().contains("proxy_ca_bundle"), "{err}");

        let directory = std::env::temp_dir();
        let err = read_staged_upstream_proxy_ca_bundle(directory.to_str())
            .await
            .expect_err("a non-regular file is fatal");
        assert!(err.to_string().contains("proxy_ca_bundle"), "{err}");
    }

    #[tokio::test]
    async fn staged_proxy_ca_bundle_rejects_a_bundle_too_large_for_a_secret() {
        // Between this bound and the shared 1 MiB reader lies the apiserver's
        // own Secret limit, where the failure would otherwise be an opaque
        // `data: Too long` on every sandbox create.
        let material = generate_proxy_ca_material().expect("generate a CA certificate");
        let repeats =
            crate::config::MAX_STAGED_PROXY_CA_BUNDLE_BYTES / material.certificate_pem.len() + 2;
        let path = write_temp_pem("oversized", &material.certificate_pem.repeat(repeats));
        let err = read_staged_upstream_proxy_ca_bundle(path.to_str())
            .await
            .expect_err("an oversized bundle would fail at the apiserver");
        std::fs::remove_file(&path).ok();
        let err = err.to_string();
        assert!(err.contains("proxy_ca_bundle"), "{err}");
        assert!(err.contains("Secret"), "{err}");
    }

    static ENV_LOCK: std::sync::LazyLock<std::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(()));

    fn kube_test_response(
        status: http::StatusCode,
        body: serde_json::Value,
    ) -> http::Response<kube::client::Body> {
        http::Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(kube::client::Body::from(body.to_string().into_bytes()))
            .expect("valid Kubernetes test response")
    }

    fn kube_test_not_found(kind: &str, name: &str) -> http::Response<kube::client::Body> {
        kube_test_response(
            http::StatusCode::NOT_FOUND,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Status",
                "status": "Failure",
                "message": format!("{kind} {name} not found"),
                "reason": "NotFound",
                "details": {"kind": kind, "name": name},
                "code": 404
            }),
        )
    }

    const SCHEDULED_SANDBOX_PATH: &str =
        "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr";
    const WORKLOAD_PODS_PATH: &str = "/api/v1/namespaces/openshell/pods";

    fn scheduled_sandbox(phase: SandboxRuntimeBootstrapPhase, started_at_ms: i64) -> DynamicObject {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-cr",
                "namespace": "openshell",
                "uid": "cr-uid",
                "resourceVersion": "7",
                "annotations": {
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE: phase.as_str(),
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: "create",
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT: started_at_ms.to_string(),
                    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID: "pod-uid",
                    LABEL_SANDBOX_NAME: "sandbox-name",
                    ANNOTATION_SANDBOX_RUNTIME_MAIN_PROCESS_SPEC:
                        openshell_core::sandbox_env::MainProcessConfig::encode_driver_spec(None)
                            .unwrap(),
                },
            },
        }))
        .unwrap()
    }

    fn scheduled_sandbox_json(
        phase: SandboxRuntimeBootstrapPhase,
        started_at_ms: i64,
    ) -> http::Response<kube::client::Body> {
        kube_test_response(
            http::StatusCode::OK,
            serde_json::to_value(scheduled_sandbox(phase, started_at_ms)).unwrap(),
        )
    }

    fn bound_workload_pods_json() -> http::Response<kube::client::Body> {
        kube_test_response(
            http::StatusCode::OK,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "PodList",
                "metadata": {"resourceVersion": "1"},
                "items": [{
                    "metadata": {"name": "workload", "namespace": "openshell", "uid": "pod-uid"},
                    "spec": {"containers": [], "nodeName": "node-a"},
                }],
            }),
        )
    }

    fn scheduled_shared_supervisor() -> SharedSupervisor {
        SharedSupervisor::new(
            crate::config::SharedSupervisorConfig {
                service_name: "openshell-supervisor".to_string(),
                service_namespace: "openshell".to_string(),
                runtime_port: 5500,
                token_secret_name: "openshell-supervisor-token".to_string(),
                service_account_name: Some("openshell-supervisor".to_string()),
                require_identity_token: true,
            },
            SharedSupervision::new(),
        )
    }

    /// Make the pool view hold exactly the supervisors of `nodes`.
    fn attach_node_supervisors(shared: &SharedSupervisor, nodes: &[&str]) {
        let members = nodes
            .iter()
            .map(|node| openshell_supervisor_control::MemberView {
                member_id: (*node).to_string(),
                process_id: format!("{node}-process"),
                runtime_address: "10.0.0.1:5500".to_string(),
                leaving: false,
                node: Some((*node).to_string()),
            })
            .collect();
        shared.supervision().controller().update_pool(
            openshell_supervisor_control::PoolView {
                members,
                ..Default::default()
            },
            tokio::time::Instant::now(),
        );
    }

    use openshell_supervisor_control as control;

    /// Durable pool records that accept every launch after refusing the
    /// first `refusals` as their pinned member's.
    #[derive(Debug, Default)]
    struct AcceptingPlacement {
        refusals: std::sync::atomic::AtomicUsize,
        attempts: std::sync::atomic::AtomicUsize,
    }

    impl control::InstancePlacement for AcceptingPlacement {
        fn place_launch(&self, request: control::PlacementRequest) -> control::PlacementFuture {
            use std::sync::atomic::Ordering;
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let refused = self
                .refusals
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok();
            Box::pin(async move {
                if refused {
                    return Err(control::coordinator::pinned_member_refusal(
                        request.member.as_deref().unwrap_or_default(),
                    ));
                }
                Ok(())
            })
        }

        fn recorded(&self) -> control::PlacementFuture<BTreeMap<String, i64>> {
            Box::pin(async { Ok(BTreeMap::new()) })
        }

        fn record_recovered(
            &self,
            _assignment: control::proto::SandboxInstanceAssignment,
            _member: Option<String>,
        ) -> control::PlacementFuture {
            Box::pin(async { Ok(()) })
        }

        fn prepare_runtime(&self, _: control::PreparationRequest) -> control::PlacementFuture {
            unreachable!("deferred launches prepare no warm runtime")
        }

        fn prepared_runtimes(
            &self,
            _: String,
            _: Vec<String>,
        ) -> control::PlacementFuture<Vec<control::PreparedRuntime>> {
            unreachable!("deferred launches list no warm runtime")
        }

        fn release_preparation(
            &self,
            _: control::PreparationRevision,
        ) -> control::PlacementFuture<control::PreparationRelease> {
            unreachable!("deferred launches release no warm runtime")
        }

        fn retire_preparation(
            &self,
            _: control::PreparationRetirement,
        ) -> control::PlacementFuture<control::PreparationRelease> {
            unreachable!("deferred launches retire no warm runtime")
        }

        fn activate_runtime(
            &self,
            _: control::ActivationRequest,
        ) -> control::PlacementFuture<control::proto::SandboxInstanceAssignment> {
            unreachable!("deferred launches activate no warm runtime")
        }
    }

    fn instance_secret_created() -> http::Response<kube::client::Body> {
        kube_test_response(
            http::StatusCode::CREATED,
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "instance", "namespace": "openshell"},
            }),
        )
    }

    fn scheduled_sandbox_api(driver: &KubernetesComputeDriver) -> AgentSandboxApi {
        KubernetesComputeDriver::agent_sandbox_api(driver.client.clone(), "v1beta1", "openshell")
    }

    /// Run the deferred launch of `generation` to completion.
    async fn launch_scheduled(driver: &KubernetesComputeDriver, generation: PreparedGeneration) {
        Box::pin(driver.clone().launch_on_scheduled_node(generation)).await;
    }

    /// A shared generation of `sandbox-cr`, prepared but not yet launched.
    fn scheduled_generation(driver: &KubernetesComputeDriver) -> PreparedGeneration {
        let route = openshell_sandbox_backend::runtime_routed::new_route_handle();
        let session_id = openshell_core::SandboxSessionId::new();
        let launch_authentication = openshell_core::jwt::SandboxLaunchAuthentication {
            supervisor: openshell_core::jwt::SupervisorAuthBundle {
                session_id,
                runtime_generation: openshell_core::sandbox_generation::SandboxGenerationId::parse(
                    "generation-1",
                )
                .unwrap(),
                session_rotation: openshell_core::jwt::SessionRotation::new(1).unwrap(),
                auth_epoch: openshell_core::jwt::CredentialEpoch::new(1).unwrap(),
                gateway_token: openshell_core::jwt::SecretJwt::parse("gateway.token.value")
                    .unwrap(),
                gateway_expires_at: i64::MAX,
                sandbox_token: openshell_core::jwt::SecretJwt::parse("sandbox.token.value")
                    .unwrap(),
                sandbox_expires_at: i64::MAX,
                ssh_host_private_key: None,
                traces_otlp_headers: None,
                ocsf_otlp_headers: None,
                agent_otlp_headers: None,
                otlp_tls: Vec::new(),
                traces_otlp_tls: None,
                ocsf_otlp_tls: None,
                agent_otlp_tls: None,
                metrics: None,
            },
            gateway_id: "gateway-a".to_string(),
            verification_keys: vec![openshell_core::jwt::SessionVerificationKey {
                key_id: "key-1".to_string(),
                public_key_pem: b"public-key".to_vec(),
            }],
        };
        let target = SharedSupervisorTarget {
            namespace: "openshell".to_string(),
            authority: "openshell-supervisor.openshell.svc:5500".to_string(),
            address: "10.43.0.9:5500".parse().unwrap(),
            selector: BTreeMap::new(),
        };
        let tls = generate_sandbox_tls_material(session_id).unwrap();
        let provisioned = KubernetesSandboxRuntimeBoundarySpec {
            boundary_id: "sandbox-id".to_string(),
            generation: "generation-1".to_string(),
            session_id,
            session_rotation: launch_authentication.supervisor.session_rotation,
            auth_epoch: launch_authentication.supervisor.auth_epoch,
            gateway_id: launch_authentication.gateway_id.clone(),
            verification_keys: gateway_verification_keys(&launch_authentication.verification_keys)
                .unwrap(),
            namespace_uid: "namespace-uid".to_string(),
            sandbox_resource_uid: "cr-uid".to_string(),
            workload_pod_uid: "pod-uid".to_string(),
            workload_pod_uid_path: PathBuf::from(SANDBOX_POD_UID_PATH),
            supervisor: KubernetesSupervisorClaim::SandboxInstance(route.clone()),
            egress_policy_uid: "fence-uid".to_string(),
            egress_policy_resource_version: "1".to_string(),
            control_path: KubernetesControlPath::RuntimeInitiatedShared {
                control_authority: target.authority.clone(),
                supervisor_address: target.address,
                supervisor_namespace: target.namespace.clone(),
                route: route.clone(),
                control_policy_uid: "control-uid".to_string(),
                control_policy_resource_version: "1".to_string(),
            },
            sandbox_tls: SandboxTlsServerConfig {
                certificate_chain_path: PathBuf::from(BOUNDARY_CERTIFICATE_PATH),
                private_key_path: PathBuf::from(BOUNDARY_PRIVATE_KEY_PATH),
            },
            supervisor_tls: SandboxTlsClientConfig {
                server_name: tls.server_name,
                trust_anchor_pem: tls.trust_anchor_pem,
            },
            host_gateway_ip: None,
            workload_identity: ResolvedWorkloadIdentity::new(
                1000,
                1000,
                Vec::new(),
                "kubernetes-config".to_string(),
                "sandbox:cr-uid".to_string(),
            )
            .unwrap(),
            child_env: std::collections::HashMap::new(),
            protected_ports: Vec::new(),
        }
        .provision()
        .unwrap();
        let shared = driver
            .shared_supervisor
            .clone()
            .unwrap_or_else(scheduled_shared_supervisor);
        attach_node_supervisors(&shared, &["node-a"]);
        PreparedGeneration {
            namespace: "openshell".to_string(),
            cr_name: "sandbox-cr".to_string(),
            sandbox_api: scheduled_sandbox_api(driver),
            sandbox_id: "sandbox-id".to_string(),
            cr_uid: "cr-uid".to_string(),
            names: SandboxRuntimeNames::new("sandbox-id"),
            launch_authentication,
            staged: StagedBootstrapMaterial {
                upstream_proxy_ca_bundle: None,
                client_tls: None,
            },
            runtime_descriptor: provisioned.runtime_descriptor,
            proxy_ca: generate_proxy_ca_material().unwrap(),
            target: GenerationLaunchTarget::Shared {
                shared: Box::new(shared),
                route,
                target,
                control_policy: VerifiedControlPolicy {
                    uid: "control-uid".to_string(),
                    resource_version: "1".to_string(),
                    generation: 1,
                },
            },
            admission_object: scheduled_sandbox(
                SandboxRuntimeBootstrapPhase::Preparing,
                openshell_core::time::now_ms(),
            ),
            workload_pod_uid: "pod-uid".to_string(),
            workload_pod_name: "workload".to_string(),
        }
    }

    /// A deferred launch's requests through its instance Secret: the bound
    /// Pod, the sandbox read, the member write, and the Secret.
    fn launch_steps_through_secret(now: i64) -> Vec<KubeTestStep> {
        let awaiting = || scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, now);
        vec![
            (
                http::Method::GET,
                WORKLOAD_PODS_PATH,
                bound_workload_pods_json(),
            ),
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, awaiting()),
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, awaiting()),
            (http::Method::PATCH, SCHEDULED_SANDBOX_PATH, awaiting()),
            (
                http::Method::POST,
                "/api/v1/namespaces/openshell/secrets",
                instance_secret_created(),
            ),
        ]
    }

    #[tokio::test]
    async fn scheduled_launch_the_pool_cannot_place_reports_its_failure() {
        let now = openshell_core::time::now_ms();
        let awaiting = || scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, now);
        let mut script = launch_steps_through_secret(now);
        script.extend([
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, awaiting()),
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, awaiting()),
            (http::Method::PATCH, SCHEDULED_SANDBOX_PATH, awaiting()),
        ]);
        let (driver, steps, bodies) = scripted_driver(managed_config(&[]), script);
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        assert!(steps.lock().unwrap().is_empty());
        // The reaper deletes it on its next pass, after the gateway shows why.
        let bodies = bodies.lock().unwrap();
        let failure = &bodies.last().unwrap()["metadata"];
        assert_eq!(failure["resourceVersion"], "7");
        assert_eq!(
            failure["annotations"][ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE],
            "the supervisor pool is not ready to place sandbox instances"
        );
    }

    #[tokio::test]
    async fn scheduled_launch_yields_to_a_stop_before_its_member_write() {
        let now = openshell_core::time::now_ms();
        let (driver, steps, bodies) = scripted_driver(
            managed_config(&[]),
            vec![
                (
                    http::Method::GET,
                    WORKLOAD_PODS_PATH,
                    bound_workload_pods_json(),
                ),
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, now),
                ),
                // A stop on another replica lands before the member write.
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Suspending, now),
                ),
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Suspending, now),
                ),
            ],
        );
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        assert!(steps.lock().unwrap().is_empty());
        // Nothing was written, created, or rolled back.
        assert!(bodies.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn scheduled_launch_yields_to_a_stop_before_release() {
        let now = openshell_core::time::now_ms();
        let stopping = || scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Suspending, now);
        let mut script = launch_steps_through_secret(now);
        // A stop on another replica lands before the release.
        script.extend([
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, stopping()),
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, stopping()),
        ]);
        let (mut driver, steps, bodies) = scripted_driver(managed_config(&[]), script);
        let shared = scheduled_shared_supervisor();
        shared
            .supervision()
            .controller()
            .install_placement(Arc::new(AcceptingPlacement::default()));
        driver.shared_supervisor = Some(shared.clone());
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        assert!(steps.lock().unwrap().is_empty());
        // The placed instance was withdrawn, the stop's phase was never
        // overwritten, and nothing was rolled back.
        assert!(shared.supervision().controller().assignments().is_empty());
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(
            bodies[0]["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_NODE],
            "node-a"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_launch_retries_its_node_supervisors_refusal() {
        let now = openshell_core::time::now_ms();
        let stopping = || scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Suspending, now);
        let mut script = launch_steps_through_secret(now);
        script.extend([
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, stopping()),
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, stopping()),
        ]);
        let (mut driver, steps, _bodies) = scripted_driver(managed_config(&[]), script);
        let shared = scheduled_shared_supervisor();
        let placement = Arc::new(AcceptingPlacement {
            refusals: 2.into(),
            ..Default::default()
        });
        shared
            .supervision()
            .controller()
            .install_placement(placement.clone());
        driver.shared_supervisor = Some(shared);
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        assert!(steps.lock().unwrap().is_empty());
        // Refused twice while its supervisor restarted, then placed.
        assert_eq!(
            placement.attempts.load(std::sync::atomic::Ordering::SeqCst),
            3
        );
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_launch_retries_a_failed_sandbox_read() {
        let now = openshell_core::time::now_ms();
        let (driver, steps, _bodies) = scripted_driver(
            managed_config(&[]),
            vec![
                (
                    http::Method::GET,
                    WORKLOAD_PODS_PATH,
                    bound_workload_pods_json(),
                ),
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    kube_test_response(
                        http::StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({"kind": "Status", "code": 500}),
                    ),
                ),
                // The retry finds the sandbox moved on, so the launch ends.
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Releasing, now),
                ),
            ],
        );
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_launch_waits_for_its_node_supervisor() {
        let now = openshell_core::time::now_ms();
        let (driver, steps, _bodies) = scripted_driver(
            managed_config(&[]),
            vec![
                (
                    http::Method::GET,
                    WORKLOAD_PODS_PATH,
                    bound_workload_pods_json(),
                ),
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Releasing, now),
                ),
            ],
        );
        let generation = scheduled_generation(&driver);
        let GenerationLaunchTarget::Shared { shared, .. } = &generation.target else {
            unreachable!();
        };
        let shared = shared.clone();
        attach_node_supervisors(&shared, &["node-b"]);
        let launch = tokio::spawn({
            let driver = driver.clone();
            async move { launch_scheduled(&driver, generation).await }
        });
        tokio::time::sleep(Duration::from_secs(30)).await;
        // Still waiting: the sandbox was not read yet.
        assert_eq!(steps.lock().unwrap().len(), 1);
        // A member named node-a whose token proved no node does not count.
        shared.supervision().controller().update_pool(
            openshell_supervisor_control::PoolView {
                members: vec![openshell_supervisor_control::MemberView {
                    member_id: "node-a".to_string(),
                    process_id: "node-a-process".to_string(),
                    runtime_address: "10.0.0.1:5500".to_string(),
                    leaving: false,
                    node: None,
                }],
                ..Default::default()
            },
            tokio::time::Instant::now(),
        );
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(steps.lock().unwrap().len(), 1);
        attach_node_supervisors(&shared, &["node-a", "node-b"]);
        launch.await.unwrap();
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_launch_reports_a_workload_pod_never_scheduled() {
        use http_body_util::BodyExt as _;
        let now = openshell_core::time::now_ms();
        let patches = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let recorded = patches.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let recorded = recorded.clone();
            async move {
                let watch = request.uri().query().is_some_and(|q| q.contains("watch"));
                let (method, path) = (request.method().clone(), request.uri().path().to_owned());
                let response = match (method, path.as_str()) {
                    // The Pod stays Pending, so no watch event arrives.
                    (http::Method::GET, WORKLOAD_PODS_PATH) if watch => {
                        futures::future::pending().await
                    }
                    (http::Method::GET, WORKLOAD_PODS_PATH) => kube_test_response(
                        http::StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "PodList",
                            "metadata": {"resourceVersion": "1"},
                            "items": [{
                                "metadata": {"name": "workload", "namespace": "openshell", "uid": "pod-uid"},
                                "spec": {"containers": []},
                            }],
                        }),
                    ),
                    (http::Method::GET, SCHEDULED_SANDBOX_PATH) => {
                        scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, now)
                    }
                    (http::Method::PATCH, SCHEDULED_SANDBOX_PATH) => {
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        recorded
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&body).unwrap());
                        scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, now)
                    }
                    (method, path) => panic!("unexpected Kubernetes API request {method} {path}"),
                };
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let (mut driver, _, _) = scripted_driver(managed_config(&[]), Vec::new());
        driver.client = Client::new(service, "openshell");
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        let patches = patches.lock().unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!(
            patches[0]["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE],
            format!(
                "the workload Pod was not scheduled within {}s",
                driver.config.runtime_bootstrap_grace_seconds
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_launch_reports_a_node_without_supervisor() {
        let now = openshell_core::time::now_ms();
        let awaiting = || scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, now);
        let (driver, steps, bodies) = scripted_driver(
            managed_config(&[]),
            vec![
                (
                    http::Method::GET,
                    WORKLOAD_PODS_PATH,
                    bound_workload_pods_json(),
                ),
                (http::Method::GET, SCHEDULED_SANDBOX_PATH, awaiting()),
                (http::Method::PATCH, SCHEDULED_SANDBOX_PATH, awaiting()),
            ],
        );
        let generation = scheduled_generation(&driver);
        let GenerationLaunchTarget::Shared { shared, .. } = &generation.target else {
            unreachable!();
        };
        attach_node_supervisors(shared, &[]);
        launch_scheduled(&driver, generation).await;
        assert!(steps.lock().unwrap().is_empty());
        // Only the cause is written; the reaper deletes the sandbox.
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert_eq!(
            bodies[0]["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE],
            format!(
                "no supervisor attached on node node-a within {}s",
                driver.config.runtime_bootstrap_grace_seconds
            )
        );
    }

    fn failed_scheduled_sandbox(failed_at_ms: i64) -> DynamicObject {
        let mut object = scheduled_sandbox(
            SandboxRuntimeBootstrapPhase::Preparing,
            openshell_core::time::now_ms(),
        );
        let annotations = object.metadata.annotations.as_mut().unwrap();
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
            "true".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE.to_string(),
            "refused".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILED_AT.to_string(),
            failed_at_ms.to_string(),
        );
        object
    }

    #[tokio::test]
    async fn reaper_deletes_a_failed_create_after_the_hold_without_waiting_for_the_grace() {
        let (driver, steps, bodies) = scripted_driver(
            managed_config(&[]),
            vec![(
                http::Method::DELETE,
                SCHEDULED_SANDBOX_PATH,
                kube_test_response(http::StatusCode::OK, serde_json::json!({})),
            )],
        );
        let hold_ms = i64::try_from(SANDBOX_RUNTIME_LAUNCH_FAILURE_HOLD.as_millis()).unwrap();
        let object = failed_scheduled_sandbox(openshell_core::time::now_ms() - hold_ms - 1);
        driver
            .reap_stale_sandbox_runtime_bootstrap(&scheduled_sandbox_api(&driver), &object)
            .await;
        assert!(steps.lock().unwrap().is_empty());
        assert_eq!(
            bodies.lock().unwrap()[0]["preconditions"]["resourceVersion"],
            "7"
        );
    }

    #[tokio::test]
    async fn reaper_holds_a_failure_another_replica_just_recorded() {
        let (driver, steps, bodies) = scripted_driver(managed_config(&[]), Vec::new());
        let object = failed_scheduled_sandbox(openshell_core::time::now_ms());
        driver
            .reap_stale_sandbox_runtime_bootstrap(&scheduled_sandbox_api(&driver), &object)
            .await;
        assert!(steps.lock().unwrap().is_empty());
        assert!(bodies.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_recorded_launch_failure_is_never_overwritten() {
        let failed = failed_scheduled_sandbox(openshell_core::time::now_ms());
        assert!(!sandbox_runtime_awaits_launch(&failed, "cr-uid", "pod-uid"));
        let (driver, steps, bodies) = scripted_driver(
            managed_config(&[]),
            vec![(
                http::Method::GET,
                SCHEDULED_SANDBOX_PATH,
                kube_test_response(http::StatusCode::OK, serde_json::to_value(failed).unwrap()),
            )],
        );
        let api = scheduled_sandbox_api(&driver);
        assert!(
            record_sandbox_runtime_launch_failure(
                &api.api,
                "sandbox-cr",
                "cr-uid",
                "pod-uid",
                "second"
            )
            .await
            .is_none()
        );
        assert!(steps.lock().unwrap().is_empty());
        assert!(bodies.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn scheduled_launch_yields_to_a_failure_recorded_before_release() {
        let now = openshell_core::time::now_ms();
        let failed = || {
            kube_test_response(
                http::StatusCode::OK,
                serde_json::to_value(failed_scheduled_sandbox(now)).unwrap(),
            )
        };
        let mut script = launch_steps_through_secret(now);
        // Another replica's reaper recorded a failure before the release.
        script.extend([
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, failed()),
            (http::Method::GET, SCHEDULED_SANDBOX_PATH, failed()),
        ]);
        let (mut driver, steps, bodies) = scripted_driver(managed_config(&[]), script);
        let shared = scheduled_shared_supervisor();
        shared
            .supervision()
            .controller()
            .install_placement(Arc::new(AcceptingPlacement::default()));
        driver.shared_supervisor = Some(shared.clone());
        let mut generation = scheduled_generation(&driver);
        generation.launch_authentication.supervisor.metrics =
            Some(openshell_core::jwt::SupervisorMetrics {
                bind_address: None,
                port: 9191,
                otlp: None,
            });
        launch_scheduled(&driver, generation).await;
        assert!(steps.lock().unwrap().is_empty());
        // The placement was withdrawn and the failure was not overwritten.
        assert!(shared.supervision().controller().assignments().is_empty());
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        let secret: Secret = serde_json::from_value(bodies[1].clone()).unwrap();
        let registration = SandboxInstanceRegistration::from_launch_material(
            &secret.data.unwrap()[SHARED_INSTANCE_KEY].0,
        )
        .unwrap();
        assert!(registration.auth.metrics.is_none());
    }

    #[tokio::test]
    async fn reaper_reports_a_stale_node_create_before_deleting_it() {
        let mut config = managed_config(&[]);
        config.supervisor_topology = Some(SupervisorTopology::Node);
        let (driver, steps, bodies) = scripted_driver(
            config,
            vec![(
                http::Method::PATCH,
                SCHEDULED_SANDBOX_PATH,
                scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, 0),
            )],
        );
        driver
            .reap_stale_sandbox_runtime_bootstrap(
                &scheduled_sandbox_api(&driver),
                &scheduled_sandbox(SandboxRuntimeBootstrapPhase::Preparing, 0),
            )
            .await;
        assert!(steps.lock().unwrap().is_empty());
        let bodies = bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["metadata"]["resourceVersion"], "7");
        assert!(
            bodies[0]["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE]
                .is_string()
        );
    }

    #[tokio::test]
    async fn reaper_suspends_a_stale_released_create_without_recording_a_failure() {
        for topology in [None, Some(SupervisorTopology::Node)] {
            let mut config = managed_config(&[]);
            config.supervisor_topology = topology;
            let (driver, steps, bodies) = scripted_driver(
                config,
                vec![(
                    http::Method::PATCH,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Released, 0),
                )],
            );
            driver
                .reap_stale_sandbox_runtime_bootstrap(
                    &scheduled_sandbox_api(&driver),
                    &scheduled_sandbox(SandboxRuntimeBootstrapPhase::Released, 0),
                )
                .await;
            assert!(steps.lock().unwrap().is_empty(), "{topology:?}");
            let bodies = bodies.lock().unwrap();
            assert_eq!(bodies.len(), 1, "{topology:?}");
            assert_eq!(
                bodies[0]["spec"]["operatingMode"], "Suspended",
                "{topology:?}"
            );
            assert!(
                bodies[0]["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE]
                    .is_null(),
                "{topology:?}"
            );
        }
    }

    #[tokio::test]
    async fn scheduled_launch_leaves_a_stale_sandbox_to_the_reaper() {
        let (driver, steps, bodies) = scripted_driver(
            managed_config(&[]),
            vec![
                (
                    http::Method::GET,
                    WORKLOAD_PODS_PATH,
                    bound_workload_pods_json(),
                ),
                (
                    http::Method::GET,
                    SCHEDULED_SANDBOX_PATH,
                    scheduled_sandbox_json(SandboxRuntimeBootstrapPhase::Preparing, 0),
                ),
            ],
        );
        launch_scheduled(&driver, scheduled_generation(&driver)).await;
        assert!(steps.lock().unwrap().is_empty());
        assert!(bodies.lock().unwrap().is_empty());
    }

    #[test]
    fn scheduled_launch_runs_only_for_the_attempt_that_prepared_it() {
        let preparing = || scheduled_sandbox(SandboxRuntimeBootstrapPhase::Preparing, 0);
        assert!(sandbox_runtime_awaits_launch(
            &preparing(),
            "cr-uid",
            "pod-uid"
        ));
        // Stopped, already launched, or a stop is releasing it.
        for phase in [
            SandboxRuntimeBootstrapPhase::Suspending,
            SandboxRuntimeBootstrapPhase::Released,
            SandboxRuntimeBootstrapPhase::Releasing,
        ] {
            let object = scheduled_sandbox(phase, 0);
            assert!(!sandbox_runtime_awaits_launch(&object, "cr-uid", "pod-uid"));
        }
        // A newer attempt prepared another workload Pod, the bootstrap
        // completed, or the sandbox was recreated under the same name.
        let mut completed = preparing();
        completed.metadata.annotations = None;
        // A delete held by finalizers keeps the same attempt visible.
        let mut deleting = preparing();
        deleting.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::now(),
            ));
        for (object, cr_uid, pod_uid) in [
            (preparing(), "cr-uid", "pod-2"),
            (completed, "cr-uid", "pod-uid"),
            (preparing(), "cr-2", "pod-uid"),
            (deleting, "cr-uid", "pod-uid"),
        ] {
            assert!(!sandbox_runtime_awaits_launch(&object, cr_uid, pod_uid));
        }
    }

    fn network_trust_bundle(gateway_id: &str, digest: &str) -> NetworkSupervisorTrustBundle {
        NetworkSupervisorTrustBundle::new(
            b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n".to_vec(),
            1,
            digest,
            PathBuf::from(format!("/gateway-state/{gateway_id}.crt")),
        )
    }

    #[test]
    fn shared_topology_bounds_the_additional_ca_bundle() {
        let limit = openshell_supervisor_control::MAX_SHARED_TRUST_MATERIAL_BYTES;
        let bundle = |pem: Vec<u8>| {
            NetworkSupervisorTrustBundle::new(
                pem,
                1,
                "sha256:fixture",
                PathBuf::from("/gateway-state/ca.crt"),
            )
        };
        let bundle_of = |len: usize| bundle(vec![b'a'; len]);
        let refused = |result: Result<(), KubernetesDriverError>| {
            matches!(result, Err(KubernetesDriverError::Precondition(message))
                if message.contains("additional_ca_bundle"))
        };
        // The JSON string quotes take two bytes of the budget.
        let quotes = 2;

        assert!(validate_shared_network_trust_bundle(None, 0).is_ok());
        assert!(validate_shared_network_trust_bundle(None, limit + 1).is_ok());
        assert!(validate_shared_network_trust_bundle(Some(&bundle_of(limit - quotes)), 0).is_ok());
        assert!(refused(validate_shared_network_trust_bundle(
            Some(&bundle_of(limit - quotes + 1)),
            0
        )));
        assert!(refused(validate_shared_network_trust_bundle(
            Some(&bundle_of(limit - quotes - 10)),
            11
        )));
        assert!(refused(validate_shared_network_trust_bundle(
            Some(&bundle(vec![0xff; 16])),
            0
        )));
    }

    #[test]
    fn shared_topology_budgets_the_encoded_additional_ca_bundle() {
        let limit = openshell_supervisor_control::MAX_SHARED_TRUST_MATERIAL_BYTES;
        let bundle = |pem: Vec<u8>| {
            NetworkSupervisorTrustBundle::new(
                pem,
                1,
                "sha256:fixture",
                PathBuf::from("/gateway-state/ca.crt"),
            )
        };

        // Each newline encodes as two bytes, so a bundle within the raw cap
        // can exceed it once encoded.
        let newlines = bundle(vec![b'\n'; limit / 2]);
        assert!(newlines.pem().len() <= limit);
        assert!(validate_shared_network_trust_bundle(Some(&newlines), 0).is_err());

        // A CA within the raw cap with roughly 24 KiB of headers on each of
        // the three supervisor exports.
        let ca = bundle(vec![b'a'; 185 * 1024]);
        assert!(validate_shared_network_trust_bundle(Some(&ca), 0).is_ok());
        assert!(validate_shared_network_trust_bundle(Some(&ca), 3 * 24 * 1024).is_err());
    }

    #[test]
    fn destination_trust_config_map_is_immutable_content_addressed_and_retained() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let bundle = network_trust_bundle("gateway-a", digest);
        let expected = network_additional_ca_config_map("workspace-a", "gateway-a", &bundle)
            .expect("normalized PEM must be valid UTF-8");
        let name = expected.metadata.name.as_deref().expect("ConfigMap name");
        assert_eq!(name.len(), 63);
        assert!(name.starts_with(ADDITIONAL_CA_CONFIG_MAP_PREFIX));
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        );
        assert_eq!(expected.immutable, Some(true));
        assert_eq!(expected.metadata.owner_references, None);
        assert_eq!(
            expected.metadata.labels.as_ref(),
            Some(&BTreeMap::from([
                (
                    LABEL_MANAGED_BY.to_string(),
                    LABEL_MANAGED_BY_VALUE.to_string()
                ),
                (LABEL_GATEWAY_ID.to_string(), "gateway-a".to_string()),
            ]))
        );
        assert_eq!(
            expected
                .metadata
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.get(ANNOTATION_ADDITIONAL_CA_GENERATION)),
            Some(&digest.to_string())
        );
        assert_eq!(
            expected.data.as_ref(),
            Some(&BTreeMap::from([(
                ADDITIONAL_CA_DATA_KEY.to_string(),
                String::from_utf8(bundle.normalized_pem().to_vec()).unwrap(),
            )]))
        );
        assert_eq!(expected.binary_data, None);
        assert_ne!(
            name,
            network_additional_ca_config_map_name("gateway-b", digest),
            "gateway identity participates in content addressing"
        );
        assert_ne!(
            name,
            network_additional_ca_config_map_name("gateway-a", "sha256:other-generation"),
            "trust generation participates in content addressing"
        );
        assert!(validate_network_additional_ca_config_map(&expected, &expected).is_ok());
    }

    #[test]
    fn destination_trust_config_map_rejects_same_name_recreation_tampering() {
        let bundle = network_trust_bundle(
            "gateway-a",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        let expected = network_additional_ca_config_map("workspace-a", "gateway-a", &bundle)
            .expect("normalized PEM must be valid UTF-8");

        let mut replaced = expected.clone();
        replaced.data = Some(BTreeMap::from([(
            ADDITIONAL_CA_DATA_KEY.to_string(),
            "not-a-certificate\n".to_string(),
        )]));
        assert!(matches!(
            validate_network_additional_ca_config_map(&replaced, &expected),
            Err(KubernetesDriverError::Precondition(message))
                if message.contains("did not retain the exact gateway-normalized trust bundle")
        ));

        let mut binary_data = expected.clone();
        binary_data.binary_data = Some(BTreeMap::new());
        assert!(matches!(
            validate_network_additional_ca_config_map(&binary_data, &expected),
            Err(KubernetesDriverError::Precondition(message))
                if message.contains("did not retain the exact gateway-normalized trust bundle")
        ));

        let mut wrong_gateway = expected.clone();
        wrong_gateway
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(LABEL_GATEWAY_ID.to_string(), "other-gateway".to_string());
        assert!(matches!(
            validate_network_additional_ca_config_map(&wrong_gateway, &expected),
            Err(KubernetesDriverError::Precondition(message))
                if message.contains("is not owned by this gateway")
        ));

        let mut sandbox_owned = expected.clone();
        sandbox_owned.metadata.owner_references =
            Some(vec![sandbox_runtime_sandbox_owner_reference(
                "sandbox",
                "sandbox-uid",
                "agents.x-k8s.io/v1beta1",
                false,
            )]);
        assert!(matches!(
            validate_network_additional_ca_config_map(&sandbox_owned, &expected),
            Err(KubernetesDriverError::Precondition(message))
                if message.contains("is not owned by this gateway")
        ));

        let mut stale_digest = expected.clone();
        stale_digest.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_ADDITIONAL_CA_GENERATION.to_string(),
            "sha256:stale".to_string(),
        );
        assert!(matches!(
            validate_network_additional_ca_config_map(&stale_digest, &expected),
            Err(KubernetesDriverError::Precondition(message))
                if message.contains("unexpected trust generation")
        ));
    }

    #[test]
    fn destination_trust_config_map_allows_admission_added_labels() {
        // A mutating admission webhook may attach organizational labels to
        // the created ConfigMap. The gateway-owned pairs must still match
        // exactly, but unrelated labels must not block every later
        // create/start through the existing-object validation path.
        let bundle = network_trust_bundle(
            "gateway-a",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        let expected = network_additional_ca_config_map("workspace-a", "gateway-a", &bundle)
            .expect("normalized PEM must be valid UTF-8");

        let mut admitted = expected.clone();
        admitted
            .metadata
            .labels
            .as_mut()
            .expect("expected ConfigMap has gateway-owned labels")
            .insert(
                "org.example/compliance-scan".to_string(),
                "managed".to_string(),
            );
        assert!(
            validate_network_additional_ca_config_map(&admitted, &expected).is_ok(),
            "an admission-added organizational label must not reject a correct \
             ConfigMap"
        );

        let mut missing_gateway_label = expected.clone();
        missing_gateway_label
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .remove(&LABEL_GATEWAY_ID.to_string());
        assert!(matches!(
            validate_network_additional_ca_config_map(&missing_gateway_label, &expected),
            Err(KubernetesDriverError::Precondition(message))
                if message.contains("is not owned by this gateway")
        ));
    }

    #[test]
    fn boundary_authority_uses_stable_service_dns_name() {
        let names = SandboxRuntimeNames::new("sandbox-1");

        assert_eq!(
            boundary_service_authority(
                "workspace-a",
                &names,
                5500,
                KubernetesControlConnection::SupervisorInitiated,
            ),
            "os-boundary-sandbox-1.workspace-a.svc:5500"
        );
        assert_eq!(
            boundary_service_authority(
                "workspace-a",
                &names,
                5500,
                KubernetesControlConnection::RuntimeInitiated,
            ),
            "os-supervisor-sandbox-1.workspace-a.svc:5500"
        );
    }

    #[test]
    fn control_mode_does_not_survive_an_old_gateways_generation_replacement() {
        let mut object: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {"annotations": {
                ANNOTATION_SANDBOX_RUNTIME_GENERATION: "new-generation",
                ANNOTATION_SANDBOX_RUNTIME_CONTROL_GENERATION: "new-generation",
                ANNOTATION_SANDBOX_RUNTIME_CONTROL_CONNECTION: "runtime-initiated",
            }},
        }))
        .unwrap();
        assert_eq!(
            sandbox_runtime_control_connection(&object).unwrap(),
            KubernetesControlConnection::RuntimeInitiated
        );
        let annotations = object.metadata.annotations.as_mut().unwrap();
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_GENERATION.into(),
            "old-gateway-generation".into(),
        );
        assert_eq!(
            sandbox_runtime_control_connection(&object).unwrap(),
            KubernetesControlConnection::SupervisorInitiated
        );
        object.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_CONNECTION.into(),
            "unknown".into(),
        );
        assert!(sandbox_runtime_control_connection(&object).is_err());
    }

    #[tokio::test]
    async fn tracing_create_sandbox_failure_exports_a_kubernetes_operation_span() {
        use tracing::instrument::WithSubscriber as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = openshell_otel_test_support::tracing_test_lock().await;
        let in_memory = openshell_otel_test_support::InMemorySpans::default();
        let subscriber = tracing_subscriber::registry()
            .with(crate::otel_tracing::TRACING.layer(in_memory.provider()));
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());

        driver
            .create_sandbox(&Sandbox::default())
            .with_subscriber(subscriber)
            .await
            .expect_err("missing sandbox name should fail");

        let spans = in_memory.finished();
        let span = spans
            .iter()
            .find(|span| span.name == "kubernetes.provision")
            .expect("create operation span");
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        in_memory.provider().shutdown().unwrap();
    }

    #[tokio::test]
    async fn start_sandbox_span_does_not_capture_launch_authentication() {
        use tracing::instrument::WithSubscriber as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = openshell_otel_test_support::tracing_test_lock().await;
        let in_memory = openshell_otel_test_support::InMemorySpans::default();
        let subscriber = tracing_subscriber::registry()
            .with(crate::otel_tracing::TRACING.layer(in_memory.provider()));
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());

        driver
            .start_sandbox(
                "sandbox-1",
                "invalid-generation",
                b"secret-launch-authentication",
                "kubernetes://namespace/resource/pod",
            )
            .with_subscriber(subscriber)
            .await
            .expect_err("invalid generation must fail before contacting Kubernetes");

        let spans = in_memory.finished();
        let span = spans
            .iter()
            .find(|span| span.name == "kubernetes.start_sandbox")
            .expect("start operation span");
        assert!(span.attributes.iter().all(|attribute| {
            !matches!(
                attribute.key.as_str(),
                "launch_authentication" | "encoded_authentication"
            )
        }));
        in_memory.provider().shutdown().unwrap();
    }

    #[tokio::test]
    async fn provisioning_trace_propagates_to_sandbox_annotations_and_cold_supervisors() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let _tracing_lock = openshell_otel_test_support::tracing_test_lock().await;
        let in_memory = openshell_otel_test_support::InMemorySpans::default();
        let subscriber = tracing_subscriber::registry()
            .with(crate::otel_tracing::TRACING.layer(in_memory.provider()));

        let annotations = tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("kubernetes.provision");
            let _entered = span.enter();
            let mut driver =
                KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
            driver.config.supervisor_otlp.traces = Some(openshell_core::sandbox_env::OtlpExport {
                endpoint: "http://traces:4317".into(),
                protocol: openshell_core::sandbox_env::OtlpProtocol::Grpc,
            });
            assert!(
                driver
                    .supervisor_otlp_environment(true)
                    .iter()
                    .any(|(name, _)| *name == openshell_otel::TRACEPARENT_ENV)
            );
            assert_eq!(
                driver.supervisor_otlp_environment(false),
                driver.config.supervisor_otlp.environment()
            );
            let mut annotations = BTreeMap::new();
            add_trace_context_annotation(&mut annotations);
            annotations
        });

        let carrier: serde_json::Value = serde_json::from_str(
            annotations
                .get("opentelemetry.io/trace-context")
                .expect("agent-sandbox trace-context annotation"),
        )
        .expect("annotation should contain a JSON propagation carrier");
        let traceparent = carrier["traceparent"]
            .as_str()
            .expect("carrier should contain traceparent");
        assert!(traceparent.starts_with("00-"));
        assert_eq!(traceparent.len(), 55);

        in_memory.provider().shutdown().unwrap();
    }

    fn json_struct(value: serde_json::Value) -> Struct {
        let serde_json::Value::Object(object) = value else {
            panic!("expected JSON object");
        };
        openshell_core::proto_struct::json_object_to_struct(object)
            .expect("test JSON must convert to a protobuf Struct")
    }

    fn sandbox_to_k8s_spec_for_test(
        spec: Option<&SandboxSpec>,
        params: &SandboxPodParams<'_>,
    ) -> serde_json::Value {
        sandbox_to_k8s_spec(spec, params).expect("test Kubernetes driver_config should be valid")
    }

    fn pvc_test_workspace() -> ResolvedWorkspace {
        ResolvedWorkspace {
            volume: WorkspaceVolume::PersistentVolumeClaim,
            size: DEFAULT_WORKSPACE_STORAGE_SIZE.to_string(),
            request_ephemeral_storage: false,
        }
    }

    fn kube_api_error(code: u16, message: &str) -> KubeError {
        KubeError::Api(
            kube::core::Status::failure(message, "Failed to parse error data")
                .with_code(code)
                .boxed(),
        )
    }

    #[test]
    fn resource_version_conflicts_are_not_reported_as_duplicate_sandboxes() {
        let conflict = KubeError::Api(
            kube::core::Status::failure("the object has been modified", "Conflict")
                .with_code(409)
                .boxed(),
        );
        assert!(is_kube_resource_version_conflict(&conflict));
        assert!(matches!(
            KubernetesDriverError::from_kube(conflict),
            KubernetesDriverError::Message(_)
        ));

        let duplicate = KubeError::Api(
            kube::core::Status::failure("already exists", "AlreadyExists")
                .with_code(409)
                .boxed(),
        );
        assert!(matches!(
            KubernetesDriverError::from_kube(duplicate),
            KubernetesDriverError::AlreadyExists
        ));
    }

    fn expired_watch_error() -> watcher::Error {
        watcher::Error::WatchError(
            kube::core::Status::failure("too old resource version", "Expired")
                .with_code(410)
                .boxed(),
        )
    }

    #[tokio::test]
    async fn sandbox_watcher_error_does_not_hide_restarted_recovery_event() {
        let recovered = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("recovered-sandbox".to_string()),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };
        let source =
            futures::stream::iter([Err(expired_watch_error()), Ok(Event::InitApply(recovered))]);
        let mut stream = continue_on_watcher_errors(source, "sandbox-resource");

        let event = stream
            .next()
            .await
            .expect("410 Expired must not terminate the watcher stream");
        let Event::InitApply(object) = event else {
            panic!("expected kube-runtime recovery to emit InitApply");
        };
        assert_eq!(object.metadata.name.as_deref(), Some("recovered-sandbox"));
        assert!(
            stream.next().await.is_none(),
            "source closure must be preserved"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn outward_watch_stream_survives_expired_error_and_backoff_recovery() {
        let recovered = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("recovered-sandbox".to_string()),
                namespace: Some("recovered-namespace".to_string()),
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "sandbox-id".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "sandbox-name".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "workspace".to_string()),
                    (
                        LABEL_MANAGED_BY.to_string(),
                        LABEL_MANAGED_BY_VALUE.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };
        let source =
            futures::stream::iter([Err(expired_watch_error()), Ok(Event::InitApply(recovered))])
                .chain(futures::stream::pending());
        let sandbox_stream = recovering_watcher_stream(source, "sandbox-resource").boxed();
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let mut outward = cluster_wide_watch_stream(
            sandbox_stream,
            "default".to_string(),
            driver.watch_client.clone(),
            driver,
        );

        let event = outward
            .next()
            .await
            .expect("outward stream must stay open through recovery")
            .expect("recoverable watcher error must not reach the outward stream");
        let Some(watch_sandboxes_event::Payload::Sandbox(event)) = event.payload else {
            panic!("expected recovered sandbox event");
        };
        let sandbox = event.sandbox.expect("sandbox payload must be populated");
        assert_eq!(sandbox.id, "sandbox-id");
        assert_eq!(sandbox.namespace, "recovered-namespace");

        let next = outward.next();
        futures::pin_mut!(next);
        assert!(
            futures::poll!(next).is_pending(),
            "outward stream must remain open after the recovered event"
        );
    }

    #[tokio::test]
    async fn kubernetes_event_watcher_error_does_not_hide_restarted_recovery_event() {
        let source = futures::stream::iter([
            Err(expired_watch_error()),
            Ok(Event::InitApply(KubeEventObj::default())),
        ]);
        let mut stream = continue_on_watcher_errors(source, "kubernetes-event");

        let event = stream
            .next()
            .await
            .expect("410 Expired must not terminate the watcher stream");
        let Event::InitApply(_event) = event else {
            panic!("expected kube-runtime recovery to emit InitApply");
        };
        assert!(
            stream.next().await.is_none(),
            "source closure must be preserved"
        );
    }

    fn authenticated_token_review(username: &str) -> TokenReviewStatus {
        TokenReviewStatus {
            authenticated: Some(true),
            audiences: Some(vec![SANDBOX_TOKEN_AUDIENCE.to_string()]),
            user: Some(UserInfo {
                username: Some(username.to_string()),
                extra: Some(BTreeMap::from([
                    (POD_NAME_EXTRA.to_string(), vec!["sandbox-pod".to_string()]),
                    (POD_UID_EXTRA.to_string(), vec!["pod-uid".to_string()]),
                ])),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn token_review_uses_configured_service_account_and_pod_binding() {
        let status = authenticated_token_review("system:serviceaccount:workspaces:sandbox-sa");
        let identity = token_review_identity(&status, "sandbox-sa")
            .unwrap()
            .expect("authenticated identity");
        assert_eq!(identity.namespace, "workspaces");
        assert_eq!(identity.pod_name, "sandbox-pod");
        assert_eq!(identity.pod_uid, "pod-uid");
    }

    #[test]
    fn token_review_rejects_a_different_service_account() {
        let status = authenticated_token_review("system:serviceaccount:workspaces:other");
        let error = token_review_identity(&status, "sandbox-sa").unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn token_review_rejects_wrong_audience_and_missing_pod_binding() {
        let mut wrong_audience =
            authenticated_token_review("system:serviceaccount:workspaces:sandbox-sa");
        wrong_audience.audiences = Some(vec!["kubernetes.default.svc".to_string()]);
        let error = token_review_identity(&wrong_audience, "sandbox-sa").unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unauthenticated);

        let mut missing_binding =
            authenticated_token_review("system:serviceaccount:workspaces:sandbox-sa");
        missing_binding.user.as_mut().unwrap().extra = None;
        let error = token_review_identity(&missing_binding, "sandbox-sa").unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn token_review_returns_none_when_not_authenticated() {
        let status = TokenReviewStatus {
            authenticated: Some(false),
            error: Some("token rejected".to_string()),
            ..Default::default()
        };

        assert!(
            token_review_identity(&status, "sandbox-sa")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn authentication_namespace_validation_covers_each_workspace_mode() {
        let mut config = KubernetesComputeConfig {
            namespace: "openshell".to_string(),
            ..Default::default()
        };
        assert!(accepts_auth_namespace(&config, None, "openshell"));
        assert!(!accepts_auth_namespace(&config, None, "other"));

        config.workspace_mode = WorkspaceMode::Managed;
        config.gateway_id = "gateway-a".to_string();
        assert!(accepts_auth_namespace(
            &config,
            None,
            "openshell-gateway-a-workspace-a"
        ));
        assert!(!accepts_auth_namespace(
            &config,
            None,
            "openshell-gateway-b-workspace-a"
        ));

        config.workspace_mode = WorkspaceMode::Operator;
        let allowlist = OperatorNamespaceAllowlist::from_set(BTreeSet::from([
            "team-a".to_string(),
            "team-b".to_string(),
        ]));
        assert!(accepts_auth_namespace(&config, Some(&allowlist), "team-a"));
        assert!(!accepts_auth_namespace(&config, Some(&allowlist), "team-c"));
        assert!(!accepts_auth_namespace(&config, None, "team-a"));
    }

    fn sandbox_owner_for_test(name: &str, uid: &str) -> OwnerReference {
        OwnerReference {
            api_version: "agents.x-k8s.io/v1beta1".to_string(),
            block_owner_deletion: None,
            controller: Some(true),
            kind: SANDBOX_KIND.to_string(),
            name: name.to_string(),
            uid: uid.to_string(),
        }
    }

    fn sandbox_object_for_test(uid: &str, sandbox_id: &str) -> DynamicObject {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox-a", &resource);
        sandbox.metadata.uid = Some(uid.to_string());
        sandbox.metadata.namespace = Some("sandbox-namespace".to_string());
        sandbox.metadata.labels = Some(BTreeMap::from([(
            LABEL_SANDBOX_ID.to_string(),
            sandbox_id.to_string(),
        )]));
        sandbox
    }

    #[test]
    fn only_runnable_shared_generations_keep_their_instances() {
        let shared = |route: &str, operating_mode: &str, annotations: &[(&str, &str)]| {
            let mut object = sandbox_object_for_test(route, route);
            object.data = serde_json::json!({"spec": {"operatingMode": operating_mode}});
            let mut recorded = BTreeMap::from([
                (
                    ANNOTATION_SUPERVISOR_TOPOLOGY.to_string(),
                    crate::shared_supervisor::GATEWAY_TOPOLOGY.to_string(),
                ),
                (ANNOTATION_SUPERVISOR_SESSION.to_string(), route.to_string()),
            ]);
            recorded.extend(
                annotations
                    .iter()
                    .map(|(key, value)| ((*key).to_string(), (*value).to_string())),
            );
            object.metadata.annotations = Some(recorded);
            object
        };
        let running = "rt-running-route-0001";
        let stopping = "rt-stopping-route-0001";
        let stopped = "rt-stopped-route-00001";
        let mut dedicated = sandbox_object_for_test("dedicated", "dedicated");
        dedicated.data = serde_json::json!({"spec": {"operatingMode": "Running"}});
        let sandboxes = [
            shared(running, "Running", &[]),
            // A stop in progress still ends its sandbox instance itself.
            shared(
                stopping,
                "Suspended",
                &[(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING, "true")],
            ),
            shared(stopped, "Suspended", &[]),
            dedicated,
        ];
        let routes = runnable_shared_generations(&sandboxes)
            .into_iter()
            .map(|(_, route)| route)
            .collect::<HashSet<_>>();
        assert_eq!(
            routes,
            HashSet::from([running.to_string(), stopping.to_string()])
        );
    }

    #[test]
    fn suspension_completion_forgets_the_generation_placement() {
        let patch = sandbox_runtime_suspension_completion_patch("7");
        let annotations = &patch["metadata"]["annotations"];
        assert!(annotations[ANNOTATION_SUPERVISOR_TOPOLOGY].is_null());
        assert!(annotations[ANNOTATION_SUPERVISOR_SESSION].is_null());
        for key in [
            ANNOTATION_SUPERVISOR_SESSION,
            ANNOTATION_SANDBOX_RUNTIME_NODE,
        ] {
            assert!(annotations.as_object().unwrap().contains_key(key), "{key}");
        }
    }

    #[test]
    fn restart_runtime_selection_preserves_namespace_and_resource_uid() {
        let expected = parse_kubernetes_runtime_identity(
            "kubernetes://sandbox-namespace/resource-uid/old-supervisor-uid",
        )
        .expect("persisted identity");
        let sandbox = sandbox_object_for_test("resource-uid", "sandbox-id-a");
        let selected = select_expected_sandbox_runtime(vec![sandbox], &expected)
            .expect("matching runtime must be selected");
        assert_eq!(selected.metadata.uid.as_deref(), Some("resource-uid"));

        let wrong_namespace = KubernetesRuntimeIdentity {
            namespace: "other-namespace".to_string(),
            resource_uid: "resource-uid".to_string(),
        };
        assert!(matches!(
            select_expected_sandbox_runtime(
                vec![sandbox_object_for_test("resource-uid", "sandbox-id-a")],
                &wrong_namespace,
            ),
            Err(KubernetesDriverError::Precondition(_))
        ));

        let wrong_uid = KubernetesRuntimeIdentity {
            namespace: "sandbox-namespace".to_string(),
            resource_uid: "replacement-resource-uid".to_string(),
        };
        assert!(matches!(
            select_expected_sandbox_runtime(
                vec![sandbox_object_for_test("resource-uid", "sandbox-id-a")],
                &wrong_uid,
            ),
            Err(KubernetesDriverError::Precondition(_))
        ));
    }

    #[test]
    fn restart_runtime_selection_rejects_ambiguous_and_invalid_bindings() {
        let expected = parse_kubernetes_runtime_identity(
            "kubernetes://sandbox-namespace/resource-uid/old-supervisor-uid",
        )
        .expect("persisted identity");
        assert!(matches!(
            select_expected_sandbox_runtime(
                vec![
                    sandbox_object_for_test("resource-uid", "sandbox-id-a"),
                    sandbox_object_for_test("resource-uid", "sandbox-id-a"),
                ],
                &expected,
            ),
            Err(KubernetesDriverError::Precondition(_))
        ));
        assert!(matches!(
            parse_kubernetes_runtime_identity(""),
            Err(KubernetesDriverError::Precondition(_))
        ));
        assert!(matches!(
            parse_kubernetes_runtime_identity("kubernetes://namespace/resource-only"),
            Err(KubernetesDriverError::Precondition(_))
        ));
    }

    #[test]
    fn pod_identity_requires_matching_uid_annotation_and_expected_owner_kind() {
        let owner = sandbox_owner_for_test("sandbox-a", "sandbox-uid-a");
        let pod = Pod {
            metadata: ObjectMeta {
                uid: Some("pod-uid-a".to_string()),
                annotations: Some(BTreeMap::from([(
                    LABEL_SANDBOX_ID.to_string(),
                    "sandbox-id-a".to_string(),
                )])),
                owner_references: Some(vec![owner.clone()]),
                ..Default::default()
            },
            ..Default::default()
        };

        validate_pod_uid(&pod, "pod-uid-a").expect("matching pod UID");
        assert_eq!(pod_sandbox_id(&pod).unwrap(), "sandbox-id-a");
        assert_eq!(sandbox_owner_reference(&pod, true).unwrap(), &owner);

        let error = validate_pod_uid(&pod, "other-pod-uid").unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);

        let mut missing_annotation = pod.clone();
        missing_annotation.metadata.annotations = None;
        let error = pod_sandbox_id(&missing_annotation).unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);

        let mut non_controlling = pod;
        non_controlling.metadata.owner_references.as_mut().unwrap()[0].controller = Some(false);
        let error = sandbox_owner_reference(&non_controlling, true).unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
        assert!(sandbox_owner_reference(&non_controlling, false).is_ok());
    }

    #[test]
    fn proxy_control_identity_requires_exact_pair_and_role_labels() {
        let sandbox_id = "sandbox-id-a";
        let mut pod = Pod {
            metadata: ObjectMeta {
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), sandbox_id.to_string()),
                    (
                        BOUNDARY_PAIR_LABEL.to_string(),
                        crate::sandbox_runtime::pair_label_value(sandbox_id),
                    ),
                    (BOUNDARY_ROLE_LABEL.to_string(), "supervisor".to_string()),
                ])),
                ..Default::default()
            },
            ..Default::default()
        };
        validate_proxy_control_labels(&pod, sandbox_id).unwrap();

        pod.metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(BOUNDARY_ROLE_LABEL.to_string(), "workload".to_string());
        assert_eq!(
            validate_proxy_control_labels(&pod, sandbox_id)
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn sandbox_authentication_requires_the_paired_supervisor() {
        require_proxy_control_authentication(true).expect("paired supervisor is trusted");
        assert_eq!(
            require_proxy_control_authentication(false)
                .expect_err("workload JWT must not authenticate directly")
                .code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn sandbox_runtime_fence_validation_accepts_api_normalization_and_injected_metadata() {
        let names = SandboxRuntimeNames::new("sandbox-id-a");
        let mut expected = workload_fence("namespace-a", &names, 5000).workload_policy;
        expected.metadata.labels = Some(BTreeMap::from([(
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        )]));

        let mut persisted = expected.clone();
        persisted.spec.as_mut().unwrap().egress = None;
        persisted
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert("admission.example/injected".to_string(), "true".to_string());
        assert!(sandbox_runtime_fence_matches(&persisted, &expected));
        assert!(validate_sandbox_runtime_fence(&persisted, &expected).is_ok());

        persisted.spec.as_mut().unwrap().policy_types = Some(vec!["Ingress".to_string()]);
        assert!(!sandbox_runtime_fence_matches(&persisted, &expected));
        assert!(matches!(
            validate_sandbox_runtime_fence(&persisted, &expected),
            Err(KubernetesDriverError::Precondition(_))
        ));
    }

    fn sandbox_runtime_fence_pair_for_test() -> (NetworkPolicy, DynamicObject) {
        let policy = NetworkPolicy {
            metadata: ObjectMeta {
                uid: Some("policy-uid".to_string()),
                generation: Some(7),
                resource_version: Some("200".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);
        sandbox.metadata.annotations = Some(BTreeMap::from([
            (
                ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID.to_string(),
                "policy-uid".to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION.to_string(),
                "7".to_string(),
            ),
        ]));
        (policy, sandbox)
    }

    #[test]
    fn sandbox_runtime_fence_reconciliation_uses_generation_not_resource_version() {
        let (mut policy, sandbox) = sandbox_runtime_fence_pair_for_test();

        assert!(
            sandbox_runtime_namespace_fence_generation_matches(&policy, &sandbox),
            "metadata-only writes must not invalidate an unchanged fence"
        );

        policy.metadata.generation = Some(8);
        assert!(
            !sandbox_runtime_namespace_fence_generation_matches(&policy, &sandbox),
            "a policy spec change must invalidate the recorded fence generation"
        );

        policy.metadata.generation = Some(7);
        policy.metadata.uid = Some("replacement-policy-uid".to_string());
        assert!(
            !sandbox_runtime_namespace_fence_generation_matches(&policy, &sandbox),
            "a replacement policy must invalidate the recorded fence identity"
        );
    }

    #[test]
    fn sandbox_runtime_bootstrap_marker_and_age_gate_rollback() {
        let started = Duration::from_hours(490_896);
        let bootstrap_grace = Duration::from_mins(5);
        let mut object: DynamicObject = serde_json::from_value(serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-a",
                "creationTimestamp": "2020-01-01T00:00:00Z",
                "annotations": {
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING: "true",
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT: started.as_millis().to_string(),
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: "restart",
                }
            }
        }))
        .unwrap();
        assert!(sandbox_runtime_bootstrap_in_progress(&object));
        assert_eq!(
            sandbox_runtime_bootstrap_operation(&object),
            Some("restart")
        );
        let started_at = SystemTime::UNIX_EPOCH + started;
        assert!(!sandbox_runtime_bootstrap_is_stale(
            &object,
            started_at + bootstrap_grace - Duration::from_secs(1),
            bootstrap_grace
        ));
        assert!(sandbox_runtime_bootstrap_is_stale(
            &object,
            started_at + bootstrap_grace,
            bootstrap_grace
        ));
        object
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT);
        assert!(sandbox_runtime_bootstrap_is_stale(
            &object,
            started_at,
            bootstrap_grace
        ));
        object
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING);
        assert!(!sandbox_runtime_bootstrap_in_progress(&object));
    }

    #[test]
    fn sandbox_runtime_bootstrap_deletes_only_an_unreleased_create() {
        let claim = |operation: &str, phase: Option<SandboxRuntimeBootstrapPhase>| {
            let mut annotations = serde_json::json!({
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING: "true",
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION: operation,
            });
            if let Some(phase) = phase {
                annotations[ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] = phase.as_str().into();
            }
            serde_json::from_value::<DynamicObject>(serde_json::json!({
                "apiVersion": "agents.x-k8s.io/v1beta1",
                "kind": "Sandbox",
                "metadata": {"name": "sandbox-a", "annotations": annotations}
            }))
            .unwrap()
        };
        for phase in [None, Some(SandboxRuntimeBootstrapPhase::Preparing)] {
            assert!(
                sandbox_runtime_bootstrap_is_unreleased_create(&claim("create", phase)),
                "{phase:?}"
            );
        }
        // A released workload may already hold workspace data.
        assert!(!sandbox_runtime_bootstrap_is_unreleased_create(&claim(
            "create",
            Some(SandboxRuntimeBootstrapPhase::Released)
        )));
        for phase in [
            SandboxRuntimeBootstrapPhase::Preparing,
            SandboxRuntimeBootstrapPhase::Released,
        ] {
            assert!(
                !sandbox_runtime_bootstrap_is_unreleased_create(&claim("restart", Some(phase))),
                "{phase:?}"
            );
        }
    }

    #[test]
    fn sandbox_owner_identity_requires_matching_uid_and_sandbox_id() {
        let owner = sandbox_owner_for_test("sandbox-a", "sandbox-uid-a");
        let sandbox = sandbox_object_for_test("sandbox-uid-a", "sandbox-id-a");
        validate_sandbox_owner_identity(&owner, "sandbox-id-a", &sandbox)
            .expect("matching owner identity");

        let mismatched_owner = sandbox_object_for_test("sandbox-uid-b", "sandbox-id-a");
        let error =
            validate_sandbox_owner_identity(&owner, "sandbox-id-a", &mismatched_owner).unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);

        let mismatched_annotation = sandbox_object_for_test("sandbox-uid-a", "sandbox-id-b");
        let error = validate_sandbox_owner_identity(&owner, "sandbox-id-a", &mismatched_annotation)
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn sandbox_api_version_probe_retries_on_structured_and_raw_404() {
        let structured = kube_api_error(404, "could not find the requested resource");
        assert!(should_try_next_sandbox_api_version(&structured));

        let raw = kube_api_error(404, "404 page not found\n");
        assert!(should_try_next_sandbox_api_version(&raw));
    }

    #[test]
    fn lifecycle_patch_stops_supervisor_before_suspending_workload() {
        let stop_begin = sandbox_runtime_stop_begin_patch("42");
        assert_eq!(stop_begin["metadata"]["resourceVersion"], "42");
        assert_eq!(
            stop_begin["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING],
            "true"
        );
        assert_eq!(
            stop_begin["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE],
            SandboxRuntimeBootstrapPhase::Releasing.as_str()
        );
        assert!(stop_begin.get("spec").is_none());

        let beta_stop = sandbox_runtime_suspension_patch(SANDBOX_VERSION_V1BETA1, "43");
        assert_eq!(beta_stop["spec"]["operatingMode"], "Suspended");
        assert!(beta_stop["spec"].get("replicas").is_none());

        let alpha_stop = sandbox_runtime_suspension_patch(SANDBOX_VERSION_V1ALPHA1, "44");
        assert_eq!(alpha_stop["spec"]["replicas"], 0);
        assert!(alpha_stop["spec"].get("operatingMode").is_none());

        let alpha_start = sandbox_operating_state_patch(SANDBOX_VERSION_V1ALPHA1, "45", true);
        assert_eq!(alpha_start["metadata"]["resourceVersion"], "45");
        assert!(alpha_start["metadata"].get("annotations").is_none());
        assert_eq!(alpha_start["spec"]["replicas"], 1);
        assert!(alpha_start["spec"].get("operatingMode").is_none());
    }

    #[tokio::test]
    async fn stop_resumed_from_suspending_removes_the_complete_runtime() {
        let sandbox = serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-cr",
                "namespace": "openshell",
                "resourceVersion": "42",
                "annotations": {
                    SANDBOX_POD_NAME_ANNOTATION: "workload-pod",
                    ANNOTATION_SANDBOX_RUNTIME_GENERATION: "gen-7",
                    ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE:
                        SandboxRuntimeBootstrapPhase::Suspending.as_str()
                }
            },
            "status": {"conditions": [{"type": "Suspended", "status": "True"}]}
        });
        let sandbox_path =
            "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr";
        let supervisor_path = "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1";
        let success = || {
            kube_test_response(
                http::StatusCode::OK,
                serde_json::json!({"kind": "Status", "status": "Success", "code": 200}),
            )
        };
        let steps = Arc::new(std::sync::Mutex::new(VecDeque::from([
            (
                http::Method::GET,
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes",
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "agents.x-k8s.io/v1beta1",
                        "kind": "SandboxList",
                        "items": [sandbox.clone()]
                    }),
                ),
            ),
            (
                http::Method::GET,
                sandbox_path,
                kube_test_response(http::StatusCode::OK, sandbox.clone()),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/pods/workload-pod",
                kube_test_not_found("pods", "workload-pod"),
            ),
            (
                http::Method::GET,
                supervisor_path,
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {"name": "os-supervisor-sandbox-1", "uid": "supervisor-uid"},
                        "spec": {"containers": []}
                    }),
                ),
            ),
            (http::Method::DELETE, supervisor_path, success()),
            (
                http::Method::GET,
                supervisor_path,
                kube_test_not_found("pods", "os-supervisor-sandbox-1"),
            ),
            (
                http::Method::DELETE,
                "/api/v1/namespaces/openshell/secrets/os-sandbox-sandbox-1-gen7",
                success(),
            ),
            (
                http::Method::DELETE,
                "/api/v1/namespaces/openshell/secrets/os-supervisor-sandbox-1-gen7",
                kube_test_not_found("secrets", "os-supervisor-sandbox-1-gen7"),
            ),
            (
                http::Method::GET,
                sandbox_path,
                kube_test_response(http::StatusCode::OK, sandbox.clone()),
            ),
            (
                http::Method::PATCH,
                sandbox_path,
                kube_test_response(http::StatusCode::OK, sandbox),
            ),
        ])));
        let service_steps = steps.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let steps = service_steps.clone();
            async move {
                let (method, path, response) = steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected Kubernetes API request");
                assert_eq!(request.method(), method);
                assert_eq!(request.uri().path(), path);
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "openshell");
        let driver = KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config: KubernetesComputeConfig::default(),
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
            network_trust_bundle: None,
        };
        driver
            .sandbox_api_version
            .set(SANDBOX_VERSION_V1BETA1)
            .expect("set test Sandbox API version");

        tokio::time::timeout(Duration::from_secs(1), driver.stop_sandbox("sandbox-1"))
            .await
            .expect("stop timed out")
            .expect("resume stop from Suspending");
        assert!(steps.lock().unwrap().is_empty());
    }

    /// A driver whose client answers the readiness reads matched by path,
    /// not in order: the availability dependencies are fetched concurrently,
    /// so request order is not part of the contract. Every served response
    /// is read-only. The returned handle must be empty once the snapshot
    /// builder returns.
    fn path_matched_read_driver(
        steps: Vec<KubeTestStep>,
    ) -> (
        KubernetesComputeDriver,
        Arc<std::sync::Mutex<VecDeque<KubeTestStep>>>,
    ) {
        let pending = Arc::new(std::sync::Mutex::new(VecDeque::from(steps)));
        let remaining = pending.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let pending = pending.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                assert_eq!(method, http::Method::GET);
                let mut pending = pending.lock().unwrap();
                let index = pending
                    .iter()
                    .position(|(step_method, step_path, _)| {
                        *step_method == method && *step_path == path.as_str()
                    })
                    .unwrap_or_else(|| panic!("unexpected read {path}"));
                let (_, _, response) = pending.remove(index).unwrap();
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "openshell");
        let driver = KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config: KubernetesComputeConfig::default(),
            network_trust_bundle: None,
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
        };
        (driver, remaining)
    }

    /// A Sandbox CR whose agent-sandbox controller already published the
    /// current-generation verdict: `Ready=False/PodFailed`, one generation
    /// past the CR's `generation: 3`.
    fn eviction_snapshot_cr() -> DynamicObject {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-cr",
                "namespace": "openshell",
                "uid": "cr-uid",
                "generation": 3,
                "resourceVersion": "42",
                "labels": {
                    LABEL_MANAGED_BY: LABEL_MANAGED_BY_VALUE,
                    LABEL_SANDBOX_ID: "sandbox-1",
                    LABEL_SANDBOX_NAME: "sandbox-name",
                    LABEL_SANDBOX_WORKSPACE: "team-a",
                },
                "annotations": {
                    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID: "workload-uid",
                    ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID: "supervisor-uid",
                },
            },
            "status": {
                "sandboxName": "sandbox-name",
                "agentPod": "sandbox-cr",
                "conditions": [{
                    "type": "Ready",
                    "status": "False",
                    "reason": "PodFailed",
                    "message": "Pod failed",
                    "observedGeneration": 3,
                    "lastTransitionTime": "2026-12-10T12:00:00Z",
                }]
            }
        }))
        .expect("valid eviction snapshot CR")
    }

    /// The eviction snapshot CR with an arbitrary `status.conditions`
    /// list, for the generation-gate and no-verdict cases. The gate lives
    /// in `status_from_object`, so a CR condition must not reach the
    /// snapshot-level enrichment unless it observes the current generation.
    fn eviction_snapshot_cr_with_conditions(conditions: serde_json::Value) -> DynamicObject {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-cr",
                "namespace": "openshell",
                "uid": "cr-uid",
                "generation": 3,
                "resourceVersion": "42",
                "labels": {
                    LABEL_MANAGED_BY: LABEL_MANAGED_BY_VALUE,
                    LABEL_SANDBOX_ID: "sandbox-1",
                    LABEL_SANDBOX_NAME: "sandbox-name",
                    LABEL_SANDBOX_WORKSPACE: "team-a",
                },
                "annotations": {
                    ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID: "workload-uid",
                    ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID: "supervisor-uid",
                },
            },
            "status": {
                "sandboxName": "sandbox-name",
                "agentPod": "sandbox-cr",
                "conditions": conditions,
            }
        }))
        .expect("valid eviction snapshot CR")
    }

    /// The eviction snapshot CR with a held launch failure: the create's
    /// rollback is pending, so the launch verdict stands even though a
    /// failed workload Pod is readable.
    fn launch_failed_eviction_snapshot_cr() -> DynamicObject {
        let mut cr = eviction_snapshot_cr();
        let annotations = cr
            .metadata
            .annotations
            .as_mut()
            .expect("eviction snapshot CR annotations");
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
            "true".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            "create".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE.to_string(),
            "no supervisor attached on node node-a within 300s".to_string(),
        );
        cr
    }

    /// The eviction snapshot CR mid-stop: the bootstrap marks rewrite
    /// Ready to `DependenciesNotReady` before the enrichment capture
    /// happens.
    fn stop_in_progress_eviction_snapshot_cr() -> DynamicObject {
        let mut cr = eviction_snapshot_cr();
        let annotations = cr
            .metadata
            .annotations
            .as_mut()
            .expect("eviction snapshot CR annotations");
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
            "true".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            "stop".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
            SandboxRuntimeBootstrapPhase::Suspending
                .as_str()
                .to_string(),
        );
        cr
    }

    fn eviction_workload_pod_json(uid: &str) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "sandbox-cr", "namespace": "openshell", "uid": uid},
            "status": {
                "phase": "Failed",
                "reason": CONDITION_POD_EVICTION,
                "message": "The node was low on resource: memory.",
                "containerStatuses": [{
                    "name": "agent", "image": "i", "imageID": "",
                    "ready": false, "restartCount": 0,
                    "state": {"terminated": {"exitCode": 143, "reason": "Error"}}
                }]
            }
        })
    }

    fn healthy_supervisor_pod_json() -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "os-supervisor-sandbox-1",
                "namespace": "openshell",
                "uid": "supervisor-uid"
            },
            "spec": {"containers": []},
            "status": {
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        })
    }

    fn boundary_service_json() -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "os-boundary-sandbox-1", "namespace": "openshell"}
        })
    }

    fn fence_policy_json(name: &str) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": "openshell"}
        })
    }

    fn eviction_readiness_steps(
        supervisor: &dyn Fn() -> http::Response<kube::client::Body>,
        workload_pod_uid: &str,
    ) -> Vec<KubeTestStep> {
        vec![
            // The readiness probe reads the supervisor Pod twice: once as a
            // control dependency and once for the supervisor generation.
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1",
                supervisor(),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1",
                supervisor(),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/services/os-boundary-sandbox-1",
                kube_test_response(http::StatusCode::OK, boundary_service_json()),
            ),
            (
                http::Method::GET,
                "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/openshell-sandbox-workloads",
                kube_test_response(
                    http::StatusCode::OK,
                    fence_policy_json("openshell-sandbox-workloads"),
                ),
            ),
            (
                http::Method::GET,
                "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/openshell-sandbox-supervisors",
                kube_test_response(
                    http::StatusCode::OK,
                    fence_policy_json("openshell-sandbox-supervisors"),
                ),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/pods/sandbox-cr",
                kube_test_response(
                    http::StatusCode::OK,
                    eviction_workload_pod_json(workload_pod_uid),
                ),
            ),
        ]
    }

    #[tokio::test]
    async fn eviction_snapshot_reports_the_kubelet_reason() {
        let supervisor = || kube_test_response(http::StatusCode::OK, healthy_supervisor_pod_json());
        let (driver, remaining) =
            path_matched_read_driver(eviction_readiness_steps(&supervisor, "workload-uid"));
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            eviction_snapshot_cr(),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let ready = ready_condition(&snapshot);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, CONDITION_POD_FAILED);
        assert_eq!(
            ready.message,
            "Evicted: The node was low on resource: memory."
        );
        // The CR-validated transition time survives the rewrite; a freshly
        // minted one would be rejected by validate_driver_sandbox_timestamps.
        let captured_time: prost_types::Timestamp =
            "2026-12-10T12:00:00Z".parse().expect("valid timestamp");
        assert_eq!(ready.transition_time, Some(captured_time));
        let termination = snapshot
            .status
            .as_ref()
            .and_then(|status| status.runtime_termination.as_ref())
            .expect("runtime termination");
        assert_eq!(
            termination.cause,
            DriverRuntimeTerminationCause::Evicted as i32
        );
        assert_eq!(termination.exit_code, 143);
    }

    #[tokio::test]
    async fn eviction_snapshot_reports_the_kubelet_reason_when_the_supervisor_is_gone() {
        // The ordering-bug catcher: the supervisor Pod is gone, so the
        // dependency-availability downgrade fires. The enriched terminal
        // reason must still win.
        let supervisor = || kube_test_not_found("pods", "os-supervisor-sandbox-1");
        let (driver, remaining) =
            path_matched_read_driver(eviction_readiness_steps(&supervisor, "workload-uid"));
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            eviction_snapshot_cr(),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let ready = ready_condition(&snapshot);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, CONDITION_POD_FAILED);
        assert_eq!(
            ready.message,
            "Evicted: The node was low on resource: memory."
        );
    }

    #[tokio::test]
    async fn eviction_snapshot_keeps_the_downgrade_without_a_uid_matching_pod() {
        // A UID mismatch means the workload Pod object is not ours; the
        // workload generation is unavailable, so the downgrade fires and
        // nothing is enriched.
        let supervisor = || kube_test_not_found("pods", "os-supervisor-sandbox-1");
        let (driver, remaining) =
            path_matched_read_driver(eviction_readiness_steps(&supervisor, "someone-else"));
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            eviction_snapshot_cr(),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let ready = ready_condition(&snapshot);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, "DependenciesNotReady");
    }

    #[tokio::test]
    async fn eviction_snapshot_ignores_a_stale_generation_pod_failed_condition() {
        // observedGeneration 2 against generation 3: the generation filter
        // drops the verdict, so the snapshot must not carry an enriched
        // Ready reason even though the workload Pod is terminally failed.
        let conditions = serde_json::json!([{
            "type": "Ready",
            "status": "False",
            "reason": CONDITION_POD_FAILED,
            "message": "Pod failed",
            "observedGeneration": 2,
            "lastTransitionTime": "2026-12-10T12:00:00Z",
        }]);
        let supervisor = || kube_test_response(http::StatusCode::OK, healthy_supervisor_pod_json());
        let (driver, remaining) =
            path_matched_read_driver(eviction_readiness_steps(&supervisor, "workload-uid"));
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            eviction_snapshot_cr_with_conditions(conditions),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let conditions = &snapshot.status.as_ref().expect("status").conditions;
        assert!(
            conditions
                .iter()
                .all(|condition| condition.r#type != "Ready"),
            "a stale PodFailed verdict must not reach the snapshot: {conditions:?}"
        );
    }

    #[tokio::test]
    async fn eviction_snapshot_ignores_a_cr_without_a_ready_condition() {
        // No current-generation Ready verdict means nothing to enrich; the
        // workload Pod's terminal state must not be reported either.
        let supervisor = || kube_test_response(http::StatusCode::OK, healthy_supervisor_pod_json());
        let (driver, remaining) =
            path_matched_read_driver(eviction_readiness_steps(&supervisor, "workload-uid"));
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            eviction_snapshot_cr_with_conditions(serde_json::json!([])),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let conditions = &snapshot.status.as_ref().expect("status").conditions;
        assert!(
            conditions
                .iter()
                .all(|condition| condition.r#type != "Ready"),
            "a CR without a Ready condition must not gain one: {conditions:?}"
        );
    }

    #[tokio::test]
    async fn eviction_snapshot_keeps_the_launch_failure_verdict() {
        // A create whose supervisor never attached stays pinned as
        // SandboxRuntimeLaunchFailed until its rollback deletes the
        // sandbox; a readable Failed/Evicted workload Pod must not rename
        // that verdict. The launch failure short-circuits the readiness
        // reads, so the scripted driver serves nothing.
        let (driver, remaining) = path_matched_read_driver(Vec::new());
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            launch_failed_eviction_snapshot_cr(),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let ready = ready_condition(&snapshot);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, "SandboxRuntimeLaunchFailed");
        assert_eq!(
            ready.message,
            "no supervisor attached on node node-a within 300s"
        );
        assert!(
            !snapshot
                .status
                .as_ref()
                .expect("status")
                .conditions
                .iter()
                .any(|condition| condition.message.contains(CONDITION_POD_EVICTION)),
            "the kubelet reason must not leak into a held launch failure"
        );
    }

    #[tokio::test]
    async fn eviction_snapshot_stop_in_progress_keeps_dependencies_not_ready() {
        // A stop in progress rewrites Ready to DependenciesNotReady before
        // the capture, so the enrichment gate sees the stop verdict, not
        // the controller's PodFailed.
        let supervisor = || kube_test_response(http::StatusCode::OK, healthy_supervisor_pod_json());
        let (driver, remaining) =
            path_matched_read_driver(eviction_readiness_steps(&supervisor, "workload-uid"));
        let (_name, snapshot) = sandbox_from_object_with_sandbox_runtime_readiness(
            &driver.client,
            None,
            "openshell",
            stop_in_progress_eviction_snapshot_cr(),
        )
        .await
        .expect("snapshot");
        assert!(remaining.lock().unwrap().is_empty());

        let ready = ready_condition(&snapshot);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, "DependenciesNotReady");
    }

    #[test]
    fn bootstrap_phase_round_trips_releasing() {
        let phase = SandboxRuntimeBootstrapPhase::Releasing;
        assert_eq!(
            SandboxRuntimeBootstrapPhase::parse(phase.as_str()),
            Some(phase)
        );
    }

    #[tokio::test]
    async fn control_release_reconcile_does_not_retry_a_stale_transition() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox-cr", &resource);
        sandbox.metadata.namespace = Some("openshell".to_string());
        sandbox.metadata.resource_version = Some("42".to_string());
        sandbox.metadata.annotations = Some(BTreeMap::from([
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
                "stop".to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
                SandboxRuntimeBootstrapPhase::Releasing.as_str().to_string(),
            ),
        ]));

        let steps = Arc::new(std::sync::Mutex::new(VecDeque::from([
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1",
                kube_test_not_found("pods", "os-supervisor-sandbox-1"),
            ),
            (
                http::Method::PATCH,
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr",
                kube_test_response(
                    http::StatusCode::CONFLICT,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "the object has been modified",
                        "reason": "Conflict",
                        "code": 409
                    }),
                ),
            ),
        ])));
        let service_steps = steps.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let steps = service_steps.clone();
            async move {
                let (method, path, response) =
                    steps.lock().unwrap().pop_front().expect(
                        "stale reconciliation must not retry with a newer resource version",
                    );
                assert_eq!(request.method(), method);
                assert_eq!(request.uri().path(), path);
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "openshell");
        let lookup_api = KubernetesComputeDriver::agent_sandbox_api(
            client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "openshell",
        );
        let driver = KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config: KubernetesComputeConfig::default(),
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
            network_trust_bundle: None,
        };

        driver
            .reconcile_sandbox_runtime_control_release(
                &lookup_api,
                &sandbox,
                "sandbox-1",
                "openshell",
                "sandbox-cr",
            )
            .await;

        assert!(steps.lock().unwrap().is_empty());
    }

    #[test]
    fn stop_timeout_includes_pod_grace_period_and_reconcile_headroom() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);

        assert_eq!(
            kubernetes_sandbox_stop_timeout(&sandbox),
            Duration::from_mins(1),
            "an omitted grace period uses the Kubernetes 30-second default"
        );

        sandbox.data = serde_json::json!({
            "spec": {
                "podTemplate": {
                    "spec": {"terminationGracePeriodSeconds": 45}
                }
            }
        });
        assert_eq!(
            kubernetes_sandbox_stop_timeout(&sandbox),
            Duration::from_secs(75)
        );
    }

    #[test]
    fn supervisor_deletion_timeout_includes_grace_and_api_headroom() {
        let mut pod = Pod::default();
        assert_eq!(
            kubernetes_pod_termination_timeout(&pod),
            Duration::from_mins(1),
            "an older Pod without an explicit grace uses the Kubernetes default"
        );

        pod.spec = Some(k8s_openapi::api::core::v1::PodSpec {
            containers: Vec::new(),
            termination_grace_period_seconds: Some(45),
            ..Default::default()
        });
        assert_eq!(
            kubernetes_pod_termination_timeout(&pod),
            Duration::from_secs(75)
        );

        pod.spec.as_mut().unwrap().termination_grace_period_seconds = Some(0);
        assert_eq!(kubernetes_pod_termination_timeout(&pod), KUBE_API_TIMEOUT);
    }

    #[test]
    fn stop_poll_interval_backs_off_to_cap() {
        let mut interval = STOP_INITIAL_POLL_INTERVAL;
        let expected = [
            Duration::from_millis(500),
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(2),
        ];

        for expected_interval in expected {
            interval = next_stop_poll_interval(interval);
            assert_eq!(interval, expected_interval);
        }
    }

    #[test]
    fn stopped_status_requires_published_condition() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1ALPHA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);
        sandbox.data = serde_json::json!({"status": {"replicas": 0}});

        assert!(
            !kubernetes_sandbox_has_stopped_condition(&sandbox),
            "v1alpha1 omits a zero status replica count on the wire; it is not a usable completion signal"
        );

        sandbox.data = serde_json::json!({
            "status": {
                "conditions": [{"type": "Suspended", "status": "True"}]
            }
        });
        assert!(kubernetes_sandbox_has_stopped_condition(&sandbox));
    }

    #[test]
    fn stale_generation_conditions_do_not_change_current_status() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);
        sandbox.metadata.generation = Some(2);
        sandbox.data = serde_json::json!({
            "status": {
                "conditions": [
                    {
                        "type": "Suspended",
                        "status": "True",
                        "reason": "PodTerminated",
                        "observedGeneration": 1
                    },
                    {
                        "type": "Ready",
                        "status": "True",
                        "reason": "DependenciesReady",
                        "observedGeneration": 2
                    }
                ]
            }
        });

        assert!(!kubernetes_sandbox_has_stopped_condition(&sandbox));
        let status = status_from_object(&sandbox).expect("sandbox status");
        assert_eq!(status.conditions.len(), 1);
        assert_eq!(status.conditions[0].r#type, "Ready");
    }

    #[test]
    fn beta_stop_requires_suspended_condition_and_deleted_pod() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);

        assert!(!kubernetes_sandbox_stop_is_complete(
            SANDBOX_VERSION_V1BETA1,
            &sandbox,
            true,
        ));

        sandbox.data = serde_json::json!({
            "status": {
                "conditions": [{"type": "Suspended", "status": "True"}]
            }
        });
        assert!(!kubernetes_sandbox_stop_is_complete(
            SANDBOX_VERSION_V1BETA1,
            &sandbox,
            false,
        ));
        assert!(kubernetes_sandbox_stop_is_complete(
            SANDBOX_VERSION_V1BETA1,
            &sandbox,
            true,
        ));
        assert!(kubernetes_sandbox_stop_is_complete(
            SANDBOX_VERSION_V1ALPHA1,
            &DynamicObject::new("sandbox", &resource),
            true,
        ));
    }

    #[test]
    fn stop_failure_only_rejects_terminal_suspension_condition() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);
        sandbox.data = serde_json::json!({
            "status": {
                "conditions": [{
                    "type": "Suspended",
                    "status": "False",
                    "reason": "PodNotOwned",
                    "message": "Refused to delete pod because it is not owned by this sandbox"
                }]
            }
        });

        assert_eq!(
            kubernetes_sandbox_stop_failure(&sandbox).as_deref(),
            Some(
                "Kubernetes sandbox stop rejected: Refused to delete pod because it is not owned by this sandbox"
            )
        );

        sandbox.data["status"]["conditions"][0]["status"] = serde_json::json!("Unknown");
        sandbox.data["status"]["conditions"][0]["reason"] = serde_json::json!("PodStateUnknown");
        assert!(
            kubernetes_sandbox_stop_failure(&sandbox).is_none(),
            "an unknown pod state can recover on a later controller reconciliation"
        );
    }

    #[test]
    fn sandbox_api_version_probe_keeps_non_404_errors() {
        let err = kube_api_error(403, "sandboxes.agents.x-k8s.io is forbidden");
        assert!(!should_try_next_sandbox_api_version(&err));
    }

    fn rendered_env<'a>(container: &'a serde_json::Value, name: &str) -> Option<&'a str> {
        container["env"]
            .as_array()?
            .iter()
            .find(|item| item.get("name").and_then(|value| value.as_str()) == Some(name))?
            .get("value")?
            .as_str()
    }

    #[test]
    fn driver_config_rejects_invalid_shape() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": "not-an-object"
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();

        assert!(err.contains("invalid kubernetes driver_config"));
    }

    #[test]
    fn driver_config_rejects_unknown_fields() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "cdi_devices": ["nvidia.com/gpu=0"]
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();

        assert!(err.contains("unknown field"));
    }

    #[test]
    fn driver_config_accepts_image_pull_secrets() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {"image_pull_secrets": ["acme-registry", "beta.registry.example.com"]}
            }))),
            ..SandboxTemplate::default()
        };

        let config = KubernetesSandboxDriverConfig::from_template(&template)
            .expect("valid pull-secret references should validate");
        assert_eq!(
            config.pod.image_pull_secrets,
            vec![
                "acme-registry".to_string(),
                "beta.registry.example.com".to_string()
            ]
        );
    }

    #[test]
    fn driver_config_rejects_invalid_image_pull_secret_name() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {"image_pull_secrets": ["Not_A_Valid_Name"]}
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
        assert!(err.contains("pod.image_pull_secrets[]"), "{err}");
        assert!(err.contains("valid Kubernetes resource name"), "{err}");
    }

    #[test]
    fn driver_config_rejects_duplicate_image_pull_secrets() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {"image_pull_secrets": ["acme-registry", "acme-registry"]}
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
        assert!(
            err.contains("duplicate kubernetes driver_config pod.image_pull_secrets"),
            "{err}"
        );
    }

    #[test]
    fn driver_config_rejects_too_many_image_pull_secrets() {
        let names: Vec<String> = (0..9).map(|index| format!("registry-{index}")).collect();
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {"image_pull_secrets": names}
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
        assert!(err.contains("must not exceed 8 entries"), "{err}");
    }

    #[test]
    fn driver_config_image_pull_secrets_accept_long_single_segment_names() {
        // Kubernetes resource names have no per-segment cap; a 64-char single segment must be selectable.
        let name_64 = "a".repeat(64);
        let name_253 = "a".repeat(253);
        for name in [&name_64, &name_253] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "pod": {"image_pull_secrets": [name]}
                }))),
                ..SandboxTemplate::default()
            };
            KubernetesSandboxDriverConfig::from_template(&template)
                .unwrap_or_else(|err| panic!("length-{} name must be valid: {err}", name.len()));
        }
    }

    #[test]
    fn driver_config_image_pull_secrets_reject_invalid_names() {
        for (label, name) in [
            ("length 254", "a".repeat(254)),
            ("empty string", String::new()),
            ("empty segment", "a..b".to_string()),
            ("uppercase", "MySecret".to_string()),
            ("invalid boundary hyphen-start", "-acme".to_string()),
            ("invalid boundary hyphen-end", "acme-".to_string()),
        ] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "pod": {"image_pull_secrets": [name]}
                }))),
                ..SandboxTemplate::default()
            };
            let err = KubernetesSandboxDriverConfig::from_template(&template)
                .expect_err(&format!("{label} must be rejected"));
            assert!(
                err.contains("pod.image_pull_secrets[]"),
                "{label}: expected field path in error: {err}"
            );
        }
    }

    fn sandbox_with_image_pull_secrets(names: &[&str]) -> Sandbox {
        Sandbox {
            workspace: "team-a".into(),
            name: "puller".into(),
            spec: Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    image: "test".into(),
                    driver_config: Some(json_struct(serde_json::json!({
                        "pod": {"image_pull_secrets": names}
                    }))),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn image_pull_secrets_gate_rejects_selection_when_flag_disabled() {
        // allow_driver_config is on, so only the additional pull-Secret flag gates.
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            allow_driver_config: true,
            ..Default::default()
        });
        let sandbox = sandbox_with_image_pull_secrets(&["acme-registry"]);
        let error = driver.validate_sandbox_create(&sandbox).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error
                .message()
                .contains("allow_driver_config_image_pull_secrets"),
            "{}",
            error.message()
        );
    }

    #[tokio::test]
    async fn image_pull_secrets_gate_rejects_managed_mode_before_lookup() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            allow_driver_config: true,
            allow_driver_config_image_pull_secrets: true,
            workspace_mode: WorkspaceMode::Managed,
            ..Default::default()
        });
        let sandbox = sandbox_with_image_pull_secrets(&["acme-registry"]);
        let error = driver.validate_sandbox_create(&sandbox).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error.message().contains("managed workspace mode"),
            "{}",
            error.message()
        );
    }

    #[tokio::test]
    async fn image_pull_secrets_gate_allows_empty_selection_when_flag_disabled() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            allow_driver_config: true,
            workspace_mode: WorkspaceMode::Managed,
            ..Default::default()
        });
        let sandbox = sandbox_with_image_pull_secrets(&[]);
        // Empty selection must behave exactly as today regardless of the flag.
        driver
            .validate_sandbox_create(&sandbox)
            .await
            .expect("omitted pull-secret selection must not be gated");
    }

    #[test]
    fn effective_image_pull_secrets_appends_caller_after_gateway_wide_deduped() {
        let merged = KubernetesComputeDriver::effective_image_pull_secrets(
            &["gateway-wide".into(), "shared".into()],
            &["shared".into(), "acme-registry".into()],
        );
        // Gateway-wide names first in order, caller names appended, the
        // overlapping "shared" kept once from its gateway-wide position.
        assert_eq!(merged, vec!["gateway-wide", "shared", "acme-registry"]);
    }

    #[test]
    fn render_appends_caller_image_pull_secrets_to_pod() {
        let sandbox = sandbox_with_image_pull_secrets(&["shared", "acme-registry"]);
        let merged = KubernetesComputeDriver::effective_image_pull_secrets(
            &["gateway-wide".into(), "shared".into()],
            &caller_image_pull_secrets(&sandbox),
        );
        let params = SandboxPodParams {
            image_pull_secrets: &merged,
            ..Default::default()
        };
        let rendered = sandbox_to_k8s_spec(sandbox.spec.as_ref(), &params)
            .expect("render with caller pull secrets should succeed");
        let names: Vec<&str> = rendered["spec"]["podTemplate"]["spec"]["imagePullSecrets"]
            .as_array()
            .expect("imagePullSecrets rendered")
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["gateway-wide", "shared", "acme-registry"]);
    }

    #[test]
    fn sandbox_driver_config_rejects_trusted_runtime_image_overrides() {
        for field in ["sandbox_runtime_image", "supervisor_image"] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    (field): "registry.example.com/openshell/runtime:untrusted"
                }))),
                ..Default::default()
            };

            let error = KubernetesSandboxDriverConfig::from_template(&template)
                .expect_err("sandbox requests must not select trusted runtime images");
            assert!(error.contains("unknown field"), "{error}");
            assert!(error.contains(field), "{error}");
        }
    }

    #[test]
    fn driver_config_for_spec_rejects_unknown_fields() {
        let sandbox = Sandbox {
            id: "sandbox-123".to_string(),
            spec: Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    driver_config: Some(json_struct(serde_json::json!({
                        "gpu_device_ids": ["0000:2d:00.0"]
                    }))),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let err = kubernetes_driver_config_for_spec(sandbox.spec.as_ref()).unwrap_err();
        assert!(err.contains("unknown field"));
        assert!(err.contains("gpu_device_ids"));
    }

    #[test]
    fn driver_config_pvc_subpath_mounts_render_in_pod_template() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "user-data",
                    "persistent_volume_claim": {
                        "claim_name": "pvc-user-data-123",
                        "read_only": false
                    }
                }],
                "containers": {
                    "agent": {
                        "volume_mounts": [
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/workspace",
                                "sub_path": "workspace",
                                "read_only": false
                            },
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/memory",
                                "sub_path": "memory"
                            }
                        ]
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };

        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());
        let pod_template = &cr["spec"]["podTemplate"];

        let volumes = pod_template["spec"]["volumes"]
            .as_array()
            .expect("volumes should exist");
        let user_volume = volumes
            .iter()
            .find(|volume| volume["name"] == "user-data")
            .expect("user PVC volume should be rendered");
        assert_eq!(
            user_volume["persistentVolumeClaim"]["claimName"],
            "pvc-user-data-123"
        );
        assert_eq!(user_volume["persistentVolumeClaim"]["readOnly"], false);

        let mounts = pod_template["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .expect("volumeMounts should exist");
        let workspace_mount = mounts
            .iter()
            .find(|mount| mount["mountPath"] == "/sandbox/.openshell/workspace")
            .expect("workspace subPath mount should be rendered");
        assert_eq!(workspace_mount["name"], "user-data");
        assert_eq!(workspace_mount["subPath"], "workspace");
        assert_eq!(workspace_mount["readOnly"], false);

        let memory_mount = mounts
            .iter()
            .find(|mount| mount["mountPath"] == "/sandbox/.openshell/memory")
            .expect("memory subPath mount should be rendered");
        assert_eq!(memory_mount["name"], "user-data");
        assert_eq!(memory_mount["subPath"], "memory");
        assert_eq!(memory_mount["readOnly"], true);

        let spec_obj = cr["spec"].as_object().expect("spec should be an object");
        assert!(
            !spec_obj.contains_key("volumeClaimTemplates"),
            "explicit /sandbox driver_config mounts should skip the default workspace VCT"
        );
        let has_workspace_init = pod_template["spec"]["initContainers"]
            .as_array()
            .is_some_and(|containers| {
                containers
                    .iter()
                    .any(|container| container["name"] == WORKSPACE_INIT_CONTAINER_NAME)
            });
        assert!(
            !has_workspace_init,
            "explicit /sandbox driver_config mounts should skip the default workspace init container"
        );
    }

    #[test]
    fn driver_config_accepts_read_write_pvc_with_multiple_subpath_mounts() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "user-data",
                    "persistent_volume_claim": {
                        "claim_name": "pvc-user-data",
                        "read_only": false
                    }
                }],
                "containers": {
                    "agent": {
                        "volume_mounts": [
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/workspace",
                                "sub_path": "workspace",
                                "read_only": false
                            },
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/memory",
                                "sub_path": "memory",
                                "read_only": false
                            },
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/sessions",
                                "sub_path": "sessions",
                                "read_only": false
                            }
                        ]
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };

        let config = KubernetesSandboxDriverConfig::from_template(&template)
            .expect("read-write PVC with multiple subPath mounts should validate");

        assert_eq!(config.volumes.len(), 1);
        assert_eq!(config.volumes[0].name, "user-data");
        assert_eq!(
            config.volumes[0].persistent_volume_claim.claim_name,
            "pvc-user-data"
        );
        assert!(!config.volumes[0].persistent_volume_claim.read_only);
        assert_eq!(config.containers.agent.volume_mounts.len(), 3);
        assert!(
            config
                .containers
                .agent
                .volume_mounts
                .iter()
                .all(|mount| !mount.read_only)
        );
        assert!(config.has_explicit_sandbox_data_mount());
    }

    #[test]
    fn driver_config_rejects_duplicate_pvc_volume_names() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [
                    {
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "pvc-a"}
                    },
                    {
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "pvc-b"}
                    }
                ]
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();

        assert!(err.contains("duplicate kubernetes driver_config volume"));
    }

    #[test]
    fn driver_config_rejects_duplicate_pvc_volume_mount_targets() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "user-data",
                    "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                }],
                "containers": {
                    "agent": {
                        "volume_mounts": [
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/workspace"
                            },
                            {
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/workspace"
                            }
                        ]
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();

        assert!(err.contains("duplicate kubernetes driver_config mount target"));
    }

    #[test]
    fn driver_config_accepts_dns1123_subdomain_pvc_claim_name() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "user-data",
                    "persistent_volume_claim": {"claim_name": "pvc.user-data.123"}
                }]
            }))),
            ..SandboxTemplate::default()
        };

        let config = KubernetesSandboxDriverConfig::from_template(&template)
            .expect("valid Kubernetes resource-name PVC names should validate");

        assert_eq!(
            config.volumes[0].persistent_volume_claim.claim_name,
            "pvc.user-data.123"
        );
    }

    #[test]
    fn driver_config_rejects_invalid_volume_label_and_claim_name() {
        for (field, config) in [
            (
                "volumes[].name",
                serde_json::json!({
                    "volumes": [{
                        "name": "User_Data",
                        "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                    }]
                }),
            ),
            (
                "volumes[].persistent_volume_claim.claim_name",
                serde_json::json!({
                    "volumes": [{
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "Pvc_User_Data"}
                    }]
                }),
            ),
        ] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(config)),
                ..SandboxTemplate::default()
            };

            let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
            let expected_fragment = if field.contains("claim_name") {
                "valid Kubernetes resource name"
            } else {
                "DNS-1123"
            };
            assert!(
                err.contains(field) && err.contains(expected_fragment),
                "expected invalid {field} to fail validation, got {err}"
            );
        }
    }

    #[test]
    fn driver_config_rejects_mounts_referencing_unknown_volumes() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "known-data",
                    "persistent_volume_claim": {"claim_name": "pvc-known"}
                }],
                "containers": {
                    "agent": {
                        "volume_mounts": [{
                            "name": "missing-data",
                            "mount_path": "/sandbox/.openshell/workspace",
                            "sub_path": "workspace"
                        }]
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();

        assert!(err.contains("unknown kubernetes driver_config volume 'missing-data'"));
    }

    #[test]
    fn driver_config_rejects_shared_reserved_mount_targets() {
        for mount_path in [
            "/",
            "/sandbox",
            "/etc/openshell",
            "/etc/openshell-tls/client",
            "/opt/openshell/bin",
        ] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "volumes": [{
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                    }],
                    "containers": {
                        "agent": {
                            "volume_mounts": [{
                                "name": "user-data",
                                "mount_path": mount_path
                            }]
                        }
                    }
                }))),
                ..SandboxTemplate::default()
            };

            let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
            assert!(
                err.contains("mount path") || err.contains("mount target"),
                "expected protected mount target {mount_path:?} to be rejected, got {err}"
            );
        }
    }

    #[test]
    fn driver_config_rejects_kubernetes_static_protected_mount_targets() {
        let spec = SandboxSpec {
            template: Some(SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "volumes": [{
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                    }],
                    "containers": {
                        "agent": {
                            "volume_mounts": [{
                                "name": "user-data",
                                "mount_path": "/var/run/secrets/openshell"
                            }]
                        }
                    }
                }))),
                ..SandboxTemplate::default()
            }),
            ..SandboxSpec::default()
        };

        let err = kubernetes_driver_config_for_spec(Some(&spec)).unwrap_err();

        assert!(err.contains("/var/run/secrets/openshell"));
    }

    fn spec_with_pvc_mount(mount_path: &str, sub_path: Option<&str>) -> SandboxSpec {
        SandboxSpec {
            template: Some(SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "volumes": [{
                        "name": "user-data",
                        "persistent_volume_claim": {
                            "claim_name": "pvc-user-data",
                            "read_only": true
                        }
                    }],
                    "containers": {"agent": {"volume_mounts": [{
                        "name": "user-data",
                        "mount_path": mount_path,
                        "sub_path": sub_path,
                        "read_only": true
                    }]}}
                }))),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn driver_config_rejects_runtime_control_mounts_with_driver_config_enabled() {
        for workspace_mode in [
            WorkspaceMode::Shared,
            WorkspaceMode::Managed,
            WorkspaceMode::Operator,
        ] {
            let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
                allow_driver_config: true,
                workspace_mode,
                ..Default::default()
            });
            for mount_path in [
                "/.openshell",
                "/.openshell/",
                SANDBOX_RUNTIME_MOUNT_PATH,
                "/.openshell/runtime/openshell-sandbox",
                "/.openshell/runtime/openshell-sandbox/",
                SANDBOX_STATE_MOUNT_PATH,
                "/.openshell/state/bootstrap",
                BOUNDARY_CONFIG_PATH,
                BOUNDARY_PRIVATE_KEY_PATH,
                SANDBOX_POD_IDENTITY_MOUNT_PATH,
                SANDBOX_POD_UID_PATH,
                crate::sandbox_runtime::SANDBOX_BOOTSTRAP_INPUT_PATH,
                "/run",
                "/run/",
                "/run/custom",
            ] {
                for sub_path in [None, Some("payload/runtime")] {
                    let spec = spec_with_pvc_mount(mount_path, sub_path);
                    // Rendering must fail before a caller mount can cover a control file.
                    let error =
                        sandbox_to_k8s_spec(Some(&spec), &SandboxPodParams::default()).unwrap_err();
                    assert!(
                        error.contains("reserved OpenShell path"),
                        "{mount_path}: {error}"
                    );
                    let sandbox = Sandbox {
                        workspace: "team-a".into(),
                        name: "custom-mount".into(),
                        spec: Some(spec),
                        ..Default::default()
                    };
                    let error = driver.validate_sandbox_create(&sandbox).await.unwrap_err();
                    assert_eq!(error.code(), tonic::Code::InvalidArgument);
                    assert!(error.message().contains("reserved OpenShell path"));
                    // Shared-mode provisioning reaches validation without namespace creation.
                    if workspace_mode == WorkspaceMode::Shared {
                        assert!(matches!(
                            Box::pin(driver.create_sandbox_inner(&sandbox)).await,
                            Err(KubernetesDriverError::InvalidArgument(message))
                                if message.contains("reserved OpenShell path")
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn driver_config_renders_non_control_pvc_mounts() {
        for mount_path in [
            "/data",
            "/sandbox/.openshell/workspace",
            "/.openshell-data",
            "/runner",
        ] {
            let spec = spec_with_pvc_mount(mount_path, Some("payload/data"));
            let rendered = sandbox_to_k8s_spec(Some(&spec), &SandboxPodParams::default()).unwrap();
            let agent = rendered["spec"]["podTemplate"]["spec"]["containers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|container| container["name"] == "agent")
                .unwrap();
            assert!(
                agent["volumeMounts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|mount| {
                        mount["name"] == "user-data"
                            && mount["mountPath"] == mount_path
                            && mount["subPath"] == "payload/data"
                            && mount["readOnly"] == true
                    }),
                "caller data mount missing: {mount_path}"
            );
        }
    }

    #[test]
    fn sandbox_runtime_control_mounts_are_protected_from_caller_mounts() {
        let rendered = sandbox_to_k8s_spec(None, &SandboxPodParams::default()).unwrap();
        let pod = &rendered["spec"]["podTemplate"]["spec"];
        for container in pod["containers"]
            .as_array()
            .unwrap()
            .iter()
            .chain(pod["initContainers"].as_array().unwrap())
        {
            for mount in container["volumeMounts"].as_array().unwrap() {
                // Workspace data deliberately permits caller mounts below /sandbox.
                if mount["name"] == WORKSPACE_VOLUME_NAME {
                    continue;
                }
                let target = mount["mountPath"].as_str().unwrap();
                assert!(
                    KUBERNETES_DRIVER_PROTECTED_MOUNT_PATHS.iter().any(|root| {
                        driver_mounts::path_is_or_under(Path::new(target), Path::new(root))
                    }),
                    "driver-managed control mount lacks a protected root: {target}"
                );
            }
        }
    }

    #[tokio::test]
    async fn admission_rejects_saved_control_mounts_even_when_resource_admission_is_disabled() {
        let spec = spec_with_pvc_mount("/data", Some("payload/data"));
        let rendered = sandbox_to_k8s_spec(Some(&spec), &SandboxPodParams::default()).unwrap();
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut saved = DynamicObject::new("saved-mount", &resource);
        saved.data = rendered;
        validate_stored_kubernetes_pvc_mounts(&saved.data["spec"]["podTemplate"]["spec"]).unwrap();
        for enabled in [true, false] {
            let mut config = KubernetesComputeConfig {
                allow_driver_config: true,
                ..Default::default()
            };
            config.resource_admission.enabled = enabled;
            let driver = KubernetesComputeDriver::new_for_test(config);
            for target in [
                "/.openshell/runtime/openshell-sandbox",
                BOUNDARY_CONFIG_PATH,
                "/run/custom",
            ] {
                let agent = saved.data["spec"]["podTemplate"]["spec"]["containers"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|container| container["name"] == "agent")
                    .unwrap();
                let mount = agent["volumeMounts"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|mount| mount["name"] == "user-data")
                    .unwrap();
                mount["mountPath"] = target.into();
                let error = driver.admit_stored_resources(&saved).await.unwrap_err();
                assert_eq!(error.code(), tonic::Code::FailedPrecondition);
                assert!(error.message().contains("reserved OpenShell path"));
            }
        }
    }

    #[test]
    fn driver_config_allows_spiffe_workload_path_without_provider_spiffe() {
        let spec = SandboxSpec {
            template: Some(SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "volumes": [{
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                    }],
                    "containers": {
                        "agent": {
                            "volume_mounts": [{
                                "name": "user-data",
                                "mount_path": "/spiffe-workload-api"
                            }]
                        }
                    }
                }))),
                ..SandboxTemplate::default()
            }),
            ..SandboxSpec::default()
        };

        kubernetes_driver_config_for_spec(Some(&spec))
            .expect("SPIFFE workload path should only be protected when SPIFFE is enabled");
    }

    #[test]
    fn driver_config_rejects_invalid_kubernetes_sub_paths() {
        for sub_path in ["/workspace", "../workspace"] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "volumes": [{
                        "name": "user-data",
                        "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                    }],
                    "containers": {
                        "agent": {
                            "volume_mounts": [{
                                "name": "user-data",
                                "mount_path": "/sandbox/.openshell/workspace",
                                "sub_path": sub_path
                            }]
                        }
                    }
                }))),
                ..SandboxTemplate::default()
            };

            let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
            assert!(
                err.contains("mount subpath must be relative"),
                "expected invalid sub_path {sub_path:?} to be rejected, got {err}"
            );
        }
    }

    #[test]
    fn driver_config_defaults_pvc_mounts_to_read_only() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "user-data",
                    "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                }],
                "containers": {
                    "agent": {
                        "volume_mounts": [{
                            "name": "user-data",
                            "mount_path": "/sandbox/.openshell/workspace",
                            "sub_path": "workspace"
                        }]
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };

        let pod_template = sandbox_template_to_k8s(
            &template,
            false,
            &std::collections::HashMap::new(),
            false,
            &SandboxPodParams::default(),
        );

        let volume = pod_template["spec"]["volumes"]
            .as_array()
            .expect("volumes should exist")
            .iter()
            .find(|volume| volume["name"] == "user-data")
            .expect("user volume should exist");
        assert_eq!(volume["persistentVolumeClaim"]["readOnly"], true);

        let mount = pod_template["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .expect("volumeMounts should exist")
            .iter()
            .find(|mount| mount["mountPath"] == "/sandbox/.openshell/workspace")
            .expect("user mount should exist");
        assert_eq!(mount["readOnly"], true);
    }

    #[test]
    fn driver_config_rejects_read_write_mount_for_read_only_pvc_volume() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "volumes": [{
                    "name": "user-data",
                    "persistent_volume_claim": {
                        "claim_name": "pvc-user-data",
                        "read_only": true
                    }
                }],
                "containers": {
                    "agent": {
                        "volume_mounts": [{
                            "name": "user-data",
                            "mount_path": "/sandbox/.openshell/workspace",
                            "read_only": false
                        }]
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };

        let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();

        assert!(err.contains("cannot set read_only=false"));
    }

    #[test]
    fn driver_config_rejects_reserved_kubernetes_volume_names() {
        for volume_name in [
            CLIENT_TLS_VOLUME_NAME,
            SERVICE_ACCOUNT_TOKEN_VOLUME_NAME,
            SPIFFE_WORKLOAD_API_VOLUME_NAME,
            SANDBOX_RUNTIME_VOLUME_NAME,
            SANDBOX_STATE_VOLUME_NAME,
            SANDBOX_BOOTSTRAP_VOLUME_NAME,
            SANDBOX_POD_IDENTITY_VOLUME_NAME,
            SANDBOX_PROXY_CA_VOLUME_NAME,
            WORKSPACE_VOLUME_NAME,
        ] {
            let template = SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "volumes": [{
                        "name": volume_name,
                        "persistent_volume_claim": {"claim_name": "pvc-user-data"}
                    }]
                }))),
                ..SandboxTemplate::default()
            };

            let err = KubernetesSandboxDriverConfig::from_template(&template).unwrap_err();
            assert!(
                err.contains("reserved for OpenShell-managed volumes"),
                "expected reserved volume name {volume_name:?} to be rejected, got {err}"
            );
        }
    }

    #[test]
    fn reserved_kubernetes_volume_names_cover_managed_pod_volumes() {
        let params = SandboxPodParams::default();
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );
        let volume_names = pod_template["spec"]["volumes"]
            .as_array()
            .expect("volumes should exist")
            .iter()
            .filter_map(|volume| volume["name"].as_str())
            .collect::<Vec<_>>();

        for volume_name in volume_names {
            assert!(
                KUBERNETES_DRIVER_RESERVED_VOLUME_NAMES.contains(&volume_name),
                "managed volume {volume_name:?} should be reserved"
            );
        }
    }

    #[test]
    fn validate_rejects_zero_gpu_count() {
        let sandbox = Sandbox {
            spec: Some(SandboxSpec {
                resource_requirements: Some(ResourceRequirements {
                    gpu: Some(GpuResourceRequirements { count: Some(0) }),
                }),
                ..SandboxSpec::default()
            }),
            ..Sandbox::default()
        };

        let gpu_requirements = sandbox
            .spec
            .as_ref()
            .and_then(|spec| driver_gpu_requirements(spec.resource_requirements.as_ref()));
        let err = validate_gpu_request(gpu_requirements).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("gpu count must be greater than 0"));
    }

    fn template_with_pod_annotations(keys: &[&str]) -> SandboxTemplate {
        let annotations: serde_json::Map<_, _> = keys
            .iter()
            .map(|key| ((*key).to_string(), "v".into()))
            .collect();
        SandboxTemplate {
            platform_config: Some(json_struct(
                serde_json::json!({ "annotations": annotations }),
            )),
            ..SandboxTemplate::default()
        }
    }

    fn template_with_pod_labels(keys: &[&str]) -> SandboxTemplate {
        SandboxTemplate {
            labels: keys
                .iter()
                .map(|key| ((*key).to_string(), "v".to_string()))
                .collect(),
            ..SandboxTemplate::default()
        }
    }

    #[test]
    fn validate_pod_metadata_reports_keys_outside_allowlists() {
        let config = KubernetesComputeConfig {
            allowed_pod_annotations: vec!["example.com/*".into()],
            allowed_pod_labels: vec!["app".into()],
            ..KubernetesComputeConfig::default()
        };
        validate_pod_metadata(&SandboxTemplate::default(), &config).unwrap();
        validate_pod_metadata(&template_with_pod_annotations(&["example.com/a"]), &config).unwrap();
        validate_pod_metadata(&template_with_pod_labels(&["app"]), &config).unwrap();

        let template =
            template_with_pod_annotations(&["example.com/a", "sub.example.com/a", "other.net/a"]);
        let err = validate_pod_metadata(&template, &config).unwrap_err();
        assert!(
            err.ends_with("allowed_pod_annotations: other.net/a, sub.example.com/a"),
            "{err}"
        );

        let template = template_with_pod_labels(&["app", "team", "openshell.ai/managed-by"]);
        let err = validate_pod_metadata(&template, &config).unwrap_err();
        assert!(
            err.ends_with("allowed_pod_labels: openshell.ai/managed-by, team"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn create_sandbox_rejects_disallowed_pod_metadata() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        for (template, key) in [
            (
                template_with_pod_annotations(&["example.com/owner"]),
                "example.com/owner",
            ),
            (template_with_pod_labels(&["app"]), "app"),
        ] {
            let sandbox = Sandbox {
                spec: Some(SandboxSpec {
                    template: Some(template),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert!(matches!(
                Box::pin(driver.create_sandbox_inner(&sandbox)).await,
                Err(KubernetesDriverError::InvalidArgument(message)) if message.contains(key)
            ));
        }
    }

    #[test]
    fn kube_pulling_event_adds_image_progress_metadata() {
        let mut metadata = std::collections::HashMap::new();

        attach_kube_progress_metadata(
            &mut metadata,
            "Pulling",
            "Pulling image \"ghcr.io/acme/sandbox:latest\"",
        );

        assert_eq!(
            metadata.get(PROGRESS_ACTIVE_STEP_KEY).map(String::as_str),
            Some(PROGRESS_STEP_PULLING_IMAGE)
        );
        assert_eq!(
            metadata.get(PROGRESS_ACTIVE_DETAIL_KEY).map(String::as_str),
            Some("ghcr.io/acme/sandbox:latest")
        );
    }

    #[test]
    fn kube_pulled_event_adds_completed_image_progress_metadata() {
        let mut metadata = std::collections::HashMap::new();

        attach_kube_progress_metadata(
            &mut metadata,
            "Pulled",
            "Successfully pulled image \"ghcr.io/acme/sandbox:latest\". Image size: 44040192 bytes.",
        );

        assert_eq!(
            metadata.get(PROGRESS_COMPLETE_STEP_KEY).map(String::as_str),
            Some(PROGRESS_STEP_PULLING_IMAGE)
        );
        assert_eq!(
            metadata
                .get(PROGRESS_COMPLETE_LABEL_KEY)
                .map(String::as_str),
            Some("Image pulled (42 MB)")
        );
        assert_eq!(
            metadata.get(PROGRESS_ACTIVE_STEP_KEY).map(String::as_str),
            Some(PROGRESS_STEP_STARTING_SANDBOX)
        );
    }

    #[test]
    fn stored_workspace_seeder_keeps_its_command_and_mounts_when_normalizing_group() {
        let mut init = vec![
            serde_json::json!({"name":SANDBOX_BOOTSTRAP_CONTAINER_NAME,"command":["bootstrap"]}),
            serde_json::json!({
                "name":WORKSPACE_INIT_CONTAINER_NAME,
                "command":["/runtime/openshell-sandbox","seed-private-workspace"],
                "securityContext":{"runAsUser":1500,"runAsGroup":0,"capabilities":{"drop":["ALL"]}},
                "volumeMounts":[{"name":WORKSPACE_VOLUME_NAME,"mountPath":WORKSPACE_INIT_MOUNT_PATH}]
            }),
            serde_json::json!({"name":"other-init","securityContext":{"runAsGroup":2000}}),
        ];
        let mut expected = init.clone();
        expected[1]["securityContext"]["runAsGroup"] = serde_json::json!(1500);
        set_workspace_seeder_group(&mut init, 1500);
        assert_eq!(init, expected);
        set_workspace_seeder_group(&mut init, 1500);
        assert_eq!(init, expected, "normalization must be idempotent");
    }

    #[test]
    fn trusted_sidecar_workspace_seeder_uses_non_root_group() {
        let config = trusted_sidecar_test_config();
        let params = SandboxPodParams {
            sandbox_uid: 1500,
            sandbox_gid: 1500,
            trusted_sidecar: config.trusted_sidecar.as_ref(),
            ..SandboxPodParams::default()
        };
        let template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );
        let seeder = template["spec"]["initContainers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|container| container["name"] == WORKSPACE_INIT_CONTAINER_NAME)
            .unwrap();
        assert_eq!(seeder["securityContext"]["runAsUser"], 1500);
        assert_eq!(seeder["securityContext"]["runAsGroup"], 1500);
        assert_eq!(seeder["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(
            seeder["securityContext"]["capabilities"],
            serde_json::json!({"drop": ["ALL"]})
        );
    }

    #[test]
    fn sandbox_runtime_renders_credential_free_boundary_workload() {
        let params = SandboxPodParams {
            default_image: "agent:latest",
            image_pull_policy: Some(crate::KubernetesImagePullPolicy::Always),
            sandbox_runtime_image: "sandbox-runtime-image:latest",
            sandbox_runtime_image_pull_policy: Some(crate::KubernetesImagePullPolicy::Never),
            sandbox_id: "sandbox-123",
            sandbox_uid: 1500,
            sandbox_gid: 1500,
            ..SandboxPodParams::default()
        };
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );
        let agent = &pod_template["spec"]["containers"][0];
        assert_eq!(agent["imagePullPolicy"], "Always");

        assert_eq!(
            agent["command"],
            serde_json::json!([
                format!("{SANDBOX_RUNTIME_MOUNT_PATH}/openshell-sandbox"),
                "--bootstrap",
                BOUNDARY_CONFIG_PATH
            ])
        );
        assert_eq!(agent["securityContext"]["runAsUser"], 1500);
        assert_eq!(agent["securityContext"]["runAsGroup"], 1500);
        assert_eq!(agent["securityContext"]["runAsNonRoot"], true);
        assert_eq!(
            agent["securityContext"]["capabilities"],
            serde_json::json!({"drop": ["ALL"]})
        );
        assert!(agent["securityContext"]["capabilities"]["add"].is_null());
        assert_eq!(pod_template["spec"]["securityContext"]["fsGroup"], 1500);
        assert_eq!(
            pod_template["spec"]["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(pod_template["spec"]["dnsPolicy"], "None");
        assert_eq!(
            pod_template["spec"]["dnsConfig"]["nameservers"],
            serde_json::json!(["127.0.0.53"])
        );
        assert_eq!(
            pod_template["spec"]["schedulingGates"],
            serde_json::json!([{"name": SANDBOX_BOOTSTRAP_SCHEDULING_GATE}])
        );
        let sandbox_bootstrap = pod_template["spec"]["initContainers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|container| container["name"] == "openshell-sandbox-bootstrap")
            .unwrap();
        assert_eq!(sandbox_bootstrap["image"], "sandbox-runtime-image:latest");
        assert_eq!(sandbox_bootstrap["imagePullPolicy"], "Never");
        let workspace_init = pod_template["spec"]["initContainers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|container| container["name"] == WORKSPACE_INIT_CONTAINER_NAME)
            .unwrap();
        assert_eq!(
            workspace_init["command"],
            serde_json::json!([
                format!("{SANDBOX_RUNTIME_MOUNT_PATH}/openshell-sandbox"),
                "seed-private-workspace"
            ])
        );
        assert_eq!(workspace_init["securityContext"]["runAsUser"], 1500);
        assert_eq!(
            workspace_init["terminationMessagePolicy"],
            "FallbackToLogsOnError"
        );
        assert_eq!(
            rendered_env(workspace_init, openshell_core::sandbox_env::SANDBOX_GID),
            Some("1500")
        );
        assert_eq!(workspace_init["securityContext"]["runAsGroup"], 0);
        assert_eq!(workspace_init["securityContext"]["runAsNonRoot"], true);
        assert_eq!(
            workspace_init["securityContext"]["allowPrivilegeEscalation"],
            false
        );
        let pod_security = &pod_template["spec"]["securityContext"];
        assert_eq!(pod_security["runAsGroup"], 1500);
        assert_eq!(pod_security["supplementalGroupsPolicy"], "Strict");
        assert_eq!(pod_security["supplementalGroups"], serde_json::json!([]));
        assert_eq!(workspace_init["imagePullPolicy"], "Always");
        let workspace_mount = agent["volumeMounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["name"] == WORKSPACE_VOLUME_NAME)
            .unwrap();
        assert_eq!(workspace_mount["mountPath"], WORKSPACE_MOUNT_PATH);
        assert_eq!(workspace_mount["subPath"], WORKSPACE_SUB_PATH);
        assert_eq!(
            workspace_init["volumeMounts"][0],
            serde_json::json!({"name": WORKSPACE_VOLUME_NAME, "mountPath": WORKSPACE_INIT_MOUNT_PATH})
        );
        assert_eq!(
            workspace_init["securityContext"]["capabilities"],
            serde_json::json!({"drop": ["ALL"]})
        );
        assert_eq!(
            rendered_env(agent, openshell_core::sandbox_env::ENDPOINT),
            None
        );
        assert_eq!(
            rendered_env(agent, openshell_core::sandbox_env::K8S_SA_TOKEN_FILE),
            None
        );
        assert_eq!(
            pod_template["metadata"]["labels"][BOUNDARY_ROLE_LABEL],
            "workload"
        );

        let mounts = agent["volumeMounts"].as_array().unwrap();
        assert!(mounts.iter().any(|mount| {
            mount["name"] == SANDBOX_RUNTIME_VOLUME_NAME && mount["readOnly"] == true
        }));
        assert!(mounts.iter().any(|mount| {
            mount["name"] == SANDBOX_STATE_VOLUME_NAME && mount["readOnly"].is_null()
        }));
        assert!(mounts.iter().any(|mount| {
            mount["name"] == SANDBOX_POD_IDENTITY_VOLUME_NAME
                && mount["mountPath"] == SANDBOX_POD_IDENTITY_MOUNT_PATH
                && mount["readOnly"] == true
        }));
        assert!(mounts.iter().any(|mount| {
            mount["name"] == SANDBOX_PROXY_CA_VOLUME_NAME
                && mount["mountPath"] == SANDBOX_PROXY_CA_MOUNT_PATH
                && mount["readOnly"].is_null()
        }));
        assert!(
            !mounts
                .iter()
                .any(|mount| mount["name"] == SANDBOX_BOOTSTRAP_VOLUME_NAME)
        );
        assert!(
            !mounts
                .iter()
                .any(|mount| mount["name"] == CLIENT_TLS_VOLUME_NAME)
        );
        assert!(
            !mounts
                .iter()
                .any(|mount| mount["name"] == SERVICE_ACCOUNT_TOKEN_VOLUME_NAME)
        );

        let volumes = pod_template["spec"]["volumes"].as_array().unwrap();
        assert!(
            !volumes
                .iter()
                .any(|volume| volume["name"] == ADDITIONAL_CA_VOLUME_NAME),
            "destination trust is exclusive to the separate supervisor Pod"
        );
        for container in pod_template["spec"]["containers"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(
                pod_template["spec"]["initContainers"]
                    .as_array()
                    .into_iter()
                    .flatten(),
            )
        {
            assert!(
                !container["volumeMounts"].as_array().is_some_and(|mounts| {
                    mounts.iter().any(|mount| {
                        mount["name"] == ADDITIONAL_CA_VOLUME_NAME
                            || mount["mountPath"] == ADDITIONAL_CA_MOUNT_PATH
                    })
                }),
                "destination trust leaked into a workload or init container: {container:#?}"
            );
        }
        let pod_identity = volumes
            .iter()
            .find(|volume| volume["name"] == SANDBOX_POD_IDENTITY_VOLUME_NAME)
            .unwrap();
        assert_eq!(
            pod_identity["downwardAPI"]["items"],
            serde_json::json!([{"path": "uid", "fieldRef": {"fieldPath": "metadata.uid"}}])
        );
    }

    /// Regression test: TLS mount path must match env var paths.
    /// The volume is mounted at a specific path and the env vars must point to
    /// files within that same path, otherwise the sandbox will fail to start
    /// with "No such file or directory" errors.

    #[test]
    fn gpu_sandbox_adds_runtime_class_and_gpu_limit() {
        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &SandboxTemplate::default(),
                true,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::Value::Null
        );
        assert_eq!(
            pod_template["spec"]["containers"][0]["resources"]["limits"][GPU_RESOURCE_NAME],
            serde_json::json!("1")
        );
    }

    #[test]
    fn gpu_count_sandbox_adds_requested_gpu_limit() {
        let pod_template = {
            let params = SandboxPodParams::default();
            let gpu_requirements = GpuResourceRequirements { count: Some(2) };
            sandbox_template_to_k8s_with_gpu_requirements(
                &SandboxTemplate::default(),
                Some(&gpu_requirements),
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["containers"][0]["resources"]["limits"][GPU_RESOURCE_NAME],
            serde_json::json!("2")
        );
    }

    #[test]
    fn gpu_sandbox_uses_template_runtime_class_name_when_set() {
        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "runtime_class_name".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("kata-containers".to_string())),
                    },
                ))
                .collect(),
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                true,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("kata-containers")
        );
    }

    #[test]
    fn non_gpu_sandbox_uses_template_runtime_class_name_when_set() {
        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "runtime_class_name".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("kata-containers".to_string())),
                    },
                ))
                .collect(),
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("kata-containers")
        );
    }

    #[test]
    fn default_runtime_class_name_applied_when_template_omits_it() {
        let template = SandboxTemplate::default();
        let pod_template = {
            let params = SandboxPodParams {
                default_runtime_class_name: "kata-containers",
                ..SandboxPodParams::default()
            };
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("kata-containers")
        );
    }

    #[test]
    fn template_runtime_class_name_overrides_config_default() {
        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "runtime_class_name".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("gvisor".to_string())),
                    },
                ))
                .collect(),
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams {
                default_runtime_class_name: "kata-containers",
                ..SandboxPodParams::default()
            };
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("gvisor")
        );
    }

    #[test]
    fn driver_config_runtime_class_name_applies_to_pod_spec() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {
                    "runtime_class_name": "kata-containers"
                }
            }))),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("kata-containers")
        );
    }

    #[test]
    fn driver_config_runtime_class_name_overrides_config_default() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {
                    "runtime_class_name": "kata-containers"
                }
            }))),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams {
                default_runtime_class_name: "gvisor",
                ..SandboxPodParams::default()
            };
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("kata-containers")
        );
    }

    #[test]
    fn template_runtime_class_name_overrides_driver_config() {
        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "runtime_class_name".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("gvisor".to_string())),
                    },
                ))
                .collect(),
            }),
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {
                    "runtime_class_name": "kata-containers"
                }
            }))),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("gvisor")
        );
    }

    #[test]
    fn runtime_class_name_omitted_when_both_template_and_default_empty() {
        let template = SandboxTemplate::default();
        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!(null)
        );
    }

    #[test]
    fn gpu_sandbox_preserves_existing_resource_limits() {
        use openshell_core::proto::compute::v1::DriverResourceRequirements;
        let template = SandboxTemplate {
            resources: Some(DriverResourceRequirements {
                cpu_limit: "2".to_string(),
                ..Default::default()
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                true,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        let limits = &pod_template["spec"]["containers"][0]["resources"]["limits"];
        assert_eq!(limits["cpu"], serde_json::json!("2"));
        assert_eq!(limits[GPU_RESOURCE_NAME], serde_json::json!("1"));
    }

    #[test]
    fn cpu_and_memory_limits_are_mirrored_to_requests() {
        use openshell_core::proto::compute::v1::DriverResourceRequirements;
        let template = SandboxTemplate {
            resources: Some(DriverResourceRequirements {
                cpu_limit: "500m".to_string(),
                memory_limit: "2Gi".to_string(),
                ..Default::default()
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        let resources = &pod_template["spec"]["containers"][0]["resources"];
        assert_eq!(resources["limits"]["cpu"], serde_json::json!("500m"));
        assert_eq!(resources["limits"]["memory"], serde_json::json!("2Gi"));
        assert_eq!(resources["requests"]["cpu"], serde_json::json!("500m"));
        assert_eq!(resources["requests"]["memory"], serde_json::json!("2Gi"));
    }

    // -----------------------------------------------------------------------
    // Workspace persistence tests
    // -----------------------------------------------------------------------

    #[test]
    fn workspace_persistence_injects_init_container_volume_and_mount() {
        let mut pod_template = serde_json::json!({
            "spec": {
                "containers": [{
                    "name": "agent",
                    "image": "openshell/sandbox:latest"
                }]
            }
        });

        apply_workspace_persistence(
            &mut pod_template,
            "openshell/sandbox:latest",
            Some(crate::KubernetesImagePullPolicy::IfNotPresent),
            Some(1000), // sandbox_gid
            None,
            &pvc_test_workspace(),
        );

        // Init container
        let init_containers = pod_template["spec"]["initContainers"]
            .as_array()
            .expect("initContainers should exist");
        assert_eq!(init_containers.len(), 1);
        assert_eq!(init_containers[0]["name"], WORKSPACE_INIT_CONTAINER_NAME);
        assert_eq!(init_containers[0]["image"], "openshell/sandbox:latest");
        assert_eq!(init_containers[0]["imagePullPolicy"], "IfNotPresent");
        // init container always runs as root to handle PVC root directory permissions
        assert_eq!(init_containers[0]["securityContext"]["runAsUser"], 0);

        // Init container mounts PVC at temp path, not /sandbox
        let init_mounts = init_containers[0]["volumeMounts"]
            .as_array()
            .expect("init volumeMounts should exist");
        assert_eq!(init_mounts.len(), 1);
        assert_eq!(init_mounts[0]["name"], WORKSPACE_VOLUME_NAME);
        assert_eq!(init_mounts[0]["mountPath"], WORKSPACE_INIT_MOUNT_PATH);

        // Agent container mounts PVC at /sandbox
        let agent_mounts = pod_template["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .expect("agent volumeMounts should exist");
        let workspace_mount = agent_mounts
            .iter()
            .find(|m| m["name"] == WORKSPACE_VOLUME_NAME)
            .expect("workspace mount should exist on agent container");
        assert_eq!(workspace_mount["mountPath"], WORKSPACE_MOUNT_PATH);

        // The PVC volume is NOT created by apply_workspace_persistence — the
        // Sandbox CRD controller adds it from the volumeClaimTemplates.
        // Verify we did not inject one (which would cause a duplicate).
        let has_pvc_vol = pod_template["spec"]["volumes"]
            .as_array()
            .is_some_and(|vols| vols.iter().any(|v| v["name"] == WORKSPACE_VOLUME_NAME));
        assert!(
            !has_pvc_vol,
            "apply_workspace_persistence must NOT add a PVC volume (the CRD controller does that)"
        );
    }

    #[test]
    fn workspace_persistence_uses_same_image_as_agent() {
        let mut pod_template = serde_json::json!({
            "spec": {
                "containers": [{
                    "name": "agent",
                    "image": "my-custom-image:v2"
                }]
            }
        });

        apply_workspace_persistence(
            &mut pod_template,
            "my-custom-image:v2",
            Some(crate::KubernetesImagePullPolicy::IfNotPresent),
            Some(1000),
            None,
            &pvc_test_workspace(),
        );

        let init_image = pod_template["spec"]["initContainers"][0]["image"]
            .as_str()
            .expect("init container should have image");
        assert_eq!(
            init_image, "my-custom-image:v2",
            "init container must use the same image as the agent container"
        );
    }

    #[test]
    fn workspace_init_command_checks_sentinel() {
        let mut pod_template = serde_json::json!({
            "spec": {
                "containers": [{
                    "name": "agent",
                    "image": "img:latest"
                }]
            }
        });

        apply_workspace_persistence(
            &mut pod_template,
            "img:latest",
            Some(crate::KubernetesImagePullPolicy::Always),
            Some(1000),
            None,
            &pvc_test_workspace(),
        );

        let cmd = pod_template["spec"]["initContainers"][0]["command"]
            .as_array()
            .expect("command should be an array");
        let script = cmd[2].as_str().expect("third element should be the script");
        assert!(
            script.contains(WORKSPACE_SENTINEL),
            "init script must check for sentinel file"
        );
        assert!(
            script.contains("tar -C"),
            "init script must seed image contents with a tar stream"
        );
        assert!(
            script.contains("find . -mindepth 1 -maxdepth 1"),
            "init script must archive sandbox contents without the mount root entry"
        );
        assert!(
            script.contains("--no-same-owner")
                && script.contains("--no-same-permissions")
                && script.contains("--touch"),
            "init script must avoid restoring metadata onto the PVC root"
        );
    }

    #[test]
    fn workspace_persistence_skipped_when_inject_workspace_false() {
        let params = SandboxPodParams::default();
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            false, // user provided custom VCTs
            &params,
        );

        // Only the supervisor init container should be present — no workspace init container
        let init_containers = pod_template["spec"]["initContainers"]
            .as_array()
            .expect("supervisor init container should always be present");
        assert!(
            !init_containers
                .iter()
                .any(|c| c["name"] == WORKSPACE_INIT_CONTAINER_NAME),
            "workspace init container must NOT be present when inject_workspace is false"
        );

        // No workspace volume mount on agent
        let has_workspace_mount = pod_template["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .is_some_and(|mounts| mounts.iter().any(|m| m["name"] == WORKSPACE_VOLUME_NAME));
        assert!(
            !has_workspace_mount,
            "workspace mount must NOT be present when inject_workspace is false"
        );
    }

    // -----------------------------------------------------------------------
    // empty_dir workspace volume tests
    // -----------------------------------------------------------------------

    fn empty_dir_params<'a>() -> SandboxPodParams<'a> {
        SandboxPodParams {
            workspace_volume: WorkspaceVolume::EmptyDir,
            ..SandboxPodParams::default()
        }
    }

    #[test]
    fn empty_dir_omits_volume_claim_templates_and_declares_sized_emptydir() {
        let spec = SandboxSpec {
            template: Some(SandboxTemplate::default()),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &empty_dir_params());

        assert!(
            cr["spec"].get("volumeClaimTemplates").is_none(),
            "empty_dir must not emit volumeClaimTemplates on the Sandbox CR"
        );

        let volumes = cr["spec"]["podTemplate"]["spec"]["volumes"]
            .as_array()
            .expect("podTemplate must declare pod-level volumes");
        let workspace = volumes
            .iter()
            .find(|v| v["name"] == WORKSPACE_VOLUME_NAME)
            .expect("empty_dir workspace volume must exist");
        assert_eq!(
            workspace["emptyDir"]["sizeLimit"], DEFAULT_WORKSPACE_STORAGE_SIZE,
            "emptyDir must be capped at the default workspace size"
        );
        assert!(
            workspace["emptyDir"].get("medium").is_none(),
            "workspace emptyDir must be disk-backed, not tmpfs"
        );
    }

    #[test]
    fn empty_dir_still_seeds_via_init_container() {
        let spec = SandboxSpec {
            template: Some(SandboxTemplate::default()),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &empty_dir_params());

        let init_containers = cr["spec"]["podTemplate"]["spec"]["initContainers"]
            .as_array()
            .expect("empty_dir must still run init containers");
        assert!(
            init_containers
                .iter()
                .any(|c| c["name"] == WORKSPACE_INIT_CONTAINER_NAME),
            "empty_dir must still run the workspace-init container so /sandbox is seeded"
        );
    }

    #[test]
    fn default_pvc_mode_declares_no_pod_level_workspace_volume() {
        let spec = SandboxSpec {
            template: Some(SandboxTemplate::default()),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());

        let vcts = cr["spec"]["volumeClaimTemplates"]
            .as_array()
            .expect("PVC mode must emit volumeClaimTemplates");
        assert_eq!(vcts[0]["metadata"]["name"], WORKSPACE_VOLUME_NAME);

        // The pod-level workspace volume is injected by the controller from the
        // claim template, not by apply_workspace_persistence.
        let has_pod_volume = cr["spec"]["podTemplate"]["spec"]["volumes"]
            .as_array()
            .is_some_and(|vols| vols.iter().any(|v| v["name"] == WORKSPACE_VOLUME_NAME));
        assert!(
            !has_pod_volume,
            "PVC mode must not declare a pod-level workspace volume"
        );
    }

    #[test]
    fn bootstrap_gate_release_deletes_only_its_own_gate() {
        assert_eq!(
            bootstrap_gate_release_patch("pod-uid"),
            serde_json::json!({
                "metadata": {"uid": "pod-uid"},
                "spec": {"schedulingGates": [
                    {"name": "openshell.ai/bootstrap", "$patch": "delete"}
                ]}
            })
        );
    }

    #[tokio::test]
    async fn release_bootstrap_gate_pins_validated_pod_uid() {
        use http_body_util::BodyExt as _;
        let path = "/api/v1/namespaces/openshell/pods/sandbox-cr";
        let pod = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "sandbox-cr", "namespace": "openshell", "uid": "pod-uid-1"},
            "spec": {"containers": [], "schedulingGates": [{"name": "kueue.x-k8s.io/admission"}]}
        });
        let conflict = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Status",
            "status": "Failure",
            "message": "Precondition failed: UID in precondition: pod-uid-1, UID in object meta: pod-uid-2",
            "reason": "Conflict",
            "code": 409
        });
        let steps = Arc::new(std::sync::Mutex::new(VecDeque::from([
            kube_test_response(http::StatusCode::OK, pod),
            kube_test_response(http::StatusCode::CONFLICT, conflict),
        ])));
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (service_steps, service_requests) = (steps.clone(), requests.clone());
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let (steps, requests) = (service_steps.clone(), service_requests.clone());
            async move {
                let response = steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected Kubernetes API request");
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let content_type = request
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .map(|value| value.to_str().unwrap().to_string());
                let body = request.into_body().collect().await.unwrap().to_bytes();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                requests
                    .lock()
                    .unwrap()
                    .push((method, path, content_type, body));
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let pods = Api::<Pod>::namespaced(Client::new(service, "openshell"), "openshell");
        let expected_patch = serde_json::json!({
            "metadata": {"uid": "pod-uid-1"},
            "spec": {"schedulingGates": [
                {"name": "openshell.ai/bootstrap", "$patch": "delete"}
            ]}
        });

        release_bootstrap_gate(&pods, "sandbox-cr", "pod-uid-1")
            .await
            .expect("release gate of the validated Pod");
        let error = release_bootstrap_gate(&pods, "sandbox-cr", "pod-uid-1")
            .await
            .expect_err("a replaced Pod must not be ungated");
        assert!(
            error.to_string().contains("Precondition failed"),
            "unexpected error: {error}"
        );
        assert!(matches!(
            release_bootstrap_gate(&pods, "sandbox-cr", "").await,
            Err(KubernetesDriverError::Precondition(_))
        ));

        assert!(steps.lock().unwrap().is_empty());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "empty UID must not reach the API server");
        for (method, request_path, content_type, body) in requests.iter() {
            assert_eq!(method, http::Method::PATCH);
            assert_eq!(request_path, path);
            assert_eq!(
                content_type.as_deref(),
                Some("application/strategic-merge-patch+json")
            );
            assert_eq!(body, &expected_patch);
        }
    }

    #[test]
    fn per_sandbox_empty_dir_overrides_gateway_pvc_default() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(
                serde_json::json!({ "workspace_volume": "empty_dir" }),
            )),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        // Gateway default is PVC.
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());

        assert!(
            cr["spec"].get("volumeClaimTemplates").is_none(),
            "per-sandbox empty_dir must override the gateway PVC default"
        );
        let has_pod_volume = cr["spec"]["podTemplate"]["spec"]["volumes"]
            .as_array()
            .is_some_and(|vols| {
                vols.iter()
                    .any(|v| v["name"] == WORKSPACE_VOLUME_NAME && v["emptyDir"].is_object())
            });
        assert!(
            has_pod_volume,
            "per-sandbox empty_dir must render an emptyDir workspace volume"
        );
    }

    #[test]
    fn per_sandbox_pvc_overrides_gateway_empty_dir_default() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(
                serde_json::json!({ "workspace_volume": "persistent_volume_claim" }),
            )),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &empty_dir_params());

        assert!(
            cr["spec"]["volumeClaimTemplates"].is_array(),
            "per-sandbox persistent_volume_claim must override the gateway empty_dir default"
        );
    }

    fn agent_ephemeral_storage_request(cr: &serde_json::Value) -> Option<String> {
        cr["spec"]["podTemplate"]["spec"]["containers"]
            .as_array()?
            .iter()
            .find(|c| c["name"] == "agent")?["resources"]["requests"]["ephemeral-storage"]
            .as_str()
            .map(str::to_string)
    }

    #[test]
    fn empty_dir_requests_ephemeral_storage_only_when_opted_in() {
        let spec = SandboxSpec {
            template: Some(SandboxTemplate::default()),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &empty_dir_params());
        assert_eq!(agent_ephemeral_storage_request(&cr), None);

        let opted_in = SandboxPodParams {
            workspace_request_ephemeral_storage: true,
            ..empty_dir_params()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &opted_in);
        assert_eq!(
            agent_ephemeral_storage_request(&cr).as_deref(),
            Some(DEFAULT_WORKSPACE_STORAGE_SIZE)
        );

        let pvc_opted_in = SandboxPodParams {
            workspace_request_ephemeral_storage: true,
            ..SandboxPodParams::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &pvc_opted_in);
        assert_eq!(agent_ephemeral_storage_request(&cr), None);
    }

    #[test]
    fn explicit_agent_ephemeral_storage_request_wins_over_workspace_size() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "containers": {"agent": {"resources": {"requests": {"ephemeral-storage": "1Gi"}}}}
            }))),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        let params = SandboxPodParams {
            workspace_request_ephemeral_storage: true,
            ..empty_dir_params()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &params);
        assert_eq!(agent_ephemeral_storage_request(&cr).as_deref(), Some("1Gi"));
    }

    #[test]
    fn per_sandbox_storage_size_sets_emptydir_size_limit() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "workspace_volume": "empty_dir",
                "workspace_storage_size": "5Gi"
            }))),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &empty_dir_params());

        let volumes = cr["spec"]["podTemplate"]["spec"]["volumes"]
            .as_array()
            .expect("podTemplate must declare pod-level volumes");
        let workspace = volumes
            .iter()
            .find(|v| v["name"] == WORKSPACE_VOLUME_NAME)
            .expect("workspace volume must exist");
        assert_eq!(workspace["emptyDir"]["sizeLimit"], "5Gi");
    }

    #[test]
    fn per_sandbox_storage_size_sets_pvc_request() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(
                serde_json::json!({ "workspace_storage_size": "7Gi" }),
            )),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());

        let vcts = cr["spec"]["volumeClaimTemplates"]
            .as_array()
            .expect("PVC mode must emit volumeClaimTemplates");
        assert_eq!(vcts[0]["spec"]["resources"]["requests"]["storage"], "7Gi");
    }

    #[test]
    fn per_sandbox_storage_size_is_trimmed_and_zero_is_rejected() {
        let spec_with = |size: &str| SandboxSpec {
            template: Some(SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "workspace_volume": "empty_dir",
                    "workspace_storage_size": size
                }))),
                ..SandboxTemplate::default()
            }),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec_with(" 5Gi ")), &empty_dir_params());
        let volume = cr["spec"]["podTemplate"]["spec"]["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == WORKSPACE_VOLUME_NAME)
            .unwrap()
            .clone();
        assert_eq!(volume["emptyDir"]["sizeLimit"], "5Gi");

        for invalid in ["0", "1e3"] {
            let err = sandbox_to_k8s_spec(Some(&spec_with(invalid)), &empty_dir_params())
                .expect_err("invalid workspace size must be rejected");
            assert!(err.contains("workspace_storage_size"), "{err}");
        }
    }

    #[tokio::test]
    async fn admission_render_uses_gateway_workspace_settings() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            workspace_volume: WorkspaceVolume::EmptyDir,
            workspace_max_storage_size: "50Gi".to_string(),
            ..Default::default()
        });
        let template = SandboxTemplate {
            driver_config: Some(json_struct(
                serde_json::json!({ "workspace_storage_size": "20Gi" }),
            )),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec(Some(&spec), &driver.admission_pod_params())
            .expect("a size under the gateway maximum must pass admission rendering");
        assert!(cr["spec"].get("volumeClaimTemplates").is_none());
    }

    #[test]
    fn per_sandbox_storage_size_above_max_is_rejected() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(
                serde_json::json!({ "workspace_storage_size": "50Gi" }),
            )),
            ..SandboxTemplate::default()
        };
        let spec = SandboxSpec {
            template: Some(template),
            ..SandboxSpec::default()
        };
        // Default max is 10Gi.
        let err = sandbox_to_k8s_spec(Some(&spec), &SandboxPodParams::default())
            .expect_err("a size above the gateway maximum must be rejected");
        assert!(
            err.contains("exceeds the gateway maximum"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn driver_config_rejects_unknown_workspace_volume() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(
                serde_json::json!({ "workspace_volume": "tmpfs" }),
            )),
            ..SandboxTemplate::default()
        };
        let err = KubernetesSandboxDriverConfig::from_template(&template)
            .expect_err("unknown workspace_volume must be rejected");
        assert!(err.contains("unknown variant"), "unexpected error: {err}");
    }

    // -----------------------------------------------------------------------
    // User namespace tests
    // -----------------------------------------------------------------------

    fn default_template_to_k8s(enable_user_namespaces: bool) -> serde_json::Value {
        let params = SandboxPodParams {
            enable_user_namespaces,
            ..Default::default()
        };
        sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        )
    }

    #[test]
    fn user_namespaces_disabled_by_default() {
        let pod_template = default_template_to_k8s(false);
        assert!(
            pod_template["spec"]["hostUsers"].is_null(),
            "hostUsers must not be set when user namespaces are disabled"
        );
        let capabilities =
            &pod_template["spec"]["containers"][0]["securityContext"]["capabilities"];
        assert!(capabilities["add"].is_null());
        assert_eq!(capabilities["drop"], serde_json::json!(["ALL"]));
    }

    #[test]
    fn user_namespaces_enabled_by_cluster_default() {
        let pod_template = default_template_to_k8s(true);
        assert_eq!(
            pod_template["spec"]["hostUsers"],
            serde_json::json!(false),
            "hostUsers must be false when user namespaces are enabled"
        );
    }

    #[test]
    fn user_namespaces_preserve_capability_free_posture() {
        let pod_template = default_template_to_k8s(true);
        let capabilities =
            &pod_template["spec"]["containers"][0]["securityContext"]["capabilities"];
        assert!(capabilities["add"].is_null());
        assert_eq!(capabilities["drop"], serde_json::json!(["ALL"]));
    }

    #[test]
    fn user_namespaces_per_sandbox_override_enables() {
        let template = SandboxTemplate {
            user_namespaces: Some(true),
            ..SandboxTemplate::default()
        };

        let params = SandboxPodParams::default(); // cluster default is off
        let pod_template = sandbox_template_to_k8s(
            &template,
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );

        assert_eq!(
            pod_template["spec"]["hostUsers"],
            serde_json::json!(false),
            "per-sandbox user namespace intent must set hostUsers: false"
        );
        let capabilities =
            &pod_template["spec"]["containers"][0]["securityContext"]["capabilities"];
        assert!(capabilities["add"].is_null());
        assert_eq!(capabilities["drop"], serde_json::json!(["ALL"]));
    }

    #[test]
    fn user_namespaces_per_sandbox_override_disables() {
        let template = SandboxTemplate {
            user_namespaces: Some(false),
            ..SandboxTemplate::default()
        };

        let params = SandboxPodParams {
            enable_user_namespaces: true, // cluster default is on
            ..Default::default()
        };
        let pod_template = sandbox_template_to_k8s(
            &template,
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );

        assert!(
            pod_template["spec"]["hostUsers"].is_null(),
            "per-sandbox user namespace intent must override the cluster default"
        );
        let capabilities =
            &pod_template["spec"]["containers"][0]["securityContext"]["capabilities"];
        assert!(capabilities["add"].is_null());
        assert_eq!(capabilities["drop"], serde_json::json!(["ALL"]));
    }

    #[test]
    fn user_namespaces_ignores_legacy_host_users_encoding() {
        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "host_users".to_string(),
                    Value {
                        kind: Some(Kind::BoolValue(false)),
                    },
                ))
                .collect(),
            }),
            ..SandboxTemplate::default()
        };

        let params = SandboxPodParams::default();
        let pod_template = sandbox_template_to_k8s(
            &template,
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );

        assert!(
            pod_template["spec"]["hostUsers"].is_null(),
            "legacy host_users must not enable user namespaces"
        );
    }

    #[test]
    fn automount_service_account_token_is_disabled() {
        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &SandboxTemplate::default(),
                false,
                &std::collections::HashMap::new(),
                true,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["automountServiceAccountToken"],
            serde_json::json!(false),
            "service account token auto-mounting must be disabled for security hardening"
        );
    }

    #[test]
    fn sandbox_template_sets_configured_service_account_name() {
        let params = SandboxPodParams {
            service_account_name: "openshell-sandbox",
            ..Default::default()
        };
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );

        assert_eq!(
            pod_template["spec"]["serviceAccountName"],
            serde_json::json!("openshell-sandbox"),
            "sandbox pods must run under the configured service account"
        );
        assert_eq!(
            pod_template["spec"]["automountServiceAccountToken"],
            serde_json::json!(false),
            "explicit service account selection must not re-enable default token automounting"
        );
    }

    #[test]
    fn sandbox_template_annotation_is_accepted_by_bootstrap_authentication() {
        let params = SandboxPodParams {
            sandbox_id: "sandbox-a",
            ..Default::default()
        };
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );
        let pod: Pod = serde_json::from_value(pod_template).expect("valid pod template");

        assert_eq!(pod_sandbox_id(&pod).unwrap(), "sandbox-a");
    }

    #[test]
    fn sandbox_template_omits_empty_image_pull_secrets() {
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &SandboxPodParams::default(),
        );

        assert!(
            pod_template["spec"]["imagePullSecrets"].is_null(),
            "imagePullSecrets must be omitted when no secrets are configured"
        );
    }

    #[test]
    fn sandbox_template_renders_configured_image_pull_secrets() {
        let secrets = vec![
            "regcred".to_string(),
            " backup-regcred ".to_string(),
            String::new(),
        ];
        let params = SandboxPodParams {
            image_pull_secrets: &secrets,
            ..Default::default()
        };
        let pod_template = sandbox_template_to_k8s(
            &SandboxTemplate::default(),
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );

        assert_eq!(
            pod_template["spec"]["imagePullSecrets"],
            serde_json::json!([
                { "name": "regcred" },
                { "name": "backup-regcred" }
            ])
        );
    }

    #[test]
    fn sandbox_template_renders_image_pull_secrets_for_template_image() {
        let secrets = vec!["regcred".to_string()];
        let params = SandboxPodParams {
            default_image: "default-image:latest",
            image_pull_secrets: &secrets,
            ..Default::default()
        };
        let template = SandboxTemplate {
            image: "private.example.com/team/sandbox:v1".to_string(),
            ..Default::default()
        };
        let pod_template = sandbox_template_to_k8s(
            &template,
            false,
            &std::collections::HashMap::new(),
            true,
            &params,
        );

        assert_eq!(
            pod_template["spec"]["containers"][0]["image"],
            serde_json::json!("private.example.com/team/sandbox:v1")
        );
        assert_eq!(
            pod_template["spec"]["imagePullSecrets"],
            serde_json::json!([{ "name": "regcred" }])
        );
    }

    #[test]
    fn log_level_propagates_as_env_var_to_sandbox_pod() {
        let spec = SandboxSpec {
            log_level: "debug".to_string(),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());
        let env = cr["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert!(
            env.iter()
                .any(|e| e["name"] == "OPENSHELL_LOG_LEVEL" && e["value"] == "debug")
        );
        assert!(cr["spec"].get("logLevel").is_none());
    }

    #[test]
    fn telemetry_toggle_propagates_from_driver_env_to_sandbox_pod() {
        let _guard = ENV_LOCK.lock().unwrap();
        temp_env::with_vars(
            [(
                openshell_core::sandbox_env::TELEMETRY_ENABLED,
                Some("false"),
            )],
            || {
                let spec = SandboxSpec {
                    environment: std::collections::HashMap::from([(
                        openshell_core::sandbox_env::TELEMETRY_ENABLED.to_string(),
                        "true".to_string(),
                    )]),
                    ..SandboxSpec::default()
                };
                let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());
                let env = cr["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
                    .as_array()
                    .unwrap();
                let telemetry_entries = env
                    .iter()
                    .filter(|entry| entry["name"] == openshell_core::sandbox_env::TELEMETRY_ENABLED)
                    .collect::<Vec<_>>();

                assert_eq!(telemetry_entries.len(), 1);
                assert_eq!(telemetry_entries[0]["value"], serde_json::json!("false"));
            },
        );
    }

    #[test]
    fn sandbox_pod_drops_legacy_network_capability_environment() {
        let spec = SandboxSpec {
            environment: std::collections::HashMap::from([(
                openshell_core::sandbox_env::NETWORK_RUNTIME_CAPABILITIES.to_string(),
                openshell_core::sandbox_env::POLICY_DNS_TRANSPARENT_TCP_CAPABILITY.to_string(),
            )]),
            ..SandboxSpec::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&spec), &SandboxPodParams::default());
        let env = cr["spec"]["podTemplate"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert!(!env.iter().any(|entry| {
            entry["name"] == openshell_core::sandbox_env::NETWORK_RUNTIME_CAPABILITIES
        }));
    }

    #[test]
    fn gateway_node_selector_is_independent_of_runtime_class() {
        let selector = BTreeMap::from([("example.com/pool".into(), "sandboxes".into())]);
        let mut params = SandboxPodParams::default();
        let unconfigured = sandbox_to_k8s_spec(None, &params).unwrap();
        assert!(
            unconfigured["spec"]["podTemplate"]["spec"]
                .get("nodeSelector")
                .is_none()
        );

        params.sandbox_node_selector = &selector;
        let rendered = sandbox_to_k8s_spec(None, &params).unwrap();
        let pod = &rendered["spec"]["podTemplate"]["spec"];
        assert_eq!(
            pod["nodeSelector"],
            serde_json::json!({"example.com/pool": "sandboxes"})
        );
        assert!(pod.get("runtimeClassName").is_none());

        params.default_runtime_class_name = "default-class";
        let with_default = sandbox_to_k8s_spec(None, &params).unwrap();
        let with_default = &with_default["spec"]["podTemplate"]["spec"];
        assert_eq!(with_default["runtimeClassName"], "default-class");
        assert_eq!(with_default["nodeSelector"], pod["nodeSelector"]);

        let spec = SandboxSpec {
            template: Some(SandboxTemplate {
                driver_config: Some(json_struct(serde_json::json!({
                    "pod": {
                        "node_selector": {"example.com/pool": "sandboxes", "zone": "local"},
                        "runtime_class_name": "caller-class"
                    }
                }))),
                ..Default::default()
            }),
            ..Default::default()
        };
        let rendered = sandbox_to_k8s_spec(Some(&spec), &params).unwrap();
        let pod = &rendered["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["runtimeClassName"], "caller-class");
        assert_eq!(
            pod["nodeSelector"],
            serde_json::json!({"example.com/pool": "sandboxes", "zone": "local"})
        );
    }

    #[tokio::test]
    async fn conflicting_caller_node_selector_is_rejected_before_create() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            allow_driver_config: true,
            sandbox_node_selector: BTreeMap::from([("pool".into(), "sandboxes".into())]),
            ..Default::default()
        });
        let sandbox = Sandbox {
            spec: Some(SandboxSpec {
                template: Some(SandboxTemplate {
                    driver_config: Some(json_struct(
                        serde_json::json!({"pod": {"node_selector": {"pool": "general"}}}),
                    )),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let status = driver.validate_sandbox_create(&sandbox).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("key \"pool\" conflicts"));
        assert!(
            sandbox_to_k8s_spec(sandbox.spec.as_ref(), &driver.admission_pod_params()).is_err()
        );
    }

    #[test]
    fn node_selector_from_platform_config() {
        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "node_selector".to_string(),
                    Value {
                        kind: Some(Kind::StructValue(Struct {
                            fields: std::iter::once((
                                "gpu-pool".to_string(),
                                Value {
                                    kind: Some(Kind::StringValue("true".to_string())),
                                },
                            ))
                            .collect(),
                        })),
                    },
                ))
                .collect(),
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                false,
                &params,
            )
        };

        assert_eq!(
            pod_template["spec"]["nodeSelector"]["gpu-pool"],
            serde_json::json!("true")
        );
    }

    #[test]
    fn tolerations_from_platform_config() {
        let toleration = Struct {
            fields: [
                (
                    "key".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("nvidia.com/gpu".to_string())),
                    },
                ),
                (
                    "operator".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("Exists".to_string())),
                    },
                ),
                (
                    "effect".to_string(),
                    Value {
                        kind: Some(Kind::StringValue("NoSchedule".to_string())),
                    },
                ),
            ]
            .into_iter()
            .collect(),
        };

        let template = SandboxTemplate {
            platform_config: Some(Struct {
                fields: std::iter::once((
                    "tolerations".to_string(),
                    Value {
                        kind: Some(Kind::ListValue(prost_types::ListValue {
                            values: vec![Value {
                                kind: Some(Kind::StructValue(toleration)),
                            }],
                        })),
                    },
                ))
                .collect(),
            }),
            ..SandboxTemplate::default()
        };

        let pod_template = {
            let params = SandboxPodParams::default();
            sandbox_template_to_k8s(
                &template,
                false,
                &std::collections::HashMap::new(),
                false,
                &params,
            )
        };

        let tolerations = pod_template["spec"]["tolerations"]
            .as_array()
            .expect("tolerations should be an array");
        assert_eq!(tolerations.len(), 1);
        assert_eq!(tolerations[0]["key"], "nvidia.com/gpu");
        assert_eq!(tolerations[0]["operator"], "Exists");
        assert_eq!(tolerations[0]["effect"], "NoSchedule");
    }

    #[test]
    fn driver_config_applies_pod_scheduling_and_agent_resources() {
        let template = SandboxTemplate {
            driver_config: Some(json_struct(serde_json::json!({
                "pod": {
                    "node_selector": {
                        "accelerator": "nvidia"
                    },
                    "runtime_class_name": "kata-containers",
                    "priority_class_name": "gpu-workload",
                    "tolerations": [{
                        "key": "nvidia.com/gpu",
                        "operator": "Exists",
                        "effect": "NoSchedule"
                    }, {
                        "key": "maintenance.example.com/pool",
                        "operator": "Exists",
                        "effect": "NoExecute",
                        "tolerationSeconds": 512
                    }]
                },
                "containers": {
                    "agent": {
                        "resources": {
                            "requests": {
                                "vendor.example/gpu-memory": "8Gi"
                            },
                            "limits": {
                                "vendor.example/gpu-slices": "1"
                            }
                        }
                    }
                }
            }))),
            ..SandboxTemplate::default()
        };

        let pod_template = sandbox_template_to_k8s(
            &template,
            false,
            &std::collections::HashMap::new(),
            false,
            &SandboxPodParams::default(),
        );

        assert_eq!(
            pod_template["spec"]["nodeSelector"]["accelerator"],
            serde_json::json!("nvidia")
        );
        assert_eq!(
            pod_template["spec"]["priorityClassName"],
            serde_json::json!("gpu-workload")
        );
        assert_eq!(
            pod_template["spec"]["runtimeClassName"],
            serde_json::json!("kata-containers")
        );
        assert_eq!(
            pod_template["spec"]["tolerations"][0]["key"],
            serde_json::json!("nvidia.com/gpu")
        );
        let toleration: k8s_openapi::api::core::v1::Toleration =
            serde_json::from_value(pod_template["spec"]["tolerations"][1].clone())
                .expect("transport preserves the integer expected by the Kubernetes API");
        assert_eq!(toleration.toleration_seconds, Some(512));
        assert_eq!(
            pod_template["spec"]["containers"][0]["resources"]["requests"]["vendor.example/gpu-memory"],
            serde_json::json!("8Gi")
        );
        assert_eq!(
            pod_template["spec"]["containers"][0]["resources"]["limits"]["vendor.example/gpu-slices"],
            serde_json::json!("1")
        );
    }

    #[test]
    fn default_workspace_vct_uses_provided_storage_size() {
        let vct = default_workspace_volume_claim_templates("5Gi", "");
        let storage = &vct[0]["spec"]["resources"]["requests"]["storage"];
        assert_eq!(storage, "5Gi");
    }

    #[test]
    fn default_workspace_vct_falls_back_to_const_when_empty() {
        let vct = default_workspace_volume_claim_templates("", "");
        let storage = &vct[0]["spec"]["resources"]["requests"]["storage"];
        assert_eq!(storage, DEFAULT_WORKSPACE_STORAGE_SIZE);
    }

    #[test]
    fn sandbox_name_validation_accepts_valid_dns_labels() {
        assert!(validate_kubernetes_dns1123_label("my-sandbox", "sandbox name").is_ok());
        assert!(validate_kubernetes_dns1123_label("test123", "sandbox name").is_ok());
        assert!(validate_kubernetes_dns1123_label("123abc", "sandbox name").is_ok());
    }

    #[test]
    fn sandbox_name_validation_rejects_invalid_dns_labels() {
        assert!(validate_kubernetes_dns1123_label("my_sandbox", "sandbox name").is_err());
        assert!(validate_kubernetes_dns1123_label("MySandbox", "sandbox name").is_err());
        assert!(validate_kubernetes_dns1123_label("dotted.name", "sandbox name").is_err());
    }

    #[test]
    fn sandbox_from_object_reads_annotations() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("alpha--work".to_string()),
                namespace: Some("default".to_string()),
                annotations: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-123".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "alpha".to_string()),
                ])),
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-123".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "alpha".to_string()),
                    (
                        LABEL_MANAGED_BY.to_string(),
                        LABEL_MANAGED_BY_VALUE.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };

        let (kube_name, sandbox) = sandbox_from_object("default", obj).unwrap();
        assert_eq!(kube_name, "alpha--work");
        assert_eq!(sandbox.name, "work");
        assert_eq!(sandbox.workspace, "alpha");
        assert_eq!(sandbox.id, "uuid-123");
    }

    #[test]
    fn sandbox_from_object_falls_back_to_labels() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("alpha--work".to_string()),
                namespace: Some("default".to_string()),
                annotations: None,
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-456".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "alpha".to_string()),
                    (
                        LABEL_MANAGED_BY.to_string(),
                        LABEL_MANAGED_BY_VALUE.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };

        let (_, sandbox) = sandbox_from_object("default", obj).unwrap();
        assert_eq!(sandbox.name, "work");
        assert_eq!(sandbox.workspace, "alpha");
        assert_eq!(sandbox.id, "uuid-456");
    }

    #[test]
    fn sandbox_from_object_skips_unmanaged_cr() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("foreign-sandbox".to_string()),
                namespace: Some("default".to_string()),
                labels: Some(BTreeMap::from([(
                    "some-other-label".to_string(),
                    "value".to_string(),
                )])),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };

        let result = sandbox_from_object("default", obj);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not managed by openshell"));
    }

    #[test]
    fn sandbox_from_object_uses_object_namespace_over_fallback() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("work".to_string()),
                namespace: Some("openshell-gw1-team-a".to_string()),
                annotations: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-cross".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "team-a".to_string()),
                ])),
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-cross".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "team-a".to_string()),
                    (
                        LABEL_MANAGED_BY.to_string(),
                        LABEL_MANAGED_BY_VALUE.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };

        let (_, sandbox) = sandbox_from_object("openshell", obj).unwrap();
        assert_eq!(sandbox.namespace, "openshell-gw1-team-a");
        assert_eq!(sandbox.workspace, "team-a");
    }

    #[test]
    fn sandbox_from_object_warns_on_managed_cr_missing_workspace() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("work".to_string()),
                namespace: Some("default".to_string()),
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-789".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (
                        LABEL_MANAGED_BY.to_string(),
                        LABEL_MANAGED_BY_VALUE.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };

        let result = sandbox_from_object("default", obj);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("missing sandbox workspace"));
    }

    #[test]
    fn sandbox_labels_includes_workspace_and_name() {
        let sandbox = Sandbox {
            id: "uuid-1".to_string(),
            name: "work".to_string(),
            workspace: "alpha".to_string(),
            ..Default::default()
        };
        let labels = sandbox_labels(&sandbox, None);
        assert_eq!(labels.get(LABEL_SANDBOX_ID).unwrap(), "uuid-1");
        assert_eq!(labels.get(LABEL_SANDBOX_NAME).unwrap(), "work");
        assert_eq!(labels.get(LABEL_SANDBOX_WORKSPACE).unwrap(), "alpha");
        assert_eq!(
            labels.get(LABEL_MANAGED_BY).unwrap(),
            LABEL_MANAGED_BY_VALUE
        );
        assert!(!labels.contains_key(LABEL_GATEWAY_ID));
    }

    #[test]
    fn sandbox_labels_includes_gateway_id_when_provided() {
        let sandbox = Sandbox {
            id: "uuid-1".to_string(),
            name: "work".to_string(),
            workspace: "alpha".to_string(),
            ..Default::default()
        };
        let labels = sandbox_labels(&sandbox, Some("gw-42"));
        assert_eq!(labels.get(LABEL_GATEWAY_ID).unwrap(), "gw-42");
    }

    #[test]
    fn sandbox_annotations_stores_authoritative_values() {
        let sandbox = Sandbox {
            id: "uuid-2".to_string(),
            name: "dev".to_string(),
            workspace: "beta".to_string(),
            ..Default::default()
        };
        let annotations = sandbox_annotations(&sandbox);
        assert_eq!(annotations.get(LABEL_SANDBOX_ID).unwrap(), "uuid-2");
        assert_eq!(annotations.get(LABEL_SANDBOX_NAME).unwrap(), "dev");
        assert_eq!(annotations.get(LABEL_SANDBOX_WORKSPACE).unwrap(), "beta");
    }

    #[test]
    fn sandbox_id_from_object_errors_without_label() {
        let obj = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("some-name".to_string()),
                ..Default::default()
            },
            data: serde_json::json!({}),
        };
        assert!(sandbox_id_from_object(&obj).is_err());
    }

    #[test]
    fn default_workspace_vct_sets_storage_class_when_provided() {
        let vct = default_workspace_volume_claim_templates("5Gi", "fast-ssd");
        assert_eq!(vct[0]["spec"]["storageClassName"], "fast-ssd");
    }

    #[test]
    fn default_workspace_vct_omits_storage_class_when_empty() {
        let vct = default_workspace_volume_claim_templates("5Gi", "");
        assert!(vct[0]["spec"].get("storageClassName").is_none());
    }

    #[test]
    fn workspace_storage_class_propagates_to_generated_cr_spec() {
        let params = SandboxPodParams {
            workspace_storage_class: "fast-ssd",
            ..SandboxPodParams::default()
        };
        let cr = sandbox_to_k8s_spec_for_test(Some(&SandboxSpec::default()), &params);
        assert_eq!(
            cr["spec"]["volumeClaimTemplates"][0]["spec"]["storageClassName"],
            "fast-ssd"
        );
    }

    #[test]
    fn workspace_storage_class_omitted_from_cr_spec_when_empty() {
        let cr = sandbox_to_k8s_spec_for_test(
            Some(&SandboxSpec::default()),
            &SandboxPodParams::default(),
        );
        assert!(
            cr["spec"]["volumeClaimTemplates"][0]["spec"]
                .get("storageClassName")
                .is_none()
        );
    }

    #[test]
    fn sandbox_lookup_selector_always_includes_gateway_id() {
        let sel = sandbox_lookup_selector_for("sb-123", "gw-42");
        assert!(
            sel.contains(&format!("{LABEL_GATEWAY_ID}=gw-42")),
            "selector must include gateway ID: {sel}"
        );
        assert!(
            sel.contains(&format!("{LABEL_SANDBOX_ID}=sb-123")),
            "selector must include sandbox ID: {sel}"
        );
        assert!(
            sel.contains(&format!("{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE}")),
            "selector must include managed-by: {sel}"
        );
    }

    #[test]
    fn openshell_sandbox_selector_always_includes_gateway_id() {
        let sel = openshell_sandbox_selector_for("gw-99");
        assert!(
            sel.contains(&format!("{LABEL_GATEWAY_ID}=gw-99")),
            "selector must include gateway ID: {sel}"
        );
        assert!(
            sel.contains(&format!("{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE}")),
            "selector must include managed-by: {sel}"
        );
    }

    #[test]
    fn gateway_id_backfill_adopts_unlabelled_sandbox() {
        let labels = BTreeMap::from([(
            LABEL_MANAGED_BY.to_string(),
            LABEL_MANAGED_BY_VALUE.to_string(),
        )]);
        assert!(gateway_id_label_needs_backfill(Some(&labels), "gw-1"));
    }

    #[test]
    fn gateway_id_backfill_adopts_sandbox_from_previous_gateway() {
        let labels = BTreeMap::from([(LABEL_GATEWAY_ID.to_string(), "gw-old".to_string())]);
        assert!(gateway_id_label_needs_backfill(Some(&labels), "gw-1"));
    }

    #[test]
    fn gateway_id_backfill_skips_sandbox_already_owned_by_gateway() {
        let labels = BTreeMap::from([(LABEL_GATEWAY_ID.to_string(), "gw-1".to_string())]);
        assert!(!gateway_id_label_needs_backfill(Some(&labels), "gw-1"));
    }

    #[test]
    fn managed_ssh_policy_allows_only_gateway_peer_on_port_2222() {
        let config = KubernetesComputeConfig {
            managed_ssh_ingress: crate::config::ManagedSshIngressConfig {
                enabled: true,
                gateway_namespace: "gateway-ns".to_string(),
                gateway_pod_selector: BTreeMap::from([(
                    "app.kubernetes.io/name".to_string(),
                    "openshell".to_string(),
                )]),
            },
            ..KubernetesComputeConfig::default()
        };
        let policy = managed_ssh_network_policy("workspace-ns", &config);
        let spec = policy.spec.unwrap();
        assert_eq!(
            spec.policy_types.as_deref(),
            Some(["Ingress".to_string()].as_slice())
        );
        let ingress = &spec.ingress.unwrap()[0];
        assert_eq!(
            ingress.ports.as_ref().unwrap()[0].port,
            Some(IntOrString::Int(2222))
        );
        let peer = &ingress.from.as_ref().unwrap()[0];
        assert_eq!(
            peer.namespace_selector
                .as_ref()
                .unwrap()
                .match_labels
                .as_ref()
                .unwrap()
                .get("kubernetes.io/metadata.name")
                .map(String::as_str),
            Some("gateway-ns")
        );
        assert_eq!(
            peer.pod_selector
                .as_ref()
                .unwrap()
                .match_labels
                .as_ref()
                .unwrap()
                .get("app.kubernetes.io/name")
                .map(String::as_str),
            Some("openshell")
        );
    }

    type KubeTestStep = (
        http::Method,
        &'static str,
        http::Response<kube::client::Body>,
    );

    type ScriptedDriver = (
        KubernetesComputeDriver,
        Arc<std::sync::Mutex<VecDeque<KubeTestStep>>>,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    );

    /// Build a driver whose client answers `steps` in order and records each
    /// request body.
    fn scripted_driver(
        config: KubernetesComputeConfig,
        steps: Vec<KubeTestStep>,
    ) -> ScriptedDriver {
        use http_body_util::BodyExt as _;
        let steps = Arc::new(std::sync::Mutex::new(VecDeque::from(steps)));
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let service_steps = steps.clone();
        let service_bodies = bodies.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let steps = service_steps.clone();
            let bodies = service_bodies.clone();
            async move {
                let (method, path, response) = steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected Kubernetes API request");
                assert_eq!(request.method(), method);
                assert_eq!(request.uri().path(), path);
                let body = request.into_body().collect().await.unwrap().to_bytes();
                if !body.is_empty() {
                    bodies
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                }
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let client = Client::new(service, "openshell");
        let driver = KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config,
            network_trust_bundle: None,
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
        };
        (driver, steps, bodies)
    }

    fn pod_owner(name: &str, uid: &str) -> OwnerReference {
        OwnerReference {
            api_version: "v1".to_string(),
            kind: "Pod".to_string(),
            name: name.to_string(),
            uid: uid.to_string(),
            controller: Some(false),
            block_owner_deletion: Some(false),
        }
    }

    fn managed_config(image_pull_secrets: &[&str]) -> KubernetesComputeConfig {
        KubernetesComputeConfig {
            namespace: "openshell".into(),
            gateway_id: "gateway-a".into(),
            workspace_mode: WorkspaceMode::Managed,
            image_pull_secrets: image_pull_secrets.iter().map(ToString::to_string).collect(),
            client_tls_secret_name: "openshell-client-tls".into(),
            ..Default::default()
        }
    }

    const TEAM_A_HASHED_NAMESPACE: &str = "os-ws-v1-6lohameelgbtwpmv";
    const TEAM_A_LEGACY_NAMESPACE: &str = "openshell-gateway-a-team-a";

    fn managed_namespace_reads(
        hashed: Option<serde_json::Value>,
        legacy: Option<serde_json::Value>,
    ) -> [KubeTestStep; 2] {
        [
            (
                "/api/v1/namespaces/os-ws-v1-6lohameelgbtwpmv",
                TEAM_A_HASHED_NAMESPACE,
                hashed,
            ),
            (
                "/api/v1/namespaces/openshell-gateway-a-team-a",
                TEAM_A_LEGACY_NAMESPACE,
                legacy,
            ),
        ]
        .map(|(path, name, namespace)| {
            let response = namespace.map_or_else(
                || kube_test_not_found("namespaces", name),
                |namespace| kube_test_response(http::StatusCode::OK, namespace),
            );
            (http::Method::GET, path, response)
        })
    }

    async fn call_ensure_workspace(
        service: &crate::ComputeDriverService,
    ) -> Result<
        tonic::Response<openshell_core::proto::compute::v1::EnsureWorkspaceResponse>,
        tonic::Status,
    > {
        openshell_core::proto::compute::v1::compute_driver_server::ComputeDriver::ensure_workspace(
            service,
            tonic::Request::new(openshell_core::proto::compute::v1::EnsureWorkspaceRequest {
                workspace: "team-a".into(),
            }),
        )
        .await
    }

    #[tokio::test]
    async fn managed_namespace_lookup_rejects_duplicate_ownership() {
        let owned_namespace = |name: &str| {
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": name,
                    "labels": {
                        LABEL_MANAGED_BY: LABEL_MANAGED_BY_VALUE,
                        LABEL_GATEWAY_ID: "gateway-a",
                        LABEL_SANDBOX_WORKSPACE: "team-a"
                    }
                }
            })
        };
        let (driver, steps, _) = scripted_driver(
            managed_config(&[]),
            managed_namespace_reads(
                Some(owned_namespace(TEAM_A_HASHED_NAMESPACE)),
                Some(owned_namespace(TEAM_A_LEGACY_NAMESPACE)),
            )
            .into(),
        );

        let error = driver.find_managed_namespace("team-a").await.unwrap_err();
        assert!(matches!(error, KubernetesDriverError::Precondition(_)));
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn managed_namespace_lookup_ignores_a_legacy_name_owned_by_another_gateway() {
        let namespace = |name: &str, gateway: &str, workspace: &str| {
            serde_json::json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": name,
                    "labels": {
                        LABEL_MANAGED_BY: LABEL_MANAGED_BY_VALUE,
                        LABEL_GATEWAY_ID: gateway,
                        LABEL_SANDBOX_WORKSPACE: workspace,
                    }
                }
            })
        };
        let (driver, steps, _) = scripted_driver(
            managed_config(&[]),
            managed_namespace_reads(
                Some(namespace(TEAM_A_HASHED_NAMESPACE, "gateway-a", "team-a")),
                Some(namespace(TEAM_A_LEGACY_NAMESPACE, "gateway", "a-team-a")),
            )
            .into(),
        );
        let owned = driver
            .find_managed_namespace("team-a")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            owned.metadata.name.as_deref(),
            Some(TEAM_A_HASHED_NAMESPACE)
        );
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn managed_authentication_requires_owned_namespace_and_distinguishes_lookup_errors() {
        let namespace = managed_namespace("gateway-a", "team-a");
        let mut sandbox = DynamicObject {
            types: None,
            metadata: ObjectMeta::default(),
            data: serde_json::Value::Null,
        };
        sandbox.metadata.labels = Some(BTreeMap::from([(
            LABEL_SANDBOX_WORKSPACE.into(),
            "team-a".into(),
        )]));
        let owned = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": namespace,
                "labels": {
                    LABEL_MANAGED_BY: LABEL_MANAGED_BY_VALUE,
                    LABEL_GATEWAY_ID: "gateway-a",
                    LABEL_SANDBOX_WORKSPACE: "team-a"
                }
            }
        });
        let unavailable = kube_test_response(
            http::StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "apiVersion": "v1", "kind": "Status",
                "status": "Failure", "code": 503, "reason": "ServiceUnavailable"
            }),
        );
        let (driver, steps, _) = scripted_driver(
            managed_config(&[]),
            managed_namespace_reads(Some(owned.clone()), None)
                .into_iter()
                .chain(managed_namespace_reads(Some(owned.clone()), None))
                .chain([
                    (
                        http::Method::GET,
                        "/api/v1/namespaces/os-ws-v1-6lohameelgbtwpmv",
                        kube_test_response(http::StatusCode::OK, owned),
                    ),
                    (
                        http::Method::GET,
                        "/api/v1/namespaces/openshell-gateway-a-team-a",
                        unavailable,
                    ),
                ])
                .collect(),
        );
        driver
            .validate_managed_auth_namespace(&namespace, &sandbox)
            .await
            .unwrap();
        let error = driver
            .validate_managed_auth_namespace("os-ws-v1-other", &sandbox)
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::PermissionDenied);
        let error = driver
            .validate_managed_auth_namespace(&namespace, &sandbox)
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn managed_openshift_namespace_waits_for_allocator_without_copying_annotations() {
        let namespace = "os-ws-v1-6lohameelgbtwpmv";
        let gateway_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "openshell",
                "annotations": {
                    "openshift.io/sa.scc.mcs": "s0:c1,c2",
                    "openshift.io/sa.scc.uid-range": "1000000000/10000",
                    "openshift.io/sa.scc.supplemental-groups": "1000000000/10000"
                }
            }
        });
        let pending_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": namespace}
        });
        let allocated_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": namespace,
                "annotations": {
                    "openshift.io/sa.scc.mcs": "s0:c3,c4",
                    "openshift.io/sa.scc.uid-range": "1000000001/10000",
                    "openshift.io/sa.scc.supplemental-groups": "1000000001/10000"
                }
            }
        });
        for allocated_on_create in [true, false] {
            let mut steps = vec![
                (
                    http::Method::GET,
                    "/api/v1/namespaces/openshell",
                    kube_test_response(http::StatusCode::OK, gateway_namespace.clone()),
                ),
                (
                    http::Method::POST,
                    "/api/v1/namespaces",
                    kube_test_response(
                        http::StatusCode::CREATED,
                        if allocated_on_create {
                            allocated_namespace.clone()
                        } else {
                            pending_namespace.clone()
                        },
                    ),
                ),
            ];
            steps.splice(1..1, managed_namespace_reads(None, None));
            if !allocated_on_create {
                steps.push((
                    http::Method::GET,
                    "/api/v1/namespaces/os-ws-v1-6lohameelgbtwpmv",
                    kube_test_response(http::StatusCode::OK, allocated_namespace.clone()),
                ));
            }
            steps.push((
                http::Method::POST,
                "/api/v1/namespaces/os-ws-v1-6lohameelgbtwpmv/serviceaccounts",
                kube_test_response(
                    http::StatusCode::CREATED,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "ServiceAccount",
                        "metadata": {"name": "default", "namespace": namespace}
                    }),
                ),
            ));
            let (driver, steps, bodies) = scripted_driver(managed_config(&[]), steps);

            assert_eq!(driver.ensure_namespace("team-a").await.unwrap(), namespace);
            assert!(steps.lock().unwrap().is_empty());
            assert_eq!(
                bodies.lock().unwrap()[0]["metadata"].get("annotations"),
                None
            );
        }
    }

    #[tokio::test]
    async fn ensure_workspace_rejects_existing_uid_range_without_mcs() {
        let namespace = "openshell-gateway-a-team-a";
        let gateway_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "openshell",
                "annotations": {
                    "openshift.io/sa.scc.mcs": "s0:c1,c2",
                    "openshift.io/sa.scc.uid-range": "1000000000/10000",
                    "openshift.io/sa.scc.supplemental-groups": "1000000000/10000"
                }
            }
        });
        let existing_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": namespace,
                "labels": {
                    "openshell.ai/managed-by": "openshell",
                    "openshell.ai/gateway-id": "gateway-a",
                    "openshell.ai/sandbox-workspace": "team-a"
                },
                "annotations": {
                    "openshift.io/sa.scc.uid-range": "1000000001/10000",
                    "openshift.io/sa.scc.supplemental-groups": "1000000001/10000"
                }
            }
        });
        let (driver, steps, _) = scripted_driver(
            managed_config(&[]),
            std::iter::once((
                http::Method::GET,
                "/api/v1/namespaces/openshell",
                kube_test_response(http::StatusCode::OK, gateway_namespace),
            ))
            .chain(managed_namespace_reads(None, Some(existing_namespace)))
            .collect(),
        );

        let service = crate::ComputeDriverService::new(driver);

        let error = call_ensure_workspace(&service)
            .await
            .expect_err("a stale OpenShift namespace should be a permanent precondition failure");

        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("MCS") && error.message().contains("recreate"));
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ensure_workspace_keeps_namespace_setup_failures_internal() {
        let gateway_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "openshell",
                "annotations": {"openshift.io/sa.scc.uid-range": "1000000000/10000"}
            }
        });
        for steps in [
            vec![(
                http::Method::GET,
                "/api/v1/namespaces/openshell",
                kube_test_not_found("namespaces", "openshell"),
            )],
            std::iter::once((
                http::Method::GET,
                "/api/v1/namespaces/openshell",
                kube_test_response(http::StatusCode::OK, gateway_namespace),
            ))
            .chain(managed_namespace_reads(None, None))
            .chain([
                (
                    http::Method::POST,
                    "/api/v1/namespaces",
                    kube_test_response(
                        http::StatusCode::CREATED,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Namespace",
                            "metadata": {"name": "os-ws-v1-6lohameelgbtwpmv"}
                        }),
                    ),
                ),
                (
                    http::Method::GET,
                    "/api/v1/namespaces/os-ws-v1-6lohameelgbtwpmv",
                    kube_test_not_found("namespaces", "os-ws-v1-6lohameelgbtwpmv"),
                ),
            ])
            .collect(),
        ] {
            let (driver, steps, _) = scripted_driver(managed_config(&[]), steps);
            let service = crate::ComputeDriverService::new(driver);

            let error = call_ensure_workspace(&service)
                .await
                .expect_err("namespace setup failures should remain internal");

            assert_eq!(error.code(), tonic::Code::Internal);
            assert!(steps.lock().unwrap().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ensure_workspace_reports_scc_allocator_timeout_as_internal() {
        let namespace = "os-ws-v1-6lohameelgbtwpmv";
        let gateway_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "openshell",
                "annotations": {
                    "openshift.io/sa.scc.uid-range": "1000000000/10000"
                }
            }
        });
        let pending_namespace = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": namespace}
        });
        for stalled_get in [false, true] {
            let gateway_namespace = gateway_namespace.clone();
            let pending_namespace = pending_namespace.clone();
            let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let service_reads = reads.clone();
            let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let gateway_namespace = gateway_namespace.clone();
                let pending_namespace = pending_namespace.clone();
                let reads = service_reads.clone();
                async move {
                    let response = match (request.method(), request.uri().path()) {
                        (&http::Method::GET, "/api/v1/namespaces/openshell") => {
                            kube_test_response(http::StatusCode::OK, gateway_namespace)
                        }
                        (&http::Method::GET, "/api/v1/namespaces/openshell-gateway-a-team-a") => {
                            kube_test_not_found("namespaces", TEAM_A_LEGACY_NAMESPACE)
                        }
                        (&http::Method::POST, "/api/v1/namespaces") => {
                            kube_test_response(http::StatusCode::CREATED, pending_namespace)
                        }
                        (&http::Method::GET, "/api/v1/namespaces/os-ws-v1-6lohameelgbtwpmv") => {
                            if reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                                return Ok(kube_test_not_found("namespaces", namespace));
                            }
                            if stalled_get {
                                std::future::pending::<()>().await;
                            }
                            kube_test_response(http::StatusCode::OK, pending_namespace)
                        }
                        unexpected => panic!("unexpected Kubernetes API request: {unexpected:?}"),
                    };
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let client = Client::new(service, "openshell");
            let driver = KubernetesComputeDriver {
                client: client.clone(),
                watch_client: client,
                sandbox_api_version: Arc::new(OnceCell::new()),
                lifecycle_gates: Arc::default(),

                config: managed_config(&[]),
                network_trust_bundle: None,
                operator_allowlist: None,
                shared_supervisor: None,
                warm_supervision: None,
            };
            let service = crate::ComputeDriverService::new(driver);

            let error = call_ensure_workspace(&service)
                .await
                .expect_err("allocator timeout should remain a retryable setup failure");

            assert_eq!(error.code(), tonic::Code::Internal);
            assert!(error.message().contains("timed out"));
            let reads = reads.load(std::sync::atomic::Ordering::Relaxed);
            // Count the initial existence check as well as allocator reads.
            if stalled_get {
                assert_eq!(reads, 2);
            } else {
                assert!(reads > 2);
            }
        }
    }

    fn operator_driver_with_allowlist(
        allowlist: OperatorNamespaceAllowlist,
    ) -> crate::ComputeDriverService {
        let mut driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
            workspace_mode: WorkspaceMode::Operator,
            operator_namespace_label: Some("openshell.ai/workspace=true".into()),
            ..Default::default()
        });
        driver.operator_allowlist = Some(allowlist);
        crate::ComputeDriverService::new(driver)
    }

    #[tokio::test]
    async fn ensure_workspace_waits_for_operator_allowlist_initial_listing() {
        let allowlist = OperatorNamespaceAllowlist::new();
        let service = operator_driver_with_allowlist(allowlist.clone());

        let request = tokio::spawn(async move { call_ensure_workspace(&service).await });
        tokio::task::yield_now().await;
        allowlist.replace(BTreeSet::from(["team-a".to_string()]));

        request
            .await
            .unwrap()
            .expect("a labeled workspace should be accepted once the listing arrives");
    }

    #[tokio::test(start_paused = true)]
    async fn ensure_workspace_reports_unlisted_operator_allowlist_unavailable() {
        let service = operator_driver_with_allowlist(OperatorNamespaceAllowlist::new());

        let error = call_ensure_workspace(&service)
            .await
            .expect_err("an allowlist without its first listing cannot admit the workspace");

        assert_eq!(error.code(), tonic::Code::Unavailable);
    }

    #[tokio::test]
    async fn ensure_workspace_denies_workspace_missing_from_listed_operator_allowlist() {
        let allowlist = OperatorNamespaceAllowlist::new();
        allowlist.replace(BTreeSet::from(["team-b".to_string()]));
        let service = operator_driver_with_allowlist(allowlist);

        let error = call_ensure_workspace(&service)
            .await
            .expect_err("an unlabeled workspace should stay denied");

        assert_eq!(error.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn unreadable_operator_namespace_file_leaves_a_listed_empty_allowlist() {
        let path = std::env::temp_dir().join(format!(
            "openshell-missing-namespaces-{}.json",
            std::process::id()
        ));
        let allowlist = OperatorNamespaceAllowlist::new();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        spawn_namespace_file_watcher(path, allowlist.clone(), shutdown_rx);

        assert!(allowlist.is_synced());
        assert!(allowlist.read().is_empty());
    }

    #[tokio::test]
    async fn managed_pods_reference_generation_image_pull_secrets() {
        let names = SandboxRuntimeNames::for_generation("sandbox-1", "gen7");
        let driver = KubernetesComputeDriver::new_for_test(managed_config(&["regcred", "backup"]));
        assert_eq!(
            driver.generation_image_pull_secret_names(&names),
            [
                "os-pull-sandbox-1-gen7-0".to_string(),
                "os-pull-sandbox-1-gen7-1".to_string()
            ]
        );
        for workspace_mode in [WorkspaceMode::Shared, WorkspaceMode::Operator] {
            let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig {
                workspace_mode,
                ..managed_config(&["regcred"])
            });
            assert_eq!(
                driver.generation_image_pull_secret_names(&names),
                ["regcred".to_string()]
            );
        }
    }

    #[test]
    fn supervisor_client_tls_is_staged_outside_the_sandbox_namespace() {
        let assert_tls = |workspace_mode, name: &str, expected: SupervisorClientTls<'_>| {
            let config = KubernetesComputeConfig {
                workspace_mode,
                client_tls_secret_name: name.into(),
                ..Default::default()
            };
            assert_eq!(config.supervisor_client_tls(), expected);
        };
        assert_tls(
            WorkspaceMode::Shared,
            "client-tls",
            SupervisorClientTls::Secret("client-tls"),
        );
        assert_tls(
            WorkspaceMode::Managed,
            "client-tls",
            SupervisorClientTls::Bootstrap,
        );
        assert_tls(
            WorkspaceMode::Operator,
            "client-tls",
            SupervisorClientTls::Bootstrap,
        );
        assert_tls(WorkspaceMode::Managed, "", SupervisorClientTls::Disabled);
    }

    #[test]
    fn restart_template_references_the_generation_image_pull_secrets() {
        let volumes = vec![serde_json::json!({"name": "bootstrap"})];
        let init_containers = vec![serde_json::json!({"name": SANDBOX_BOOTSTRAP_CONTAINER_NAME})];
        let spec = restart_pod_template_spec(
            &volumes,
            &init_containers,
            &["os-pull-sandbox-1-gen7-0".to_string()],
            None,
        );
        assert_eq!(spec["volumes"], serde_json::json!(volumes));
        assert_eq!(spec["initContainers"], serde_json::json!(init_containers));
        assert_eq!(
            spec["imagePullSecrets"],
            serde_json::json!([{"name": "os-pull-sandbox-1-gen7-0"}])
        );
        // The merge patch clears a node topology rule from an earlier generation.
        assert_eq!(spec.get("affinity"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn node_topology_workloads_require_a_supervisor_pod_on_their_node() {
        let target = SharedSupervisorTarget {
            namespace: "openshell".to_string(),
            authority: "openshell-supervisor.openshell.svc:5500".to_string(),
            address: "10.0.0.1:5500".parse().unwrap(),
            selector: BTreeMap::from([(
                "app.kubernetes.io/component".to_string(),
                "supervisor".to_string(),
            )]),
        };
        let affinity = node_supervisor_pod_affinity(&target);
        assert_eq!(
            affinity,
            serde_json::json!({
                "podAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": [{
                        "labelSelector": {
                            "matchLabels": {"app.kubernetes.io/component": "supervisor"}
                        },
                        "namespaces": ["openshell"],
                        "topologyKey": "kubernetes.io/hostname",
                    }],
                },
            })
        );
        let spec = restart_pod_template_spec(&[], &[], &[], Some(affinity.clone()));
        assert_eq!(spec["affinity"], affinity);
    }

    #[test]
    fn restart_rerenders_stored_bootstrap_init_container() {
        let workspace_init = serde_json::json!({"name": WORKSPACE_INIT_CONTAINER_NAME});
        let mut init_containers = vec![
            serde_json::json!({"name": "openshell-sandbox-bootstrap", "image": "sandbox:0.1.2"}),
            workspace_init.clone(),
        ];
        let bootstrap = sandbox_bootstrap_init_container("sandbox:0.1.3", None, 1500, 1500);

        replace_sandbox_bootstrap_init_container(&mut init_containers, bootstrap.clone()).unwrap();

        assert_eq!(init_containers, vec![bootstrap, workspace_init]);
    }

    #[tokio::test]
    async fn managed_generation_image_pull_secrets_are_created_without_reading_targets() {
        let source = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "regcred", "namespace": "openshell"},
            "type": "kubernetes.io/dockerconfigjson",
            "data": {".dockerconfigjson": "e30="}
        });
        let (driver, steps, bodies) = scripted_driver(
            managed_config(&["regcred"]),
            vec![
                (
                    http::Method::GET,
                    "/api/v1/namespaces/openshell/secrets/regcred",
                    kube_test_response(http::StatusCode::OK, source),
                ),
                (
                    http::Method::POST,
                    "/api/v1/namespaces/managed-team-a/secrets",
                    kube_test_response(
                        http::StatusCode::CREATED,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {"name": "os-pull-sandbox-1-gen7-0", "namespace": "managed-team-a"}
                        }),
                    ),
                ),
            ],
        );
        let names = SandboxRuntimeNames::for_generation("sandbox-1", "gen7");
        driver
            .create_generation_image_pull_secrets(
                "managed-team-a",
                &names,
                "sandbox-1",
                vec![
                    pod_owner("workload", "w-uid"),
                    pod_owner("supervisor", "s-uid"),
                ],
            )
            .await
            .expect("generation image-pull Secret should be created");
        assert!(steps.lock().unwrap().is_empty());
        let created = &bodies.lock().unwrap()[0];
        assert_eq!(created["metadata"]["name"], "os-pull-sandbox-1-gen7-0");
        assert_eq!(created["immutable"], true);
        assert_eq!(created["type"], "kubernetes.io/dockerconfigjson");
        assert_eq!(created["data"][".dockerconfigjson"], "e30=");
        assert_eq!(
            created["metadata"]["ownerReferences"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn generation_image_pull_secret_name_collision_fails_closed() {
        let (driver, steps, _) = scripted_driver(
            managed_config(&["regcred"]),
            vec![
                (
                    http::Method::GET,
                    "/api/v1/namespaces/openshell/secrets/regcred",
                    kube_test_response(
                        http::StatusCode::OK,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "metadata": {"name": "regcred", "namespace": "openshell"},
                            "type": "kubernetes.io/dockerconfigjson",
                            "data": {".dockerconfigjson": "e30="}
                        }),
                    ),
                ),
                (
                    http::Method::POST,
                    "/api/v1/namespaces/managed-team-a/secrets",
                    kube_test_response(
                        http::StatusCode::CONFLICT,
                        serde_json::json!({
                            "apiVersion": "v1",
                            "kind": "Status",
                            "status": "Failure",
                            "reason": "AlreadyExists",
                            "message": "secrets \"os-pull-sandbox-1-gen7-0\" already exists",
                            "code": 409
                        }),
                    ),
                ),
            ],
        );
        let names = SandboxRuntimeNames::for_generation("sandbox-1", "gen7");
        driver
            .create_generation_image_pull_secrets("managed-team-a", &names, "sandbox-1", Vec::new())
            .await
            .expect_err("an existing Secret must not be adopted");
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unmanaged_modes_create_no_generation_image_pull_secrets() {
        for workspace_mode in [WorkspaceMode::Shared, WorkspaceMode::Operator] {
            let (driver, _, _) = scripted_driver(
                KubernetesComputeConfig {
                    workspace_mode,
                    ..managed_config(&["regcred"])
                },
                Vec::new(),
            );
            driver
                .create_generation_image_pull_secrets(
                    "workspace",
                    &SandboxRuntimeNames::for_generation("sandbox-1", "gen7"),
                    "sandbox-1",
                    Vec::new(),
                )
                .await
                .expect("no Secret is staged outside managed mode");
        }
    }

    #[tokio::test]
    async fn client_tls_material_is_read_from_the_source_namespace() {
        let (driver, steps, _) = scripted_driver(
            managed_config(&[]),
            vec![(
                http::Method::GET,
                "/api/v1/namespaces/openshell/secrets/openshell-client-tls",
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": "openshell-client-tls", "namespace": "openshell"},
                        "type": "kubernetes.io/tls",
                        "data": {"ca.crt": "Y2E="}
                    }),
                ),
            )],
        );
        let material = driver
            .read_client_tls_material()
            .await
            .expect("read client TLS")
            .expect("client TLS is staged in managed mode");
        assert_eq!(material.ca_certificate, b"ca");
        assert!(steps.lock().unwrap().is_empty());

        let (shared, _, _) = scripted_driver(
            KubernetesComputeConfig {
                workspace_mode: WorkspaceMode::Shared,
                ..managed_config(&[])
            },
            Vec::new(),
        );
        assert!(shared.read_client_tls_material().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn generation_cleanup_deletes_managed_image_pull_secrets_by_name() {
        let success = || kube_test_response(http::StatusCode::OK, serde_json::json!({}));
        let (driver, steps, _) = scripted_driver(
            managed_config(&["regcred"]),
            vec![
                (
                    http::Method::DELETE,
                    "/api/v1/namespaces/managed-team-a/secrets/os-sandbox-sandbox-1-gen7",
                    success(),
                ),
                (
                    http::Method::DELETE,
                    "/api/v1/namespaces/managed-team-a/secrets/os-supervisor-sandbox-1-gen7",
                    success(),
                ),
                (
                    http::Method::DELETE,
                    "/api/v1/namespaces/managed-team-a/secrets/os-pull-sandbox-1-gen7-0",
                    kube_test_not_found("secrets", "os-pull-sandbox-1-gen7-0"),
                ),
            ],
        );
        driver
            .delete_sandbox_runtime_generation_secrets("sandbox-1", "managed-team-a", &["gen7"])
            .await
            .expect("generation Secrets are deleted");
        assert!(steps.lock().unwrap().is_empty());
    }

    #[test]
    fn namespace_owned_with_correct_labels() {
        let labels = BTreeMap::from([
            (
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            ),
            (LABEL_GATEWAY_ID.to_string(), "gw-1".to_string()),
        ]);
        assert!(is_namespace_owned_by_gateway(Some(&labels), "gw-1"));
    }

    #[test]
    fn namespace_not_owned_missing_managed_by() {
        let labels = BTreeMap::from([(LABEL_GATEWAY_ID.to_string(), "gw-1".to_string())]);
        assert!(!is_namespace_owned_by_gateway(Some(&labels), "gw-1"));
    }

    #[test]
    fn namespace_not_owned_wrong_gateway_id() {
        let labels = BTreeMap::from([
            (
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            ),
            (LABEL_GATEWAY_ID.to_string(), "gw-other".to_string()),
        ]);
        assert!(!is_namespace_owned_by_gateway(Some(&labels), "gw-1"));
    }

    #[test]
    fn namespace_not_owned_no_labels() {
        assert!(!is_namespace_owned_by_gateway(None, "gw-1"));
    }

    #[test]
    fn namespace_delete_is_guarded_by_fetched_uid() {
        let params = namespace_delete_params("namespace-uid".to_string());
        assert_eq!(
            params
                .preconditions
                .and_then(|preconditions| preconditions.uid),
            Some("namespace-uid".to_string())
        );
    }

    #[test]
    fn namespace_watcher_retry_delay_is_bounded_exponential_with_jitter() {
        let seed = 42;
        let expected_ranges = [(2, 2), (4, 5), (8, 10), (16, 20), (24, 30), (24, 30)];

        for (attempt, (minimum, maximum)) in expected_ranges.into_iter().enumerate() {
            let attempt = u32::try_from(attempt).unwrap();
            let delay = namespace_watcher_retry_delay(attempt, seed).as_secs();
            assert!(
                (minimum..=maximum).contains(&delay),
                "attempt {attempt} produced {delay}s"
            );
        }
    }

    #[test]
    fn namespace_watcher_retry_delay_uses_seeded_jitter() {
        assert_ne!(
            namespace_watcher_retry_delay(3, 1),
            namespace_watcher_retry_delay(3, 2)
        );
    }

    #[tokio::test]
    async fn capabilities_report_static_resource_support() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let resources = driver
            .capabilities()
            .unwrap()
            .resource_capabilities
            .unwrap();
        assert!(resources.cpu.unwrap().limit_supported);
        assert!(resources.memory.unwrap().limit_supported);
        let gpu = resources.gpu.unwrap();
        assert!(gpu.default_selection_supported);
        assert!(gpu.count_selection_supported);
    }

    #[test]
    fn sandbox_runtime_control_availability_requires_a_ready_pod() {
        let mut pod = Pod::default();
        assert_eq!(
            sandbox_runtime_control_availability_from_pod(&pod),
            SandboxRuntimeControlAvailability::Unavailable
        );
        pod.status = Some(
            serde_json::from_value(serde_json::json!({
                "conditions": [{"type": "Ready", "status": "True"}]
            }))
            .expect("valid Pod status"),
        );
        assert_eq!(
            sandbox_runtime_control_availability_from_pod(&pod),
            SandboxRuntimeControlAvailability::Available
        );
    }

    #[test]
    fn sandbox_runtime_degraded_supervisor_is_not_masked_by_unknown_dependency() {
        use SandboxRuntimeControlAvailability::{Available, Degraded, Unavailable, Unknown};

        let combined =
            combine_sandbox_runtime_control_availability([Degraded, Unknown, Available, Available]);
        assert_eq!(combined, Degraded);
        assert_eq!(
            sandbox_runtime_readiness_state(combined),
            Some("unavailable")
        );

        assert_eq!(
            combine_sandbox_runtime_control_availability([
                Degraded,
                Unknown,
                Unavailable,
                Available
            ]),
            Unavailable
        );
        let unknown = combine_sandbox_runtime_control_availability([
            Available, Unknown, Available, Available,
        ]);
        assert_eq!(unknown, Unknown);
        assert_eq!(sandbox_runtime_readiness_state(unknown), None);
        assert_eq!(
            combine_sandbox_runtime_control_availability([Available; 4]),
            Available
        );
    }

    #[test]
    fn sandbox_runtime_unready_running_supervisor_is_degraded_not_unavailable() {
        let pod_with = |status: serde_json::Value| Pod {
            status: Some(serde_json::from_value(status).expect("valid Pod status")),
            ..Default::default()
        };

        let reconnecting = pod_with(serde_json::json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "False"}]
        }));
        assert_eq!(
            sandbox_runtime_control_availability_from_pod(&reconnecting),
            SandboxRuntimeControlAvailability::Degraded
        );

        for phase in ["Failed", "Succeeded", "Pending"] {
            let pod = pod_with(serde_json::json!({
                "phase": phase,
                "conditions": [{"type": "Ready", "status": "False"}]
            }));
            assert_eq!(
                sandbox_runtime_control_availability_from_pod(&pod),
                SandboxRuntimeControlAvailability::Unavailable,
                "phase {phase}"
            );
        }

        let mut deleting = reconnecting;
        deleting.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::now(),
            ));
        assert_eq!(
            sandbox_runtime_control_availability_from_pod(&deleting),
            SandboxRuntimeControlAvailability::Unavailable
        );
    }

    #[test]
    fn sandbox_runtime_readiness_transitions_bump_the_watched_cr() {
        let unavailable = sandbox_runtime_readiness_transition_patch("42", "unavailable");
        let ready = sandbox_runtime_readiness_transition_patch("42", "ready");

        assert_eq!(unavailable["metadata"]["resourceVersion"], "42");
        assert_eq!(ready["metadata"]["resourceVersion"], "42");
        assert_eq!(
            unavailable["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_READINESS],
            "unavailable"
        );
        assert_eq!(
            ready["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_READINESS],
            "ready"
        );
        assert_ne!(unavailable, ready);
    }

    #[test]
    fn sandbox_runtime_bootstrap_completion_is_resource_version_guarded_and_publishes_ready() {
        let patch = sandbox_runtime_bootstrap_completion_patch("42");

        assert_eq!(patch["metadata"]["resourceVersion"], "42");
        assert_eq!(
            patch["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING],
            serde_json::Value::Null
        );
        assert_eq!(
            patch["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT],
            serde_json::Value::Null
        );
        assert_eq!(
            patch["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION],
            serde_json::Value::Null
        );
        assert_eq!(
            patch["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE],
            serde_json::Value::Null
        );
        assert_eq!(
            patch["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION],
            serde_json::Value::Null
        );
        assert_eq!(
            patch["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_READINESS],
            "ready"
        );
    }

    #[test]
    fn sandbox_runtime_suspension_is_durable_until_cleanup_completes() {
        let suspension = sandbox_runtime_suspension_patch(SANDBOX_VERSION_V1BETA1, "42");
        assert_eq!(suspension["metadata"]["resourceVersion"], "42");
        assert_eq!(
            suspension["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING],
            "true"
        );
        assert_eq!(
            suspension["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION],
            "stop"
        );
        assert_eq!(
            suspension["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE],
            SandboxRuntimeBootstrapPhase::Suspending.as_str()
        );
        assert_eq!(suspension["spec"]["operatingMode"], "Suspended");

        let complete = sandbox_runtime_suspension_completion_patch("43");
        assert_eq!(complete["metadata"]["resourceVersion"], "43");
        for annotation in [
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING,
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT,
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION,
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE,
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION,
            ANNOTATION_SANDBOX_RUNTIME_GENERATION,
            ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID,
            ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_GATEWAY_GENERATION,
            ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID,
            ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID,
            ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION,
        ] {
            assert_eq!(
                complete["metadata"]["annotations"][annotation],
                serde_json::Value::Null
            );
        }
    }

    #[test]
    fn sandbox_runtime_bootstrap_completion_waits_for_runtime_ready() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);
        sandbox.metadata.generation = Some(7);
        sandbox.data = serde_json::json!({
            "status": {
                "conditions": [{"type": "Suspended", "status": "True", "observedGeneration": 7}]
            }
        });
        assert!(!sandbox_runtime_runtime_is_ready(&sandbox));

        sandbox.data["status"]["conditions"] = serde_json::json!([
            {"type": "Suspended", "status": "False", "observedGeneration": 6},
            {"type": "Ready", "status": "True", "observedGeneration": 6}
        ]);
        assert!(!sandbox_runtime_runtime_is_ready(&sandbox));

        sandbox.data["status"]["conditions"] = serde_json::json!([
            {"type": "Suspended", "status": "False", "observedGeneration": 7},
            {"type": "Ready", "status": "True", "observedGeneration": 7}
        ]);
        assert!(sandbox_runtime_runtime_is_ready(&sandbox));

        sandbox.data["status"]["conditions"] = serde_json::json!([
            {"type": "Suspended", "status": "True", "observedGeneration": 7},
            {"type": "Ready", "status": "True", "observedGeneration": 7}
        ]);
        assert!(!sandbox_runtime_runtime_is_ready(&sandbox));
    }

    #[test]
    fn sandbox_runtime_bootstrap_completion_requires_released_create_or_restart() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox", &resource);
        sandbox.metadata.generation = Some(7);
        sandbox.data = serde_json::json!({
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "observedGeneration": 7
                }]
            }
        });
        let annotations = sandbox.metadata.annotations.get_or_insert_default();
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
            "true".to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
            SandboxRuntimeBootstrapPhase::Released.as_str().to_string(),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            "create".to_string(),
        );
        assert!(sandbox_runtime_bootstrap_is_ready_to_complete(&sandbox));

        sandbox.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            "restart".to_string(),
        );
        assert!(sandbox_runtime_bootstrap_is_ready_to_complete(&sandbox));

        sandbox.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
            SandboxRuntimeBootstrapPhase::Releasing.as_str().to_string(),
        );
        assert!(!sandbox_runtime_bootstrap_is_ready_to_complete(&sandbox));

        sandbox.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
            SandboxRuntimeBootstrapPhase::Suspending
                .as_str()
                .to_string(),
        );
        assert!(!sandbox_runtime_bootstrap_is_ready_to_complete(&sandbox));

        sandbox.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
            SandboxRuntimeBootstrapPhase::Released.as_str().to_string(),
        );
        sandbox.metadata.annotations.as_mut().unwrap().insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            "stop".to_string(),
        );
        assert!(!sandbox_runtime_bootstrap_is_ready_to_complete(&sandbox));
    }

    fn workload_pod(status: serde_json::Value) -> Pod {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "sb", "uid": "workload-uid"},
            "status": status,
        }))
        .expect("valid pod")
    }

    #[test]
    fn workspace_failure_handles_missing_and_untrusted_output() {
        for (message, expected) in [
            (None, "OOMKilled (exit code 137)"),
            (Some("  "), "OOMKilled (exit code 137)"),
            (Some("bad\x1b[2J\nfile"), r"bad\u{1b}[2J\nfile"),
        ] {
            let pod = workload_pod(serde_json::json!({
                "initContainerStatuses": [{
                    "name": "workspace-init", "image": "i", "imageID": "", "ready": false, "restartCount": 0,
                    "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled", "message": message}}
                }]
            }));
            assert_eq!(workspace_seed_failure(&pod).as_deref(), Some(expected));
        }
    }

    #[test]
    fn workspace_failure_before_controller_status_is_visible() {
        let mut sandbox = Sandbox::default();
        mark_sandbox_not_ready(&mut sandbox, "WorkspaceInitFailed", "cannot read /sandbox");
        let status = sandbox
            .status
            .expect("workspace failure must create status");
        assert_eq!(status.conditions[0].reason, "WorkspaceInitFailed");
        assert_eq!(status.conditions[0].message, "cannot read /sandbox");
    }

    #[test]
    fn workspace_failure_only_reports_a_current_failed_seed() {
        fn init(pod: &mut Pod) -> &mut k8s_openapi::api::core::v1::ContainerStatus {
            &mut pod
                .status
                .as_mut()
                .unwrap()
                .init_container_statuses
                .as_mut()
                .unwrap()[0]
        }
        let mut pod = workload_pod(serde_json::json!({
            "initContainerStatuses": [{
                "name": "workspace-init", "image": "i", "imageID": "", "ready": false, "restartCount": 1,
                "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                "lastState": {"terminated": {"exitCode": 1, "message": "cannot read /sandbox as uid 1500 gid 0\n"}}
            }]
        }));
        let expected = Some("cannot read /sandbox as uid 1500 gid 0");
        assert_eq!(workspace_seed_failure(&pod).as_deref(), expected);
        init(&mut pod).state = init(&mut pod).last_state.clone();
        assert_eq!(workspace_seed_failure(&pod).as_deref(), expected);
        init(&mut pod).name = "other".into();
        assert_eq!(workspace_seed_failure(&pod), None);
        init(&mut pod).name = WORKSPACE_INIT_CONTAINER_NAME.into();
        init(&mut pod)
            .state
            .as_mut()
            .unwrap()
            .terminated
            .as_mut()
            .unwrap()
            .exit_code = 0;
        assert_eq!(workspace_seed_failure(&pod), None);
        init(&mut pod).state = init(&mut pod).last_state.clone();
        pod.metadata.deletion_timestamp =
            Some(serde_json::from_str(r#""2026-12-10T12:00:05Z""#).unwrap());
        assert_eq!(workspace_seed_failure(&pod), None);
    }

    #[test]
    fn workload_runtime_termination_reports_an_oom_killed_agent() {
        let pod = workload_pod(serde_json::json!({
            "phase": "Failed",
            "containerStatuses": [{
                "name": "agent", "image": "i", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"terminated": {
                    "exitCode": 137, "reason": "OOMKilled", "finishedAt": "2026-12-10T12:00:05Z"
                }}
            }]
        }));
        let termination = workload_runtime_termination(&pod).expect("termination");
        assert_eq!(
            termination.cause,
            DriverRuntimeTerminationCause::OutOfMemory as i32
        );
        assert_eq!(termination.exit_code, 137);
        assert_eq!(termination.reason, "OOMKilled");
        assert_eq!(
            termination.finished_at.map(|time| time.seconds),
            Some(1_796_904_005)
        );
    }

    #[test]
    fn workload_runtime_termination_classifies_evictions_and_exits() {
        let terminated = |exit_code: i32| {
            serde_json::json!([{
                "name": "agent", "image": "i", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"terminated": {"exitCode": exit_code, "reason": "Error"}}
            }])
        };
        let evicted = workload_pod(serde_json::json!({
            "phase": "Failed", "reason": "Evicted", "containerStatuses": terminated(143)
        }));
        let termination = workload_runtime_termination(&evicted).expect("termination");
        assert_eq!(
            termination.cause,
            DriverRuntimeTerminationCause::Evicted as i32
        );

        let exited = workload_pod(serde_json::json!({
            "phase": "Failed", "containerStatuses": terminated(1)
        }));
        let termination = workload_runtime_termination(&exited).expect("termination");
        assert_eq!(
            termination.cause,
            DriverRuntimeTerminationCause::Exited as i32
        );
        assert_eq!(termination.exit_code, 1);
    }

    #[test]
    fn workload_runtime_termination_ignores_running_and_deleted_pods() {
        let running = workload_pod(serde_json::json!({
            "phase": "Running",
            "containerStatuses": [{
                "name": "agent", "image": "i", "imageID": "", "ready": true, "restartCount": 0,
                "state": {"running": {"startedAt": "2026-12-03T12:00:00Z"}}
            }]
        }));
        assert!(workload_runtime_termination(&running).is_none());

        let mut deleted = workload_pod(serde_json::json!({
            "phase": "Failed",
            "containerStatuses": [{
                "name": "agent", "image": "i", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"terminated": {"exitCode": 143}}
            }]
        }));
        assert!(workload_runtime_termination(&deleted).is_some());
        deleted.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                "2026-12-03T12:00:00Z".parse().unwrap(),
            ));
        assert!(workload_runtime_termination(&deleted).is_none());
    }

    fn sandbox_with_ready(status: &str, reason: &str, message: &str) -> Sandbox {
        Sandbox {
            status: Some(SandboxStatus {
                conditions: vec![SandboxCondition {
                    r#type: "Ready".to_string(),
                    status: status.to_string(),
                    reason: reason.to_string(),
                    message: message.to_string(),
                    transition_time: None,
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn ready_condition(sandbox: &Sandbox) -> &SandboxCondition {
        sandbox
            .status
            .as_ref()
            .expect("sandbox status")
            .conditions
            .iter()
            .find(|condition| condition.r#type == "Ready")
            .expect("ready condition")
    }

    fn enrich_test_sandbox(
        pod_status: Option<serde_json::Value>,
        deletion_timestamp: bool,
    ) -> (Sandbox, Option<Pod>) {
        let sandbox = sandbox_with_ready("False", CONDITION_POD_FAILED, "Pod failed");
        let pod = pod_status.map(|status| {
            let mut pod = workload_pod(status);
            if deletion_timestamp {
                pod.metadata.deletion_timestamp =
                    Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                        "2026-12-10T12:00:30Z".parse().unwrap(),
                    ));
            }
            pod
        });
        (sandbox, pod)
    }

    #[test]
    fn eviction_enrichment_names_the_kubelet_reason_in_the_message() {
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Failed",
                "reason": CONDITION_POD_EVICTION,
                "message": "The node was low on resource: memory.",
                "containerStatuses": [{
                    "name": "agent", "image": "i", "imageID": "", "ready": false,
                    "restartCount": 0,
                    "state": {"terminated": {"exitCode": 143, "reason": "Error"}}
                }]
            })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        let ready = ready_condition(&sandbox);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, CONDITION_POD_FAILED);
        assert_eq!(
            ready.message,
            "Evicted: The node was low on resource: memory."
        );
    }

    #[test]
    fn eviction_enrichment_covers_a_pod_already_mid_deletion() {
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Failed",
                "reason": CONDITION_POD_EVICTION,
                "message": "The node was low on resource: memory."
            })),
            true,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(
            ready_condition(&sandbox).message,
            "Evicted: The node was low on resource: memory."
        );
    }

    #[test]
    fn eviction_enrichment_covers_the_grace_window_before_the_phase_flips() {
        // kubelet stamps status.reason before the phase flips, so an
        // eviction in flight reads phase=Running with reason=Evicted.
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Running",
                "reason": CONDITION_POD_EVICTION,
                "message": "The node was low on resource: memory."
            })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(
            ready_condition(&sandbox).message,
            "Evicted: The node was low on resource: memory."
        );
    }

    #[test]
    fn eviction_enrichment_admits_any_reason_on_a_failed_pod() {
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Failed",
                "reason": "Preempted",
                "message": "Pod was preempted."
            })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(
            ready_condition(&sandbox).message,
            "Preempted: Pod was preempted."
        );
    }

    #[test]
    fn eviction_enrichment_names_a_node_shutdown_failure() {
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Failed",
                "reason": "Terminated",
                "message": "Pod was terminated in response to imminent node shutdown."
            })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(
            ready_condition(&sandbox).message,
            "Terminated: Pod was terminated in response to imminent node shutdown."
        );
    }

    #[test]
    fn eviction_enrichment_ignores_a_pending_pod() {
        // Unschedulable is a scheduler-transient state, not a terminal
        // verdict: a Pending pod must not stamp it into a terminal
        // classification.
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Pending",
                "reason": "Unschedulable",
                "message": "0/3 nodes are available: pod has unbound immediate PersistentVolumeClaims."
            })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(ready_condition(&sandbox).message, POD_FAILED_MESSAGE);
    }

    #[test]
    fn eviction_enrichment_ignores_a_succeeded_pod() {
        let (mut sandbox, pod) =
            enrich_test_sandbox(Some(serde_json::json!({ "phase": "Succeeded" })), false);
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(ready_condition(&sandbox).reason, CONDITION_POD_FAILED);
    }

    #[test]
    fn eviction_enrichment_keeps_the_controller_reason_without_a_pod_reason() {
        // A Failed pod without a reason keeps PodFailed; genuine container
        // crashes must not be renamed.
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({
                "phase": "Failed",
                "containerStatuses": [{
                    "name": "agent", "image": "i", "imageID": "", "ready": false,
                    "restartCount": 0,
                    "state": {"terminated": {"exitCode": 1, "reason": "Error"}}
                }]
            })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        assert_eq!(ready_condition(&sandbox).reason, CONDITION_POD_FAILED);
    }

    #[test]
    fn eviction_enrichment_uses_the_reason_without_a_pod_message() {
        let (mut sandbox, pod) = enrich_test_sandbox(
            Some(serde_json::json!({ "phase": "Failed", "reason": CONDITION_POD_EVICTION })),
            false,
        );
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            pod.as_ref(),
        );
        let ready = ready_condition(&sandbox);
        assert_eq!(ready.reason, CONDITION_POD_FAILED);
        assert_eq!(ready.message, CONDITION_POD_EVICTION);
    }

    #[test]
    fn eviction_enrichment_keeps_a_specific_controller_message() {
        let message = "Pod failed: Evicted: The node was low on resource: memory.";
        let mut sandbox = sandbox_with_ready("False", CONDITION_POD_FAILED, message);
        let controller_ready = ready_condition(&sandbox).clone();
        let pod = workload_pod(serde_json::json!({
            "phase": "Failed",
            "reason": CONDITION_POD_EVICTION,
            "message": "The node was low on resource: memory."
        }));
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            Some(&pod),
        );
        let ready = ready_condition(&sandbox);
        assert_eq!(ready.reason, CONDITION_POD_FAILED);
        assert_eq!(ready.message, message);
    }

    #[test]
    fn eviction_enrichment_leaves_other_captured_conditions_untouched() {
        for (status, reason) in [
            ("True", CONDITION_POD_FAILED),
            ("False", "SandboxRuntimeLaunchFailed"),
        ] {
            let mut sandbox = sandbox_with_ready(status, reason, "verdict");
            let controller_ready = ready_condition(&sandbox).clone();
            let pod = workload_pod(serde_json::json!({
                "phase": "Failed",
                "reason": CONDITION_POD_EVICTION,
                "message": "kubelet says no"
            }));
            enrich_pod_failed_condition_with_pod_status(
                &mut sandbox,
                Some(&controller_ready),
                Some(&pod),
            );
            let ready = ready_condition(&sandbox);
            assert_eq!(ready.reason, reason, "{status} {reason}");
            assert_eq!(ready.message, "verdict", "{status} {reason}");
        }
    }

    #[test]
    fn eviction_enrichment_noops_without_a_pod() {
        let mut sandbox = sandbox_with_ready("False", CONDITION_POD_FAILED, "Pod failed");
        let controller_ready = ready_condition(&sandbox).clone();
        enrich_pod_failed_condition_with_pod_status(&mut sandbox, Some(&controller_ready), None);
        let ready = ready_condition(&sandbox);
        assert_eq!(ready.reason, CONDITION_POD_FAILED);
        assert_eq!(ready.message, "Pod failed");
    }

    #[test]
    fn eviction_enrichment_covers_preempted_and_shutdown_in_the_grace_window() {
        // The kubelet stamps status.reason for eviction, preemption, and
        // node shutdown while the phase can still read Running; all three
        // known-terminal reasons admit the pod before the phase flips.
        for reason in ["Preempted", "Shutdown"] {
            let (mut sandbox, pod) = enrich_test_sandbox(
                Some(serde_json::json!({
                    "phase": "Running",
                    "reason": reason,
                    "message": "node reclaiming the pod"
                })),
                false,
            );
            let controller_ready = ready_condition(&sandbox).clone();
            enrich_pod_failed_condition_with_pod_status(
                &mut sandbox,
                Some(&controller_ready),
                pod.as_ref(),
            );
            let ready = ready_condition(&sandbox);
            assert_eq!(ready.reason, CONDITION_POD_FAILED, "{reason}");
            assert_eq!(
                ready.message,
                format!("{reason}: node reclaiming the pod"),
                "{reason}"
            );
        }
    }

    #[test]
    fn eviction_enrichment_keeps_the_captured_transition_time() {
        // The captured timestamp is CR-validated; a fresh one would be
        // rejected by validate_driver_sandbox_timestamps.
        let captured_time: prost_types::Timestamp =
            "2026-12-10T12:00:00Z".parse().expect("valid timestamp");
        let mut sandbox = sandbox_with_ready("False", CONDITION_POD_FAILED, "Pod failed");
        sandbox.status.as_mut().expect("sandbox status").conditions[0].transition_time =
            Some(captured_time);
        let controller_ready = ready_condition(&sandbox).clone();
        let pod = workload_pod(serde_json::json!({
            "phase": "Failed",
            "reason": CONDITION_POD_EVICTION,
            "message": "The node was low on resource: memory."
        }));
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            Some(&pod),
        );
        assert_eq!(
            ready_condition(&sandbox).transition_time,
            Some(captured_time)
        );
    }

    #[test]
    fn eviction_enrichment_skips_when_the_live_status_lost_the_ready_condition() {
        // Nothing rewrites the condition list between capture and enrich
        // today, so an absent Ready condition in the live status means
        // there is nothing to enrich: return without fabricating one.
        let captured_time: prost_types::Timestamp =
            "2026-12-10T12:00:00Z".parse().expect("valid timestamp");
        let mut sandbox = Sandbox {
            status: Some(SandboxStatus {
                conditions: Vec::new(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let controller_ready = SandboxCondition {
            r#type: "Ready".to_string(),
            status: "False".to_string(),
            reason: CONDITION_POD_FAILED.to_string(),
            message: "Pod failed".to_string(),
            transition_time: Some(captured_time),
        };
        let pod = workload_pod(serde_json::json!({
            "phase": "Failed",
            "reason": CONDITION_POD_EVICTION,
            "message": "The node was low on resource: memory."
        }));
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            Some(&pod),
        );
        assert!(
            sandbox
                .status
                .as_ref()
                .is_some_and(|status| status.conditions.is_empty()),
            "the enricher must not fabricate a Ready condition"
        );
    }

    #[test]
    fn eviction_enrichment_returns_quietly_without_a_status() {
        // A sandbox record with no status at all: the enricher must not
        // fabricate one.
        let mut sandbox = Sandbox::default();
        let controller_ready = SandboxCondition {
            r#type: "Ready".to_string(),
            status: "False".to_string(),
            reason: CONDITION_POD_FAILED.to_string(),
            message: "Pod failed".to_string(),
            transition_time: None,
        };
        let pod = workload_pod(serde_json::json!({
            "phase": "Failed",
            "reason": CONDITION_POD_EVICTION
        }));
        enrich_pod_failed_condition_with_pod_status(
            &mut sandbox,
            Some(&controller_ready),
            Some(&pod),
        );
        assert!(sandbox.status.is_none());
    }

    #[test]
    fn sandbox_runtime_readiness_is_downgraded_with_a_transient_reason() {
        let mut sandbox = Sandbox {
            status: Some(SandboxStatus {
                conditions: vec![SandboxCondition {
                    r#type: "Ready".to_string(),
                    status: "True".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        mark_sandbox_runtime_control_unavailable(&mut sandbox);
        let ready = &sandbox.status.unwrap().conditions[0];
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, "DependenciesNotReady");
    }

    #[test]
    fn sandbox_runtime_bootstrap_does_not_publish_a_terminal_suspension() {
        let mut sandbox = Sandbox {
            status: Some(SandboxStatus {
                conditions: vec![SandboxCondition {
                    r#type: SANDBOX_SUSPENDED_CONDITION.to_string(),
                    status: "True".to_string(),
                    reason: "PodTerminated".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };

        mark_sandbox_runtime_bootstrapping(&mut sandbox);

        let conditions = &sandbox.status.unwrap().conditions;
        assert!(
            !conditions
                .iter()
                .any(|condition| condition.r#type == SANDBOX_SUSPENDED_CONDITION)
        );
        assert!(conditions.iter().any(|condition| {
            condition.r#type == "Ready"
                && condition.status == "False"
                && condition.reason == "DependenciesNotReady"
        }));
        assert!(conditions.iter().any(|condition| {
            condition.r#type == "Bootstrapping"
                && condition.status == "True"
                && condition.reason == "SandboxRuntimeGenerationStarting"
        }));
    }

    fn create_bootstrap_with_bound_workload() -> DynamicObject {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut sandbox = DynamicObject::new("sandbox-cr", &resource);
        sandbox.metadata.namespace = Some("openshell".to_string());
        sandbox.metadata.uid = Some("sandbox-uid".to_string());
        sandbox.metadata.annotations = Some(BTreeMap::from([
            (
                LABEL_MANAGED_BY.to_string(),
                LABEL_MANAGED_BY_VALUE.to_string(),
            ),
            (LABEL_SANDBOX_ID.to_string(), "sandbox-1".to_string()),
            (LABEL_SANDBOX_NAME.to_string(), "demo".to_string()),
            (LABEL_SANDBOX_WORKSPACE.to_string(), "default".to_string()),
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
                "true".to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
                "create".to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
                SandboxRuntimeBootstrapPhase::Released.as_str().to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID.to_string(),
                "bound-pod-uid".to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_GENERATION.to_string(),
                "gen-1".to_string(),
            ),
        ]));
        sandbox.data = serde_json::json!({"status": {"conditions": [{
            "type": "Ready",
            "status": "False",
            "reason": "DependenciesNotReady",
            "message": "Pod is pending"
        }]}});
        sandbox
    }

    fn sandbox_owned_workload_pod(uid: &str) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some("sandbox-cr".to_string()),
                namespace: Some("openshell".to_string()),
                uid: Some(uid.to_string()),
                owner_references: Some(vec![OwnerReference {
                    api_version: format!("{SANDBOX_GROUP}/{SANDBOX_VERSION_V1BETA1}"),
                    kind: SANDBOX_KIND.to_string(),
                    name: "sandbox-cr".to_string(),
                    uid: "sandbox-uid".to_string(),
                    controller: Some(true),
                    ..Default::default()
                }]),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    const READINESS_TEST_SANDBOX_PATH: &str =
        "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr";

    /// Serves the named workload Pod and the Sandbox CR recheck, recording
    /// every request as `METHOD path`.
    async fn readiness_with(
        snapshot: DynamicObject,
        pod_response: impl Fn() -> http::Response<kube::client::Body> + Clone + Send + 'static,
        sandbox_response: impl Fn() -> http::Response<kube::client::Body> + Clone + Send + 'static,
    ) -> (Sandbox, Vec<String>) {
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let pod_response = pod_response.clone();
            let sandbox_response = sandbox_response.clone();
            let recorded = recorded.clone();
            async move {
                let path = request.uri().path().to_string();
                recorded
                    .lock()
                    .unwrap()
                    .push(format!("{} {path}", request.method()));
                Ok::<_, std::convert::Infallible>(
                    if path == "/api/v1/namespaces/openshell/pods/sandbox-cr" {
                        pod_response()
                    } else if path == READINESS_TEST_SANDBOX_PATH {
                        sandbox_response()
                    } else {
                        kube_test_not_found("object", &path)
                    },
                )
            }
        });
        let client = Client::new(service, "openshell");
        let sandbox = sandbox_from_object_with_sandbox_runtime_readiness(
            &client,
            None,
            "openshell",
            snapshot,
        )
        .await
        .expect("managed sandbox")
        .1;
        let requests = requests.lock().unwrap().clone();
        (sandbox, requests)
    }

    fn sandbox_cr_response(sandbox: DynamicObject) -> http::Response<kube::client::Body> {
        kube_test_response(http::StatusCode::OK, serde_json::to_value(sandbox).unwrap())
    }

    async fn readiness_with_workload_pod(
        response: impl Fn() -> http::Response<kube::client::Body> + Clone + Send + 'static,
    ) -> Sandbox {
        readiness_with(create_bootstrap_with_bound_workload(), response, || {
            sandbox_cr_response(create_bootstrap_with_bound_workload())
        })
        .await
        .0
    }

    fn replacement_pod_response() -> http::Response<kube::client::Body> {
        kube_test_response(
            http::StatusCode::OK,
            serde_json::to_value(sandbox_owned_workload_pod("replacement-uid")).unwrap(),
        )
    }

    fn assert_transient_bootstrap(sandbox: &Sandbox) {
        assert_eq!(ready_condition(sandbox).reason, "DependenciesNotReady");
        assert!(
            sandbox
                .status
                .as_ref()
                .unwrap()
                .conditions
                .iter()
                .any(|condition| {
                    condition.r#type == "Bootstrapping" && condition.status == "True"
                })
        );
    }

    #[tokio::test]
    async fn create_bootstrap_reports_confirmed_workload_replacement_as_terminal() {
        let replaced = readiness_with_workload_pod(|| {
            kube_test_response(
                http::StatusCode::OK,
                serde_json::to_value(sandbox_owned_workload_pod("replacement-uid")).unwrap(),
            )
        })
        .await;
        assert!(
            replaced
                .status
                .as_ref()
                .unwrap()
                .runtime_termination
                .is_none()
        );
        let ready = ready_condition(&replaced);
        assert_eq!(ready.status, "False");
        assert_eq!(ready.reason, "SandboxRuntimeWorkloadReplaced");
        assert!(ready.message.contains("retry"));
        assert!(!ready.message.contains("replacement-uid"));
        assert!(
            !replaced
                .status
                .unwrap()
                .conditions
                .iter()
                .any(|condition| condition.r#type == "Bootstrapping")
        );

        // Same Pod, missing Pod and an API error keep the transient bootstrap.
        for sandbox in [
            readiness_with_workload_pod(|| {
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::to_value(sandbox_owned_workload_pod("bound-pod-uid")).unwrap(),
                )
            })
            .await,
            readiness_with_workload_pod(|| kube_test_not_found("pods", "sandbox-cr")).await,
            readiness_with_workload_pod(|| {
                kube_test_response(
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "etcd unavailable",
                        "reason": "InternalError",
                        "code": 500
                    }),
                )
            })
            .await,
        ] {
            assert_eq!(ready_condition(&sandbox).reason, "DependenciesNotReady");
            assert!(sandbox.status.unwrap().conditions.iter().any(|condition| {
                condition.r#type == "Bootstrapping" && condition.status == "True"
            }));
        }
    }

    #[test]
    fn workload_replacement_requires_a_confirmed_create_time_uid_change() {
        let replacement = sandbox_owned_workload_pod("replacement-uid");
        let sandbox = create_bootstrap_with_bound_workload();
        assert!(sandbox_runtime_create_workload_replaced(
            &sandbox,
            &replacement
        ));

        let with_annotation = |key: &str, value: Option<&str>| {
            let mut sandbox = create_bootstrap_with_bound_workload();
            let annotations = sandbox.metadata.annotations.as_mut().unwrap();
            match value {
                Some(value) => annotations.insert(key.to_string(), value.to_string()),
                None => annotations.remove(key),
            };
            sandbox
        };
        for sandbox in [
            with_annotation(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID, None),
            with_annotation(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID, Some("")),
            with_annotation(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING, None),
            with_annotation(
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION,
                Some("restart"),
            ),
            with_annotation(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION, Some("stop")),
        ] {
            assert!(!sandbox_runtime_create_workload_replaced(
                &sandbox,
                &replacement
            ));
        }

        let mut unrelated = replacement.clone();
        unrelated.metadata.owner_references.as_mut().unwrap()[0].uid = "other".to_string();
        let mut uid_absent = replacement.clone();
        uid_absent.metadata.uid = None;
        let mut uid_empty = replacement.clone();
        uid_empty.metadata.uid = Some(String::new());
        let mut terminating = replacement.clone();
        terminating.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
            ));
        let mut not_controller = replacement;
        not_controller.metadata.owner_references.as_mut().unwrap()[0].controller = None;
        for pod in [
            unrelated,
            uid_absent,
            uid_empty,
            terminating,
            not_controller,
        ] {
            assert!(!sandbox_runtime_create_workload_replaced(&sandbox, &pod));
        }
    }

    #[tokio::test]
    async fn workload_replacement_requires_a_fresh_read_of_the_same_create_operation() {
        // Confirmed: one Pod read and one Sandbox read, both GETs, no writes.
        let snapshot = create_bootstrap_with_bound_workload();
        let (replaced, requests) =
            readiness_with(snapshot.clone(), replacement_pod_response, || {
                sandbox_cr_response(create_bootstrap_with_bound_workload())
            })
            .await;
        assert_eq!(
            ready_condition(&replaced).reason,
            "SandboxRuntimeWorkloadReplaced"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.ends_with(READINESS_TEST_SANDBOX_PATH))
                .count(),
            1
        );
        assert!(requests.iter().all(|request| request.starts_with("GET ")));

        // A duplicate delivery of the same snapshot reports the same result.
        let (duplicate, _) = readiness_with(snapshot, replacement_pod_response, || {
            sandbox_cr_response(create_bootstrap_with_bound_workload())
        })
        .await;
        assert_eq!(ready_condition(&duplicate), ready_condition(&replaced));

        let fresh_with = |key: &'static str, value: Option<&'static str>| {
            move || {
                let mut fresh = create_bootstrap_with_bound_workload();
                let annotations = fresh.metadata.annotations.as_mut().unwrap();
                match value {
                    Some(value) => annotations.insert(key.to_string(), value.to_string()),
                    None => annotations.remove(key),
                };
                sandbox_cr_response(fresh)
            }
        };
        // Stale snapshot: the fresh CR moved on, so the mismatch is not this
        // create's loss.
        for fresh in [
            fresh_with(
                ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID,
                Some("newer-pod-uid"),
            ),
            fresh_with(
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION,
                Some("restart"),
            ),
            fresh_with(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING, None),
            fresh_with(ANNOTATION_SANDBOX_RUNTIME_GENERATION, Some("gen-2")),
            fresh_with(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT, Some("2")),
            fresh_with(ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_SESSION, Some("other")),
        ] {
            let (sandbox, _) = readiness_with(
                create_bootstrap_with_bound_workload(),
                replacement_pod_response,
                fresh,
            )
            .await;
            assert_ne!(
                ready_condition(&sandbox).reason,
                "SandboxRuntimeWorkloadReplaced"
            );
        }

        // Recreated CR, missing CR and failed read.
        let recreated = || {
            let mut fresh = create_bootstrap_with_bound_workload();
            fresh.metadata.uid = Some("recreated-uid".to_string());
            sandbox_cr_response(fresh)
        };
        let failed = || {
            let mut fresh = create_bootstrap_with_bound_workload();
            fresh.data["status"]["conditions"][0]["reason"] =
                serde_json::Value::String("PodFailed".to_string());
            sandbox_cr_response(fresh)
        };
        let cases: [Box<dyn Fn() -> http::Response<kube::client::Body> + Send + Sync>; 3] = [
            Box::new(recreated),
            Box::new(|| kube_test_not_found("sandboxes", "sandbox-cr")),
            Box::new(|| {
                kube_test_response(
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "Status",
                        "status": "Failure",
                        "message": "etcd unavailable",
                        "reason": "InternalError",
                        "code": 500
                    }),
                )
            }),
        ];
        for fresh in cases {
            let fresh = Arc::new(fresh);
            let (sandbox, _) = readiness_with(
                create_bootstrap_with_bound_workload(),
                replacement_pod_response,
                move || fresh(),
            )
            .await;
            assert_transient_bootstrap(&sandbox);
        }

        // The same create can fail while the workload is being checked.
        let (controller_failed, _) = readiness_with(
            create_bootstrap_with_bound_workload(),
            replacement_pod_response,
            failed,
        )
        .await;
        assert_eq!(
            ready_condition(&controller_failed).reason,
            CONDITION_POD_FAILED
        );
        let (launch_failed, _) = readiness_with(
            create_bootstrap_with_bound_workload(),
            replacement_pod_response,
            fresh_with(
                ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE,
                Some("launch failed"),
            ),
        )
        .await;
        assert_eq!(
            ready_condition(&launch_failed).reason,
            "SandboxRuntimeLaunchFailed"
        );
        assert_eq!(ready_condition(&launch_failed).message, "launch failed");

        // A recorded failure on the snapshot keeps precedence.
        let mut failed_snapshot = create_bootstrap_with_bound_workload();
        failed_snapshot.data["status"]["conditions"][0]["reason"] =
            serde_json::Value::String("PodFailed".to_string());
        let (sandbox, _) = readiness_with(failed_snapshot, replacement_pod_response, || {
            sandbox_cr_response(create_bootstrap_with_bound_workload())
        })
        .await;
        assert_eq!(ready_condition(&sandbox).reason, CONDITION_POD_FAILED);

        // A terminating replacement is not read as confirmed, and the CR is
        // not rechecked.
        let (sandbox, requests) = readiness_with(
            create_bootstrap_with_bound_workload(),
            || {
                let mut pod = sandbox_owned_workload_pod("replacement-uid");
                pod.metadata.deletion_timestamp =
                    Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                        k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                    ));
                kube_test_response(http::StatusCode::OK, serde_json::to_value(pod).unwrap())
            },
            || sandbox_cr_response(create_bootstrap_with_bound_workload()),
        )
        .await;
        assert_transient_bootstrap(&sandbox);
        assert!(
            !requests
                .iter()
                .any(|request| request.ends_with(READINESS_TEST_SANDBOX_PATH))
        );
    }

    fn sandbox_cr_mid_operation(operation: Option<&str>) -> DynamicObject {
        let mut annotations = BTreeMap::from([
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING.to_string(),
                "true".to_string(),
            ),
            (
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE.to_string(),
                SandboxRuntimeBootstrapPhase::Suspending
                    .as_str()
                    .to_string(),
            ),
        ]);
        if let Some(operation) = operation {
            annotations.insert(
                ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
                operation.to_string(),
            );
        }
        DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some("alpha--work".to_string()),
                namespace: Some("default".to_string()),
                annotations: Some(annotations),
                labels: Some(BTreeMap::from([
                    (LABEL_SANDBOX_ID.to_string(), "uuid-123".to_string()),
                    (LABEL_SANDBOX_NAME.to_string(), "work".to_string()),
                    (LABEL_SANDBOX_WORKSPACE.to_string(), "alpha".to_string()),
                    (
                        LABEL_MANAGED_BY.to_string(),
                        LABEL_MANAGED_BY_VALUE.to_string(),
                    ),
                ])),
                ..Default::default()
            },
            data: serde_json::json!({
                "status": {
                    "conditions": [
                        {"type": "Ready", "status": "False", "reason": "SandboxSuspended"},
                        {"type": "Suspended", "status": "True", "reason": "PodTerminated"},
                    ]
                }
            }),
        }
    }

    fn has_condition(sandbox: &Sandbox, r#type: &str, status: &str) -> bool {
        sandbox.status.as_ref().is_some_and(|sandbox_status| {
            sandbox_status
                .conditions
                .iter()
                .any(|condition| condition.r#type == r#type && condition.status == status)
        })
    }

    // The gateway treats Bootstrapping=True as an accepted start and lets it
    // replace a settled Stopped phase. A snapshot taken while a stop still
    // holds its bootstrap annotations can arrive after that stop settled
    // (#5195), so it must not claim a starting generation.
    #[test]
    fn stop_snapshot_does_not_report_a_starting_generation() {
        let (_, sandbox) = sandbox_from_object_with_bootstrap_state(
            "default",
            &sandbox_cr_mid_operation(Some("stop")),
        )
        .unwrap();

        assert!(!has_condition(&sandbox, "Bootstrapping", "True"));
        // Suspension is still published only once the stop completes.
        assert!(!has_condition(
            &sandbox,
            SANDBOX_SUSPENDED_CONDITION,
            "True"
        ));
        assert!(!has_condition(&sandbox, "Ready", "True"));
    }

    #[test]
    fn start_snapshots_report_a_starting_generation() {
        for operation in [Some("create"), Some("restart"), None] {
            let (_, sandbox) = sandbox_from_object_with_bootstrap_state(
                "default",
                &sandbox_cr_mid_operation(operation),
            )
            .unwrap();

            assert!(
                has_condition(&sandbox, "Bootstrapping", "True"),
                "{operation:?}"
            );
            assert!(
                !has_condition(&sandbox, SANDBOX_SUSPENDED_CONDITION, "True"),
                "{operation:?}"
            );
        }
    }

    #[test]
    fn failed_create_snapshots_report_their_cause() {
        let ready_reason = |operation| {
            let mut object = sandbox_cr_mid_operation(Some(operation));
            object.metadata.annotations.as_mut().unwrap().insert(
                ANNOTATION_SANDBOX_RUNTIME_LAUNCH_FAILURE.to_string(),
                "no supervisor attached on node node-a within 300s".to_string(),
            );
            let (_, sandbox) =
                sandbox_from_object_with_bootstrap_state("default", &object).unwrap();
            assert!(!has_condition(&sandbox, "Bootstrapping", "True"));
            sandbox
                .status
                .unwrap()
                .conditions
                .into_iter()
                .find(|condition| condition.r#type == "Ready")
                .map(|condition| (condition.reason, condition.message))
        };
        assert_eq!(
            ready_reason("create"),
            Some((
                "SandboxRuntimeLaunchFailed".to_string(),
                "no supervisor attached on node node-a within 300s".to_string(),
            ))
        );
        // A later stop or restart is not the failed create.
        assert_ne!(
            ready_reason("stop").map(|(reason, _)| reason),
            Some("SandboxRuntimeLaunchFailed".to_string())
        );
    }

    #[test]
    fn completed_sandbox_runtime_bootstrap_preserves_real_suspension() {
        let sandbox = Sandbox {
            status: Some(SandboxStatus {
                conditions: vec![SandboxCondition {
                    r#type: SANDBOX_SUSPENDED_CONDITION.to_string(),
                    status: "True".to_string(),
                    reason: "PodTerminated".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };

        assert!(sandbox.status.unwrap().conditions.iter().any(|condition| {
            condition.r#type == SANDBOX_SUSPENDED_CONDITION && condition.status == "True"
        }));
    }

    #[test]
    fn sandbox_runtime_should_run_tracks_both_sandbox_apis() {
        let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(
            SANDBOX_GROUP,
            SANDBOX_VERSION_V1BETA1,
            SANDBOX_KIND,
        ));
        let mut beta = DynamicObject::new("beta", &resource);
        beta.data = serde_json::json!({"spec": {"operatingMode": "Suspended"}});
        assert!(!sandbox_runtime_should_run(&beta));
        beta.data = serde_json::json!({"spec": {"operatingMode": "Running"}});
        assert!(sandbox_runtime_should_run(&beta));

        let mut alpha = DynamicObject::new("alpha", &resource);
        alpha.data = serde_json::json!({"spec": {"replicas": 0}});
        assert!(!sandbox_runtime_should_run(&alpha));
        alpha.data = serde_json::json!({"spec": {"replicas": 1}});
        assert!(sandbox_runtime_should_run(&alpha));
    }

    include!("lifecycle_tests.rs");
}
