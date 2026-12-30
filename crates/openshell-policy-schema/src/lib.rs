// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Canonical representation of the `OpenShell` authored policy language.
//!
//! This dependency-light crate owns authored YAML/JSON serde, bounded parsing,
//! pure schema validation, and lexical policy-path normalization. Runtime and
//! protobuf adaptation intentionally live in `openshell-policy`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use miette::{IntoDiagnostic, Result, WrapErr};
use serde::{Deserialize, Deserializer, Serialize};

pub mod yaml;

/// Fixed resource bound for legacy MCP request batches inspected by Tower.
pub const MAX_MCP_LEGACY_BATCH_MESSAGES: usize = 64;

/// Stable MCP protocol revisions accepted in authored policy.
///
/// This closed vocabulary pins product support and ordering independently of
/// the protocol inspector. Wire semantics remain owned by the inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum McpProtocolVersion {
    /// MCP protocol revision `2025-03-26`.
    V2025_03_26,
    /// MCP protocol revision `2025-06-18`.
    V2025_06_18,
    /// MCP protocol revision `2025-11-25`.
    V2025_11_25,
    /// Sessionless MCP protocol revision `2026-07-28`.
    V2026_07_28,
}

/// Pinned revision used when authored policy omits MCP versions.
pub const DEFAULT_MCP_PROTOCOL_VERSION: McpProtocolVersion = McpProtocolVersion::V2025_11_25;

pub const MCP_VERSION_REMEDIATION: &str = "omit mcp.versions to use the pinned default revision, use an exact supported revision, or omit protocol and mcp for deliberate uninspected L4 passthrough only when that weaker boundary is acceptable";

impl McpProtocolVersion {
    /// Every supported policy revision in canonical semantic order.
    pub const ALL: &'static [Self] = &[
        Self::V2025_03_26,
        Self::V2025_06_18,
        Self::V2025_11_25,
        Self::V2026_07_28,
    ];

    /// Return the exact MCP protocol identifier accepted in policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2025_03_26 => "2025-03-26",
            Self::V2025_06_18 => "2025-06-18",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2026_07_28 => "2026-07-28",
        }
    }
}

impl fmt::Display for McpProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for McpProtocolVersion {
    type Err = ParseMcpProtocolVersionError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "2025-03-26" => Ok(Self::V2025_03_26),
            "2025-06-18" => Ok(Self::V2025_06_18),
            "2025-11-25" => Ok(Self::V2025_11_25),
            "2026-07-28" => Ok(Self::V2026_07_28),
            _ => Err(ParseMcpProtocolVersionError {
                value: value.to_owned(),
            }),
        }
    }
}

/// Error returned for a revision outside the exact policy vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseMcpProtocolVersionError {
    value: String,
}

impl ParseMcpProtocolVersionError {
    /// Return the original rejected identifier without normalization.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Display for ParseMcpProtocolVersionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "unsupported MCP protocol version '{}'",
            self.value
        )
    }
}

impl std::error::Error for ParseMcpProtocolVersionError {}

/// Sort MCP policy revisions without hiding invalid input.
///
/// Supported revisions use [`McpProtocolVersion::ALL`] semantic order, followed
/// by unsupported identifiers in lexical order. Duplicate values and the exact
/// spelling of every identifier remain available to subsequent validation.
/// Empty lists remain empty; the caller owns omission and default handling.
pub fn canonicalize_mcp_versions(versions: &mut [String]) {
    versions.sort_by(|left, right| {
        match (
            left.parse::<McpProtocolVersion>(),
            right.parse::<McpProtocolVersion>(),
        ) {
            (Ok(left), Ok(right)) => left.cmp(&right),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => left.cmp(right),
        }
    });
}

/// Parse an explicit MCP policy allowlist into canonical semantic order.
///
/// This does not choose a default or modify the input. Callers must handle
/// omitted fields before passing an explicit list to this function.
///
/// # Errors
///
/// Returns [`ParseMcpVersionsError::Empty`] for an empty list, or the first
/// unsupported or duplicate revision in input order.
pub fn parse_mcp_versions(
    values: &[String],
) -> std::result::Result<BTreeSet<McpProtocolVersion>, ParseMcpVersionsError> {
    if values.is_empty() {
        return Err(ParseMcpVersionsError::Empty);
    }

    let mut versions = BTreeSet::new();
    for value in values {
        let version = value.parse::<McpProtocolVersion>()?;
        if !versions.insert(version) {
            return Err(ParseMcpVersionsError::Duplicate(version));
        }
    }
    Ok(versions)
}

/// Error returned when an explicit MCP policy allowlist is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseMcpVersionsError {
    /// The explicitly supplied allowlist contains no revisions.
    #[error("mcp.versions must contain at least one supported protocol version")]
    Empty,
    /// An identifier does not exactly match a supported revision.
    #[error(transparent)]
    Unsupported(#[from] ParseMcpProtocolVersionError),
    /// A supported revision occurs more than once in the list.
    #[error("duplicate MCP protocol version '{0}'")]
    Duplicate(McpProtocolVersion),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub version: u32,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub filesystem_policy: Option<FilesystemPolicy>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub landlock: Option<LandlockPolicy>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub process: Option<ProcessPolicy>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub network_policies: BTreeMap<String, NetworkPolicyRule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub network_middlewares: BTreeMap<String, NetworkMiddleware>,
    /// Endpoint settings for a Cedar policy, authored only in a middleware
    /// file. Each entry selects endpoints by host, port, and optional path,
    /// and sets configuration (TLS, parsing, and protocol options) rather
    /// than access. Policy files reject this section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_settings: Vec<NetworkEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPolicy {
    #[serde(default)]
    pub include_workdir: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_write: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockCompatibility {
    #[default]
    BestEffort,
    HardRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LandlockPolicy {
    #[serde(default)]
    pub compatibility: LandlockCompatibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessPolicy {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub run_as_user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub run_as_group: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<NetworkBinary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Endpoint DTO mirrors independent policy schema toggles."
)]
#[serde(deny_unknown_fields)]
pub struct NetworkEndpoint {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Single port (backwards compat). Mutually exclusive with `ports`.
    /// Uses `u16` to reject invalid values >65535 at parse time.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port: u16,
    /// Multiple ports. When non-empty, this endpoint covers all listed ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enforcement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<L7Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_rules: Vec<L7DenyRule>,
    /// When true, percent-encoded `/` (`%2F`) is preserved in path segments
    /// rather than rejected by the L7 path canonicalizer. Required for
    /// upstreams like GitLab that embed `%2F` in namespaced resource paths.
    /// Defaults to false (strict).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_encoded_slash: bool,
    /// When true, client-to-server WebSocket text messages on a `protocol: websocket`
    /// endpoint rewrite credential placeholders after an allowed 101 upgrade.
    /// Defaults to false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websocket_credential_rewrite: bool,
    /// When true, supported textual REST request bodies rewrite credential
    /// placeholders before forwarding upstream. Defaults to false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub request_body_credential_rewrite: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_request_id: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_trace_context: bool,
    /// Explicitly permits credentials on traffic paths that `OpenShell` cannot
    /// inspect or rewrite. Defaults to false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_uninspected_credentials: bool,
    /// Explicitly permits sending provider credentials to the upstream over
    /// plaintext HTTP. Defaults to false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_plaintext_credentials: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub persisted_queries: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub graphql_persisted_queries: BTreeMap<String, GraphqlOperation>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub graphql_max_body_bytes: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub credential_signing: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_region: String,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_binding: Option<NetworkCredentialBinding>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub json_rpc: Option<JsonRpcConfig>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub mcp: Option<McpConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkCredentialBinding {
    pub provider: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcConfig {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_body_bytes: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    // Presence is retained until authored-policy validation so an omitted
    // allowlist can select the pinned default while an explicit empty list is
    // rejected as an authoring mistake.
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub versions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_body_bytes: u32,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub strict_tool_names: Option<bool>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_all_known_mcp_methods: Option<bool>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphqlOperation {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L7Rule {
    pub allow: L7Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L7Allow {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, QueryMatcher>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub tool: Option<QueryMatcher>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParameterMatcher>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum QueryMatcher {
    // Short form: `query: { repo: "NVIDIA/*" }`.
    Glob(String),
    // Expanded form: `query: { repo: { any: ["NVIDIA/*", "openai/*"] } }`.
    Any(AnyMatcher),
}

// MCP params can be authored as nested maps in YAML, but the runtime matcher
// map remains flat so the Rego policy can share query-param matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParameterMatcher {
    Matcher(QueryMatcher),
    Object(BTreeMap<String, Self>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyMatcher {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L7DenyRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, QueryMatcher>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub tool: Option<QueryMatcher>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParameterMatcher>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkBinary {
    pub path: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkMiddleware {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub middleware: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub order: i32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_error: String,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional_field",
        skip_serializing_if = "Option::is_none"
    )]
    pub endpoints: Option<MiddlewareEndpointSelector>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiddlewareEndpointSelector {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

// Signature dictated by serde's `skip_serializing_if`.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u16) -> bool {
    *value == 0
}

// Signature dictated by serde's `skip_serializing_if`.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    value == &T::default()
}

fn deserialize_non_null_optional_field<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)?
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("null is not allowed for this field"))
}

const MAX_UNKNOWN_FIELD_PATH_BYTES: usize = 1_024;

// Unknown fields are inspected only to produce fail-closed diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnknownField {
    path: String,
}

type InspectionResult<T = ()> = std::result::Result<T, UnknownField>;

/// Resource budgets enforced while noyalib builds the YAML document.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParseLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_events: usize,
    pub max_nodes: usize,
    pub max_scalar_bytes: usize,
    pub max_alias_expansions: usize,
    pub max_mapping_keys: usize,
    pub max_sequence_elements: usize,
    pub max_documents: usize,
    pub max_merge_keys: usize,
    pub alias_anchor_ratio: Option<f64>,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024,
            max_depth: 64,
            max_events: 300_000,
            max_nodes: 100_000,
            max_scalar_bytes: 4 * 1024 * 1024,
            max_alias_expansions: 100,
            max_mapping_keys: 10_000,
            max_sequence_elements: 10_000,
            max_documents: 1,
            max_merge_keys: 0,
            alias_anchor_ratio: Some(5.0),
        }
    }
}

fn parser_config(limits: ParseLimits) -> serde_yml::ParserConfig {
    let mut config = serde_yml::ParserConfig::new();
    config.max_document_length = limits.max_bytes;
    config.max_depth = limits.max_depth;
    config.max_events = limits.max_events;
    config.max_nodes = limits.max_nodes;
    config.max_total_scalar_bytes = limits.max_scalar_bytes;
    config.max_alias_expansions = limits.max_alias_expansions;
    config.max_mapping_keys = limits.max_mapping_keys;
    config.max_sequence_length = limits.max_sequence_elements;
    config.max_documents = limits.max_documents;
    config.max_merge_keys = limits.max_merge_keys;
    config.alias_anchor_ratio = limits.alias_anchor_ratio;
    config.duplicate_key_policy = serde_yml::DuplicateKeyPolicy::Error;
    config.merge_key_policy = serde_yml::MergeKeyPolicy::Error;
    config
}

/// Parse a UTF-8 authored policy with explicit resource budgets.
pub fn parse_policy_with_limits(source: &str, limits: ParseLimits) -> Result<PolicyDocument> {
    let value: serde_yml::Value = serde_yml::from_str_with_config(source, &parser_config(limits))
        .into_diagnostic()
        .wrap_err("failed to parse sandbox policy YAML")?;
    if let Some(unknown_field) = find_unknown_field(&value) {
        miette::bail!("unknown field '{}' in authored policy", unknown_field.path);
    }
    if let Some(path) = find_empty_graphql_operation_fields(&value) {
        miette::bail!("{path}.{EMPTY_GRAPHQL_FIELDS_MESSAGE}");
    }
    yaml::reject_null_objects(
        &value,
        &[
            "filesystem_policy",
            "landlock",
            "process",
            "network_policies",
            "network_policies.*",
            "network_policies.*.endpoints.*",
            "network_policies.*.binaries.*",
            "network_middlewares",
            "network_middlewares.*",
            "network_middlewares.*.config",
            "network_middlewares.*.endpoints",
            "network_policies.*.endpoints.*.credential_binding",
            "network_policies.*.endpoints.*.json_rpc",
            "network_policies.*.endpoints.*.mcp",
            "network_policies.*.endpoints.*.graphql_persisted_queries",
            "network_policies.*.endpoints.*.graphql_persisted_queries.*",
            "network_policies.*.endpoints.*.rules.*",
            "network_policies.*.endpoints.*.rules.*.allow",
            "network_policies.*.endpoints.*.rules.*.allow.query",
            "network_policies.*.endpoints.*.rules.*.allow.params",
            "network_policies.*.endpoints.*.deny_rules.*",
            "network_policies.*.endpoints.*.deny_rules.*.query",
            "network_policies.*.endpoints.*.deny_rules.*.params",
            "endpoint_settings.*",
            "endpoint_settings.*.json_rpc",
            "endpoint_settings.*.mcp",
            "endpoint_settings.*.graphql_persisted_queries",
            "endpoint_settings.*.graphql_persisted_queries.*",
        ],
    )
    .into_diagnostic()
    .wrap_err("failed to decode sandbox policy fields")?;
    let policy: PolicyDocument =
        serde_path_to_error::deserialize(serde_yml::Deserializer::new(&value))
            .map_err(|error| {
                let path = bound_path(error.path().to_string());
                if path == "." {
                    miette::miette!("{}", error.inner())
                } else {
                    miette::miette!("{path}: {}", error.inner())
                }
            })
            .wrap_err("failed to decode sandbox policy fields")?;
    validate_policy(&policy)?;
    Ok(policy)
}

/// Parse a UTF-8 authored policy with the shared default budgets.
pub fn parse_policy(source: &str) -> Result<PolicyDocument> {
    parse_policy_with_limits(source, ParseLimits::default())
}

/// Parse an authored policy from a byte slice, rejecting invalid UTF-8.
pub fn parse_policy_bytes(bytes: &[u8]) -> Result<PolicyDocument> {
    let source = std::str::from_utf8(bytes)
        .into_diagnostic()
        .wrap_err("sandbox policy is not valid UTF-8")?;
    parse_policy(source)
}

/// Read and parse an authored policy without an unbounded allocation.
pub fn parse_policy_reader<R: Read>(reader: R, limits: ParseLimits) -> Result<PolicyDocument> {
    parse_document_reader(reader, limits)
}

// Read and parse a policy after enforcing the byte limit.
fn parse_document_reader<R: Read>(reader: R, limits: ParseLimits) -> Result<PolicyDocument> {
    let limit = u64::try_from(limits.max_bytes).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .into_diagnostic()
        .wrap_err("failed to read sandbox policy")?;
    if bytes.len() > limits.max_bytes {
        miette::bail!("policy exceeds the {}-byte input limit", limits.max_bytes);
    }
    let source = std::str::from_utf8(&bytes)
        .into_diagnostic()
        .wrap_err("sandbox policy is not valid UTF-8")?;
    parse_policy_with_limits(source, limits)
}

/// Load a regular file with metadata and bounded-read checks.
pub fn parse_policy_file(path: &Path, limits: ParseLimits) -> Result<PolicyDocument> {
    parse_document_file(path, limits)
}

// Load and parse a policy after validating the file source.
fn parse_document_file(path: &Path, limits: ParseLimits) -> Result<PolicyDocument> {
    let metadata = path
        .metadata()
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to inspect sandbox policy {}", path.display()))?;
    if !metadata.is_file() {
        miette::bail!(
            "sandbox policy source is not a regular file: {}",
            path.display()
        );
    }
    if metadata.len() > u64::try_from(limits.max_bytes).unwrap_or(u64::MAX) {
        miette::bail!("policy exceeds the {}-byte input limit", limits.max_bytes);
    }
    let file = File::open(path)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to read sandbox policy from {}", path.display()))?;
    parse_document_reader(file, limits)
}

fn validate_policy(document: &PolicyDocument) -> Result<()> {
    if document.version != 1 {
        miette::bail!(
            "unsupported policy version {}; expected version 1",
            document.version
        );
    }
    for (key, rule) in &document.network_policies {
        let name = rule.effective_name(key);
        for endpoint in &rule.endpoints {
            if endpoint.protocol.eq_ignore_ascii_case("mcp") {
                if let Some(config) = &endpoint.mcp {
                    validate_mcp_config(config, &format!("network policy '{name}'"))?;
                }
            } else if endpoint.mcp.is_some() {
                miette::bail!(
                    "network policy '{name}': non-MCP endpoint '{}' cannot configure mcp options",
                    endpoint.host
                );
            }
        }
    }
    // Endpoint settings carry no protocol: the Cedar policy selects it, and
    // MCP options apply only where it selects MCP.
    for (index, endpoint) in document.endpoint_settings.iter().enumerate() {
        if let Some(config) = &endpoint.mcp {
            validate_mcp_config(config, &format!("endpoint_settings[{index}]"))?;
        }
    }
    Ok(())
}

fn find_unknown_field(root: &serde_yml::Value) -> Option<UnknownField> {
    inspect_document(root).err()
}

/// The diagnostic for an explicitly empty `fields: []` on a GraphQL operation
/// rule. Shared so every authored-policy surface rejects it with one message.
pub const EMPTY_GRAPHQL_FIELDS_MESSAGE: &str =
    "fields: list must not be empty; omit fields to match all root fields";

/// Whether a rule mapping is a GraphQL operation rule (it carries
/// `operation_type` or `operation_name`) that also sets `fields: []`.
///
/// Both protobuf and the authored structs collapse `[]` into an omitted key,
/// which means every root field, so the raw authored value is the only place to
/// tell the two apart.
#[must_use]
pub fn graphql_operation_rule_has_empty_fields(rule: &serde_yml::Value) -> bool {
    let Some(map) = rule.untag_ref().as_mapping() else {
        return false;
    };
    let has_operation_selector = ["operation_type", "operation_name"].iter().any(|key| {
        map.get(key)
            .and_then(|value| value.untag_ref().as_str())
            .is_some_and(|value| !value.is_empty())
    });
    let fields_is_empty_list = map
        .get("fields")
        .and_then(|value| value.untag_ref().as_sequence())
        .is_some_and(Vec::is_empty);
    has_operation_selector && fields_is_empty_list
}

/// Relative path of the first rule under one authored endpoint whose `fields`
/// is an explicitly empty list, or `None` when the endpoint is clean.
///
/// Provider profiles spell an endpoint's rules the same way a policy does, so
/// profile parsing scans its own endpoints through this and only prefixes its
/// own location.
#[must_use]
pub fn first_empty_graphql_fields(endpoint: &serde_yml::Value) -> Option<String> {
    let rules = sequence(endpoint.get("rules")).iter().enumerate();
    for (index, rule) in rules {
        if rule
            .get("allow")
            .is_some_and(graphql_operation_rule_has_empty_fields)
        {
            return Some(format!("rules[{index}].allow"));
        }
    }
    let deny_rules = sequence(endpoint.get("deny_rules")).iter().enumerate();
    for (index, deny) in deny_rules {
        if graphql_operation_rule_has_empty_fields(deny) {
            return Some(format!("deny_rules[{index}]"));
        }
    }
    mapping(endpoint.get("graphql_persisted_queries"))
        .find(|(_, operation)| graphql_operation_rule_has_empty_fields(operation))
        .map(|(name, _)| bound_path(format!("graphql_persisted_queries.{name}")))
}

/// Locate the first GraphQL operation rule with an explicitly empty `fields`
/// list anywhere in a sandbox policy, returning its authored path.
///
/// Every endpoint is visited by reference and no path is built until a rule
/// actually violates, so a clean policy allocates nothing here.
fn find_empty_graphql_operation_fields(root: &serde_yml::Value) -> Option<String> {
    let in_policies = mapping(root.get("network_policies")).flat_map(|(name, policy)| {
        sequence(policy.get("endpoints"))
            .iter()
            .enumerate()
            .map(move |(index, endpoint)| (Some(name), index, endpoint))
    });
    let in_settings = sequence(root.get("endpoint_settings"))
        .iter()
        .enumerate()
        .map(|(index, endpoint)| (None, index, endpoint));
    in_policies
        .chain(in_settings)
        .find_map(|(policy, index, endpoint)| {
            let rule = first_empty_graphql_fields(endpoint)?;
            Some(bound_path(policy.map_or_else(
                || format!("endpoint_settings[{index}].{rule}"),
                |name| format!("network_policies.{name}.endpoints[{index}].{rule}"),
            )))
        })
}

fn inspect_document(root: &serde_yml::Value) -> InspectionResult {
    let Some(root) = inspect_closed(
        root,
        "",
        &[
            "version",
            "filesystem_policy",
            "landlock",
            "process",
            "network_policies",
            "network_middlewares",
            "endpoint_settings",
        ],
    )?
    else {
        return Ok(());
    };

    inspect_named(
        root.get("filesystem_policy"),
        "filesystem_policy",
        &["include_workdir", "read_only", "read_write"],
    )?;
    inspect_named(root.get("landlock"), "landlock", &["compatibility"])?;
    inspect_named(
        root.get("process"),
        "process",
        &["run_as_user", "run_as_group"],
    )?;

    for (name, rule) in mapping(root.get("network_policies")) {
        let path = join("network_policies", name);
        if let Some(rule) = inspect_closed(rule, &path, &["name", "endpoints", "binaries"])? {
            for (index, endpoint) in sequence(rule.get("endpoints")).iter().enumerate() {
                inspect_endpoint(endpoint, &join(&path, &format!("endpoints[{index}]")))?;
            }
            for (index, binary) in sequence(rule.get("binaries")).iter().enumerate() {
                inspect_closed(
                    binary,
                    &join(&path, &format!("binaries[{index}]")),
                    &["path"],
                )?;
            }
        }
    }

    for (name, middleware) in mapping(root.get("network_middlewares")) {
        let path = join("network_middlewares", name);
        if let Some(middleware) = inspect_closed(
            middleware,
            &path,
            &[
                "name",
                "middleware",
                "order",
                "config",
                "on_error",
                "endpoints",
            ],
        )? {
            inspect_named(
                middleware.get("endpoints"),
                &join(&path, "endpoints"),
                &["include", "exclude"],
            )?;
            // `config` is deliberately an open user-data map.
        }
    }

    for (index, endpoint) in sequence(root.get("endpoint_settings")).iter().enumerate() {
        inspect_endpoint(endpoint, &format!("endpoint_settings[{index}]"))?;
    }
    Ok(())
}

fn inspect_endpoint(value: &serde_yml::Value, path: &str) -> InspectionResult {
    let Some(endpoint) = inspect_closed(
        value,
        path,
        &[
            "host",
            "path",
            "port",
            "ports",
            "protocol",
            "tls",
            "enforcement",
            "access",
            "rules",
            "allowed_ips",
            "deny_rules",
            "allow_encoded_slash",
            "websocket_credential_rewrite",
            "forward_request_id",
            "forward_trace_context",
            "request_body_credential_rewrite",
            "allow_uninspected_credentials",
            "allow_plaintext_credentials",
            "persisted_queries",
            "graphql_persisted_queries",
            "graphql_max_body_bytes",
            "credential_signing",
            "signing_service",
            "signing_region",
            "credential_binding",
            "json_rpc",
            "mcp",
        ],
    )?
    else {
        return Ok(());
    };
    inspect_named(
        endpoint.get("credential_binding"),
        &join(path, "credential_binding"),
        &["provider"],
    )?;
    inspect_named(
        endpoint.get("json_rpc"),
        &join(path, "json_rpc"),
        &["max_body_bytes"],
    )?;
    inspect_named(
        endpoint.get("mcp"),
        &join(path, "mcp"),
        &[
            "versions",
            "max_body_bytes",
            "strict_tool_names",
            "allow_all_known_mcp_methods",
        ],
    )?;
    for (name, operation) in mapping(endpoint.get("graphql_persisted_queries")) {
        inspect_closed(
            operation,
            &join(&join(path, "graphql_persisted_queries"), name),
            &["operation_type", "operation_name", "fields"],
        )?;
    }
    for (index, rule) in sequence(endpoint.get("rules")).iter().enumerate() {
        let rule_path = join(path, &format!("rules[{index}]"));
        if let Some(rule) = inspect_closed(rule, &rule_path, &["allow"])? {
            inspect_allow(rule.get("allow"), &join(&rule_path, "allow"))?;
        }
    }
    for (index, deny) in sequence(endpoint.get("deny_rules")).iter().enumerate() {
        inspect_allow(Some(deny), &join(path, &format!("deny_rules[{index}]")))?;
    }
    Ok(())
}

fn inspect_allow(value: Option<&serde_yml::Value>, path: &str) -> InspectionResult {
    let allowed = vec![
        "method",
        "path",
        "command",
        "query",
        "operation_type",
        "operation_name",
        "fields",
        "tool",
        "params",
    ];
    let Some(value) = value else { return Ok(()) };
    let Some(rule) = inspect_closed(value, path, &allowed)? else {
        return Ok(());
    };
    for (name, matcher) in mapping(rule.get("query")) {
        inspect_matcher(matcher, &join(&join(path, "query"), name))?;
    }
    if let Some(matcher) = rule.get("tool") {
        inspect_matcher(matcher, &join(path, "tool"))?;
    }
    for (name, matcher) in mapping(rule.get("params")) {
        inspect_parameter(matcher, &join(&join(path, "params"), name))?;
    }
    Ok(())
}

fn inspect_matcher(value: &serde_yml::Value, path: &str) -> InspectionResult {
    if value.as_mapping().is_some() {
        inspect_closed(value, path, &["any"])?;
    }
    Ok(())
}

fn inspect_parameter(value: &serde_yml::Value, path: &str) -> InspectionResult {
    let Some(mapping) = value.as_mapping() else {
        return Ok(());
    };
    if is_any_matcher(mapping) {
        return Ok(());
    }
    // Nested MCP parameter keys form an open recursive namespace.
    for (name, child) in string_entries(mapping) {
        inspect_parameter(child, &join(path, name))?;
    }
    Ok(())
}

fn is_any_matcher(mapping: &serde_yml::Mapping) -> bool {
    mapping.len() == 1
        && mapping.get("any").is_some_and(|value| {
            value
                .as_sequence()
                .is_some_and(|values| values.iter().all(serde_yml::Value::is_string))
        })
}

fn inspect_named(
    value: Option<&serde_yml::Value>,
    path: &str,
    allowed: &[&str],
) -> InspectionResult {
    if let Some(value) = value {
        inspect_closed(value, path, allowed)?;
    }
    Ok(())
}

fn inspect_closed<'a>(
    value: &'a serde_yml::Value,
    path: &str,
    allowed: &[&str],
) -> InspectionResult<Option<&'a serde_yml::Mapping>> {
    let Some(mapping) = value.untag_ref().as_mapping() else {
        return Ok(None);
    };
    for (name, _value) in string_entries(mapping) {
        if !allowed.contains(&name) {
            return Err(UnknownField {
                path: join(path, name),
            });
        }
    }
    Ok(Some(mapping))
}

fn string_entries(mapping: &serde_yml::Mapping) -> impl Iterator<Item = (&str, &serde_yml::Value)> {
    mapping.iter().map(|(key, value)| (key.as_str(), value))
}

// Typed decoding ignores a local YAML tag such as `!List`, so these helpers must
// look through one too, or a tagged node would skip every check that uses them.
fn mapping(value: Option<&serde_yml::Value>) -> impl Iterator<Item = (&str, &serde_yml::Value)> {
    value
        .and_then(|value| value.untag_ref().as_mapping())
        .into_iter()
        .flat_map(string_entries)
}

fn sequence(value: Option<&serde_yml::Value>) -> &[serde_yml::Value] {
    value
        .and_then(|value| value.untag_ref().as_sequence())
        .map_or(&[], Vec::as_slice)
}

fn join(parent: &str, child: &str) -> String {
    bound_path(if parent.is_empty() {
        child.to_owned()
    } else {
        format!("{parent}.{child}")
    })
}

/// The byte budget [`bound_diagnostic_path`] caps an assembled path at.
pub const MAX_DIAGNOSTIC_PATH_BYTES: usize = MAX_UNKNOWN_FIELD_PATH_BYTES;

/// Cap an assembled diagnostic path at the budget this module's own paths use.
///
/// The paths returned here are bounded against the document they describe, so a
/// caller that wraps one in a prefix of its own — a provider profile naming the
/// `endpoints[{index}]` the endpoint-relative path sits under, say — pushes the
/// result past the cap, because the bound was applied before that prefix
/// existed. Assemble the whole path first and bound it with this.
#[must_use]
pub fn bound_diagnostic_path(path: String) -> String {
    bound_path(path)
}

// Cap diagnostic paths so oversized authored keys cannot bloat errors.
fn bound_path(mut path: String) -> String {
    if path.len() > MAX_UNKNOWN_FIELD_PATH_BYTES {
        let mut end = MAX_UNKNOWN_FIELD_PATH_BYTES - 3;
        while !path.is_char_boundary(end) {
            end -= 1;
        }
        path.truncate(end);
        path.push_str("...");
    }
    path
}

/// Serialize the authored representation to YAML.
pub fn serialize_policy(document: &PolicyDocument) -> Result<String> {
    yaml::to_string(document)
        .into_diagnostic()
        .wrap_err("failed to serialize policy to YAML")
}

/// Convert the authored representation to canonical JSON.
pub fn policy_to_json_value(document: &PolicyDocument) -> Result<serde_json::Value> {
    serde_json::to_value(document)
        .into_diagnostic()
        .wrap_err("failed to serialize policy to JSON")
}

/// Deserialize a JSON-RPC fragment using the canonical authored schema.
pub fn parse_json_rpc_config(value: serde_json::Value) -> Result<JsonRpcConfig> {
    reject_json_unknown_fields(&value, &["max_body_bytes"], "json_rpc")?;
    serde_json::from_value(value)
        .into_diagnostic()
        .wrap_err("invalid json_rpc config")
}

/// Deserialize an MCP fragment using the canonical authored schema.
pub fn parse_mcp_config(value: serde_json::Value) -> Result<McpConfig> {
    reject_json_unknown_fields(
        &value,
        &[
            "versions",
            "max_body_bytes",
            "strict_tool_names",
            "allow_all_known_mcp_methods",
        ],
        "mcp",
    )?;
    let config = serde_json::from_value(value.clone())
        .map_err(|error| miette::miette!("invalid mcp config {value}: {error}"))?;
    validate_mcp_config(&config, "invalid mcp config")?;
    Ok(config)
}

/// Validate authored MCP revision presence, vocabulary, and uniqueness.
pub fn validate_mcp_config(config: &McpConfig, context: &str) -> Result<()> {
    let Some(versions) = config.versions.as_deref() else {
        return Ok(());
    };
    parse_mcp_versions(versions)
        .map(|_| ())
        .map_err(|error| match error {
            ParseMcpVersionsError::Empty => miette::miette!(
                "{context} has an empty mcp.versions list; omit it to use the pinned default revision"
            ),
            ParseMcpVersionsError::Unsupported(error) => {
                miette::miette!("{context}: {error}; {MCP_VERSION_REMEDIATION}")
            }
            ParseMcpVersionsError::Duplicate(version) => {
                miette::miette!("{context} has duplicate protocol version '{version}'")
            }
        })
}

fn reject_json_unknown_fields(
    value: &serde_json::Value,
    allowed: &[&str],
    stanza: &str,
) -> Result<()> {
    if let Some(object) = value.as_object()
        && let Some(field) = object
            .keys()
            .find(|field| !allowed.contains(&field.as_str()))
    {
        miette::bail!("invalid {stanza} config: unknown field '{field}'");
    }
    Ok(())
}

impl PolicyDocument {
    /// Effective filesystem policy. Absence enables the runtime workdir default;
    /// an explicitly present empty object retains `include_workdir: false`.
    #[must_use]
    pub fn effective_filesystem_policy(&self) -> FilesystemPolicy {
        self.filesystem_policy
            .clone()
            .unwrap_or_else(|| FilesystemPolicy {
                include_workdir: true,
                read_only: Vec::new(),
                read_write: Vec::new(),
            })
    }
}

impl NetworkPolicyRule {
    /// Effective rule name, falling back to the surrounding map key.
    #[must_use]
    pub fn effective_name<'a>(&'a self, key: &'a str) -> &'a str {
        if self.name.is_empty() {
            key
        } else {
            &self.name
        }
    }
}

impl NetworkEndpoint {
    /// Effective authored ports. A non-empty `ports` list takes precedence.
    #[must_use]
    pub fn effective_ports(&self) -> Vec<u16> {
        if self.ports.is_empty() {
            (self.port != 0).then_some(self.port).into_iter().collect()
        } else {
            self.ports.clone()
        }
    }

    /// Whether this endpoint is uninspected L4 traffic.
    #[must_use]
    pub fn is_l4(&self) -> bool {
        self.protocol.is_empty() || self.protocol.eq_ignore_ascii_case("tcp")
    }
}

/// Intrinsic access-preset vocabulary in the authored policy language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessPreset {
    ReadOnly,
    ReadWrite,
    Full,
}

impl AccessPreset {
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read-only" => Some(Self::ReadOnly),
            "read-write" => Some(Self::ReadWrite),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    /// Expand a preset to the authored protocol methods it represents.
    #[must_use]
    pub fn methods(self, protocol: &str) -> &'static [&'static str] {
        let websocket = protocol.eq_ignore_ascii_case("websocket");
        match (websocket, self) {
            (_, Self::Full) => &["*"],
            (true, Self::ReadOnly) => &["GET"],
            (true, Self::ReadWrite) => &["GET", "WEBSOCKET_TEXT"],
            (false, Self::ReadOnly) => &["GET", "HEAD", "OPTIONS"],
            (false, Self::ReadWrite) => &["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"],
        }
    }
}

/// Expand a recognized access preset for a protocol.
#[must_use]
pub fn expand_access_preset(protocol: &str, access: &str) -> Option<&'static [&'static str]> {
    AccessPreset::parse(access).map(|preset| preset.methods(protocol))
}

/// Normalize a policy path lexically without filesystem access.
#[must_use]
pub fn normalize_path(path: &str) -> String {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            #[allow(clippy::path_buf_push_overwrite)]
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::ParentDir => normalized.push(".."),
            Component::Normal(component) => normalized.push(component),
        }
    }
    let normalized = normalized.to_string_lossy();
    #[cfg(target_os = "windows")]
    {
        normalized.replace('\\', "/")
    }
    #[cfg(not(target_os = "windows"))]
    {
        normalized.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn requires_version_one() {
        assert!(parse_policy("version: 2\n").is_err());
        assert!(parse_policy("network_policies: {}\n").is_err());
    }

    #[test]
    fn rejects_duplicate_keys() {
        let error = parse_policy("version: 1\nversion: 1\n").expect_err("duplicate key must fail");
        assert!(error.to_string().contains("parse sandbox policy"));
    }

    #[test]
    fn distinguishes_absent_and_empty_filesystem() {
        let absent = parse_policy("version: 1\n").unwrap();
        let empty = parse_policy("version: 1\nfilesystem_policy: {}\n").unwrap();
        assert!(absent.effective_filesystem_policy().include_workdir);
        assert!(!empty.effective_filesystem_policy().include_workdir);
    }

    #[test]
    fn rejects_oversized_port() {
        assert!(parse_policy(
            "version: 1\nnetwork_policies:\n  x:\n    endpoints:\n      - host: x\n        port: 65536\n",
        )
        .is_err());
    }

    #[test]
    fn explicit_null_does_not_collapse_to_omission() {
        for source in [
            "version: 1\nfilesystem_policy: null\n",
            "version: 1\nprocess: null\n",
            "version: 1\nmetadata: null\n",
            "version: 1\nnetwork_policies:\n  x:\n    endpoints:\n      - host: x\n        port: 443\n        mcp: null\n",
        ] {
            assert!(
                parse_policy(source).is_err(),
                "explicit null unexpectedly parsed: {source}"
            );
        }
    }

    #[test]
    fn nested_null_objects_remain_invalid() {
        for spelling in ["null", "~", ""] {
            for body in [
                format!("network_policies: {spelling}"),
                format!("network_policies: {{x: {spelling}}}"),
                format!("network_middlewares: {spelling}"),
                format!("landlock: {spelling}"),
                format!("network_middlewares: {{x: {{middleware: foo, config: {spelling}}}}}"),
                format!("network_middlewares: {{x: {{middleware: foo, endpoints: {spelling}}}}}"),
                format!("network_policies: {{x: {{endpoints: [{spelling}]}}}}"),
            ] {
                // A bare [] is an empty collection rather than a null entry.
                if spelling.is_empty() && body.ends_with("[]}}") {
                    continue;
                }
                assert!(
                    parse_policy(&format!("version: 1\n{body}\n")).is_err(),
                    "{body}"
                );
            }
            for field in [
                format!("rules: [{{allow: {spelling}}}]"),
                format!("deny_rules: [{{method: GET, query: {spelling}}}]"),
                format!("deny_rules: [{spelling}]"),
                format!("rules: [{{allow: {{query: {spelling}}}}}]"),
                format!("rules: [{{allow: {{params: {spelling}}}}}]"),
                format!("rules: [{{allow: {{tool: {spelling}}}}}]"),
                format!("deny_rules: [{{tool: {spelling}}}]"),
                format!("graphql_persisted_queries: {spelling}"),
                format!("graphql_persisted_queries: {{op: {spelling}}}"),
                format!("credential_binding: {spelling}"),
                format!("json_rpc: {spelling}"),
                format!("mcp: {spelling}"),
            ] {
                if field == "deny_rules: []" {
                    continue;
                }
                let yaml = format!(
                    "version: 1\nnetwork_policies: {{x: {{endpoints: [{{host: example.com, port: 443, {field}}}]}}}}\n"
                );
                assert!(parse_policy(&yaml).is_err(), "{yaml}");
            }
        }
        let yaml =
            "version: 1\nnetwork_middlewares: {x: {middleware: foo, config: {optional: null}}}\n";
        assert!(parse_policy(yaml).is_ok());
    }

    #[test]
    fn truncation_paths_are_unicode_safe() {
        let oversized = "é".repeat(ParseLimits::default().max_bytes);
        let source = format!("version: 1\nunknown_{oversized}: true\n");
        assert!(parse_policy(&source).is_err());
    }

    #[test]
    fn path_normalization_is_lexical() {
        assert_eq!(normalize_path("/usr//./lib/"), "/usr/lib");
        assert_eq!(normalize_path("/usr/../etc"), "/usr/../etc");
    }

    #[test]
    fn rejects_unknown_fields_at_every_closed_schema_level() {
        let cases = [
            ("version: 1\nfuture: true\n", "future"),
            (
                "version: 1\nfilesystem_policy: { future: true }\n",
                "filesystem_policy.future",
            ),
            (
                "version: 1\nlandlock: { future: true }\n",
                "landlock.future",
            ),
            ("version: 1\nprocess: { future: true }\n", "process.future"),
            (
                "version: 1\nnetwork_policies: { api: { future: true } }\n",
                "network_policies.api.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, future: true }] } }\n",
                "network_policies.api.endpoints[0].future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { binaries: [{ path: /bin/tool, future: true }] } }\n",
                "network_policies.api.binaries[0].future",
            ),
            (
                "version: 1\nnetwork_middlewares: { audit: { middleware: logger, future: true } }\n",
                "network_middlewares.audit.future",
            ),
            (
                "version: 1\nnetwork_middlewares: { audit: { middleware: logger, endpoints: { future: true } } }\n",
                "network_middlewares.audit.endpoints.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, credential_binding: { provider: p, future: true } }] } }\n",
                "network_policies.api.endpoints[0].credential_binding.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, json_rpc: { future: true } }] } }\n",
                "network_policies.api.endpoints[0].json_rpc.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, protocol: mcp, mcp: { future: true } }] } }\n",
                "network_policies.api.endpoints[0].mcp.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, graphql_persisted_queries: { op: { future: true } } }] } }\n",
                "network_policies.api.endpoints[0].graphql_persisted_queries.op.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, rules: [{ future: true, allow: {} }] }] } }\n",
                "network_policies.api.endpoints[0].rules[0].future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, rules: [{ allow: { future: true } }] }] } }\n",
                "network_policies.api.endpoints[0].rules[0].allow.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, deny_rules: [{ future: true }] }] } }\n",
                "network_policies.api.endpoints[0].deny_rules[0].future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, rules: [{ allow: { query: { q: { any: [one], future: true } } } }] }] } }\n",
                "network_policies.api.endpoints[0].rules[0].allow.query.q.future",
            ),
            (
                "version: 1\nnetwork_policies: { api: { endpoints: [{ host: example.com, port: 443, rules: [{ allow: { tool: { any: [one], future: true } } }] }] } }\n",
                "network_policies.api.endpoints[0].rules[0].allow.tool.future",
            ),
        ];

        for (source, expected_path) in cases {
            let error = parse_policy(source).expect_err("unknown field must fail closed");
            assert!(
                error.to_string().contains(expected_path),
                "missing path {expected_path} in {error:?}"
            );
        }
    }

    fn decode_error_chain(source: &str) -> Vec<String> {
        let error = parse_policy(source).expect_err("type mismatch must fail closed");
        error.chain().map(ToString::to_string).collect()
    }

    #[test]
    fn type_errors_name_the_offending_field() {
        let source = "version: 1\nnetwork_policies:\n  github_api:\n    endpoints:\n      - host: api.github.com\n        port: \"443\"\n";
        assert_eq!(
            decode_error_chain(source),
            [
                "failed to decode sandbox policy fields",
                "network_policies.github_api.endpoints[0].port: type mismatch: expected unsigned integer, found string",
            ]
        );
    }

    #[test]
    fn type_errors_without_a_path_keep_their_message() {
        let chain = decode_error_chain("- version: 1\n");
        assert_eq!(chain[0], "failed to decode sandbox policy fields");
        assert!(
            !chain[1].starts_with(".: "),
            "unexpected prefix in {chain:?}"
        );
    }

    #[test]
    fn bounds_type_error_paths_under_long_keys() {
        let policy_name = "é".repeat(2_000);
        let source = format!(
            "version: 1\nnetwork_policies:\n  {policy_name}:\n    endpoints:\n      - host: example.com\n        port: \"443\"\n"
        );
        let chain = decode_error_chain(&source);
        assert!(chain[1].contains("...: type mismatch"));
        assert!(chain[1].len() <= MAX_UNKNOWN_FIELD_PATH_BYTES + 100);
    }

    /// The empty-`fields` diagnostic names an authored path, so it has to be
    /// capped like every other authored path in a diagnostic. Both halves of
    /// the path come from the document: the policy name and the registry key.
    #[test]
    fn bounds_empty_graphql_fields_paths_under_long_keys() {
        for (policy_name, registry_key) in [
            ("é".repeat(2_000), "abc123".to_string()),
            ("p".to_string(), "é".repeat(2_000)),
        ] {
            let source = format!(
                "version: 1\nnetwork_policies:\n  {policy_name}:\n    endpoints:\n      - host: example.com\n        port: 443\n        protocol: graphql\n        graphql_persisted_queries:\n          {registry_key}: {{ operation_type: query, fields: [] }}\n"
            );
            let error = parse_policy(&source).expect_err("an empty field list must fail closed");
            let message = error.to_string();
            assert!(
                message.contains("..."),
                "the oversized path must be truncated: {message}"
            );
            assert!(
                message.len()
                    <= MAX_UNKNOWN_FIELD_PATH_BYTES + EMPTY_GRAPHQL_FIELDS_MESSAGE.len() + 50,
                "diagnostic length {} is unbounded",
                message.len()
            );
        }
    }

    #[test]
    fn accepts_open_user_data_maps() {
        let source = r#"
version: 1
network_middlewares:
  audit:
    middleware: logger
    config:
      arbitrary_plugin_key: { nested: true }
network_policies:
  mcp:
    endpoints:
      - host: mcp.example.com
        port: 443
        protocol: mcp
        mcp: {}
        rules:
          - allow:
              method: tools/call
              query:
                arbitrary_name: { any: ["one", "two"] }
              params:
                arguments:
                  nested:
                    leaf: "value-*"
"#;
        parse_policy(source).unwrap();
    }

    #[test]
    fn accepts_any_as_an_open_mcp_parameter_name() {
        let source = r#"
version: 1
network_policies:
  mcp:
    endpoints:
      - host: mcp.example.com
        port: 443
        protocol: mcp
        mcp: {}
        rules:
          - allow:
              method: tools/call
              params:
                arguments:
                  any: "first"
                  other: "second"
"#;

        let policy = parse_policy(source).expect("open MCP parameter names must parse");
        let params = &policy.network_policies["mcp"].endpoints[0].rules[0]
            .allow
            .params;
        let ParameterMatcher::Object(arguments) = &params["arguments"] else {
            panic!("arguments must remain an open parameter object");
        };
        assert!(matches!(
            arguments["any"],
            ParameterMatcher::Matcher(QueryMatcher::Glob(ref value)) if value == "first"
        ));
        assert!(matches!(
            arguments["other"],
            ParameterMatcher::Matcher(QueryMatcher::Glob(ref value)) if value == "second"
        ));
    }

    #[test]
    fn bounds_unknown_field_diagnostics_for_wide_maps_under_long_keys() {
        let policy_name = "é".repeat(2_000);
        let mut unknown_fields = String::new();
        for index in 0..2_000 {
            writeln!(unknown_fields, "      unknown_{index}: true")
                .expect("writing to a string cannot fail");
        }
        let source = format!("version: 1\nnetwork_policies:\n  {policy_name}:\n{unknown_fields}");

        let error = parse_policy(&source).expect_err("unknown fields must fail closed");
        let message = error.to_string();
        assert!(message.contains("unknown field 'network_policies."));
        assert!(message.contains("...' in authored policy"));
        assert!(message.len() <= MAX_UNKNOWN_FIELD_PATH_BYTES + 50);
    }

    #[test]
    fn rejects_unsupported_managed_metadata_and_review() {
        let source = r"
version: 1
metadata:
  policy_id: managed/default
  version: 7
  allowed_modes: [audit, enforce]
  default_mode: enforce
  audit_label: production
network_policies:
  api:
    endpoints:
      - host: example.com
        port: 443
        review: { required: true, reason: human approval }
        rules:
          - allow:
              method: GET
              path: /v1/**
              review: { required: true, reason: broad path }
";
        assert!(parse_policy(source).is_err());
    }

    #[test]
    fn parser_budgets_are_enforced_during_decode() {
        let tiny = ParseLimits {
            max_bytes: 256,
            max_depth: 2,
            max_events: 8,
            max_nodes: 4,
            max_scalar_bytes: 32,
            max_alias_expansions: 0,
            max_mapping_keys: 2,
            max_sequence_elements: 2,
            max_documents: 1,
            max_merge_keys: 0,
            alias_anchor_ratio: Some(1.0),
        };
        assert!(
            parse_policy_with_limits(
                "version: 1\nnetwork_policies: {a: {}, b: {}, c: {}}\n",
                tiny,
            )
            .is_err()
        );
    }

    #[test]
    fn bounded_reader_rejects_growth_past_limit_and_invalid_utf8() {
        let limits = ParseLimits {
            max_bytes: 12,
            ..ParseLimits::default()
        };
        assert!(parse_policy_reader(&b"version: 1\nextra"[..], limits,).is_err());
        assert!(parse_policy_bytes(&[0xff]).is_err());
    }

    #[test]
    fn mcp_config_preserves_explicit_sessionless_versions_and_omission() {
        let config = parse_mcp_config(serde_json::json!({
            "versions": ["2026-07-28", "2025-03-26"],
        }))
        .expect("explicit supported revisions");
        assert_eq!(
            config.versions.as_deref(),
            Some(["2026-07-28".to_string(), "2025-03-26".to_string()].as_slice())
        );
        assert!(
            parse_mcp_config(serde_json::json!({}))
                .unwrap()
                .versions
                .is_none()
        );
        assert_eq!(DEFAULT_MCP_PROTOCOL_VERSION.as_str(), "2025-11-25");
    }

    #[test]
    fn mcp_config_rejects_empty_duplicate_and_unknown_versions() {
        for versions in [
            serde_json::json!([]),
            serde_json::json!(["2026-07-28", "2026-07-28"]),
            serde_json::json!(["2026-07-29"]),
            serde_json::json!([" 2026-07-28"]),
        ] {
            assert!(parse_mcp_config(serde_json::json!({ "versions": versions })).is_err());
        }
    }

    #[test]
    fn access_presets_expand_consistently() {
        assert_eq!(
            expand_access_preset("rest", "read-only"),
            Some(&["GET", "HEAD", "OPTIONS"][..])
        );
        assert_eq!(
            expand_access_preset("websocket", "read-write"),
            Some(&["GET", "WEBSOCKET_TEXT"][..])
        );
        assert_eq!(
            expand_access_preset("WebSocket", "read-write"),
            Some(&["GET", "WEBSOCKET_TEXT"][..])
        );
        assert_eq!(expand_access_preset("rest", "unknown"), None);
    }

    #[test]
    fn endpoint_plaintext_credentials_flag_round_trips() {
        let authored = serde_json::json!({"host":"api.example.com","port":8080,"allow_plaintext_credentials":true});
        let endpoint: NetworkEndpoint = serde_json::from_value(authored.clone()).unwrap();
        assert_eq!(serde_json::to_value(endpoint).unwrap(), authored);
    }

    #[test]
    fn endpoint_correlation_flags_round_trip() {
        for field in ["forward_request_id", "forward_trace_context"] {
            let authored = serde_json::json!({"host":"api.example.com","port":443,"protocol":"rest", field:true});
            let endpoint: NetworkEndpoint = serde_json::from_value(authored.clone()).unwrap();
            assert_eq!(serde_json::to_value(endpoint).unwrap(), authored);
        }
    }
}
