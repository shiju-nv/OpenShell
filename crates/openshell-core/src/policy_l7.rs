// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared L7 endpoint semantic validation.
//!
//! Both profile lint (`openshell-providers`) and the runtime policy
//! validator (`openshell-supervisor-network`) call
//! [`validate_l7_endpoint_semantics`] to enforce the same constraints on
//! L7 endpoint field combinations, preventing drift between lint-time
//! and runtime checks.

use crate::proto::{NetworkAccessPreset, NetworkEnforcementMode, NetworkTlsMode};

#[allow(deprecated)]
pub fn network_tls_mode_from_str(value: &str) -> Option<NetworkTlsMode> {
    match value {
        "" => Some(NetworkTlsMode::Unspecified),
        "skip" => Some(NetworkTlsMode::Skip),
        "terminate" => Some(NetworkTlsMode::Terminate),
        "passthrough" => Some(NetworkTlsMode::Passthrough),
        _ => None,
    }
}

#[allow(deprecated)]
pub fn network_tls_mode_to_str(value: i32) -> Option<&'static str> {
    match NetworkTlsMode::try_from(value).ok()? {
        NetworkTlsMode::Unspecified => Some(""),
        NetworkTlsMode::Skip => Some("skip"),
        NetworkTlsMode::Terminate => Some("terminate"),
        NetworkTlsMode::Passthrough => Some("passthrough"),
    }
}

pub fn network_enforcement_mode_from_str(value: &str) -> Option<NetworkEnforcementMode> {
    match value {
        "" => Some(NetworkEnforcementMode::Unspecified),
        "enforce" => Some(NetworkEnforcementMode::Enforce),
        "audit" => Some(NetworkEnforcementMode::Audit),
        _ => None,
    }
}

pub fn network_enforcement_mode_to_str(value: i32) -> Option<&'static str> {
    match NetworkEnforcementMode::try_from(value).ok()? {
        NetworkEnforcementMode::Unspecified => Some(""),
        NetworkEnforcementMode::Enforce => Some("enforce"),
        NetworkEnforcementMode::Audit => Some("audit"),
    }
}

pub fn network_access_preset_from_str(value: &str) -> Option<NetworkAccessPreset> {
    match value {
        "" => Some(NetworkAccessPreset::Unspecified),
        "read-only" => Some(NetworkAccessPreset::ReadOnly),
        "read-write" => Some(NetworkAccessPreset::ReadWrite),
        "full" => Some(NetworkAccessPreset::Full),
        _ => None,
    }
}

pub fn network_access_preset_to_str(value: i32) -> Option<&'static str> {
    match NetworkAccessPreset::try_from(value).ok()? {
        NetworkAccessPreset::Unspecified => Some(""),
        NetworkAccessPreset::ReadOnly => Some("read-only"),
        NetworkAccessPreset::ReadWrite => Some("read-write"),
        NetworkAccessPreset::Full => Some("full"),
    }
}

fn unknown_tls_value(tls: &str) -> Option<String> {
    (!matches!(tls, "" | "skip")).then(|| {
        format!("unknown tls value '{tls}'; omit the field to keep automatic TLS termination")
    })
}

pub fn validate_endpoint_mode_values(tls: i32, enforcement: i32, access: i32) -> Vec<String> {
    let mut errors = Vec::new();
    match network_tls_mode_to_str(tls) {
        Some(value) => errors.extend(unknown_tls_value(value)),
        None => errors.push(format!("unknown tls enum value {tls}")),
    }
    if network_enforcement_mode_to_str(enforcement).is_none() {
        errors.push(format!("unknown enforcement enum value {enforcement}"));
    }
    if network_access_preset_to_str(access).is_none() {
        errors.push(format!("unknown access enum value {access}"));
    }
    errors
}

/// Known L7 inspection protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L7Protocol {
    Rest,
    Websocket,
    Graphql,
    Sql,
    JsonRpc,
    Mcp,
}

impl L7Protocol {
    /// Parse a protocol string into a known variant.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "rest" => Some(Self::Rest),
            "websocket" => Some(Self::Websocket),
            "graphql" => Some(Self::Graphql),
            "sql" => Some(Self::Sql),
            "json-rpc" => Some(Self::JsonRpc),
            "mcp" => Some(Self::Mcp),
            _ => None,
        }
    }

    /// Returns `true` for protocols in the JSON-RPC family (`json-rpc`,
    /// `mcp`).
    pub fn is_jsonrpc_family(self) -> bool {
        matches!(self, Self::JsonRpc | Self::Mcp)
    }
}

/// The deny-rule fields every authored-policy validator needs in order to
/// decide whether a rule is complete.
///
/// Three validators see deny rules: profile lint (`openshell-providers`), the
/// typed authored-policy validator (`openshell-policy`) and the data-JSON
/// validator (`openshell-policy-runtime-interface`). They hold deny rules in
/// three different representations, so each builds this view and calls
/// [`validate_l7_deny_rule_matchers`], which keeps their requirements
/// identical.
#[derive(Debug, Clone, Copy)]
pub struct L7DenyRuleFields<'a> {
    /// The endpoint's authored protocol, lowercase.
    pub protocol: &'a str,
    /// `method` matcher, empty when absent.
    pub method: &'a str,
    /// `path` matcher, empty when absent.
    pub path: &'a str,
    /// Whether a non-empty `query` matcher map is present.
    pub has_query: bool,
    /// `operation_type` matcher, empty when absent.
    pub operation_type: &'a str,
    /// `operation_name` matcher, empty when absent.
    pub operation_name: &'a str,
    /// Whether a non-empty `fields` list is present.
    ///
    /// Non-empty, not present: `fields: []` selects no field, and protobuf
    /// cannot represent the empty key at all. Deciding a rule's shape on key
    /// presence makes the YAML and protobuf loaders disagree about the same
    /// policy.
    pub has_fields: bool,
}

impl L7DenyRuleFields<'_> {
    /// Whether the rule selects GraphQL operations rather than transport.
    #[must_use]
    pub fn selects_graphql_operations(&self) -> bool {
        !self.operation_type.is_empty() || !self.operation_name.is_empty() || self.has_fields
    }

    /// Whether the rule carries any transport matcher.
    #[must_use]
    pub fn has_transport_matchers(&self) -> bool {
        !self.method.is_empty() || !self.path.is_empty() || self.has_query
    }
}

/// One deny-rule violation, with the field suffix its caller appends to the
/// rule's own location.
#[derive(Debug, Clone)]
pub struct L7DenyRuleViolation {
    /// `.method`, `.path`, or empty when the violation is about the whole
    /// rule.
    pub field: &'static str,
    /// The message, without any location prefix.
    pub message: String,
}

/// The diagnostic for an operation deny rule whose `operation_type` is missing
/// or unknown.
pub const DENY_OPERATION_TYPE_MESSAGE: &str =
    "operation_type must be query, mutation, subscription, or *";

/// Why a deny rule's `method` can never equal a request method, if it cannot.
///
/// The engine compares methods for equality and gives only a bare `*` a
/// meaning, so whitespace or a glob makes the rule match nothing.
fn deny_method_problem(method: &str) -> Option<&'static str> {
    let is_name = method
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    (method != "*" && !is_name).then_some(
        "must be one method name or \"*\"; whitespace and other patterns match no request",
    )
}

/// Why a deny rule's `path` can never match a canonical request path, if it
/// cannot.
///
/// A canonical path starts with `/`, the glob separator, so whatever precedes a
/// pattern's first `/` must match the empty string. Only asterisks do. A leading
/// `{`, `[` or escape is left alone, because it can hold the `/` itself.
/// Whitespace inside a path is legitimate, because paths are percent-decoded
/// before they are matched.
fn deny_path_problem(path: &str) -> Option<&'static str> {
    if path.trim() != path {
        return Some("must not start or end with whitespace, which matches no request");
    }
    let can_match_leading_slash = path == "**"
        || path.split_once('/').is_some_and(|(before, _)| {
            before.bytes().all(|b| b == b'*') || before.starts_with(['{', '[', '\\'])
        });
    (!can_match_leading_slash).then_some(
        "must start with \"/\" or be \"**\"; request paths start with \"/\", so this matches no request",
    )
}

/// Validate that a deny rule carries the matchers its protocol requires.
///
/// Each protocol has its own validator.
#[must_use]
pub fn validate_l7_deny_rule_matchers(rule: &L7DenyRuleFields<'_>) -> Vec<L7DenyRuleViolation> {
    // Parse rather than compare: `REST` and `rest` are the same endpoint, and
    // only one of the three callers sees the canonicalized spelling. A raw
    // string comparison here would accept on the CLI what the supervisor then
    // rejects at load.
    match L7Protocol::parse(rule.protocol) {
        Some(L7Protocol::Rest) => validate_rest_deny_rule(rule),
        Some(L7Protocol::Websocket) => validate_websocket_deny_rule(rule),
        Some(L7Protocol::Graphql) => validate_graphql_deny_rule(rule),
        // These carry their own matcher requirements in their own validators.
        Some(L7Protocol::Sql | L7Protocol::JsonRpc | L7Protocol::Mcp) | None => Vec::new(),
    }
}

/// A `rest` deny rule is always a transport rule.
///
/// GraphQL selectors are diagnosed as ignored on `rest`, so a rule carrying only
/// selectors still needs its `method` and `path`: the engine must not block the
/// endpoint on a selector that the diagnostic calls ignored.
fn validate_rest_deny_rule(rule: &L7DenyRuleFields<'_>) -> Vec<L7DenyRuleViolation> {
    transport_matcher_violations("rest", rule)
}

/// A `websocket` deny rule is either a transport rule or a GraphQL operation
/// rule, never both.
///
/// The transport head ignores operation selectors and blocks every operation on
/// that method and path, while the author wrote the selector to narrow the
/// block, so a mixed rule means two different things depending on which head
/// reads it.
fn validate_websocket_deny_rule(rule: &L7DenyRuleFields<'_>) -> Vec<L7DenyRuleViolation> {
    if !rule.selects_graphql_operations() {
        return transport_matcher_violations("websocket", rule);
    }

    let mut violations = Vec::from_iter(operation_type_violation(rule));
    if rule.has_transport_matchers() {
        violations.push(L7DenyRuleViolation {
            field: "",
            message: "WebSocket GraphQL deny rules must not combine method/path/query with operation_type/operation_name/fields. Write the transport block and the operation block as separate deny rules.".to_string(),
        });
    }
    violations
}

/// A `graphql` deny rule is always an operation rule.
///
/// Unlike on `websocket`, a mixed rule cannot be split in two: the transport
/// half would itself be rejected for its missing `operation_type`. The remedy in
/// the diagnostic differs for that reason.
fn validate_graphql_deny_rule(rule: &L7DenyRuleFields<'_>) -> Vec<L7DenyRuleViolation> {
    let mut violations = Vec::from_iter(operation_type_violation(rule));
    if rule.selects_graphql_operations() && rule.has_transport_matchers() {
        violations.push(L7DenyRuleViolation {
            field: "",
            message: "GraphQL endpoint deny rules must not combine method/path/query with operation_type/operation_name/fields. Every deny rule on a graphql endpoint selects operations, and a transport-only rule does not load there, so remove the transport matchers instead of splitting the rule. One deny rule per operation_type (query, mutation, subscription) denies the whole endpoint; keeping only the operation_type written here leaves the other operation types reachable.".to_string(),
        });
    }
    violations
}

/// Require a `method` and a `path` that can each match a request.
///
/// The policy reference documents both fields as required on transport rules.
fn transport_matcher_violations(
    protocol: &str,
    rule: &L7DenyRuleFields<'_>,
) -> Vec<L7DenyRuleViolation> {
    let mut violations = Vec::new();
    for (field, value, problem) in [
        (".method", rule.method, deny_method_problem(rule.method)),
        (".path", rule.path, deny_path_problem(rule.path)),
    ] {
        let message = if value.is_empty() {
            format!(
                "required for {protocol} deny rules (an omitted matcher would have no effect). Use \"*\" to deny any method or \"**\" to deny any path."
            )
        } else if let Some(problem) = problem {
            problem.to_string()
        } else {
            continue;
        };
        violations.push(L7DenyRuleViolation { field, message });
    }
    violations
}

/// Require a known `operation_type`.
///
/// The supervisor refuses an operation rule without one, so lint and profile
/// validation must refuse it too.
fn operation_type_violation(rule: &L7DenyRuleFields<'_>) -> Option<L7DenyRuleViolation> {
    let known = ["query", "mutation", "subscription", "*"]
        .iter()
        .any(|known| rule.operation_type.eq_ignore_ascii_case(known));
    (!known).then(|| L7DenyRuleViolation {
        field: "",
        message: DENY_OPERATION_TYPE_MESSAGE.to_string(),
    })
}

/// The diagnostic for a persisted-query entry that omits `fields` while a deny
/// rule on the same endpoint selects on them.
pub const GRAPHQL_REGISTRY_FIELDS_MESSAGE: &str = "declares no fields while a deny rule on this endpoint selects fields; a hash-only request is \
     matched against its registry entry, so the deny would not apply to it. List the operation's \
     root fields here.";

/// The diagnostic for a persisted-query entry that omits `operation_name`
/// while a deny rule on the same endpoint selects on it.
pub const GRAPHQL_REGISTRY_OPERATION_NAME_MESSAGE: &str = "declares no operation_name while a deny rule on this endpoint selects one; a hash-only \
     request is matched against its registry entry, so the deny would not apply to it. Name the \
     operation here.";

/// The diagnostic for a persisted-query entry that declares a pattern.
pub const GRAPHQL_REGISTRY_EXACT_NAMES_MESSAGE: &str = "operation_name and fields must be exact GraphQL names, not patterns; a deny rule is matched \
     against these names, so a pattern here matches none of them.";

/// Whether a persisted-query registry entry declares only exact GraphQL names.
///
/// An entry describes one registered document, so its names are the operation's
/// own names rather than patterns. An empty `operation_name` is an omitted one.
#[must_use]
pub fn graphql_registry_entry_names_are_exact<'a>(
    operation_name: &str,
    fields: impl IntoIterator<Item = &'a str>,
) -> bool {
    let is_name = |name: &str| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    (operation_name.is_empty() || is_name(operation_name)) && fields.into_iter().all(is_name)
}

/// Whether a persisted-query registry entry omits a matcher that a deny rule on
/// the same endpoint selects on.
///
/// Rules are matched against the registry entry of a hash-only request, so the
/// entry must declare every matcher those rules use.
#[must_use]
pub fn graphql_registry_entry_lacks_matcher(
    endpoint_deny_selects_matcher: bool,
    entry_declares_matcher: bool,
) -> bool {
    endpoint_deny_selects_matcher && !entry_declares_matcher
}

/// Returns whether the authored protocol explicitly selects L4 TCP handling.
///
/// `tcp` is intentionally not an [`L7Protocol`]. It is the explicit spelling
/// of the existing L4 behavior and does not enable request inspection.
pub fn is_explicit_tcp_protocol(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("tcp")
}

/// Reject transport choices that an in-sandbox agent must not grant itself.
///
/// An omitted protocol remains allowed: it uses the established explicit
/// proxy, which canonicalizes forward HTTP authorities and terminates TLS by
/// default. Native transparent TCP and `tls: skip` bypass those application
/// authority checks, so only an administrator may author them directly.
pub fn agent_authored_transport_rejection(protocol: &str, tls: &str) -> Option<&'static str> {
    if is_explicit_tcp_protocol(protocol) {
        return Some(
            "agent-authored proposals cannot request protocol tcp; ask an administrator to add native TCP access explicitly",
        );
    }
    if tls.eq_ignore_ascii_case("skip") {
        return Some(
            "agent-authored proposals cannot request tls: skip; ask an administrator to add raw TLS access explicitly",
        );
    }
    None
}

/// Reject additional L7-only fields represented outside
/// [`L7EndpointFields`] by the runtime and provider-profile schemas.
///
/// Callers pass only authored fields with a non-default value. Keeping the
/// diagnostic construction here ensures both activation paths use the same
/// explicit-TCP contract.
pub fn validate_explicit_tcp_additional_fields(
    protocol: &str,
    present_fields: &[&str],
) -> Vec<String> {
    if !is_explicit_tcp_protocol(protocol) || present_fields.is_empty() {
        return Vec::new();
    }

    vec![format!(
        "protocol tcp does not support L7-only fields: {}; remove those fields",
        present_fields.join(", ")
    )]
}

#[cfg(test)]
mod agent_transport_tests {
    use super::agent_authored_transport_rejection;

    #[test]
    fn omitted_protocol_with_default_tls_remains_available_to_agents() {
        assert_eq!(agent_authored_transport_rejection("", ""), None);
    }

    #[test]
    fn agent_cannot_request_native_tcp_or_skip_tls_inspection() {
        assert!(agent_authored_transport_rejection("tcp", "").is_some());
        assert!(agent_authored_transport_rejection("TCP", "").is_some());
        assert!(agent_authored_transport_rejection("", "skip").is_some());
        assert!(agent_authored_transport_rejection("rest", "SKIP").is_some());
    }
}

/// Validate the security-sensitive endpoint fields whose public representation
/// is currently a string. Empty values preserve the documented defaults.
pub fn validate_endpoint_modes(tls: &str, enforcement: &str, access: &str) -> Vec<String> {
    let mut errors = Vec::new();

    errors.extend(unknown_tls_value(tls));
    if !matches!(enforcement, "" | "enforce" | "audit") {
        errors.push(format!(
            "unknown enforcement value '{enforcement}' (expected enforce or audit)"
        ));
    }
    if !matches!(access, "" | "read-only" | "read-write" | "full") {
        errors.push(format!(
            "unknown access value '{access}' (expected read-only, read-write, or full)"
        ));
    }

    errors
}

/// Fields extracted from an endpoint definition needed for L7 semantic
/// validation. Both profile lint and the runtime validator construct this
/// from their own data representation.
#[allow(clippy::struct_excessive_bools)]
pub struct L7EndpointFields<'a> {
    /// Protocol string as authored (e.g. `"rest"`, `"mcp"`). Empty
    /// string means no L7 protocol was specified.
    pub protocol: &'a str,

    /// Access preset string (e.g. `"read-only"`, `"full"`). Empty string
    /// means no access preset.
    pub access: &'a str,

    /// `true` when the endpoint has a non-empty rules list.
    pub has_rules: bool,

    /// Whether WebSocket credential rewriting was enabled.
    pub websocket_credential_rewrite: bool,

    /// `true` when the endpoint has a non-empty `deny_rules` list.
    pub has_deny_rules: bool,

    /// `true` when rules are present (non-empty) but would deny all
    /// traffic because every entry lacks an allow clause.
    pub rules_would_deny_all: bool,

    /// Value of `mcp.allow_all_known_mcp_methods` (defaults to `false`).
    pub allow_all_known_mcp_methods: bool,
}

/// Validate the semantic consistency of an L7 endpoint's field
/// combination.
///
/// Returns a list of error message strings. An empty list means the
/// endpoint passes validation. Messages are bare — callers prepend
/// their own location context.
pub fn validate_l7_endpoint_semantics(ep: &L7EndpointFields<'_>) -> Vec<String> {
    let mut errors = Vec::new();
    let protocol = ep.protocol;
    let l7_protocol = L7Protocol::parse(protocol);
    if matches!(l7_protocol, Some(L7Protocol::Rest)) && ep.websocket_credential_rewrite {
        errors.push("websocket_credential_rewrite is not supported for protocol rest; use protocol: websocket with explicit message rules".to_string());
    }
    let explicit_tcp = is_explicit_tcp_protocol(protocol);
    let jsonrpc_family = l7_protocol.is_some_and(L7Protocol::is_jsonrpc_family);
    let is_mcp = matches!(l7_protocol, Some(L7Protocol::Mcp));
    let is_jsonrpc = matches!(l7_protocol, Some(L7Protocol::JsonRpc));

    // 1. Unknown protocol
    if !protocol.is_empty() && l7_protocol.is_none() && !explicit_tcp {
        errors.push(format!(
            "unknown protocol '{protocol}' (expected tcp, rest, websocket, graphql, sql, json-rpc, or mcp)"
        ));
    }

    // Explicit TCP is an L4 marker, not an inspection protocol. Reject L7
    // policy fields instead of silently ignoring them.
    if explicit_tcp && (!ep.access.is_empty() || ep.has_rules || ep.has_deny_rules) {
        errors.push(
            "protocol tcp does not support access, rules, or deny_rules; remove those L7 fields"
                .to_string(),
        );
    }

    // 2. rules + access mutually exclusive
    if ep.has_rules && !ep.access.is_empty() {
        errors.push("rules and access are mutually exclusive".to_string());
    }

    // 3. JSON-RPC family cannot use access presets
    if jsonrpc_family && !ep.access.is_empty() {
        if is_mcp {
            errors.push(format!(
                "protocol {protocol} does not support access presets; \
                 use rules/deny_rules or set mcp.allow_all_known_mcp_methods: true \
                 for an allow-all MCP policy"
            ));
        } else {
            errors.push(format!(
                "protocol {protocol} does not support access presets; \
                 use explicit rules with allow.method such as \"*\""
            ));
        }
    }

    // 4. json-rpc requires explicit rules
    if is_jsonrpc && !ep.has_rules && ep.access.is_empty() {
        errors.push(format!(
            "protocol {protocol} requires explicit rules with allow.method"
        ));
    }

    // 5. Non-MCP, non-JSON-RPC protocol requires rules or access (JSON-RPC's
    // dedicated message is emitted by rule 4).
    if l7_protocol.is_some() && !is_mcp && !is_jsonrpc && !ep.has_rules && ep.access.is_empty() {
        errors.push("protocol requires rules or access to define allowed traffic".to_string());
    }

    // 6. MCP requires rules when allow_all_known_mcp_methods is false
    if is_mcp && !ep.has_rules && ep.access.is_empty() && !ep.allow_all_known_mcp_methods {
        errors.push(
            "protocol mcp requires rules when mcp.allow_all_known_mcp_methods is false".to_string(),
        );
    }

    // 7. Rules would deny all traffic (MCP with allow_all_known_mcp_methods
    // is excluded because normalization supplies method: "*").
    if ep.rules_would_deny_all && !(is_mcp && ep.allow_all_known_mcp_methods) {
        errors.push(
            "rules would deny all traffic (no allow clause found). \
             Use `access: full` or add allow clauses to rules."
                .to_string(),
        );
    }

    // 8. deny_rules require protocol
    if ep.has_deny_rules && l7_protocol.is_none() {
        errors.push("deny_rules require protocol (L7 inspection must be enabled)".to_string());
    }

    // 9. deny_rules require base allow set
    if ep.has_deny_rules && !is_mcp && !ep.has_rules && ep.access.is_empty() {
        errors.push("deny_rules require rules or access to define the base allow set".to_string());
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deny_rule(protocol: &'static str) -> L7DenyRuleFields<'static> {
        L7DenyRuleFields {
            protocol,
            method: "",
            path: "",
            has_query: false,
            operation_type: "",
            operation_name: "",
            has_fields: false,
        }
    }

    fn messages(rule: &L7DenyRuleFields<'_>) -> Vec<String> {
        validate_l7_deny_rule_matchers(rule)
            .into_iter()
            .map(|violation| format!("{}: {}", violation.field, violation.message))
            .collect()
    }

    /// An operation deny rule without a known `operation_type` does not load, so
    /// every authored surface must refuse it, on both GraphQL-speaking protocols.
    #[test]
    fn operation_deny_rules_require_a_known_operation_type() {
        for protocol in ["graphql", "websocket"] {
            for (operation_type, accepted) in [
                ("", false),
                ("bogus", false),
                (" query", false),
                ("query", true),
                ("Mutation", true),
                ("*", true),
            ] {
                let mut rule = deny_rule(protocol);
                rule.operation_type = operation_type;
                rule.has_fields = true;
                assert_eq!(
                    !messages(&rule)
                        .iter()
                        .any(|m| m.contains(DENY_OPERATION_TYPE_MESSAGE)),
                    accepted,
                    "{protocol} operation_type {operation_type:?}"
                );
            }
        }
    }

    #[test]
    fn registry_entries_declare_exact_graphql_names() {
        for (name, fields, exact) in [
            ("", &[][..], true),
            ("Review", &["payroll", "__typename", "field2"][..], true),
            ("", &["*"][..], false),
            ("", &["viewer", "pay*"][..], false),
            ("", &["pay[a-z]"][..], false),
            ("", &[" payroll"][..], false),
            ("", &[""][..], false),
            ("", &["2fields"][..], false),
            ("*", &["payroll"][..], false),
            ("Rev*", &["payroll"][..], false),
        ] {
            assert_eq!(
                graphql_registry_entry_names_are_exact(name, fields.iter().copied()),
                exact,
                "operation_name {name:?}, fields {fields:?}"
            );
        }
    }

    /// Transport deny rules carry both matchers.
    #[test]
    fn transport_deny_rules_require_method_and_path() {
        for protocol in ["rest", "websocket"] {
            let mut rule = deny_rule(protocol);
            rule.path = "/admin/**";
            assert!(
                messages(&rule).iter().any(|m| m.starts_with(".method:")),
                "{protocol} path-only deny rule must require method"
            );

            let mut rule = deny_rule(protocol);
            rule.method = "DELETE";
            assert!(
                messages(&rule).iter().any(|m| m.starts_with(".path:")),
                "{protocol} method-only deny rule must require path"
            );

            let mut rule = deny_rule(protocol);
            rule.method = "DELETE";
            rule.path = "/admin/**";
            assert!(
                messages(&rule).is_empty(),
                "{protocol} complete deny rule must be accepted"
            );
        }
    }

    /// A rest endpoint diagnoses GraphQL selectors as ignored, so a rest deny
    /// rule carrying only selectors is a transport rule with no transport
    /// matcher. It must be rejected rather than reach the engine, where
    /// widening both axes would turn it into a block on the whole endpoint.
    #[test]
    fn rest_deny_rule_with_only_graphql_selectors_is_rejected() {
        let mut rule = deny_rule("rest");
        rule.operation_type = "mutation";
        let errors = messages(&rule);
        assert!(
            errors.iter().any(|m| m.starts_with(".method:"))
                && errors.iter().any(|m| m.starts_with(".path:")),
            "rest operation-only deny rule must require both matchers: {errors:?}"
        );
    }

    /// A websocket deny rule may be a GraphQL operation rule instead, and then
    /// carries no transport matcher by design.
    #[test]
    fn websocket_graphql_operation_deny_rule_is_exempt() {
        let mut rule = deny_rule("websocket");
        rule.operation_type = "mutation";
        let errors = messages(&rule);
        assert!(errors.is_empty(), "operation_type rule: {errors:?}");

        let mut rule = deny_rule("websocket");
        rule.has_fields = true;
        let errors = messages(&rule);
        assert!(
            !errors.iter().any(|e| e.starts_with('.')),
            "a fields rule needs no method or path: {errors:?}"
        );
    }

    /// `fields: []` selects no field. Protobuf cannot represent the empty key
    /// at all, so a shape decision made on key presence makes the YAML and
    /// protobuf loaders disagree about the same policy.
    #[test]
    fn empty_fields_list_does_not_exempt_a_transport_rule() {
        for protocol in ["rest", "websocket"] {
            let mut rule = deny_rule(protocol);
            rule.path = "/admin/**";
            rule.has_fields = false;
            assert!(
                messages(&rule).iter().any(|m| m.starts_with(".method:")),
                "{protocol}: an empty fields list must not exempt the rule"
            );
        }
    }

    /// The transport head ignores an operation selector and blocks every
    /// operation on that method and path, while the author wrote the selector
    /// to narrow the block. One rule, two meanings: reject it.
    #[test]
    fn graphql_speaking_protocols_reject_mixed_rules() {
        for protocol in ["graphql", "websocket"] {
            let mut rule = deny_rule(protocol);
            rule.method = "POST";
            rule.path = "/graphql";
            rule.operation_type = "mutation";
            assert!(
                messages(&rule)
                    .iter()
                    .any(|m| m.contains("must not combine")),
                "{protocol} mixed deny rule must be rejected"
            );
        }

        let mut rule = deny_rule("graphql");
        rule.operation_type = "mutation";
        assert!(
            messages(&rule).is_empty(),
            "a pure graphql operation deny rule must be accepted"
        );
    }

    /// The remedy is protocol-specific, so the diagnostic must be too.
    ///
    /// Splitting a mixed rule works on `websocket`, which carries transport
    /// rules and operation rules side by side. On `graphql` it does not: the
    /// transport-only half carries no `operation_type`, which every deny rule
    /// on a graphql endpoint requires, so the split half is itself rejected.
    /// Telling an operator to split there sends them to a policy that will not
    /// load, and copying the original selector into the operation half denies
    /// only that one operation type while the others become reachable.
    #[test]
    fn the_mixed_rule_remedy_is_protocol_specific() {
        let mixed = |protocol| {
            let mut rule = deny_rule(protocol);
            rule.method = "POST";
            rule.path = "/graphql";
            rule.operation_type = "mutation";
            messages(&rule).join(" ")
        };

        let websocket = mixed("websocket");
        assert!(
            websocket.contains("separate deny rules"),
            "websocket: {websocket}"
        );

        let graphql = mixed("graphql");
        assert!(
            !graphql.contains("separate deny rules"),
            "graphql cannot load a transport-only deny rule, so it must not be told to split: {graphql}"
        );
        assert!(
            graphql.contains("remove the transport matchers") && graphql.contains("operation_type"),
            "graphql must name the operation-only replacement: {graphql}"
        );
    }

    /// Only one of the three validators sees the canonicalized spelling, so a
    /// raw string comparison would accept on the CLI what the supervisor then
    /// rejects at load.
    #[test]
    fn protocol_spelling_does_not_change_the_verdict() {
        for protocol in ["rest", "REST", "Rest"] {
            let mut rule = deny_rule(protocol);
            rule.path = "/admin/**";
            assert!(
                messages(&rule).iter().any(|m| m.starts_with(".method:")),
                "{protocol} must be read as rest"
            );
        }
    }

    /// Protocols with their own matcher requirements, and the L4 protocols,
    /// are not this check's business.
    #[test]
    fn other_protocols_are_untouched() {
        for protocol in ["sql", "json-rpc", "mcp", "tcp", ""] {
            let rule = deny_rule(protocol);
            assert!(
                messages(&rule).is_empty(),
                "{protocol} deny rules must not be checked here"
            );
        }
    }

    fn valid_rest_endpoint() -> L7EndpointFields<'static> {
        L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "read-only",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        }
    }

    #[test]
    fn rest_rejects_websocket_credential_rewrite_with_migration_hint() {
        let mut endpoint = valid_rest_endpoint();
        endpoint.websocket_credential_rewrite = true;
        for protocol in ["rest", "REST", "Rest"] {
            endpoint.protocol = protocol;
            let errors = validate_l7_endpoint_semantics(&endpoint);
            assert!(
                errors.iter().any(|e| e.contains("use protocol: websocket")),
                "{protocol}: {errors:?}"
            );
        }
        for protocol in ["websocket", "WEBSOCKET", "WebSocket"] {
            endpoint.protocol = protocol;
            assert!(
                validate_l7_endpoint_semantics(&endpoint).is_empty(),
                "{protocol}"
            );
        }
    }

    #[test]
    fn valid_endpoint_produces_no_errors() {
        let errors = validate_l7_endpoint_semantics(&valid_rest_endpoint());
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn endpoint_modes_reject_unknown_values() {
        let errors = validate_endpoint_modes("skp", "enforc", "read-wirte");

        assert_eq!(errors.len(), 3);
        assert!(errors[0].contains("unknown tls value 'skp'"));
        assert!(errors[1].contains("unknown enforcement value 'enforc'"));
        assert!(errors[2].contains("unknown access value 'read-wirte'"));
    }

    #[test]
    fn endpoint_mode_values_reject_removed_tls_enums() {
        for legacy in [2, 3] {
            let errors = validate_endpoint_mode_values(legacy, 0, 0);
            assert_eq!(errors.len(), 1, "tls: {legacy}");
            assert!(errors[0].contains("unknown tls value"));
        }
    }

    #[test]
    fn endpoint_modes_accept_documented_values_and_defaults() {
        for tls in ["", "skip"] {
            for enforcement in ["", "enforce", "audit"] {
                for access in ["", "read-only", "read-write", "full"] {
                    assert!(validate_endpoint_modes(tls, enforcement, access).is_empty());
                }
            }
        }
    }

    #[test]
    fn rejects_unknown_protocol() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "ftp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("unknown protocol")));
    }

    #[test]
    fn rejects_rules_and_access_together() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "full",
            has_rules: true,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("mutually exclusive")));
    }

    #[test]
    fn rejects_jsonrpc_with_access_presets() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("does not support access presets"))
        );
    }

    #[test]
    fn rejects_mcp_with_access_presets() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("allow_all_known_mcp_methods"))
        );
    }

    #[test]
    fn rejects_jsonrpc_without_rules() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("requires explicit rules")));
    }

    #[test]
    fn rejects_protocol_without_rules_or_access() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("protocol requires rules or access"))
        );
    }

    #[test]
    fn rejects_mcp_without_rules_when_allow_all_false() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("mcp requires rules when")));
    }

    #[test]
    fn accepts_mcp_with_allow_all_true() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: true,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn rejects_rules_that_deny_all() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "",
            has_rules: true,
            has_deny_rules: false,
            rules_would_deny_all: true,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.iter().any(|e| e.contains("would deny all traffic")));
    }

    #[test]
    fn mcp_allow_all_with_empty_allow_not_rejected() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "mcp",
            access: "",
            has_rules: true,
            has_deny_rules: false,
            rules_would_deny_all: true,
            allow_all_known_mcp_methods: true,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            !errors.iter().any(|e| e.contains("would deny all traffic")),
            "MCP with allow_all_known_mcp_methods should not reject empty allow rules: {errors:?}"
        );
    }

    #[test]
    fn rejects_deny_rules_without_protocol() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "",
            access: "",
            has_rules: false,
            has_deny_rules: true,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("deny_rules require protocol"))
        );
    }

    #[test]
    fn rejects_deny_rules_without_allow_base() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "rest",
            access: "",
            has_rules: false,
            has_deny_rules: true,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("deny_rules require rules or access"))
        );
    }

    #[test]
    fn no_protocol_no_errors() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn explicit_tcp_is_valid_without_l7_fields() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "tcp",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
        assert!(is_explicit_tcp_protocol("TCP"));
        assert_eq!(L7Protocol::parse("tcp"), None);
    }

    #[test]
    fn explicit_tcp_rejects_l7_fields() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "tcp",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert_eq!(
            errors,
            vec![
                "protocol tcp does not support access, rules, or deny_rules; remove those L7 fields"
            ]
        );
    }

    #[test]
    fn explicit_tcp_rejects_additional_l7_fields() {
        let errors =
            validate_explicit_tcp_additional_fields("tcp", &["enforcement", "credential_signing"]);

        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("enforcement, credential_signing"));
        assert!(validate_explicit_tcp_additional_fields("rest", &["enforcement"]).is_empty());
    }

    #[test]
    fn l7_protocol_parse_known_variants() {
        assert_eq!(L7Protocol::parse("rest"), Some(L7Protocol::Rest));
        assert_eq!(L7Protocol::parse("websocket"), Some(L7Protocol::Websocket));
        assert_eq!(L7Protocol::parse("graphql"), Some(L7Protocol::Graphql));
        assert_eq!(L7Protocol::parse("sql"), Some(L7Protocol::Sql));
        assert_eq!(L7Protocol::parse("json-rpc"), Some(L7Protocol::JsonRpc));
        assert_eq!(L7Protocol::parse("mcp"), Some(L7Protocol::Mcp));
        assert_eq!(L7Protocol::parse("unknown"), None);
        assert_eq!(L7Protocol::parse(""), None);
        assert_eq!(L7Protocol::parse("REST"), Some(L7Protocol::Rest));
        assert_eq!(L7Protocol::parse("Mcp"), Some(L7Protocol::Mcp));
        assert_eq!(L7Protocol::parse("JSON-RPC"), Some(L7Protocol::JsonRpc));
    }

    #[test]
    fn jsonrpc_with_access_emits_single_diagnostic() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "full",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert_eq!(
            errors,
            vec![
                "protocol json-rpc does not support access presets; \
                 use explicit rules with allow.method such as \"*\""
            ],
            "should emit only the access-preset error, not the redundant missing-rules error"
        );
    }

    #[test]
    fn jsonrpc_without_rules_or_access_emits_single_diagnostic() {
        let ep = L7EndpointFields {
            websocket_credential_rewrite: false,
            protocol: "json-rpc",
            access: "",
            has_rules: false,
            has_deny_rules: false,
            rules_would_deny_all: false,
            allow_all_known_mcp_methods: false,
        };
        let errors = validate_l7_endpoint_semantics(&ep);
        assert_eq!(
            errors,
            vec!["protocol json-rpc requires explicit rules with allow.method"],
            "should emit only the missing-rules error"
        );
    }

    #[test]
    fn l7_protocol_jsonrpc_family() {
        assert!(L7Protocol::JsonRpc.is_jsonrpc_family());
        assert!(L7Protocol::Mcp.is_jsonrpc_family());
        assert!(!L7Protocol::Rest.is_jsonrpc_family());
        assert!(!L7Protocol::Websocket.is_jsonrpc_family());
        assert!(!L7Protocol::Graphql.is_jsonrpc_family());
        assert!(!L7Protocol::Sql.is_jsonrpc_family());
    }
}

/// The filesystem access a policy grants, whatever its policy language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveFilesystem {
    /// The granted paths. `None` when a YAML policy has no `filesystem`
    /// section, so the runtime default applies.
    pub filesystem: Option<crate::proto::FilesystemPolicy>,
    /// Whether the supervisor must add its proxy baseline paths to these
    /// grants. A YAML policy carries those paths in its own `filesystem`
    /// section, which the supervisor enriches and syncs back, so this is set
    /// only for grants derived from the policy text.
    pub needs_proxy_baseline: bool,
}

/// Returns the ports an endpoint selector lists, as written: `ports`, or else
/// the singular `port`, even when it is unset (0).
#[must_use]
pub fn selector_ports(endpoint: &crate::proto::NetworkEndpoint) -> &[u32] {
    if endpoint.ports.is_empty() {
        std::slice::from_ref(&endpoint.port)
    } else {
        &endpoint.ports
    }
}

/// Returns the ports an endpoint selector covers: [`selector_ports`]
/// without an unset singular `port`.
#[must_use]
pub fn effective_endpoint_ports(endpoint: &crate::proto::NetworkEndpoint) -> Vec<u32> {
    if endpoint.ports.is_empty() {
        (endpoint.port != 0)
            .then_some(endpoint.port)
            .into_iter()
            .collect()
    } else {
        endpoint.ports.clone()
    }
}
