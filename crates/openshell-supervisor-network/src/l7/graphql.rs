// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! GraphQL-over-HTTP L7 inspection.

pub(super) mod wire;

use self::wire::{PERSISTED_QUERY, REQUEST_FIELDS, SHA256_HASH, Shape};
use crate::l7::json_keys::json_fields;
use crate::l7::provider::{L7Provider, L7Request};
use apollo_parser::Parser;
use apollo_parser::cst;
use miette::{Result, miette};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use tokio::io::{AsyncRead, AsyncWrite};

pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

pub use openshell_policy_runtime_interface::l7::graphql::*;

pub struct GraphqlHttpRequest {
    pub request: L7Request,
    pub info: GraphqlRequestInfo,
}

pub(crate) fn log_summary(info: &GraphqlRequestInfo) -> String {
    if let Some(error) = &info.error {
        return format!("graphql_error={error:?}");
    }
    let operations = info.operations.iter().map(|operation| {
        let name = operation.operation_name.as_deref().unwrap_or("-");
        let fields = if operation.fields.is_empty() {
            "-".to_string()
        } else {
            operation.fields.join(",")
        };
        let persisted = operation
            .persisted_query_hash
            .as_deref()
            .or(operation.persisted_query_id.as_deref())
            .unwrap_or("-");
        format!(
            "type={} name={} fields={} persisted={}",
            operation.operation_type, name, fields, persisted
        )
    });
    format!("graphql_ops={}", operations.collect::<Vec<_>>().join(";"))
}

pub async fn parse_graphql_http_request<C: AsyncRead + AsyncWrite + Unpin + Send>(
    client: &mut C,
    max_body_bytes: usize,
    canonicalize_options: crate::l7::path::CanonicalizeOptions,
) -> Result<Option<GraphqlHttpRequest>> {
    let provider = crate::l7::rest::RestProvider::with_options(canonicalize_options);
    let Some(mut request) = provider.parse_request(client).await? else {
        return Ok(None);
    };

    let info = inspect_graphql_request(client, &mut request, max_body_bytes).await?;

    Ok(Some(GraphqlHttpRequest { request, info }))
}

pub(crate) async fn inspect_graphql_request<C: AsyncRead + Unpin>(
    client: &mut C,
    request: &mut L7Request,
    max_body_bytes: usize,
) -> Result<GraphqlRequestInfo> {
    let header_str = header_str(request)?;
    reject_unsupported_headers(header_str)?;
    if request.action.eq_ignore_ascii_case("POST")
        && let Err(detail) = validate_post_content_type(header_str)
    {
        return Ok(GraphqlRequestInfo {
            operations: Vec::new(),
            error: Some(detail.to_owned()),
        });
    }
    let body = crate::l7::http::read_body_for_inspection(client, request, max_body_bytes).await?;
    Ok(classify_request(request, &body))
}

pub fn classify_request(request: &L7Request, body: &[u8]) -> GraphqlRequestInfo {
    match classify_request_inner(request, body) {
        Ok(operations) => GraphqlRequestInfo {
            operations,
            error: None,
        },
        Err(err) => GraphqlRequestInfo {
            operations: Vec::new(),
            error: Some(err),
        },
    }
}

/// Classify a GraphQL envelope whose protocol fields are known to be unique.
///
/// Parsing directly into a `serde_json::Value` discards duplicate object keys.
/// For HTTP POST, pass the original body bytes to [`classify_request`]. The WebSocket
/// relay checks the complete message with `wire::decode` before passing its payload here.
pub fn classify_json_envelope_value(value: &Value) -> GraphqlRequestInfo {
    match classify_json_envelope(value) {
        Ok(operations) => GraphqlRequestInfo {
            operations,
            error: None,
        },
        Err(err) => GraphqlRequestInfo {
            operations: Vec::new(),
            error: Some(err),
        },
    }
}

fn classify_request_inner(
    request: &L7Request,
    body: &[u8],
) -> std::result::Result<Vec<GraphqlOperationInfo>, String> {
    match request.action.to_ascii_uppercase().as_str() {
        "GET" => classify_get(request),
        "POST" => classify_post(request, body),
        method => Err(format!("unsupported GraphQL HTTP method {method}")),
    }
}

fn classify_get(request: &L7Request) -> std::result::Result<Vec<GraphqlOperationInfo>, String> {
    let mut fields = [None; REQUEST_FIELDS.len()];
    for (key, values) in &request.query_params {
        let Some(index) = REQUEST_FIELDS
            .iter()
            .position(|name| key.eq_ignore_ascii_case(name))
        else {
            continue;
        };
        let name = REQUEST_FIELDS[index];
        if key != name {
            return Err(format!(
                "noncanonical alias for GraphQL GET parameter {name:?}"
            ));
        }
        if values.len() > 1 {
            return Err(format!(
                "GraphQL GET parameter {name:?} must not appear more than once"
            ));
        }
        fields[index] = values
            .first()
            .filter(|value| !value.is_empty())
            .map(String::as_str);
    }

    let [query, operation_name, extensions, id, document_id, query_id] = fields;
    let extensions = extensions
        .map(|raw| wire::decode(raw.as_bytes(), Shape::Extensions))
        .transpose()
        .map_err(|error| format!("invalid GraphQL GET extensions: {error}"))?;
    classify_envelope(
        query,
        operation_name,
        extensions.as_ref(),
        [id, document_id, query_id],
    )
}

fn classify_post(
    request: &L7Request,
    body: &[u8],
) -> std::result::Result<Vec<GraphqlOperationInfo>, String> {
    // Some upstreams give URL parameters precedence over the POST body.
    for key in request.query_params.keys() {
        if key.eq_ignore_ascii_case("variables")
            || REQUEST_FIELDS
                .iter()
                .any(|name| key.eq_ignore_ascii_case(name))
        {
            return Err(format!(
                "GraphQL POST parameter {key:?} must be in the JSON body"
            ));
        }
    }
    if body.is_empty() {
        return Err("GraphQL POST body is empty".to_string());
    }
    let value = wire::decode(body, Shape::HttpBody)
        .map_err(|err| format!("invalid GraphQL request body: {err}"))?;

    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Err("GraphQL batch request is empty".to_string());
            }
            let mut operations = Vec::new();
            for item in items {
                operations.extend(classify_json_envelope(&item)?);
            }
            Ok(operations)
        }
        Value::Object(_) => classify_json_envelope(&value),
        _ => Err("GraphQL JSON envelope must be an object or array".to_string()),
    }
}

fn alias_error(canonical: &str) -> String {
    format!("noncanonical alias for GraphQL field {canonical:?}")
}

fn classify_json_envelope(value: &Value) -> std::result::Result<Vec<GraphqlOperationInfo>, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "GraphQL batch item must be an object".to_string())?;
    let [query, operation_name, extensions, id, document_id, query_id] =
        json_fields(obj, REQUEST_FIELDS).map_err(alias_error)?;

    classify_envelope(
        query.and_then(Value::as_str),
        operation_name.and_then(Value::as_str),
        extensions,
        [
            json_persisted_id(id)?,
            json_persisted_id(document_id)?,
            json_persisted_id(query_id)?,
        ],
    )
}

fn classify_envelope(
    query: Option<&str>,
    operation_name: Option<&str>,
    extensions: Option<&Value>,
    persisted_ids: [Option<&str>; 3],
) -> std::result::Result<Vec<GraphqlOperationInfo>, String> {
    let apq = optional_protocol_field(extensions, PERSISTED_QUERY)?;
    let persisted_hash = optional_protocol_field(apq, SHA256_HASH)?
        .and_then(Value::as_str)
        .filter(|hash| !hash.is_empty())
        .map(str::to_owned);
    let query = query.filter(|q| !q.trim().is_empty());
    let mut ids = persisted_ids
        .into_iter()
        .flatten()
        .filter(|id| !id.is_empty());
    let persisted_id = ids.next();
    if persisted_id.is_some() && (ids.next().is_some() || query.is_some() || apq.is_some()) {
        return Err(
            "GraphQL saved-document ids must not be combined with other selectors".to_string(),
        );
    }

    if let Some(query) = query {
        let mut operation = classify_document(query, operation_name)?;
        operation.persisted_query = persisted_hash.is_some();
        operation.persisted_query_hash = persisted_hash;
        return Ok(vec![operation]);
    }

    if persisted_hash.is_some() || persisted_id.is_some() {
        return Ok(vec![GraphqlOperationInfo {
            operation_type: String::new(),
            operation_name: operation_name.map(ToString::to_string),
            fields: Vec::new(),
            persisted_query: true,
            persisted_query_hash: persisted_hash,
            persisted_query_id: persisted_id.map(str::to_owned),
        }]);
    }

    Err("GraphQL request has no query document or persisted query identifier".to_string())
}

fn classify_document(
    query: &str,
    operation_name: Option<&str>,
) -> std::result::Result<GraphqlOperationInfo, String> {
    let parser = Parser::new(query).recursion_limit(128).token_limit(20_000);
    let cst = parser.parse();
    let mut parse_errors = cst.errors();
    if let Some(err) = parse_errors.next() {
        return Err(format!("GraphQL document parse error: {err}"));
    }

    let document = cst.document();
    let mut operations = Vec::new();
    let mut fragments = HashMap::new();

    for definition in document.definitions() {
        match definition {
            cst::Definition::OperationDefinition(operation) => operations.push(operation),
            cst::Definition::FragmentDefinition(fragment) => {
                if let Some(name) = fragment.fragment_name().and_then(|n| n.name()) {
                    fragments.insert(name.text().to_string(), fragment);
                }
            }
            _ => {}
        }
    }

    if operations.is_empty() {
        return Err("GraphQL document contains no executable operation".to_string());
    }

    let selected = if let Some(expected_name) = operation_name.filter(|name| !name.is_empty()) {
        operations
            .into_iter()
            .find(|op| {
                op.name()
                    .is_some_and(|name| name.text().as_ref() == expected_name)
            })
            .ok_or_else(|| format!("GraphQL operationName {expected_name:?} was not found"))?
    } else if operations.len() == 1 {
        operations.remove(0)
    } else {
        return Err("GraphQL document has multiple operations but no operationName".to_string());
    };

    let operation_type = operation_type(&selected);
    let operation_name = selected.name().map(|name| name.text().to_string());
    let selection_set = selected
        .selection_set()
        .ok_or_else(|| "GraphQL operation has no selection set".to_string())?;
    let mut fields = HashSet::new();
    let mut visited_fragments = HashSet::new();
    collect_root_fields(
        selection_set,
        &fragments,
        &mut visited_fragments,
        &mut fields,
    );
    let mut fields: Vec<_> = fields.into_iter().collect();
    fields.sort();

    Ok(GraphqlOperationInfo {
        operation_type,
        operation_name,
        fields,
        persisted_query: false,
        persisted_query_hash: None,
        persisted_query_id: None,
    })
}

fn operation_type(operation: &cst::OperationDefinition) -> String {
    let Some(operation_type) = operation.operation_type() else {
        return "query".to_string();
    };
    if operation_type.mutation_token().is_some() {
        "mutation".to_string()
    } else if operation_type.subscription_token().is_some() {
        "subscription".to_string()
    } else {
        "query".to_string()
    }
}

fn collect_root_fields(
    selection_set: cst::SelectionSet,
    fragments: &HashMap<String, cst::FragmentDefinition>,
    visited_fragments: &mut HashSet<String>,
    fields: &mut HashSet<String>,
) {
    for selection in selection_set.selections() {
        match selection {
            cst::Selection::Field(field) => {
                if let Some(name) = field.name() {
                    fields.insert(name.text().to_string());
                }
            }
            cst::Selection::InlineFragment(fragment) => {
                if let Some(selection_set) = fragment.selection_set() {
                    collect_root_fields(selection_set, fragments, visited_fragments, fields);
                }
            }
            cst::Selection::FragmentSpread(spread) => {
                let Some(name) = spread.fragment_name().and_then(|n| n.name()) else {
                    continue;
                };
                let name = name.text().to_string();
                if !visited_fragments.insert(name.clone()) {
                    continue;
                }
                if let Some(fragment) = fragments.get(&name)
                    && let Some(selection_set) = fragment.selection_set()
                {
                    collect_root_fields(selection_set, fragments, visited_fragments, fields);
                }
            }
        }
    }
}

fn optional_protocol_field<'a>(
    parent: Option<&'a Value>,
    name: &'static str,
) -> std::result::Result<Option<&'a Value>, String> {
    let Some(object) = parent.and_then(Value::as_object) else {
        return Ok(None);
    };
    let [value] = json_fields(object, [name]).map_err(alias_error)?;
    Ok(value.filter(|value| !value.is_null()))
}

fn json_persisted_id(value: Option<&Value>) -> std::result::Result<Option<&str>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => Ok(Some(id)),
        Some(_) => Err("GraphQL persisted query id must be a string".to_string()),
    }
}

fn header_str(request: &L7Request) -> Result<&str> {
    let header_end = request
        .raw_header
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(request.raw_header.len(), |p| p + 4);
    std::str::from_utf8(&request.raw_header[..header_end])
        .map_err(|_| miette!("GraphQL HTTP headers contain invalid UTF-8"))
}

pub(super) fn validate_post_content_type(headers: &str) -> std::result::Result<(), &'static str> {
    const INVALID: &str = "GraphQL POST Content-Type must specify UTF-8 JSON";
    let mut values = headers.lines().skip(1).filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-type")
            .then(|| value.trim_matches([' ', '\t']))
    });
    let value = values.next().ok_or(INVALID)?;
    if values.next().is_some() {
        return Err("GraphQL POST must have at most one Content-Type");
    }
    let (essence, params) = value.split_once(';').unwrap_or((value, ""));
    let media: mime::Mime = essence
        .trim_end_matches([' ', '\t'])
        .parse()
        .map_err(|_| INVALID)?;
    let json = media.essence_str() == "application/json"
        || (media.type_() == mime::APPLICATION && media.suffix() == Some(mime::JSON));
    if !json || params.contains("\\\"") {
        return Err(INVALID);
    }

    // Inspect the actual HTTP parameter boundaries. In particular, an empty
    // quoted value ends immediately. A backslash before a quote is rejected
    // above because upstream parsers can disagree about whether it ends the value.
    let mut quoted = false;
    let mut parts = params.split(|ch| {
        if ch == '"' {
            quoted = !quoted;
        }
        ch == ';' && !quoted
    });
    if parts.all(|part| valid_post_parameter(part.trim_matches([' ', '\t']))) {
        Ok(())
    } else {
        Err(INVALID)
    }
}

fn valid_post_parameter(param: &str) -> bool {
    if param.is_empty() {
        return true; // RFC 9110 permits empty elements between semicolons.
    }
    let Some((name, raw)) = param.split_once('=') else {
        return false;
    };
    if !crate::l7::rest::is_http_token(name)
        || name
            .split_once('*')
            .is_some_and(|(base, _)| base.eq_ignore_ascii_case("charset"))
    {
        return false;
    }
    let value = if let Some(inner) = raw.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        if inner.contains('"') || !inner.bytes().all(crate::l7::rest::is_http_field_value_byte) {
            return false;
        }
        inner
    } else if crate::l7::rest::is_http_token(raw) {
        raw
    } else {
        return false;
    };
    !name.eq_ignore_ascii_case("charset") || value.eq_ignore_ascii_case("utf-8")
}

fn reject_unsupported_headers(headers: &str) -> Result<()> {
    for line in headers.lines().skip(1) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-encoding:") {
            let encoding = lower.split_once(':').map_or("", |(_, v)| v.trim());
            if !encoding.is_empty() && encoding != "identity" {
                return Err(miette!(
                    "GraphQL request content-encoding {encoding:?} is not supported"
                ));
            }
        }
        if lower.starts_with("content-type:") {
            let content_type = lower.split_once(':').map_or("", |(_, v)| v.trim());
            if content_type.starts_with("multipart/") {
                return Err(miette!("GraphQL multipart requests are not supported"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l7::provider::BodyLength;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    const VIEWER: &str = r#"{"query":"{ viewer }"}"#;

    fn request(method: &str, target: &str) -> L7Request {
        L7Request {
            action: method.to_string(),
            target: target.to_string(),
            query_params: crate::l7::rest::parse_target_query(target).unwrap().1,
            raw_header: format!("{method} {target} HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n")
                .into_bytes(),
            body_length: BodyLength::None,
        }
    }

    fn post(body: &str) -> GraphqlRequestInfo {
        classify_request(&request("POST", "/graphql"), body.as_bytes())
    }

    #[tokio::test]
    async fn graphql_post_checks_the_declared_body_format() {
        let body = br#"{"query":"{ viewer }","extra":"&query=mutation%7BdeleteAll%7D&unused="}"#;
        for (headers, allowed) in [
            ("Content-Type: application/x-www-form-urlencoded\r\n", false),
            ("", false),
            (
                "Content-Type: Application/JSON; charset=\"UTF-8\"\r\n",
                true,
            ),
            (
                "Content-Type: application/json; charset=\"utf-8\"; profile=example\r\n",
                true,
            ),
            ("Content-Type: application/vnd.api+json\r\n", true),
            ("Content-Type: application/json; charset=utf-7\r\n", false),
            (
                "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
                false,
            ),
        ] {
            let mut req = request("POST", "/graphql");
            req.raw_header =
                format!("POST /graphql HTTP/1.1\r\nHost: example.com\r\n{headers}Content-Length: {}\r\n\r\n", body.len())
                    .into_bytes();
            req.body_length = BodyLength::ContentLength(body.len() as u64);
            let info =
                inspect_graphql_request(&mut body.as_slice(), &mut req, DEFAULT_MAX_BODY_BYTES)
                    .await
                    .unwrap();
            assert_eq!(info.error.is_none(), allowed, "{headers}");
        }
    }

    #[test]
    fn graphql_post_rejects_extended_charset_selectors() {
        for params in [
            "charset*=UTF-8''utf-7",
            "CHARSET*=UTF-8''utf-8",
            "charset*0=utf; charset*1=-7",
            "charset*1=7; ChArSeT*0*=us-ascii''utf-",
            "charset=utf-8; charset*=utf-8''utf-7",
            "charset*12*=utf-8''utf-7",
            r#"profile="a\"; x=";charset*=utf-8''utf-7;p=u""#,
        ] {
            let head =
                format!("POST / HTTP/1.1\r\nContent-Type: application/json; {params}\r\n\r\n");
            assert!(validate_post_content_type(&head).is_err(), "{params}");
        }
    }

    #[test]
    fn graphql_post_empty_quoted_parameter_cannot_hide_the_charset() {
        for (params, allowed) in [
            (r#"a="";charset*=UTF-8''utf-7;""#, false),
            (r#"a=""";charset=utf-8;b=";charset=utf-7;""#, false),
            (r#"a="";charset=utf-7""#, false),
            (r#"profile=""; charset=utf-8"#, true),
            (r#"profile="""#, true),
            (r#"profile=""; charset="UTF-8"; note="""#, true),
            (r#"profile=""; charset=utf-7; note=""#, false),
            (r#"profile=""; charset*=UTF-8''utf-7; note=""#, false),
            (r#"profile=""; charset*0=utf; charset*1=-7; note=""#, false),
            (r#"profile=""; charset=UTF-8; note="unterminated"#, false),
            (r#"profile="a"junk; charset=utf-8"#, false),
        ] {
            let header =
                format!("POST / HTTP/1.1\r\nContent-Type: application/json; {params}\r\n\r\n");
            assert_eq!(
                validate_post_content_type(&header).is_ok(),
                allowed,
                "{params}"
            );
        }
    }

    #[test]
    fn graphql_post_accepts_ows_only_at_parameter_separators() {
        for (value, allowed) in [
            ("application/json ; charset=utf-8", true),
            ("application/json;\tcharset=utf-8", true),
            (
                "application/json; profile=\"one\ttwo\"; charset=utf-8",
                true,
            ),
            (
                "application/vendor+json\t; profile=\"a ; charset*=data\" \t;\tcharset=\"UTF-8\"",
                true,
            ),
            ("application/json; profile=foo \t;\tcharset=utf-8", true),
            ("application/json \t;\tCHARSET*=utf-8''utf-7", false),
            ("application/json \t; charset=utf-7", false),
            ("application/json; charset =utf-8", false),
            ("application/json; charset= utf-8", false),
            ("application /json;\tcharset=utf-8", false),
        ] {
            let head = format!("POST / HTTP/1.1\r\nContent-Type: {value}\r\n\r\n");
            assert_eq!(
                validate_post_content_type(&head).is_ok(),
                allowed,
                "{value}"
            );
        }
    }

    #[track_caller]
    fn rejection(info: GraphqlRequestInfo) -> String {
        assert!(
            info.operations.is_empty(),
            "rejected request yielded operations: {info:?}"
        );
        info.error.expect("expected a GraphQL inspection error")
    }

    #[test]
    fn ghsa_l7_graphql_rejects_protocol_aliases() {
        for body in [
            r#"{"query":"{ viewer }","Query":"mutation { deleteAll }"}"#,
            r#"{"Query":"mutation { deleteAll }","query":"{ viewer }"}"#,
            r#"{"id":"allowed","Query":"mutation { deleteAll }"}"#,
            r#"{"id":"known","ID":"other"}"#,
            r#"{"id":"known","DocumentId":"other"}"#,
            r#"{"id":"known","QueryId":"other"}"#,
            r#"{"query":"query Read { viewer } mutation Delete { deleteAll }","operationName":"Read","OperationName":"Delete"}"#,
            r#"{"query":"query Read { viewer }","OperationName":"Read"}"#,
            r#"{"query":"{ viewer }","\u0051uery":"mutation { deleteAll }"}"#,
            r#"{"query":"{ viewer }","extenſions":{"persistedQuery":{"sha256Hash":"other"}}}"#,
            r#"{"query":"{ viewer }","extensions":{"PersistedQuery":{"sha256Hash":"other"}}}"#,
            r#"{"query":"{ viewer }","extensions":{"perſistedQuery":{"sha256Hash":"other"}}}"#,
            r#"{"query":"{ viewer }","extensions":{"persistedQuery":{"sha256Hash":"allowed","sha256Haſh":"other"}}}"#,
        ] {
            assert!(
                rejection(post(body)).contains("noncanonical alias"),
                "{body}"
            );
        }
    }

    #[test]
    fn ghsa_l7_graphql_rejects_alias_in_any_batch_member() {
        let alias = r#"{"query":"{ viewer }","Query":"mutation { deleteAll }"}"#;
        let canonical = post(&format!("[{VIEWER},{VIEWER}]"));
        assert!(canonical.error.is_none(), "{canonical:?}");
        assert_eq!(canonical.operations.len(), 2);
        for body in [format!("[{VIEWER},{alias}]"), format!("[{alias},{VIEWER}]")] {
            assert!(
                rejection(post(&body)).contains("noncanonical alias"),
                "{body}"
            );
        }
    }

    #[test]
    fn graphql_post_rejects_duplicate_selectors_before_field_lookup() {
        for (field, envelope) in [
            (
                "query",
                r#"{"query":"mutation { mark }","qu\u0065ry":null,"id":"A"}"#,
            ),
            (
                "operationName",
                r#"{"query":"query Read { viewer }","operationName":null,"operationName":"Read"}"#,
            ),
            ("id", r#"{"query":"{ viewer }","id":null,"id":"A"}"#),
            (
                "documentId",
                r#"{"id":"A","documentId":"B","documentId":"C"}"#,
            ),
            ("queryId", r#"{"id":"A","queryId":"B","queryId":null}"#),
            (
                "extensions",
                r#"{"id":"A","extensions":null,"\u0065xtensions":{}}"#,
            ),
            (
                "persistedQuery",
                r#"{"id":"A","extensions":{"persistedQuery":{"sha256Hash":"B"},"persistedQuery":{}}}"#,
            ),
            (
                "sha256Hash",
                r#"{"id":"A","extensions":{"persistedQuery":{"sha256Hash":"B","sha256Hash":null}}}"#,
            ),
        ] {
            let batch = format!("[{VIEWER},{envelope}]");
            for body in [envelope, &batch] {
                let err = rejection(post(body));
                assert!(
                    err.contains(&format!("duplicate GraphQL field {field:?}")),
                    "{body}: {err}"
                );
            }
        }
        let body = r#"[{"query":"{ viewer }","variables":{"query":1,"query":2},"extensions":{"vendor":{"sha256Hash":"a","sha256Hash":"b"}}},{"query":"{ viewer }"}]"#;
        let info = post(body);
        assert!(info.error.is_none(), "{info:?}");
        assert_eq!(info.operations.len(), 2);
    }

    #[test]
    fn ghsa_l7_graphql_get_checks_extensions_before_using_an_id_or_document() {
        let error = |target: &str, extensions: &str| {
            let mut req = request("GET", target);
            req.query_params
                .insert("extensions".into(), vec![extensions.into()]);
            rejection(classify_request(&req, b""))
        };
        for extensions in [
            r#"{"persistedQuery":{"sha256Hash":"B"},"persistedQuery":{}}"#,
            r#"{"persistedQuery":{"sha256Hash":"B","sha256\u0048ash":null}}"#,
            r#"{"persistedQuery":{"sha256Hash":"B"}} {}"#,
            r#"{"persistedQuery":"#,
        ] {
            assert!(
                error("/graphql?id=A", extensions).contains("invalid GraphQL GET extensions"),
                "{extensions}"
            );
        }
        let alias = r#"{"PersistedQuery":{"sha256Hash":"other"}}"#;
        assert!(error("/graphql?query=%7Bviewer%7D", alias).contains("noncanonical alias"));
    }

    #[test]
    fn graphql_get_rejects_ascii_aliases_of_inspected_parameter_names() {
        for (alias, canonical) in [
            ("%51uery", "query"),
            ("OperationName", "operationName"),
            ("EXTENSIONS", "extensions"),
            ("Id", "id"),
            ("DOCUMENTID", "documentId"),
            ("queryID", "queryId"),
        ] {
            let req = request("GET", &format!("/graphql?{alias}=other&query=%7Bviewer%7D"));
            assert_eq!(
                rejection(classify_request(&req, b"")),
                format!("noncanonical alias for GraphQL GET parameter {canonical:?}")
            );
        }

        let req = request("GET", "/graphql?exten%C5%BFions=opaque&query=%7Bviewer%7D");
        assert!(classify_request(&req, b"").error.is_none());
    }

    #[test]
    fn ghsa_l7_graphql_preserves_canonical_escapes_and_opaque_data() {
        let req = request("POST", "/graphql");
        let body = r#"{"\u0071uery":"query Read { viewer }","operationName":"Read","variables":{"query":"one","Query":"two","extenſions":{},"nested":{"OperationName":"data"}},"extensions":{"vendor":{"persistedQuery":"one","PersistedQuery":"two","sha256Haſh":"data"}},"operatıonName":"opaque","Ｑuery":"opaque"}"#;
        let info = classify_request(&req, body.as_bytes());
        assert!(info.error.is_none(), "opaque data rejected: {info:?}");
        assert_eq!(info.operations.len(), 1);
        assert_eq!(info.operations[0].fields, vec!["viewer"]);
        assert_eq!(info.operations[0].operation_name.as_deref(), Some("Read"));
    }

    #[test]
    fn classifies_simple_query() {
        let req = request("POST", "/graphql");
        let info = classify_request(&req, br#"{"query":"query Viewer { viewer { login } }"}"#);
        assert_eq!(info.error, None);
        assert_eq!(info.operations[0].operation_type, "query");
        assert_eq!(info.operations[0].fields, vec!["viewer"]);
    }

    #[test]
    fn classifies_mutation_field_not_alias() {
        let req = request("POST", "/graphql");
        let info = classify_request(
            &req,
            br#"{"query":"mutation M { safeAlias: volumeDelete(volumeId:\"x\") { id } }","operationName":"M"}"#,
        );
        assert_eq!(info.error, None);
        assert_eq!(info.operations[0].operation_type, "mutation");
        assert_eq!(info.operations[0].operation_name.as_deref(), Some("M"));
        assert_eq!(info.operations[0].fields, vec!["volumeDelete"]);
    }

    #[test]
    fn expands_root_fragments() {
        let req = request("POST", "/graphql");
        let info = classify_request(
            &req,
            br#"{"query":"query Q { ...RootFields } fragment RootFields on Query { viewer repository(owner:\"o\", name:\"r\") { id } }"}"#,
        );
        assert_eq!(info.error, None);
        assert_eq!(info.operations[0].fields, vec!["repository", "viewer"]);
    }

    #[test]
    fn multiple_operations_without_name_errors() {
        let req = request("POST", "/graphql");
        let info = classify_request(
            &req,
            br#"{"query":"query A { viewer { login } } query B { rateLimit { limit } }"}"#,
        );
        assert!(info.error.unwrap().contains("multiple operations"));
    }

    #[test]
    fn detects_hash_only_apollo_persisted_query() {
        let req = request("POST", "/graphql");
        let info = classify_request(
            &req,
            br#"{"operationName":"Viewer","extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc123"}}}"#,
        );
        assert_eq!(info.error, None);
        let op = &info.operations[0];
        assert!(op.persisted_query);
        assert_eq!(op.operation_name.as_deref(), Some("Viewer"));
        assert_eq!(op.persisted_query_hash.as_deref(), Some("abc123"));
    }

    #[test]
    fn graphql_get_rejects_duplicate_query_parameter() {
        let req = request(
            "GET",
            "/graphql?query=query+Viewer+%7B+viewer+%7B+login+%7D+%7D&query=mutation+Delete+%7B+volumeDelete(volumeId%3A%22x%22)+%7B+id+%7D+%7D",
        );
        assert!(rejection(classify_request(&req, b"")).contains("must not appear more than once"));
    }

    #[test]
    fn graphql_rejects_competing_document_selectors() {
        for envelope in [
            json!({"id":"A","documentId":"B"}),
            json!({"id":"A","queryId":"B"}),
            json!({"documentId":"A","queryId":"A"}),
            json!({"query":"{ viewer }","id":"A"}),
            json!({"id":"A","extensions":{"persistedQuery":{"sha256Hash":"B"}}}),
            json!({"id":"A","extensions":{"persistedQuery":{"version":1,"md5Hash":"B"}}}),
        ] {
            let mut url = reqwest::Url::parse("http://example.com/graphql").unwrap();
            for (key, value) in envelope.as_object().unwrap() {
                let parameter = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);
                url.query_pairs_mut().append_pair(key, &parameter);
            }
            let get = request("GET", &format!("/graphql?{}", url.query().unwrap()));
            let batch = format!("[{VIEWER},{envelope}]");
            for info in [
                post(&envelope.to_string()),
                post(&batch),
                classify_request(&get, b""),
            ] {
                assert!(
                    rejection(info).contains("must not be combined"),
                    "{envelope}"
                );
            }
        }
    }

    #[test]
    fn graphql_persisted_id_types_do_not_hide_a_selector() {
        for body in [
            r#"{"id":null,"documentId":"A"}"#,
            r#"{"documentId":"","queryId":"A"}"#,
            r#"{"query":null,"id":"A"}"#,
            r#"{"id":"A","extensions":{"vendor":{"persistedQuery":{"md5Hash":"B"}}}}"#,
        ] {
            let info = post(body);
            assert!(info.error.is_none(), "{body}: {info:?}");
            assert_eq!(info.operations[0].persisted_query_id.as_deref(), Some("A"));
        }
        for body in [
            r#"{"query":"{ viewer }","id":7}"#,
            r#"{"id":"A","documentId":{}}"#,
        ] {
            assert!(rejection(post(body)).contains("must be a string"), "{body}");
        }
    }

    #[tokio::test]
    async fn chunked_graphql_preserves_pipelined_request() {
        use tokio::io::{AsyncWriteExt, BufReader};

        let body = r#"{"query":"query Viewer { viewer { login } }"}"#;
        let next = "GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for capacity in [1, 8192] {
            for trailers in ["", "X-Sig: ignored\r\n"] {
                let wire = format!(
                    "POST /graphql HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=yes\r\n{body}\r\n0\r\n{trailers}\r\n{next}",
                    body.len()
                );
                let (mut sender, receiver) = tokio::io::duplex(8192);
                sender.write_all(wire.as_bytes()).await.unwrap();
                sender.shutdown().await.unwrap();
                // A one-byte buffer splits every CRLF; a large buffer makes
                // the complete next request available during body inspection.
                let mut reader = BufReader::with_capacity(capacity, receiver);
                let parsed = parse_graphql_http_request(
                    &mut reader,
                    DEFAULT_MAX_BODY_BYTES,
                    crate::l7::path::CanonicalizeOptions::default(),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(parsed.info.error, None);
                assert_eq!(parsed.info.operations[0].fields, ["viewer"]);
                let mut remaining = String::new();
                reader.read_to_string(&mut remaining).await.unwrap();
                assert_eq!(
                    remaining, next,
                    "GraphQL inspection consumed the next request"
                );
            }
        }
    }

    #[tokio::test]
    async fn graphql_inspection_preserves_configured_body_limit() {
        let body = br#"{"query":"query { viewer }"}"#;
        for chunked in [false, true] {
            let mut req = request("POST", "/graphql");
            let wire = if chunked {
                req.body_length = BodyLength::Chunked;
                format!(
                    "{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    std::str::from_utf8(body).unwrap()
                )
                .into_bytes()
            } else {
                req.body_length = BodyLength::ContentLength(body.len() as u64);
                body.to_vec()
            };
            let error = inspect_graphql_request(&mut wire.as_slice(), &mut req, body.len() - 1)
                .await
                .expect_err("the configured body limit must apply to either HTTP framing");
            assert!(error.to_string().contains("inspection limit"));
        }
    }

    #[tokio::test]
    async fn chunked_graphql_post_is_normalized_after_inspection() {
        let body = br#"{"query":"query Viewer { viewer { login } }"}"#;
        let mut raw_header =
            b"POST /graphql HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sig\r\nX-Test: yes\r\n\r\n"
                .to_vec();
        raw_header.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        raw_header.extend_from_slice(body);
        raw_header.extend_from_slice(b"\r\n0\r\nX-Sig: ignored\r\n\r\n");

        let mut req = L7Request {
            action: "POST".to_string(),
            target: "/graphql".to_string(),
            query_params: HashMap::new(),
            raw_header,
            body_length: BodyLength::Chunked,
        };
        let mut client = tokio::io::empty();

        let info = inspect_graphql_request(&mut client, &mut req, DEFAULT_MAX_BODY_BYTES)
            .await
            .expect("chunked body should inspect");

        assert_eq!(info.error, None);
        assert!(matches!(
            req.body_length,
            BodyLength::ContentLength(len) if len == body.len() as u64
        ));
        let forwarded = String::from_utf8_lossy(&req.raw_header);
        assert!(forwarded.contains(&format!("Content-Length: {}", body.len())));
        assert!(forwarded.contains("X-Test: yes\r\n"));
        assert!(!forwarded.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(!forwarded.to_ascii_lowercase().contains("trailer:"));
        assert!(req.raw_header.ends_with(body));
    }

    #[tokio::test]
    async fn absolute_form_chunked_graphql_post_classifies_after_inspection() {
        let body = br#"{"query":"query Viewer { viewer { login } }"}"#;
        let mut raw_header =
            b"POST http://example.com/graphql HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                .to_vec();
        raw_header.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        raw_header.extend_from_slice(body);
        raw_header.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut req = L7Request {
            action: "POST".to_string(),
            target: "/graphql".to_string(),
            query_params: HashMap::new(),
            raw_header,
            body_length: BodyLength::Chunked,
        };
        let mut client = tokio::io::empty();

        let info = inspect_graphql_request(&mut client, &mut req, DEFAULT_MAX_BODY_BYTES)
            .await
            .expect("absolute-form chunked body should inspect");

        assert_eq!(info.error, None);
        assert_eq!(info.operations[0].operation_type, "query");
        assert_eq!(info.operations[0].fields, vec!["viewer"]);
    }

    #[tokio::test]
    async fn absolute_form_chunked_graphql_post_is_allowed_by_field_policy() {
        let body = br#"{"query":"query Viewer { viewer { login } }"}"#;
        let mut raw_header =
            b"POST http://host.openshell.internal:8080/graphql HTTP/1.1\r\nHost: host.openshell.internal:8080\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                .to_vec();
        raw_header.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        raw_header.extend_from_slice(body);
        raw_header.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut req = L7Request {
            action: "POST".to_string(),
            target: "/graphql".to_string(),
            query_params: HashMap::new(),
            raw_header,
            body_length: BodyLength::Chunked,
        };
        let mut client = tokio::io::empty();
        let info = inspect_graphql_request(&mut client, &mut req, DEFAULT_MAX_BODY_BYTES)
            .await
            .expect("chunked body should inspect");

        let data = r"
network_policies:
  test_graphql_l7:
    name: test_graphql_l7
    endpoints:
      - host: host.openshell.internal
        port: 8080
        protocol: graphql
        enforcement: enforce
        persisted_queries: allow_registered
        graphql_persisted_queries:
          abc123:
            operation_type: query
            operation_name: Viewer
            fields: [viewer]
        rules:
          - allow:
              operation_type: query
              fields: [viewer]
          - allow:
              operation_type: mutation
              fields: [createIssue]
        deny_rules:
          - operation_type: mutation
            fields: [deleteRepository]
    binaries:
      - { path: /usr/bin/python3 }
";
        let engine = crate::opa::OpaEngine::from_strings(
            include_str!("../../data/sandbox-policy.rego"),
            data,
        )
        .expect("policy should load");
        let ctx = crate::l7::relay::L7EvalContext {
            host: "host.openshell.internal".to_string(),
            port: 8080,
            policy_name: "test_graphql_l7".to_string(),
            binary_path: "/usr/bin/python3".to_string(),
            ancestors: Vec::new(),
            cmdline_paths: Vec::new(),
            secret_resolver: None,
            ..Default::default()
        };
        let request_info = crate::l7::L7RequestInfo {
            is_websocket: false,
            action: req.action,
            target: req.target,
            query_params: req.query_params,
            graphql: Some(info),
            jsonrpc: None,
        };

        let tunnel_engine = engine
            .clone_engine_for_tunnel(engine.current_generation())
            .expect("tunnel engine should clone");
        let crate::l7::L7Decision {
            allowed, reason, ..
        } = crate::l7::relay::evaluate_l7_request(&tunnel_engine, &ctx, &request_info)
            .expect("evaluation should complete");

        assert!(allowed, "expected query to be allowed, got {reason}");
    }
}
