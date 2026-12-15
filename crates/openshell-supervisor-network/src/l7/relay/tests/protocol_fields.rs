// SPDX-License-Identifier: Apache-2.0

use self::ExpectedAdmission::{Allowed, Malformed, PolicyDenied};
use self::Request::{GraphqlGet, GraphqlPost, McpPost};
use super::*;

#[derive(Clone, Copy)]
enum ExpectedAdmission {
    Allowed,
    PolicyDenied,
    Malformed(u16, &'static str),
}

enum Request<'a> {
    GraphqlGet(&'a str),
    GraphqlPost(&'a str, &'a str),
    McpPost(&'a str),
}

async fn assert_http_admission(
    context: impl Fn() -> (L7EndpointConfig, TunnelPolicyEngine, L7EvalContext),
    request: Request<'_>,
    expected: ExpectedAdmission,
) {
    let (method, target, headers, body) = match request {
        GraphqlGet(target) => ("GET", target, "", ""),
        GraphqlPost(target, body) => ("POST", target, "", body),
        McpPost(body) => ("POST", "/mcp", "MCP-Protocol-Version: 2025-11-25\r\n", body),
    };
    for route_selected in [false, true] {
        for enforcement in [EnforcementMode::Enforce, EnforcementMode::Audit] {
            let (mut config, engine, ctx) = context();
            config.enforcement = enforcement;
            let (response, forwarded) = run_http_method_relay_case(
                (config, engine, ctx),
                route_selected,
                method,
                target,
                headers,
                body,
                NO_CONTENT_RESPONSE,
            )
            .await;

            let case = format!(
                "{method} {target} {body}, {enforcement:?}, route_selected={route_selected}"
            );
            let status = match expected {
                PolicyDenied if enforcement == EnforcementMode::Enforce => {
                    assert!(
                        !response.contains("noncanonical alias"),
                        "{case}: {response}"
                    );
                    403
                }
                Malformed(status, reason) => {
                    assert!(response.contains(reason), "{case}: {response}");
                    status
                }
                Allowed | PolicyDenied => 204,
            };
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{case}: {response}"
            );
            if status == 204 {
                let (head, forwarded_body) = std::str::from_utf8(&forwarded)
                    .unwrap()
                    .split_once("\r\n\r\n")
                    .expect("forwarded HTTP request");
                assert_eq!(
                    head.lines().next().unwrap(),
                    format!("{method} {target} HTTP/1.1"),
                    "{case}"
                );
                assert_eq!(forwarded_body, body, "{case}");
            } else {
                assert!(forwarded.is_empty(), "{case}: request reached upstream");
            }
        }
    }
}

#[tokio::test]
async fn ghsa_l7_mcp_http_aliases_never_reach_upstream() {
    let data = r"
network_policies:
  mcp_api:
    name: mcp_api
    endpoints:
      - host: mcp.example.test
        port: 8000
        path: /mcp
        protocol: mcp
        enforcement: enforce
        rules:
          - allow:
              method: tools/list
          - allow:
              method: tools/call
              tool: echo
    binaries:
      - { path: /usr/bin/python3 }
";
    let alias = Malformed(400, "noncanonical alias");
    for (expected, body) in [
        // Application-owned data and escaped canonical field names pass through unchanged.
        (
            Allowed,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"name":"one","NAME":"two","Method":"data","progressTo\u212aen":1}}}"#,
        ),
        (
            Allowed,
            r#"{"jsonrpc":"2.0","id":1,"\u006dethod":"tools/call","requestTag":"sample","ｍethod":"data","params":{"\u006eame":"echo","vendorFlag":true,"注記":"data","arguments":{"message":"café 姓名"}}}"#,
        ),
        (
            PolicyDenied,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"blocked","arguments":{}}}"#,
        ),
        // Tool names are case-sensitive values.
        (
            PolicyDenied,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ECHO","arguments":{}}}"#,
        ),
        (
            alias,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","NAME":"blocked","arguments":{}}}"#,
        ),
        (
            alias,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","METHOD":"tools/call","params":{"name":"blocked","arguments":{}}}"#,
        ),
        (
            alias,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"dummy"},"Method":"tools/call","params":{"name":"blocked","arguments":{}}}"#,
        ),
    ] {
        assert_http_admission(
            || mcp_relay_context_from_data(data),
            McpPost(body),
            expected,
        )
        .await;
    }
}

#[tokio::test]
async fn graphql_relay_rejects_ambiguous_persisted_query_selectors() {
    let policy = r"
network_policies:
  graphql_api:
    name: graphql_api
    endpoints:
      - host: graphql.example.test
        port: 8000
        path: /graphql
        protocol: graphql
        persisted_queries: allow_registered
        graphql_persisted_queries:
          A:
            operation_type: query
            operation_name: Read
            fields: [viewer]
        rules:
          - allow:
              operation_type: query
              fields: [viewer]
    binaries:
      - { path: /usr/bin/python3 }
";
    let conflict = Malformed(403, "must not be combined");
    let duplicate = Malformed(403, "duplicate GraphQL");
    for (expected, body) in [
        (
            Allowed,
            r#"{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"A"}}}"#,
        ),
        (
            conflict,
            r#"{"id":"A","extensions":{"persistedQuery":{"version":1,"sha256Hash":"B"}}}"#,
        ),
        (conflict, r#"{"id":"A","documentId":"B"}"#),
        (conflict, r#"{"query":"{ viewer }","id":"B"}"#),
        (PolicyDenied, r#"{"id":"B"}"#),
        (
            Malformed(403, "noncanonical alias"),
            r#"{"id":"A","extensions":{"persistedQuery":{"version":1,"SHA256HASH":"B"}}}"#,
        ),
        (
            duplicate,
            r#"{"id":"A","extensions":{"persistedQuery":{"version":1,"sha256Hash":"B"}},"extensions":{}}"#,
        ),
        (
            duplicate,
            r#"{"id":"A","extensions":{"persistedQuery":{"version":1,"SHA256HASH":"B"}},"extensions":{}}"#,
        ),
    ] {
        assert_http_admission(
            || graphql_relay_context_from_data(policy),
            GraphqlPost("/graphql", body),
            expected,
        )
        .await;
    }
}

#[tokio::test]
async fn ghsa_l7_graphql_http_aliases_never_reach_upstream() {
    let alias = Malformed(403, "noncanonical alias");
    for (expected, body) in [
        (
            Allowed,
            r#"{"query":"query { viewer }","variables":{"query":"one","Query":"two","OperationName":"data"},"extensions":{"vendor":{"perſistedQuery":"data"}}}"#,
        ),
        (PolicyDenied, r#"{"query":"mutation { deleteAll }"}"#),
        (
            alias,
            r#"{"query":"query { viewer }","Query":"mutation { deleteAll }"}"#,
        ),
        (
            alias,
            r#"{"query":"query Read { viewer } mutation Delete { deleteAll }","operationName":"Read","OperationName":"Delete"}"#,
        ),
        (
            Allowed,
            r#"[{"query":"{ viewer }"},{"query":"query Another { viewer }"}]"#,
        ),
        (
            alias,
            r#"[{"query":"{ viewer }"},{"query":"{ viewer }","Query":"mutation { deleteAll }"}]"#,
        ),
    ] {
        assert_http_admission(
            graphql_test_relay_context,
            GraphqlPost("/graphql", body),
            expected,
        )
        .await;
    }

    for (expected, target) in [
        (Allowed, "/graphql?query=%7Bviewer%7D&vendor=one&Vendor=two"),
        (alias, "/graphql?%51uery=%7Badmin%7D&query=%7Bviewer%7D"),
        (
            alias,
            "/graphql?query=%7Bviewer%7D&extensions=%7B%22PersistedQuery%22%3A%7B%7D%7D",
        ),
    ] {
        assert_http_admission(graphql_test_relay_context, GraphqlGet(target), expected).await;
    }
}

#[tokio::test]
async fn graphql_post_requires_protocol_parameters_in_the_body() {
    let body =
        r#"{"query":"query Read { viewer } mutation Delete { deleteAll }","operationName":"Read"}"#;
    for target in [
        "/graphql?query=mutation%20%7BdeleteAll%7D",
        "/graphql?operationName=Delete",
        "/graphql?trace=1&%4FperationName=Delete",
        "/graphql?query=&query=",
        "/graphql?variables",
        "/graphql?Extensions=%7B%7D",
        "/graphql?id=A",
        "/graphql?documentId=A",
        "/graphql?queryId=A",
    ] {
        assert_http_admission(
            graphql_test_relay_context,
            GraphqlPost(target, body),
            Malformed(403, "must be in the JSON body"),
        )
        .await;
    }
    assert_http_admission(
        graphql_test_relay_context,
        GraphqlPost("/graphql?trace=1&trace=2", body),
        Allowed,
    )
    .await;
}

#[tokio::test]
async fn graphql_relays_reject_a_stripped_content_type_before_writing_upstream() {
    for route_selected in [false, true] {
        let (response, forwarded) = run_http_method_relay_case(
            graphql_test_relay_context(),
            route_selected,
            "POST",
            "/graphql",
            "Connection: Content-Type\r\n",
            r#"{"query":"{ viewer }"}"#,
            NO_CONTENT_RESPONSE,
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 415 "), "{response}");
        assert!(forwarded.is_empty());
    }
}
