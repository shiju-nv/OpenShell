// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::test_support::request_tracing::RequestTracing;
use tracing::instrument::WithSubscriber as _;

const READ_WRITE_POLICY: &str = r#"
network_policies:
  a_read:
    name: a_read
    endpoints:
      - host: "UPSTREAM_IP"
        port: UPSTREAM_PORT
        allowed_ips: ["UPSTREAM_IP/32"]
        protocol: rest
        enforcement: enforce
        rules:
          - allow: { method: GET, path: /item }
          - allow: { method: GET, path: /shared }
    binaries:
      - path: /usr/bin/python3
  b_write:
    name: b_write
    endpoints:
      - host: "UPSTREAM_IP"
        port: UPSTREAM_PORT
        allowed_ips: ["UPSTREAM_IP/32"]
        protocol: rest
        enforcement: enforce
        rules:
          - allow: { method: PUT, path: /item }
          - allow: { method: GET, path: /shared }
        deny_rules:
          - { method: DELETE, path: /item }
    binaries:
      - path: /usr/bin/python3
"#;

/// Sends one request through the forward proxy and returns its HTTP
/// Activity decision record, which precedes any upstream connection.
async fn forward_decision(method: &str, path: &str) -> serde_json::Value {
    let _lock = openshell_otel_test_support::tracing_test_lock().await;
    let ip =
        non_loopback_test_ipv4().expect("forward attribution requires a non-loopback IPv4 address");
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let policy = READ_WRITE_POLICY
        .replace("UPSTREAM_IP", &ip.to_string())
        .replace("UPSTREAM_PORT", &port.to_string());
    let engine = Arc::new(
        native_identity_engine(include_str!("../../../data/sandbox-policy.rego"), &policy).unwrap(),
    );
    let identity = Ok(ContractBinaryIdentity {
        executable: ContractExecutableIdentity {
            path: executable_path("/usr/bin/python3"),
            digest: Some("00".repeat(32).parse().unwrap()),
        },
        ancestors: Vec::new(),
        cmdline_paths: Vec::new(),
        process: None,
    });
    let capture = RequestTracing::new(None);
    let (_app, proxy) = tokio::io::duplex(8192);
    let mut proxy: ProxyClient = tokio::io::BufReader::new(Box::new(proxy));
    let target = format!("http://{ip}:{port}{path}");
    let request =
        format!("{method} {target} HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n");
    let decision = Box::pin(handle_forward_proxy(
        method,
        &target,
        request.as_bytes(),
        request.len(),
        &mut proxy,
        Some(&identity),
        Some((
            "192.0.2.20:42123".parse().unwrap(),
            "192.0.2.10:3128".parse().unwrap(),
        )),
        engine.into(),
        Arc::new(BinaryIdentityCache::new()),
        Arc::new(AtomicU32::new(0)),
        None,
        AgentProposals::default(),
        Arc::new(None),
        Arc::new(None),
        None,
        None,
        None,
        None,
        None,
    ));
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), decision)
        .with_subscriber(capture.subscriber())
        .await;
    capture
        .events
        .json_events()
        .into_iter()
        .find(|record| {
            record["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("FORWARD_L7 "))
        })
        .expect("forward L7 decision record")
}

#[tokio::test]
async fn forward_decision_names_the_entry_that_allowed_the_request() {
    for (method, expected) in [("PUT", "b_write"), ("GET", "a_read")] {
        let record = forward_decision(method, "/item").await;

        assert_eq!(record["action"], "Allowed", "{method}");
        assert_eq!(record["firewall_rule"]["name"], expected, "{method}");
        assert_eq!(
            record["unmapped"]["matched_policies"],
            serde_json::json!([expected]),
            "{method}"
        );
    }
}

#[tokio::test]
async fn forward_decision_names_the_entry_whose_deny_rule_matched() {
    let record = forward_decision("DELETE", "/item").await;

    assert_eq!(record["action"], "Denied");
    assert_eq!(record["firewall_rule"]["name"], "b_write");
    assert_eq!(
        record["unmapped"]["matched_policies"],
        serde_json::json!(["b_write"])
    );
}

#[tokio::test]
async fn forward_decision_names_no_entry_when_no_rule_allows_the_request() {
    let record = forward_decision("POST", "/item").await;

    assert_eq!(record["action"], "Denied");
    assert_eq!(record["firewall_rule"]["name"], "-");
    assert_eq!(
        record["unmapped"]["matched_policies"],
        serde_json::json!([])
    );
}

#[tokio::test]
async fn forward_decision_lists_every_entry_when_several_allow_the_request() {
    let record = forward_decision("GET", "/shared").await;

    assert_eq!(record["action"], "Allowed");
    assert_eq!(record["firewall_rule"]["name"], "-");
    assert_eq!(
        record["unmapped"]["matched_policies"],
        serde_json::json!(["a_read", "b_write"])
    );
}
