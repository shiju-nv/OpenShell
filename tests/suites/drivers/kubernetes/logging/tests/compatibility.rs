// SPDX-License-Identifier: Apache-2.0

//! Gateway-first compatibility history and supervisor-owned logging.
use kubernetes_logging::{
    GATEWAY_SELECTOR, connect, create, emit, find_cursor, history, kubectl, kubectl_json, policy,
    release_namespace, start_host, watch,
};
use openshell_core::proto::{
    GetSandboxLogsRequest, SandboxLogLine, WatchSandboxRequest, sandbox_stream_event::Payload,
    workspace_selector,
};
use std::time::Duration;
use testkit::{Context, Gateway};
use tokio::time::timeout;
fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Legacy ingestion takes precedence until an accepted supervisor upgrade
/// retires it; history, filters, follow and resume work with dedicated and
/// shared supervisors before and after that transition.
#[testkit::test]
#[allow(deprecated)]
#[allow(
    clippy::too_many_lines,
    reason = "Exercises one legacy-to-supervisor logging migration"
)]
async fn kubernetes_gateway_first_logs_with_supervisor_fallback(
    cx: &mut Context,
) -> testkit::Result {
    testkit::require_disposable_gateway()?;
    kube_support::Cluster::from_env().await?;
    use base64::Engine as _;
    use openshell_core::{
        ObjectId as _,
        proto::{GetSandboxRequest, PushSandboxLogsRequest},
    };
    let server = start_host().await?;
    let sandbox = create(cx, "logs", policy(server.port)).await?;
    let mut client = connect().await;
    emit(&sandbox, server.port, "compat-supervisor-only").await;
    history(&mut client, &sandbox, "compat-supervisor-only").await;
    let mut supervisor_stream = watch(&mut client, &sandbox, "").await;
    let supervisor_cursor = find_cursor(&mut supervisor_stream, "compat-supervisor-only").await;
    emit(&sandbox, server.port, "compat-supervisor-follow").await;
    find_cursor(&mut supervisor_stream, "compat-supervisor-follow").await;
    drop(supervisor_stream);
    let mut resumed = watch(&mut client, &sandbox, &supervisor_cursor).await;
    find_cursor(&mut resumed, "compat-supervisor-follow").await;
    drop(resumed);
    eprintln!("PASS: supervisor fallback history, follow and resume");

    let id = client
        .get_sandbox(GetSandboxRequest {
            name: sandbox.name().to_string(),
            workspace_scope: Some(workspace_selector(
                &Gateway::from_env().expect("test gateway").workspace,
            )),
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap()
        .object_id()
        .to_string();
    // Read launch credentials only inside this owned test fixture. Never print
    // Secret payloads or bearer tokens into test output.
    let secrets = kubectl_json(&[
        "get",
        "secret",
        "--all-namespaces",
        "-l",
        &format!("openshell.ai/sandbox-id={id},openshell.ai/component=supervisor-bootstrap"),
        "-o",
        "json",
    ])
    .await;
    let material = secrets["items"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|secret| {
            let data = secret["data"].as_object()?;
            let (encoded, shared) = data
                .get("auth.json")
                .map(|data| (data, false))
                .or_else(|| data.get("instance.json").map(|data| (data, true)))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_str()?)
                .ok()?;
            let bundle: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            if shared {
                bundle
                    .get("auth")?
                    .get("gateway_token")?
                    .as_str()
                    .map(str::to_string)
            } else {
                bundle.get("gateway_token")?.as_str().map(str::to_string)
            }
        })
        .expect("sandbox launch gateway token in owned fixture");
    let bearer: tonic::metadata::MetadataValue<_> = format!("Bearer {material}")
        .parse()
        .expect("bearer metadata");
    let push = |batch: PushSandboxLogsRequest| {
        let mut request = tonic::Request::new(tokio_stream::iter([batch]));
        request
            .metadata_mut()
            .insert("authorization", bearer.clone());
        request
    };
    let batch = |message: &str| PushSandboxLogsRequest {
        sandbox_id: id.clone(),
        logs: vec![SandboxLogLine {
            sandbox_id: "ignored-untrusted-id".into(),
            level: "INFO".into(),
            message: message.into(),
            event_time: openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms())
                .ok(),
            ..Default::default()
        }],
    };
    client
        .push_sandbox_logs(push(batch("compat-gateway-first")))
        .await
        .unwrap();
    let request = || GetSandboxLogsRequest {
        sandbox: sandbox.name().to_string(),
        workspace_scope: Some(workspace_selector(
            &Gateway::from_env().expect("test gateway").workspace,
        )),
        sources: vec!["sandbox".into()],
        ..Default::default()
    };
    let logs = client
        .get_sandbox_logs(request())
        .await
        .unwrap()
        .into_inner()
        .logs;
    assert!(logs.iter().any(|log| log.message == "compat-gateway-first"));
    assert!(
        !logs
            .iter()
            .any(|log| log.message.contains("compat-supervisor-only")),
        "gateway history takes priority over supervisor history"
    );
    let filtered = client
        .get_sandbox_logs(GetSandboxLogsRequest {
            min_level: "ERROR".into(),
            ..request()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        filtered.logs.is_empty(),
        "filtering must not switch to the supervisor"
    );
    let mut stream = watch(&mut client, &sandbox, "").await;
    let gateway_cursor = find_cursor(&mut stream, "compat-gateway-first").await;
    client
        .push_sandbox_logs(push(batch("compat-gateway-follow")))
        .await
        .unwrap();
    find_cursor(&mut stream, "compat-gateway-follow").await;
    drop(stream);
    let mut resumed = watch(&mut client, &sandbox, &gateway_cursor).await;
    find_cursor(&mut resumed, "compat-gateway-follow").await;
    drop(resumed);
    eprintln!("PASS: deprecated ingestion, gateway priority, filters, follow and resume");
    // A compatible supervisor's accepted hello retires the legacy source.
    // Use the sandbox's authenticated session protocol, then let its real
    // supervisor reconnect; no workload or supervisor Pod is replaced.
    let gateway_logs = kubectl(&[
        "-n",
        &release_namespace(),
        "logs",
        "-l",
        GATEWAY_SELECTOR,
        "-c",
        "openshell-gateway",
        "--tail=500",
    ])
    .await;
    let owner = gateway_logs
        .lines()
        .rev()
        .find(|line| line.contains(&format!("supervisor session: accepted sandbox_id={id} ")))
        .expect("current supervisor identity in gateway session log");
    let field = |name: &str| {
        owner
            .split_whitespace()
            .find_map(|field| field.strip_prefix(name))
            .expect("supervisor session field")
            .trim_matches('"')
    };
    let instance_id = field("instance_id=").to_string();
    let connection_epoch = field("connection_epoch=").parse::<u64>().unwrap() + 1;
    let (hello_tx, hello_rx) = tokio::sync::mpsc::channel(4);
    hello_tx
        .send(openshell_core::proto::SupervisorMessage {
            payload: Some(openshell_core::proto::supervisor_message::Payload::Hello(
                openshell_core::proto::SupervisorHello {
                    sandbox_id: id.clone(),
                    instance_id,
                    connection_epoch,
                    supports_log_retrieval: true,
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let mut upgrade_request =
        tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(hello_rx));
    upgrade_request
        .metadata_mut()
        .insert("authorization", bearer.clone());
    let mut upgrade = client
        .connect_supervisor(upgrade_request)
        .await
        .expect("connect upgraded supervisor")
        .into_inner();
    let accepted = timeout(Duration::from_secs(30), upgrade.message())
        .await
        .unwrap()
        .unwrap()
        .expect("accepted supervisor hello");
    assert!(matches!(
        accepted.payload,
        Some(openshell_core::proto::gateway_message::Payload::SessionAccepted(_))
    ));
    drop(upgrade);
    drop(hello_tx);
    history(&mut client, &sandbox, "compat-supervisor-only").await;
    let expired = match client
        .watch_sandbox(WatchSandboxRequest {
            sandbox: sandbox.name().to_string(),
            workspace_scope: Some(workspace_selector(
                &Gateway::from_env().expect("test gateway").workspace,
            )),
            follow_logs: true,
            resume_after_cursor: gateway_cursor,
            ..Default::default()
        })
        .await
    {
        Err(status) => status,
        Ok(response) => {
            // Proxied reads can report a terminal cursor error after the
            // response headers. Require the same rejection on either path.
            let mut stream = response.into_inner();
            timeout(Duration::from_secs(30), async {
                loop {
                    match stream.message().await {
                        Err(status) => break status,
                        Ok(Some(event)) => {
                            if let Some(Payload::Log(line)) = event.payload {
                                assert!(
                                    !line.message.starts_with("compat-gateway-"),
                                    "retired gateway history was replayed"
                                );
                            }
                        }
                        Ok(None) => panic!("old cursor watch ended without rejection"),
                    }
                }
            })
            .await
            .expect("old cursor was not rejected")
        }
    };
    assert_eq!(expired.code(), tonic::Code::OutOfRange);
    let fresh = client
        .get_sandbox_logs(request())
        .await
        .unwrap()
        .into_inner()
        .logs;
    assert!(
        !fresh
            .iter()
            .any(|line| line.message.starts_with("compat-gateway-"))
    );
    assert_eq!(
        client
            .push_sandbox_logs(push(batch("late-legacy-after-upgrade")))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    emit(&sandbox, server.port, "compat-after-upgrade").await;
    history(&mut client, &sandbox, "compat-after-upgrade").await;
    eprintln!(
        "PASS: supervisor upgrade retires gateway history, fences late legacy pushes and restores fresh log reads"
    );
    sandbox.delete().await?;
    Ok(())
}
