// SPDX-License-Identifier: Apache-2.0

//! Logging API helpers shared by the Kubernetes compatibility and recovery suites.
use openshell_core::proto::{
    GetSandboxLogsRequest, SandboxLogLine, WatchSandboxRequest, sandbox_stream_event::Payload,
    workspace_selector,
};
pub use shared_supervisor_support::{create, main_process, policy, start_host};
use std::process::Stdio;
use std::time::Duration;
use testkit::{Gateway, Sandbox, sdk::raw::AuthedGrpcClient};
use tokio::time::{sleep, timeout};
pub const RECOVERY: Duration = Duration::from_mins(3);
pub const SUPERVISOR_COMPONENT: &str = "app.kubernetes.io/component=supervisor";
pub const GATEWAY_SELECTOR: &str = "app.kubernetes.io/name=openshell";
pub const SUPERVISOR_CONTAINER: &str = "supervisor";

pub async fn connect() -> AuthedGrpcClient {
    Gateway::from_env()
        .expect("test gateway")
        .connect()
        .await
        .expect("connect to test gateway")
        .raw_grpc_fresh()
        .await
        .expect("authenticated test client")
}
pub fn release_namespace() -> String {
    testkit::required_env(
        "OPENSHELL_TEST_KUBE_NAMESPACE",
        "the test release namespace",
    )
    .expect("Kubernetes fixture")
}
pub async fn kubectl(args: &[&str]) -> String {
    let config = testkit::required_env("OPENSHELL_TEST_KUBECONFIG", "the test cluster kubeconfig")
        .expect("Kubernetes fixture");
    let output = timeout(
        Duration::from_mins(2),
        tokio::process::Command::new("kubectl")
            .arg("--kubeconfig")
            .arg(config)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("kubectl timed out")
    .expect("run kubectl");
    assert!(
        output.status.success(),
        "kubectl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("kubectl UTF-8 output")
}
pub async fn kubectl_json(args: &[&str]) -> serde_json::Value {
    serde_json::from_str(&kubectl(args).await).expect("kubectl JSON output")
}

pub async fn emit(sandbox: &Sandbox, port: u16, marker: &str) {
    let script = format!(
        r#"
import socket
with socket.create_connection(("host.openshell.internal", {port}), timeout=10) as s:
    s.sendall(b"GET /{marker} HTTP/1.1\r\nHost: host.openshell.internal:{port}\r\nConnection: close\r\n\r\n")
    reply = b""
    while chunk := s.recv(4096):
        reply += chunk
assert b"HA_OK" in reply, reply
print("LOG_PROBE_OK")
"#
    );
    let output = timeout(
        Duration::from_secs(30),
        sandbox.exec(["python3", "-c", &script]),
    )
    .await
    .expect("network log probe timed out")
    .expect("network log probe failed")
    .success()
    .expect("network log probe exit")
    .stdout;
    assert!(output.contains("LOG_PROBE_OK"), "{output}");
}

pub async fn history(
    client: &mut AuthedGrpcClient,
    sandbox: &Sandbox,
    marker: &str,
) -> SandboxLogLine {
    timeout(RECOVERY, async {
        loop {
            if let Ok(reply) = client
                .get_sandbox_logs(GetSandboxLogsRequest {
                    sandbox: sandbox.name().to_string(),
                    workspace_scope: Some(workspace_selector(
                        &Gateway::from_env().expect("test gateway").workspace,
                    )),
                    lines: 2000,
                    sources: vec!["sandbox".into()],
                    ..Default::default()
                })
                .await
                && let Some(record) = reply
                    .into_inner()
                    .logs
                    .into_iter()
                    .find(|line| line.message.contains(marker))
            {
                return record;
            }
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("log marker {marker} never became readable"))
}

pub async fn watch(
    client: &mut AuthedGrpcClient,
    sandbox: &Sandbox,
    resume: &str,
) -> tonic::Streaming<openshell_core::proto::SandboxStreamEvent> {
    client
        .watch_sandbox(WatchSandboxRequest {
            sandbox: sandbox.name().to_string(),
            workspace_scope: Some(workspace_selector(
                &Gateway::from_env().expect("test gateway").workspace,
            )),
            follow_logs: true,
            follow_events: true,
            event_tail: 50,
            log_tail_lines: 500,
            resume_after_cursor: resume.into(),
            ..Default::default()
        })
        .await
        .expect("open log watch")
        .into_inner()
}

pub async fn find_cursor(
    stream: &mut tonic::Streaming<openshell_core::proto::SandboxStreamEvent>,
    marker: &str,
) -> String {
    timeout(Duration::from_secs(30), async {
        while let Some(event) = stream.message().await.expect("read log stream") {
            if let Some(Payload::Log(line)) = event.payload
                && line.message.contains(marker)
            {
                assert!(!event.cursor.is_empty());
                return event.cursor;
            }
        }
        panic!("watch ended before {marker}");
    })
    .await
    .expect("log follow timed out")
}
