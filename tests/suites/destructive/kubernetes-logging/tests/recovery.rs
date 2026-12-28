// SPDX-License-Identifier: Apache-2.0

//! Supervisor journal and mirror recovery on a disposable one-member shared pool.
use kubernetes_logging::{
    GATEWAY_SELECTOR, RECOVERY, SUPERVISOR_COMPONENT, SUPERVISOR_CONTAINER, connect, create, emit,
    find_cursor, history, kubectl, kubectl_json, main_process, policy, release_namespace,
    start_host, watch,
};
use openshell_core::proto::{SandboxLogProvenance, sandbox_stream_event::Payload};
use std::time::Duration;
use testkit::{Context, Sandbox, sdk::raw::AuthedGrpcClient};
use tokio::time::{sleep, timeout};
fn main() -> std::process::ExitCode {
    testkit::main()
}

async fn pod(selector: &str) -> serde_json::Value {
    let list = kubectl_json(&[
        "-n",
        &release_namespace(),
        "get",
        "pods",
        "-l",
        selector,
        "-o",
        "json",
    ])
    .await;
    let active: Vec<_> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pod| pod["metadata"]["deletionTimestamp"].is_null())
        .collect();
    assert_eq!(active.len(), 1, "expected one Pod for {selector}");
    active[0].clone()
}

async fn restart_container(description: &serde_json::Value) {
    let hook = testkit::required_env(
        "OPENSHELL_TEST_KILL_CONTAINER",
        "an executable that SIGKILLs a fixture container",
    )
    .expect("container-kill fixture");
    let container = description["status"]["containerStatuses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|status| status["name"] == SUPERVISOR_CONTAINER)
        .unwrap()["containerID"]
        .as_str()
        .unwrap()
        .strip_prefix("containerd://")
        .unwrap();
    let output = timeout(
        Duration::from_secs(60),
        tokio::process::Command::new(hook)
            .arg(container)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("container kill timed out")
    .expect("kill fixture supervisor container");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn wait_for_pod_change(
    selector: &str,
    previous: &serde_json::Value,
    replacement: bool,
) -> serde_json::Value {
    timeout(RECOVERY, async {
        loop {
            let list = kubectl_json(&[
                "-n",
                &release_namespace(),
                "get",
                "pods",
                "-l",
                selector,
                "-o",
                "json",
            ])
            .await;
            if replacement
                && list["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|pod| pod["metadata"]["uid"] == previous["metadata"]["uid"])
            {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            for current in list["items"].as_array().unwrap() {
                let ready = current["status"]["conditions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|condition| condition["type"] == "Ready" && condition["status"] == "True");
                let changed = if replacement {
                    current["metadata"]["uid"] != previous["metadata"]["uid"]
                } else {
                    current["metadata"]["uid"] == previous["metadata"]["uid"]
                        && current["status"]["containerStatuses"][0]["restartCount"]
                            .as_u64()
                            .unwrap_or_default()
                            > previous["status"]["containerStatuses"][0]["restartCount"]
                                .as_u64()
                                .unwrap_or_default()
                };
                if ready && changed && current["metadata"]["deletionTimestamp"].is_null() {
                    return current.clone();
                }
            }
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("Pod did not recover")
}

async fn verify_mirror_recovery(
    cx: &Context,
    client: &mut AuthedGrpcClient,
    sandbox: &Sandbox,
    port: u16,
    restarted: &serde_json::Value,
) {
    emit(sandbox, port, "logging-before-mirror-recovery").await;
    history(client, sandbox, "logging-before-mirror-recovery").await;
    let mut recent = watch(client, sandbox, "").await;
    let handoff_cursor = find_cursor(&mut recent, "logging-before-mirror-recovery").await;
    drop(recent);
    // Allow one full mirror interval plus transport time before replacing the Pod.
    sleep(Duration::from_secs(7)).await;
    kubectl(&[
        "-n",
        &release_namespace(),
        "delete",
        "pod",
        restarted["metadata"]["name"].as_str().unwrap(),
        "--wait=false",
    ])
    .await;
    wait_for_pod_change(SUPERVISOR_COMPONENT, restarted, true).await;
    let recovered = history(client, sandbox, "logging-before-mirror-recovery").await;
    assert_eq!(
        recovered.provenance,
        SandboxLogProvenance::RecoveredUnverified as i32
    );
    assert_ne!(
        pod(SUPERVISOR_COMPONENT).await["metadata"]["uid"],
        restarted["metadata"]["uid"]
    );
    let output = cx
        .cli(["logs", sandbox.name(), "--source", "sandbox", "-n", "2000"])
        .await
        .expect("CLI log read")
        .success()
        .expect("successful CLI log read");
    assert!(
        output
            .stdout
            .lines()
            .any(|line| line.contains("logging-before-mirror-recovery")
                && line.contains("[RECOVERED/UNVERIFIED]"))
    );
    let mut old_epoch = watch(client, sandbox, &handoff_cursor).await;
    let error = timeout(Duration::from_secs(30), async {
        loop {
            match old_epoch.message().await {
                Ok(Some(_)) => {}
                Ok(None) => panic!("old cursor unexpectedly resumed after mirror recovery"),
                Err(error) => break error,
            }
        }
    })
    .await
    .expect("old cursor was not rejected after mirror recovery");
    assert_eq!(error.code(), tonic::Code::OutOfRange);
    drop(old_epoch);
    let mut resumed = watch(client, sandbox, "").await;
    timeout(Duration::from_secs(30), async {
        while let Some(event) = resumed.message().await.expect("read recovery event") {
            if let Some(Payload::Event(platform)) = event.payload
                && platform.reason == "LogHistoryRecovered"
            {
                assert_eq!(platform.provenance, SandboxLogProvenance::Live as i32);
                return;
            }
        }
        panic!("recovery event missing from watch");
    })
    .await
    .expect("recovery event timed out");
    emit(sandbox, port, "logging-after-mirror-recovery").await;
    find_cursor(&mut resumed, "logging-after-mirror-recovery").await;
    drop(resumed);
    assert_eq!(
        history(client, sandbox, "logging-after-mirror-recovery")
            .await
            .provenance,
        SandboxLogProvenance::Live as i32
    );
}

/// History and cursors survive gateway and in-place supervisor restarts;
/// replacing the owner recovers authenticated mirrors into a new cursor epoch
/// without restarting the workload.
#[testkit::test]
async fn kubernetes_history_follow_resume_and_supervisor_recovery(
    cx: &mut Context,
) -> testkit::Result {
    testkit::require_disposable_gateway()?;
    kube_support::Cluster::from_env().await?;
    let server = start_host().await?;
    let sandbox = create(cx, "logs", policy(server.port)).await?;
    timeout(RECOVERY, async {
        while main_process(&sandbox).await.is_err() {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("workload did not become ready");
    let original_main = main_process(&sandbox).await.unwrap();
    let original_supervisor = pod(SUPERVISOR_COMPONENT).await;
    let original_gateway = pod(GATEWAY_SELECTOR).await;
    let mut client = connect().await;

    emit(&sandbox, server.port, "logging-before-restarts").await;
    let original = history(&mut client, &sandbox, "logging-before-restarts").await;
    assert_eq!(original.provenance, SandboxLogProvenance::Live as i32);
    let mut stream = watch(&mut client, &sandbox, "").await;
    let cursor = find_cursor(&mut stream, "logging-before-restarts").await;
    drop(stream);
    let mut resumed = watch(&mut client, &sandbox, &cursor).await;
    emit(&sandbox, server.port, "logging-follow-after-resume").await;
    let after_resume = find_cursor(&mut resumed, "logging-follow-after-resume").await;
    assert!(after_resume > cursor);
    drop(resumed);
    eprintln!("PASS: unary history, live follow, and cursor resume over mTLS");

    kubectl(&[
        "-n",
        &release_namespace(),
        "delete",
        "pod",
        original_gateway["metadata"]["name"].as_str().unwrap(),
        "--wait=false",
    ])
    .await;
    wait_for_pod_change(GATEWAY_SELECTOR, &original_gateway, true).await;
    assert_eq!(
        history(&mut client, &sandbox, "logging-before-restarts").await,
        original
    );
    // A fresh watch with the pre-restart cursor must still be accepted.
    let resumed = watch(&mut client, &sandbox, &cursor).await;
    drop(resumed);
    assert_eq!(
        pod(SUPERVISOR_COMPONENT).await["metadata"]["uid"],
        original_supervisor["metadata"]["uid"]
    );
    eprintln!("PASS: gateway Pod replacement preserves supervisor history and cursors");

    restart_container(&original_supervisor).await;
    wait_for_pod_change(SUPERVISOR_COMPONENT, &original_supervisor, false).await;
    assert_eq!(
        history(&mut client, &sandbox, "logging-before-restarts").await,
        original
    );
    let restarted = pod(SUPERVISOR_COMPONENT).await;
    assert_eq!(
        restarted["metadata"]["uid"],
        original_supervisor["metadata"]["uid"]
    );
    let restarts = |value: &serde_json::Value| {
        value["status"]["containerStatuses"][0]["restartCount"]
            .as_u64()
            .unwrap()
    };
    assert!(restarts(&restarted) > restarts(&original_supervisor));
    let resumed = watch(&mut client, &sandbox, &cursor).await;
    drop(resumed);
    eprintln!("PASS: same-Pod supervisor container restart retains authoritative disk history");

    verify_mirror_recovery(cx, &mut client, &sandbox, server.port, &restarted).await;
    let current = main_process(&sandbox).await.unwrap();
    assert_eq!(current.pid, original_main.pid);
    assert_eq!(current.start_ticks, original_main.start_ticks);
    assert!(current.counter > original_main.counter);
    eprintln!(
        "PASS: replacement supervisor recovers marked mirror records and continues live logging without restarting the workload"
    );
    sandbox.delete().await?;
    Ok(())
}
