// SPDX-License-Identifier: Apache-2.0

use super::*;
use openshell_core::supervisor_logs::read_reply;

fn event(id: &str, message: &str) -> SandboxStreamEvent {
    SandboxStreamEvent {
        payload: Some(Payload::Log(SandboxLogLine {
            sandbox_id: id.into(),
            source: "sandbox".into(),
            level: "INFO".into(),
            message: message.into(),
            ..Default::default()
        })),
        cursor: String::new(),
    }
}

fn watch(resume: &str) -> SupervisorLogRequest {
    SupervisorLogRequest {
        operation: Some(Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            resume_after_cursor: resume.into(),
            ..Default::default()
        })),
    }
}

#[tokio::test]
async fn replay_follow_resume_and_retirement_preserve_cursor_contract() {
    let logs = LegacyLogs::default();
    assert!(!logs.append("a", event("a", "not legacy"), false).unwrap());
    assert!(!logs.contains("a"));
    logs.append("a", event("a", "one"), true).unwrap();
    let mut stream = logs.open("a", watch("")).unwrap().unwrap();
    let first = read_reply(&mut stream).await.unwrap().event.unwrap();
    logs.append("a", event("a", "two"), false).unwrap();
    let second = read_reply(&mut stream).await.unwrap().event.unwrap();
    assert!(second.cursor > first.cursor);
    let mut resumed = logs.open("a", watch(&first.cursor)).unwrap().unwrap();
    assert_eq!(
        read_reply(&mut resumed).await.unwrap().event.unwrap(),
        second
    );
    logs.remove("a");
    assert_eq!(
        read_reply(&mut stream).await.unwrap_err().code(),
        tonic::Code::OutOfRange
    );
    logs.append("a", event("a", "fresh epoch"), true).unwrap();
    assert_eq!(
        logs.open("a", watch(&first.cursor)).unwrap_err().code(),
        tonic::Code::OutOfRange
    );
}

#[test]
fn byte_and_line_retention_report_resume_gaps() {
    let logs = LegacyLogs::default();
    logs.append("a", event("a", "first"), true).unwrap();
    let cursor = logs.inner.lock().unwrap().histories["a"].records[0]
        .event
        .cursor
        .clone();
    for _ in 0..=MAX_LOGS {
        logs.append("a", event("a", "next"), true).unwrap();
    }
    assert_eq!(
        logs.history("a", &GetSandboxLogsRequest::default())
            .unwrap()
            .logs
            .len(),
        MAX_LOGS
    );
    assert_eq!(
        logs.open("a", watch(&cursor)).unwrap_err().code(),
        tonic::Code::OutOfRange
    );
    let large = "x".repeat(30 * 1024);
    for _ in 0..100 {
        logs.append("a", event("a", &large), true).unwrap();
    }
    assert!(logs.inner.lock().unwrap().histories["a"].bytes <= MAX_SANDBOX_BYTES);
    assert_eq!(
        logs.append("a", event("a", &"x".repeat(MAX_RECORD_BYTES)), true)
            .unwrap_err()
            .code(),
        tonic::Code::ResourceExhausted
    );
}

#[tokio::test]
async fn disconnected_followers_release_reader_slots_without_new_records() {
    let logs = LegacyLogs::default();
    logs.append("a", event("a", "one"), true).unwrap();
    let stream = logs.open("a", watch("")).unwrap().unwrap();
    assert_eq!(logs.readers.available_permits(), 63);
    drop(stream);
    tokio::time::timeout(Duration::from_secs(1), async {
        while logs.readers.available_permits() != 64 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cursor_source_changes_are_gaps_and_empty_gateway_history_does_not_intercept_resume() {
    let logs = LegacyLogs::default();
    let cursor = format!("sl1:{}:{:020}", Uuid::new_v4().simple(), 1);
    assert!(logs.open("a", watch(&cursor)).unwrap().is_none());
    logs.append("a", event("a", "legacy"), true).unwrap();
    assert_eq!(
        logs.open("a", watch(&cursor)).unwrap_err().code(),
        tonic::Code::OutOfRange
    );
    assert_eq!(
        logs.open("a", watch("malformed")).unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
}

#[test]
fn history_cardinality_is_bounded_and_eviction_retires_the_cursor_space() {
    let logs = LegacyLogs::default();
    logs.append("oldest", event("oldest", "one"), true).unwrap();
    for index in 0..MAX_HISTORIES {
        let id = format!("sandbox-{index}");
        logs.append(&id, event(&id, "one"), true).unwrap();
    }
    assert!(!logs.contains("oldest"));
    let inner = logs.inner.lock().unwrap();
    assert_eq!(inner.histories.len(), MAX_HISTORIES);
    assert!(inner.bytes <= MAX_TOTAL_BYTES);
}

#[test]
fn empty_legacy_histories_are_bounded_and_closed_ids_do_not_reopen() {
    let logs = LegacyLogs::default();
    logs.set_supervisor_owned("modern", true);
    assert!(!logs.contains("modern"));
    logs.set_supervisor_owned("deleted", false);
    logs.close("deleted");
    logs.set_supervisor_owned("deleted", false);
    assert!(!logs.contains("deleted"));
    logs.set_supervisor_owned("oldest", false);
    for index in 0..MAX_HISTORIES {
        logs.set_supervisor_owned(&format!("sandbox-{index}"), false);
    }
    assert!(!logs.contains("oldest"));
    let inner = logs.inner.lock().unwrap();
    assert_eq!(inner.histories.len(), MAX_HISTORIES);
    assert_eq!(inner.bytes, 0);
}
