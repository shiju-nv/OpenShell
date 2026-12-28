// SPDX-License-Identifier: Apache-2.0

use super::*;
use openshell_core::proto::{
    GetSandboxLogsRequest, PlatformEvent, SandboxLogLine, WatchSandboxRequest,
};
use openshell_core::supervisor_logs::read_reply;

#[tokio::test]
async fn provisioning_handoff_is_synced_and_idempotent_after_restart() {
    let root = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
        let runtime = sink.runtime.clone().unwrap();
        let writer = tokio::spawn(worker.run());
        let events = ["Scheduled", "Pulling", "Pulled"]
            .into_iter()
            .enumerate()
            .map(|(i, reason)| PlatformEvent {
                reason: reason.into(),
                metadata: [(
                    "openshell.provisioning_event_id".into(),
                    (i + 1).to_string(),
                )]
                .into(),
                ..Default::default()
            })
            .collect();
        let (mut stream, task) = serve(
            &runtime,
            Operation::ProvisioningEvents(openshell_core::proto::SupervisorProvisioningEvents {
                events,
            }),
        );
        assert!(read_reply(&mut stream).await.unwrap().end);
        task.await.unwrap();
        let records = runtime.access(|store| store.tail(100)).await.unwrap();
        assert_eq!(records.iter().filter(|r| matches!(&r.entry, Entry::Platform { metadata, .. } if metadata.contains_key("openshell.provisioning_event_id"))).count(), 3);
        drop(stream);
        drop(runtime);
        drop(sink);
        writer.await.unwrap();
    }
}

#[tokio::test]
async fn journal_resume_warns_when_unseen_supervisor_history_was_trimmed() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let writer = tokio::spawn(worker.run());
    runtime
        .access(|store| {
            store.limits = Limits {
                max_record_bytes: 1024,
                memory_bytes: 2048,
                segment_bytes: 2048,
                disk_bytes: 4096,
                max_segments: 2,
                ..Limits::default()
            };
            for _ in 0..20 {
                store.append_log(
                    SandboxLogLine {
                        sandbox_id: "sb-a".into(),
                        message: "x".repeat(300),
                        ..Default::default()
                    },
                    None,
                )?;
            }
            store.import_provisioning_events(vec![PlatformEvent {
                reason: "Scheduled".into(),
                metadata: [("openshell.provisioning_event_id".into(), "1".into())].into(),
                ..Default::default()
            }])
        })
        .await
        .unwrap();
    let (mut stream, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_events: true,
            resume_after_cursor: openshell_core::supervisor_logs::ProvisioningCursor {
                journal: 1,
                ..Default::default()
            }
            .encode(),
            ..Default::default()
        }),
    );
    let warning = read_reply(&mut stream).await.unwrap().event.unwrap();
    assert!(matches!(warning.payload, Some(Payload::Warning(w)) if w.message.contains("trimmed")));
    assert!(warning.cursor.is_empty());
    drop(stream);
    task.await.unwrap();
    drop(runtime);
    drop(sink);
    writer.await.unwrap();
}

#[test]
fn request_metrics_release_active_gauge_on_completion_and_cancellation() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        let mut completed = RequestMetrics::new("history");
        completed.code = tonic::Code::Ok;
        drop(completed);
        drop(RequestMetrics::new("watch"));
        let text = handle.render();
        for operation in ["history", "watch"] {
            assert!(text.contains(&format!(
                "openshell_supervisor_log_active_requests{{operation=\"{operation}\"}} 0\n"
            )));
        }
        assert!(text.lines().any(
            |line| line.starts_with("openshell_supervisor_log_requests_total{")
                && line.contains("operation=\"history\"")
                && line.contains("code=\"Ok\"")
                && line.ends_with(" 1")
        ));
        assert!(text.lines().any(
            |line| line.starts_with("openshell_supervisor_log_requests_total{")
                && line.contains("operation=\"watch\"")
                && line.contains("code=\"Cancelled\"")
                && line.ends_with(" 1")
        ));
    });
}

#[test]
fn log_settings_are_bounded_and_reject_unknown_or_inconsistent_limits() {
    assert!(parse_settings("{}").is_ok());
    assert!(parse_settings(r#"{"limits":{"segment_age_secs":60},"mirror_bytes":65536}"#).is_ok());
    for settings in [
        r#"{"limits":{"memory_bytes":1}}"#,
        r#"{"mirror_bytes":1048576}"#,
        r#"{"mirror_interval_secs":0}"#,
        r#"{"total_disk_bytes":1}"#,
        r#"{"unknown":true}"#,
    ] {
        assert!(parse_settings(settings).is_err(), "{settings}");
    }
}

#[test]
fn unreadable_history_degrades_logging_without_erasing_operator_evidence() {
    let root = tempfile::tempdir().unwrap();
    let mut store = LocalLogStore::open(root.path(), "sb-a", Limits::default()).unwrap();
    store.append_log(line("retained history"), None).unwrap();
    store.sync().unwrap();
    drop(store);
    let segment = root.path().join("sb-a/segment-00000000000000000001.jsonl");
    let original = std::fs::read(&segment).unwrap();
    let corrupted = b"invalid historical record\n";
    std::fs::write(&segment, corrupted).unwrap();
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        assert!(prepare_or_degrade(root.path(), "sb-a").is_none());
        assert!(
            handle
                .render()
                .contains("openshell_supervisor_log_startup_failures_total 1")
        );
    });
    assert_eq!(std::fs::read(&segment).unwrap(), corrupted);
    let budget =
        super::super::budget::DiskBudget::for_root(root.path(), 1024 * 1024 * 1024).unwrap();
    assert!(budget.used() >= corrupted.len() as u64);
    assert_eq!(
        budget
            .collect_inactive(root.path(), std::time::Duration::ZERO)
            .unwrap(),
        0
    );
    assert_eq!(std::fs::read(&segment).unwrap(), corrupted);
    std::fs::write(&segment, original).unwrap();
    let logging = prepare_or_degrade(root.path(), "sb-a").expect("operator repaired history");
    assert!(!root.path().join("sb-a/.history-unavailable").exists());
    drop(logging);
    assert_eq!(
        budget
            .collect_inactive(root.path(), std::time::Duration::ZERO)
            .unwrap(),
        1
    );
}

fn line(message: &str) -> SandboxLogLine {
    SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: message.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn handoff_recovers_over_the_sandbox_protocol_and_renders_provenance() {
    let cache = Arc::new(Mutex::new(Vec::new()));
    let connector = openshell_sandbox_backend::test_support::log_mirror(cache.clone());
    let old_root = tempfile::tempdir().unwrap();
    let (old_sink, old_worker) = LogRuntime::prepare(old_root.path(), "sb-a").unwrap();
    let old = old_sink.runtime.clone().unwrap();
    old.install_integrity("sandbox-lifetime private identity")
        .unwrap();
    let old_worker = tokio::spawn(old_worker.run());
    old_sink.capture(line("before handoff\u{1b}[31m"));
    old.checkpoint().await.unwrap();
    let cursor = old
        .access(|store| Ok(store.tail(1).unwrap()[0].cursor()))
        .await
        .unwrap();
    let mirror_job = old.start_mirroring(connector.clone()).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while cache.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    mirror_job.abort();
    let _ = mirror_job.await;
    drop(old_sink);
    old_worker.await.unwrap();

    let new_root = tempfile::tempdir().unwrap();
    let (new_sink, new_worker) = LogRuntime::prepare(new_root.path(), "sb-a").unwrap();
    let new = new_sink.runtime.clone().unwrap();
    new.install_integrity("sandbox-lifetime private identity")
        .unwrap();
    let new_worker = tokio::spawn(new_worker.run());
    new_sink.capture(line("new supervisor startup"));
    let mirror_job = new.start_mirroring(connector.clone()).await.unwrap();
    let logs = history(&new, GetSandboxLogsRequest::default()).await;
    let recovered = logs
        .iter()
        .find(|line| line.message.starts_with("before handoff"))
        .unwrap();
    assert_eq!(
        recovered.provenance,
        openshell_core::proto::SandboxLogProvenance::RecoveredUnverified as i32
    );
    assert!(!recovered.message.contains('\u{1b}'));
    let startup = logs
        .iter()
        .find(|line| line.message == "new supervisor startup")
        .unwrap();
    assert_eq!(
        startup.provenance,
        openshell_core::proto::SandboxLogProvenance::Live as i32
    );
    assert!(
        logs.iter()
            .any(|line| line.message.contains("LogHistoryRecovered"))
    );
    let error = new
        .access(move |store| store.read_after(Some(&cursor), 100))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::OutOfRange);
    mirror_job.abort();
    let _ = mirror_job.await;
    drop(new_sink);
    new_worker.await.unwrap();
    drop(new);

    // Even a different valid snapshot must never replace surviving local history.
    *cache.lock().unwrap() = b"malformed and untrusted".to_vec();
    let (sink, worker) = LogRuntime::prepare(new_root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    runtime
        .install_integrity("sandbox-lifetime private identity")
        .unwrap();
    let worker = tokio::spawn(worker.run());
    let mirror_job = runtime.start_mirroring(connector).await.unwrap();
    let logs = history(&runtime, GetSandboxLogsRequest::default()).await;
    assert!(
        logs.iter()
            .any(|line| line.message == "new supervisor startup")
    );
    assert!(
        !logs
            .iter()
            .any(|line| line.message.contains("LogHistoryRejected"))
    );
    mirror_job.abort();
    let _ = mirror_job.await;
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn a_rejected_mirror_cannot_erase_local_startup_records() {
    let cache = Arc::new(Mutex::new(
        br#"{"records":[],"version":1,"tag":"forged"}"#.to_vec(),
    ));
    let connector = openshell_sandbox_backend::test_support::log_mirror(cache);
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    runtime.install_integrity("private identity").unwrap();
    let worker = tokio::spawn(worker.run());
    sink.capture(line("trusted startup"));
    let mirror_job = runtime.start_mirroring(connector).await.unwrap();
    let logs = history(&runtime, GetSandboxLogsRequest::default()).await;
    assert!(logs.iter().any(|line| line.message == "trusted startup"));
    assert!(
        logs.iter()
            .any(|line| line.message.contains("LogHistoryRejected"))
    );
    assert!(logs.iter().all(|line| line.provenance == openshell_core::proto::SandboxLogProvenance::Live as i32));
    mirror_job.abort();
    let _ = mirror_job.await;
    drop(sink);
    worker.await.unwrap();
}

fn serve(
    runtime: &LogRuntime,
    operation: Operation,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (reader, writer) = tokio::io::duplex(64 * 1024);
    let runtime = runtime.clone();
    let task = tokio::spawn(async move {
        runtime
            .serve(
                SupervisorLogRequest {
                    operation: Some(operation),
                },
                writer,
            )
            .await;
    });
    (reader, task)
}

async fn history(runtime: &LogRuntime, request: GetSandboxLogsRequest) -> Vec<SandboxLogLine> {
    let (mut stream, task) = serve(runtime, Operation::History(request));
    let mut lines = Vec::new();
    loop {
        let frame = read_reply(&mut stream).await.unwrap();
        if let Some(SandboxStreamEvent {
            payload: Some(Payload::Log(line)),
            ..
        }) = frame.event
        {
            lines.push(line);
        }
        if frame.end {
            break;
        }
    }
    task.await.unwrap();
    lines
}

#[tokio::test]
async fn history_and_watch_tail_read_the_journal_beyond_one_page_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let writer = tokio::spawn(worker.run());
    runtime
        .access(|store| {
            for index in 0..100 {
                store.append_log(
                    line(&format!("entry-{index:03}")),
                    Some(serde_json::json!({"payload": "x".repeat(48 * 1024)})),
                )?;
                store.append_platform(PlatformEvent {
                    reason: format!("event-{index:03}"),
                    ..Default::default()
                })?;
            }
            assert!(store.tail(usize::MAX)?.len() < 100);
            assert!(store.segments.len() > 1);
            Ok(())
        })
        .await
        .unwrap();
    let request = GetSandboxLogsRequest {
        lines: 100,
        ..Default::default()
    };
    let before_restart = history(&runtime, request.clone()).await;
    assert_eq!(before_restart.len(), 100);
    assert_eq!(before_restart[0].message, "entry-000");
    drop(sink);
    writer.await.unwrap();
    drop(runtime);

    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let writer = tokio::spawn(worker.run());
    assert_eq!(history(&runtime, request).await, before_restart);
    let (mut stream, watch_task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            log_tail_lines: 12,
            event_tail: 3,
            ..Default::default()
        }),
    );
    let mut messages = Vec::new();
    let mut events = Vec::new();
    let mut cursors = Vec::new();
    for _ in 0..15 {
        let frame =
            tokio::time::timeout(std::time::Duration::from_secs(3), read_reply(&mut stream))
                .await
                .unwrap()
                .unwrap();
        let event = frame.event.unwrap();
        cursors.push(event.cursor);
        match event.payload.unwrap() {
            Payload::Log(log) => messages.push(log.message),
            Payload::Event(event) => events.push(event.reason),
            _ => panic!("expected journal history"),
        }
    }
    assert_eq!(
        messages,
        (88..100)
            .map(|i| format!("entry-{i:03}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(events, ["event-097", "event-098", "event-099"]);
    assert!(cursors.windows(2).all(|pair| pair[0] < pair[1]));
    sink.capture(line("live after disk replay"));
    let next = tokio::time::timeout(std::time::Duration::from_secs(3), read_reply(&mut stream))
        .await
        .unwrap()
        .unwrap()
        .event
        .unwrap();
    assert!(next.cursor > *cursors.last().unwrap());
    assert!(
        matches!(next.payload, Some(Payload::Log(log)) if log.message == "live after disk replay")
    );
    drop(stream);
    tokio::time::timeout(std::time::Duration::from_secs(3), watch_task)
        .await
        .unwrap()
        .unwrap();
    drop(sink);
    writer.await.unwrap();
}

#[tokio::test]
async fn capture_history_filters_and_restart_use_supervisor_storage() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let task = tokio::spawn(worker.run());
    let mut first = line("before threshold");
    first.event_time = Some(prost_types::Timestamp {
        seconds: 1,
        nanos: 100,
    });
    sink.capture(first);
    let mut second = line("at threshold");
    second.event_time = Some(prost_types::Timestamp {
        seconds: 1,
        nanos: 101,
    });
    sink.capture(second);
    let request = GetSandboxLogsRequest {
        since_time: Some(prost_types::Timestamp {
            seconds: 1,
            nanos: 101,
        }),
        sources: vec!["sandbox".into()],
        min_level: "info".into(),
        ..Default::default()
    };
    let lines = history(&runtime, request).await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].message, "at threshold");
    assert!(
        history(
            &runtime,
            GetSandboxLogsRequest {
                sources: vec!["gateway".into()],
                ..Default::default()
            }
        )
        .await
        .is_empty()
    );
    drop(sink);
    task.await.unwrap();
    drop(runtime);
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let task = tokio::spawn(worker.run());
    assert_eq!(
        history(&runtime, GetSandboxLogsRequest::default())
            .await
            .len(),
        2
    );
    drop(sink);
    task.await.unwrap();
}

#[tokio::test]
async fn gateway_events_merge_with_capture_and_follow_cancels() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    sink.capture(line("before event"));
    assert!(runtime.forward_record(SandboxStreamEvent {
        payload: Some(Payload::Event(PlatformEvent {
            source: "docker".into(),
            reason: "Started".into(),
            ..Default::default()
        })),
        cursor: String::new(),
    }));
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            log_tail_lines: 1,
            event_tail: 1,
            ..Default::default()
        }),
    );
    let first = read_reply(&mut watch).await.unwrap().event.unwrap();
    let second = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(matches!(first.payload, Some(Payload::Log(_))));
    assert!(matches!(second.payload, Some(Payload::Event(_))));
    assert!(first.cursor < second.cursor);
    sink.capture(line("live"));
    let live = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(live.cursor > second.cursor);
    drop(watch);
    tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn replay_selects_log_and_event_tails_independently() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    runtime
        .access(|store| {
            store.append_platform(PlatformEvent {
                reason: "Started".into(),
                ..Default::default()
            })?;
            for _ in 0..10 {
                store.append_log(line("later log"), None)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            log_tail_lines: 1,
            event_tail: 1,
            ..Default::default()
        }),
    );
    let first = read_reply(&mut watch).await.unwrap().event.unwrap();
    let second = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(matches!(first.payload, Some(Payload::Event(_))));
    assert!(matches!(second.payload, Some(Payload::Log(_))));
    assert!(first.cursor < second.cursor);
    drop(watch);
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn resume_uses_disk_when_recent_memory_no_longer_contains_the_cursor() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    sink.capture(line("first"));
    runtime.checkpoint().await.unwrap();
    let first = runtime
        .access(|store| Ok(store.tail(1).unwrap()[0].cursor()))
        .await
        .unwrap();
    // Append from the trusted relay path so this test fills retained storage
    // without relying on producer scheduling or queue capacity.
    runtime
        .access(|store| {
            for _ in 0..80 {
                store.append_log(line(&"x".repeat(8192)), None)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            resume_after_cursor: first,
            ..Default::default()
        }),
    );
    let mut previous = String::new();
    for _ in 0..80 {
        let event = read_reply(&mut watch).await.unwrap().event.unwrap();
        assert!(event.cursor > previous);
        previous = event.cursor;
    }
    drop(watch);
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn queue_loss_is_bounded_and_visible_without_blocking_producers() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    for _ in 0..200 {
        sink.capture(line("queued"));
    }
    assert_eq!(runtime.submitted.load(Ordering::Acquire), 64);
    assert_eq!(runtime.dropped.load(Ordering::Relaxed), 136);
    let worker = tokio::spawn(worker.run());
    let (mut watch, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }),
    );
    assert!(matches!(
        read_reply(&mut watch).await.unwrap().event.unwrap().payload,
        Some(Payload::Log(_))
    ));
    let warning = read_reply(&mut watch).await.unwrap().event.unwrap();
    assert!(matches!(warning.payload, Some(Payload::Warning(_))));
    drop(watch);
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn foreign_forward_and_bad_resume_fail_without_changing_history() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let worker = tokio::spawn(worker.run());
    let mut foreign = line("forged");
    foreign.sandbox_id = "sb-b".into();
    assert!(!runtime.forward_record(SandboxStreamEvent {
        payload: Some(Payload::Log(foreign)),
        cursor: String::new(),
    }));
    assert!(
        history(&runtime, GetSandboxLogsRequest::default())
            .await
            .is_empty()
    );
    let (mut stream, task) = serve(
        &runtime,
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            resume_after_cursor: "malformed".into(),
            ..Default::default()
        }),
    );
    assert_eq!(
        read_reply(&mut stream).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    task.await.unwrap();
    drop(sink);
    worker.await.unwrap();
}

#[tokio::test]
async fn forwarded_records_share_bounded_capture_queue_and_close_with_the_sink() {
    let root = tempfile::tempdir().unwrap();
    let (sink, worker) = LogRuntime::prepare(root.path(), "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let event = || SandboxStreamEvent {
        payload: Some(Payload::Log(line("gateway record"))),
        cursor: "foreign-cursor".into(),
    };
    // No worker is running, so accepted records cannot already have been stored.
    for _ in 0..crate::log_capture::LOG_QUEUE_LINES {
        assert!(runtime.forward_record(event()));
    }
    assert!(!runtime.forward_record(event()));
    assert_eq!(runtime.dropped.load(Ordering::Relaxed), 1);
    let worker = tokio::spawn(worker.run());
    runtime.checkpoint().await.unwrap();
    let records = history(&runtime, GetSandboxLogsRequest::default()).await;
    assert!(!records.is_empty());
    assert!(
        runtime.store.lock().unwrap().tail(1).unwrap()[0]
            .cursor()
            .starts_with("sl1:")
    );
    drop(sink);
    tokio::time::timeout(std::time::Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    assert!(!runtime.forward_record(event()));
}
