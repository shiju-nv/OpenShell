// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::{
    OpenShellService,
    test_support::{authed_request, test_server_state},
};
use openshell_core::proto::{
    Sandbox, SandboxLogLine, datamodel::v1::ObjectMeta, gateway_message,
    open_shell_server::OpenShell,
};
use openshell_supervisor_process::log_store::runtime::LogRuntime;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt as _;

async fn seed(state: &ServerState) {
    state
        .store
        .put_message(&Sandbox {
            metadata: Some(ObjectMeta {
                id: "sb-a".into(),
                name: "demo".into(),
                workspace: "default".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn startup_watch_and_resume_can_use_different_gateway_replicas() {
    let a = test_server_state().await;
    let mut b = test_server_state().await;
    seed(&a).await;
    // Neither replica has a supervisor or gateway-memory history. The API read
    // path uses only the shared database (independent-pool coverage lives in
    // persistence::provisioning_events::tests).
    Arc::get_mut(&mut b).unwrap().store = a.store.clone();
    let request = WatchSandboxRequest {
        sandbox: "demo".into(),
        workspace_scope: history_request().workspace_scope,
        follow_events: true,
        event_tail: 50,
        ..Default::default()
    };
    let service = OpenShellService::new(b.clone());
    let mut stream = service
        .watch_sandbox(authed_request(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Sandbox(_))
    ));
    a.store
        .journal_provisioning_event(
            "sb-a",
            &openshell_core::proto::PlatformEvent {
                reason: "Scheduled".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(first.payload, Some(Payload::Event(e)) if e.reason == "Scheduled"));
    drop(stream);
    a.store
        .journal_provisioning_event(
            "sb-a",
            &openshell_core::proto::PlatformEvent {
                reason: "Pulling".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let service = OpenShellService::new(a);
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            resume_after_cursor: first.cursor,
            ..request
        }))
        .await
        .unwrap()
        .into_inner();
    let _snapshot = stream.next().await.unwrap().unwrap();
    let next = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(next.payload, Some(Payload::Event(e)) if e.reason == "Pulling"));
}

#[tokio::test]
async fn startup_events_only_watch_ends_when_another_gateway_deletes_sandbox() {
    for with_progress in [false, true] {
        let deleting_gateway = test_server_state().await;
        let mut watching_gateway = test_server_state().await;
        seed(&deleting_gateway).await;
        Arc::get_mut(&mut watching_gateway).unwrap().store = deleting_gateway.store.clone();
        if with_progress {
            deleting_gateway
                .store
                .journal_provisioning_event(
                    "sb-a",
                    &openshell_core::proto::PlatformEvent {
                        reason: "Scheduled".into(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        let service = OpenShellService::new(watching_gateway);
        let mut stream = service
            .watch_sandbox(authed_request(WatchSandboxRequest {
                sandbox: "demo".into(),
                workspace_scope: history_request().workspace_scope,
                follow_events: true,
                follow_status: false,
                event_tail: 50,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(matches!(
            stream.next().await.unwrap().unwrap().payload,
            Some(Payload::Sandbox(_))
        ));
        if with_progress {
            let progress = tokio::time::timeout(Duration::from_secs(3), stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(matches!(progress.payload, Some(Payload::Event(e)) if e.reason == "Scheduled"));
        }
        // An empty journal alone must not end a live sandbox's watch.
        assert!(
            tokio::time::timeout(Duration::from_millis(600), stream.next())
                .await
                .is_err()
        );
        // Delete through the shared database without notifying the watching
        // gateway's local status bus, as happens across gateway replicas.
        assert!(
            deleting_gateway
                .store
                .delete("sandbox", "sb-a")
                .await
                .unwrap()
        );
        let status = tokio::time::timeout(Duration::from_secs(3), stream.next())
            .await
            .expect("events-only watch must end after sandbox deletion")
            .expect("terminal deletion error")
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Cancelled);
        assert_eq!(status.message(), "sandbox deleted");
        assert!(stream.next().await.is_none());
    }
}

#[tokio::test]
async fn fresh_watch_preserves_tail_when_an_established_supervisor_reconnects() {
    for connected_at_start in [true, false] {
        assert_established_watch_tail(false, connected_at_start).await;
    }
}

#[tokio::test]
async fn fresh_watch_preserves_tail_after_trimmed_supervisor_history_reconnects() {
    for connected_at_start in [true, false] {
        assert_established_watch_tail(true, connected_at_start).await;
    }
}

fn seed_established_history(root: &std::path::Path, trimmed: bool) {
    use openshell_supervisor_process::log_store::{Limits, LocalLogStore};
    let limits = if trimmed {
        Limits {
            max_record_bytes: 1024,
            memory_bytes: 4096,
            segment_bytes: 8192,
            disk_bytes: 32768,
            max_segments: 4,
            ..Limits::default()
        }
    } else {
        Limits::default()
    };
    let mut store = LocalLogStore::open(root, "sb-a", limits).unwrap();
    if trimmed {
        for _ in 0..100 {
            store
                .append_log(
                    SandboxLogLine {
                        sandbox_id: "sb-a".into(),
                        message: "x".repeat(512),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
        }
        assert!(store.read_after(None, 1).unwrap().records[0].sequence > 1);
    }
    for index in 0..40 {
        store
            .append_log(
                SandboxLogLine {
                    sandbox_id: "sb-a".into(),
                    message: format!("history-{index}"),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
    }
    for index in 0..10 {
        store
            .append_platform(openshell_core::proto::PlatformEvent {
                reason: format!("event-{index}"),
                ..Default::default()
            })
            .unwrap();
    }
    store.sync().unwrap();
}

async fn assert_established_watch_tail(trimmed: bool, connected_at_start: bool) {
    use crate::supervisor_owner::{OWNER_TTL, SupervisorOwnerIndex};
    let original_gateway = test_server_state().await;
    let mut reading_gateway = test_server_state().await;
    seed(&original_gateway).await;
    Arc::get_mut(&mut reading_gateway).unwrap().store = original_gateway.store.clone();
    let root = tempfile::tempdir().unwrap();
    seed_established_history(root.path(), trimmed);
    let mut owner = owner(&original_gateway, root.path());
    // Use the production publication path so the durable last-owner marker
    // remains even after the live routing record and session disappear.
    let index = SupervisorOwnerIndex::new(original_gateway.store.clone(), OWNER_TTL);
    let guard = index
        .publish(
            "sb-a",
            "log-session",
            "existing-instance",
            1,
            &original_gateway.replica_id,
            "local://original",
        )
        .await
        .unwrap();
    index.release_if_current(&guard).await.unwrap();
    owner.relay.abort();
    original_gateway
        .supervisor_sessions
        .remove_if_current("sb-a", "log-session");
    if connected_at_start {
        owner.relay = owner_relay(&reading_gateway, owner.sink.runtime.clone().unwrap());
    }
    let mut stream = watch(
        &reading_gateway,
        "sb-a",
        WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            log_tail_lines: 3,
            event_tail: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    if !connected_at_start {
        assert!(
            tokio::time::timeout(Duration::from_millis(600), read_reply(&mut stream))
                .await
                .is_err()
        );
        owner.relay = owner_relay(&reading_gateway, owner.sink.runtime.clone().unwrap());
    }
    let mut payloads = Vec::new();
    for _ in 0..5 {
        let event = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .event
            .unwrap();
        payloads.push(match event.payload {
            Some(Payload::Log(line)) => line.message,
            Some(Payload::Event(event)) => event.reason,
            other => panic!("unexpected fresh-watch payload: {other:?}"),
        });
    }
    assert_eq!(
        payloads,
        [
            "history-37",
            "history-38",
            "history-39",
            "event-8",
            "event-9"
        ]
    );
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "live after reconnect".into(),
        ..Default::default()
    });
    let next_event = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
        .await
        .unwrap()
        .unwrap()
        .event
        .unwrap();
    assert!(
        matches!(next_event.payload, Some(Payload::Log(line)) if line.message == "live after reconnect")
    );
}

#[tokio::test]
async fn startup_handoff_resume_ignores_event_tail() {
    for event_tail in [0, 1] {
        assert_startup_handoff_replays(event_tail, true).await;
    }
}

#[tokio::test]
async fn startup_handoff_live_watch_ignores_event_tail() {
    for event_tail in [0, 1] {
        assert_startup_handoff_replays(event_tail, false).await;
    }
}

async fn assert_startup_handoff_replays(event_tail: u32, reconnect: bool) {
    let state = test_server_state().await;
    seed(&state).await;
    let request = WatchSandboxRequest {
        follow_events: true,
        event_tail,
        ..Default::default()
    };
    let mut stream = watch(&state, "sb-a", request.clone()).await.unwrap();
    let publish = |reason: &str| openshell_core::proto::PlatformEvent {
        reason: reason.into(),
        ..Default::default()
    };
    state
        .store
        .journal_provisioning_event("sb-a", &publish("Scheduled"))
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
        .await
        .unwrap()
        .unwrap()
        .event
        .unwrap();
    assert!(matches!(first.payload, Some(Payload::Event(e)) if e.reason == "Scheduled"));
    let continuing = if reconnect {
        drop(stream);
        None
    } else {
        Some(stream)
    };
    for reason in ["Pulling", "Pulled", "Created"] {
        state
            .store
            .journal_provisioning_event("sb-a", &publish(reason))
            .await
            .unwrap();
    }
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&state, root.path());
    let runtime = owner.sink.runtime.clone().unwrap();
    // This live supervisor event is written before the journal imports. It
    // must not be skipped when resolving the journal-only resume position.
    assert!(runtime.forward_record(SandboxStreamEvent {
        payload: Some(Payload::Event(publish("SupervisorReady"))),
        ..Default::default()
    }));
    let mut stream = match continuing {
        Some(stream) => stream,
        None => watch(
            &state,
            "sb-a",
            WatchSandboxRequest {
                resume_after_cursor: first.cursor,
                ..request
            },
        )
        .await
        .unwrap(),
    };
    for reason in ["SupervisorReady", "Pulling", "Pulled", "Created"] {
        let event = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
            .await
            .expect("handoff must replay every missed event")
            .unwrap()
            .event
            .unwrap();
        assert!(
            matches!(event.payload, Some(Payload::Event(e)) if e.reason == reason),
            "event_tail={event_tail}, reconnect={reconnect}, expected={reason}"
        );
    }
    assert!(runtime.forward_record(SandboxStreamEvent {
        payload: Some(Payload::Event(publish("AfterHandoff"))),
        ..Default::default()
    }));
    let next = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
        .await
        .unwrap()
        .unwrap()
        .event
        .unwrap();
    assert!(matches!(next.payload, Some(Payload::Event(e)) if e.reason == "AfterHandoff"));
}

#[tokio::test]
async fn startup_handoff_without_a_journal_event_replays_native_events() {
    for event_tail in [0, 1] {
        let state = test_server_state().await;
        seed(&state).await;
        let mut stream = watch(
            &state,
            "sb-a",
            WatchSandboxRequest {
                follow_events: true,
                event_tail,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Establish the waiting watch while no supervisor or events exist.
        assert!(
            tokio::time::timeout(Duration::from_millis(600), read_reply(&mut stream))
                .await
                .is_err()
        );
        let root = tempfile::tempdir().unwrap();
        let owner = owner(&state, root.path());
        let runtime = owner.sink.runtime.clone().unwrap();
        for reason in ["SupervisorReady", "Created"] {
            assert!(runtime.forward_record(SandboxStreamEvent {
                payload: Some(Payload::Event(openshell_core::proto::PlatformEvent {
                    reason: reason.into(),
                    ..Default::default()
                })),
                ..Default::default()
            }));
        }
        for reason in ["SupervisorReady", "Created"] {
            let event = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
                .await
                .unwrap()
                .unwrap()
                .event
                .unwrap();
            assert!(matches!(event.payload, Some(Payload::Event(e)) if e.reason == reason));
        }
    }
}

#[tokio::test]
async fn startup_handoff_rejects_a_journal_position_that_was_not_retained() {
    let state = test_server_state().await;
    seed(&state).await;
    let mut stream = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            follow_events: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    state
        .store
        .journal_provisioning_event(
            "sb-a",
            &openshell_core::proto::PlatformEvent {
                reason: "Scheduled".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let cursor = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
        .await
        .unwrap()
        .unwrap()
        .event
        .unwrap()
        .cursor;
    drop(stream);
    for index in 0..crate::persistence::provisioning_events::MAX_EVENTS {
        state
            .store
            .journal_provisioning_event(
                "sb-a",
                &openshell_core::proto::PlatformEvent {
                    reason: format!("progress-{index}"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    let root = tempfile::tempdir().unwrap();
    let _owner = owner(&state, root.path());
    for event_tail in [0, 1] {
        let mut resumed = watch(
            &state,
            "sb-a",
            WatchSandboxRequest {
                follow_events: true,
                event_tail,
                resume_after_cursor: cursor.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut resumed))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::OutOfRange);
    }
}

#[tokio::test]
async fn provisioning_events_arrive_before_a_supervisor_and_resume_through_disk_handoff() {
    let state = test_server_state().await;
    seed(&state).await;
    let request = WatchSandboxRequest {
        follow_events: true,
        follow_logs: true,
        event_tail: 50,
        log_tail_lines: 1,
        ..Default::default()
    };
    let mut stream = watch(&state, "sb-a", request.clone()).await.unwrap();
    let mut cursor = String::new();
    for reason in ["Scheduled", "Pulling", "Pulled"] {
        assert_eq!(
            crate::record_forwarder::forward_record(
                &state,
                "sb-a",
                SandboxStreamEvent {
                    payload: Some(Payload::Event(openshell_core::proto::PlatformEvent {
                        source: "kubernetes".into(),
                        reason: reason.into(),
                        ..Default::default()
                    })),
                    ..Default::default()
                }
            )
            .await
            .unwrap(),
            "provisioning_journal"
        );
        let event = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .event
            .unwrap();
        assert!(matches!(&event.payload, Some(Payload::Event(e)) if e.reason == reason));
        assert!(event.cursor > cursor);
        cursor = event.cursor;
    }
    drop(stream);
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&state, root.path());
    let mut resumed = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            resume_after_cursor: cursor,
            ..request.clone()
        },
    )
    .await
    .unwrap();
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "after attachment".into(),
        ..Default::default()
    });
    let next = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut resumed))
        .await
        .unwrap()
        .unwrap()
        .event
        .unwrap();
    assert!(matches!(next.payload, Some(Payload::Log(line)) if line.message == "after attachment"));
    assert!(
        state
            .store
            .pending_provisioning_journals("")
            .await
            .unwrap()
            .is_empty()
    );
    // The original events are also in supervisor disk history; a fresh reader
    // receives each exactly once while the database grace copy still exists.
    let mut fresh = watch(&state, "sb-a", request).await.unwrap();
    let mut reasons = Vec::new();
    let mut logs = 0;
    for _ in 0..4 {
        let event = tokio::time::timeout(Duration::from_secs(3), read_reply(&mut fresh))
            .await
            .unwrap()
            .unwrap()
            .event
            .unwrap();
        match event.payload {
            Some(Payload::Event(e)) => reasons.push(e.reason),
            Some(Payload::Log(_)) => logs += 1,
            other => panic!("unexpected watch payload: {other:?}"),
        }
    }
    assert_eq!(reasons, ["Scheduled", "Pulling", "Pulled"]);
    assert_eq!(logs, 1);
    // A live supervisor owns the combined event tail; the grace copy must not
    // increase the requested tail length or replay the omitted first event.
    let mut tail = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            follow_events: true,
            event_tail: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    for reason in ["Pulling", "Pulled"] {
        let event = read_reply(&mut tail).await.unwrap().event.unwrap();
        assert!(matches!(event.payload, Some(Payload::Event(e)) if e.reason == reason));
    }
}

fn history_request() -> GetSandboxLogsRequest {
    GetSandboxLogsRequest {
        sandbox: "demo".into(),
        workspace_scope: Some(openshell_core::proto::workspace_selector("default")),
        ..Default::default()
    }
}

struct Owner {
    relay: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
    sink: openshell_supervisor_process::log_capture::LogSink,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.relay.abort();
        self.writer.abort();
    }
}

fn owner(state: &Arc<ServerState>, root: &std::path::Path) -> Owner {
    let (sink, worker) = LogRuntime::prepare(root, "sb-a").unwrap();
    let runtime = sink.runtime.clone().unwrap();
    let writer = tokio::spawn(worker.run());
    let relay = owner_relay(state, runtime);
    Owner {
        relay,
        writer,
        sink,
    }
}

fn owner_relay(state: &Arc<ServerState>, runtime: LogRuntime) -> tokio::task::JoinHandle<()> {
    let (tx, mut rx) = mpsc::channel(16);
    state.supervisor_sessions.register(
        "sb-a".into(),
        "log-session".into(),
        tx,
        oneshot::channel().0,
    );
    state
        .supervisor_sessions
        .set_log_retrieval("sb-a", "log-session", true);
    state
        .supervisor_sessions
        .accept_log_owner("sb-a", "log-session");
    let registry = state.supervisor_sessions.clone();
    tokio::spawn(async move {
        let mut readers = tokio::task::JoinSet::new();
        while let Some(message) = rx.recv().await {
            if let Some(gateway_message::Payload::ForwardedRecord(event)) = message.payload.as_ref()
            {
                assert!(runtime.forward_record(event.clone()));
                continue;
            }
            if let Some(gateway_message::Payload::RelayOpen(open)) = message.payload {
                let Some(relay_open::Target::Logs(request)) = open.target else {
                    panic!("expected log relay")
                };
                let stream = registry.claim_relay(&open.channel_id, None).unwrap().stream;
                let runtime = runtime.clone();
                readers.spawn(async move {
                    runtime.serve(request, stream).await;
                });
            }
        }
    })
}

async fn legacy_watch(
    state: &Arc<ServerState>,
    request: WatchSandboxRequest,
    routed: bool,
) -> RelayStream {
    if !routed {
        return watch(state, "sb-a", request).await.unwrap();
    }
    let (_, receiver) = state
        .supervisor_sessions
        .open_relay_with_message(
            "sb-a",
            openshell_core::proto::RelayOpen {
                channel_id: "legacy-follow".into(),
                target: Some(relay_open::Target::Logs(SupervisorLogRequest {
                    operation: Some(Operation::Watch(request)),
                })),
                ..Default::default()
            },
            Duration::ZERO,
        )
        .await
        .unwrap();
    receiver.await.unwrap().unwrap()
}

#[tokio::test]
async fn legacy_log_streams_hold_drain_activity_until_the_reader_drops() {
    for routed in [false, true] {
        let state = test_server_state().await;
        state
            .supervisor_sessions
            .legacy_logs
            .append(
                "sb-a",
                SandboxStreamEvent {
                    payload: Some(Payload::Log(SandboxLogLine {
                        sandbox_id: "sb-a".into(),
                        message: "legacy history".into(),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        let request = WatchSandboxRequest {
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        };
        let mut stream = legacy_watch(&state, request, routed).await;
        assert!(read_reply(&mut stream).await.unwrap().event.is_some());
        assert!(
            !state
                .supervisor_sessions
                .drain_relays(Duration::from_millis(10))
                .await
        );
        drop(stream);
        assert!(
            state
                .supervisor_sessions
                .drain_relays(Duration::from_secs(1))
                .await
        );
    }
}

#[tokio::test]
async fn public_history_and_follow_read_from_the_supervisor() {
    let state = test_server_state().await;
    seed(&state).await;
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&state, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: "stored at supervisor".into(),
        ..Default::default()
    });
    let service = OpenShellService::new(state.clone());
    let response = service
        .get_sandbox_logs(authed_request(history_request()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.logs.len(), 1);
    assert_eq!(response.logs[0].message, "stored at supervisor");

    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    // Public watches retain their initial status snapshot, followed by logs.
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Sandbox(_))
    ));
    let first = stream.next().await.unwrap().unwrap();
    assert!(matches!(first.payload, Some(Payload::Log(_))));
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: "live from supervisor".into(),
        ..Default::default()
    });
    let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(next.cursor > first.cursor);
    drop(stream);

    // A new gateway service has no history to rebuild. It reads the same owner.
    let restarted_service = OpenShellService::new(state);
    assert_eq!(
        restarted_service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap()
            .into_inner()
            .logs
            .len(),
        2
    );
}

#[tokio::test]
async fn history_follow_and_append_cross_a_real_gateway_peer_relay() {
    let mut source = test_server_state().await;
    Arc::get_mut(&mut source).unwrap().replica_id = "log-requester".into();
    seed(&source).await;
    let mut destination = test_server_state().await;
    Arc::get_mut(&mut destination).unwrap().replica_id = "log-owner".into();
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&destination, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "INFO".into(),
        message: "peer history".into(),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let peer_server = tokio::spawn(
        tonic::transport::Server::builder()
            .tcp_nodelay(true)
            .add_service(
                openshell_core::proto::open_shell_server::OpenShellServer::with_interceptor(
                    OpenShellService::new(destination.clone()),
                    |mut request: tonic::Request<()>| {
                        request
                            .extensions_mut()
                            .insert(crate::auth::principal::Principal::Peer(
                                crate::auth::principal::PeerPrincipal {
                                    replica_id: "log-requester".into(),
                                    pod_uid: "test-pod".into(),
                                },
                            ));
                        Ok(request)
                    },
                ),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    source.peer_routes.seed_peer_auth_for_test();
    crate::supervisor_owner::SupervisorOwnerIndex::new(
        source.store.clone(),
        Duration::from_secs(30),
    )
    .publish(
        "sb-a",
        "log-session",
        "owner-instance",
        1,
        &destination.replica_id,
        &endpoint,
    )
    .await
    .unwrap();
    let service = OpenShellService::new(source.clone());
    let response = service
        .get_sandbox_logs(authed_request(history_request()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.logs[0].message, "peer history");
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let _snapshot = stream.next().await.unwrap().unwrap();
    let replay = stream.next().await.unwrap().unwrap();
    crate::record_forwarder::forward_record(
        &source,
        "sb-a",
        SandboxStreamEvent {
            cursor: String::new(),
            payload: Some(Payload::Log(SandboxLogLine {
                sandbox_id: "sb-a".into(),
                source: "gateway".into(),
                level: "WARN".into(),
                message: "peer append".into(),
                ..Default::default()
            })),
        },
    )
    .await
    .unwrap();
    let live = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(live.cursor > replay.cursor);
    let Some(Payload::Log(appended)) = live.payload else {
        panic!("expected appended log");
    };
    assert_eq!(appended.message, "peer append");
    assert_eq!(appended.source, "gateway");
    drop(stream);
    peer_server.abort();
}

#[tokio::test]
async fn missing_and_incompatible_owners_without_gateway_history_return_errors() {
    let state = test_server_state().await;
    seed(&state).await;
    let service = OpenShellService::new(state.clone());
    assert_eq!(
        service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    let (tx, _rx) = mpsc::channel(1);
    state
        .supervisor_sessions
        .register("sb-a".into(), "old-owner".into(), tx, oneshot::channel().0);
    assert_eq!(
        service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unimplemented
    );
}

#[tokio::test]
async fn status_observation_continues_without_a_log_owner() {
    let state = test_server_state().await;
    seed(&state).await;
    let service = OpenShellService::new(state.clone());
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_status: true,
            follow_logs: true,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Sandbox(_))
    ));
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Warning(_))
    ));
    state.sandbox_watch_bus.notify("sb-a");
    let update = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(update.payload, Some(Payload::Sandbox(_))));
}

#[tokio::test]
async fn disconnected_logs_do_not_end_provisioning_but_log_only_watches_fail() {
    for follow_status in [true, false] {
        let state = test_server_state().await;
        seed(&state).await;
        let root = tempfile::tempdir().unwrap();
        let owner = owner(&state, root.path());
        owner.sink.capture(SandboxLogLine {
            sandbox_id: "sb-a".into(),
            message: "before disconnect".into(),
            ..Default::default()
        });
        let service = OpenShellService::new(state.clone());
        let mut stream = service
            .watch_sandbox(authed_request(WatchSandboxRequest {
                sandbox: "demo".into(),
                workspace_scope: history_request().workspace_scope,
                follow_status,
                follow_logs: true,
                stop_on_terminal: true,
                log_tail_lines: 1,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let _snapshot = stream.next().await.unwrap().unwrap();
        let replay = stream.next().await.unwrap().unwrap();
        assert!(matches!(replay.payload, Some(Payload::Log(_))));
        owner.relay.abort();
        state
            .supervisor_sessions
            .remove_if_current("sb-a", "log-session");
        let next = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap();
        if !follow_status {
            assert_eq!(next.unwrap_err().code(), tonic::Code::Unavailable);
            continue;
        }
        let Some(Payload::Warning(warning)) = next.unwrap().payload else {
            panic!("expected a log-specific warning");
        };
        assert!(warning.message.contains("status observation continues"));
        state
            .store
            .update_message_cas::<Sandbox, _>("sb-a", 0, |sandbox| {
                sandbox.set_phase(openshell_core::proto::SandboxPhase::Ready as i32);
            })
            .await
            .unwrap();
        state.sandbox_watch_bus.notify("sb-a");
        let ready = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Some(Payload::Sandbox(sandbox)) = ready.payload else {
            panic!("expected final provisioning status");
        };
        assert_eq!(
            sandbox.phase(),
            openshell_core::proto::SandboxPhase::Ready as i32
        );
        assert!(stream.next().await.is_none());
    }
}

#[tokio::test]
async fn terminal_log_resume_error_does_not_end_status_observation() {
    let state = test_server_state().await;
    seed(&state).await;
    let root = tempfile::tempdir().unwrap();
    let _owner = owner(&state, root.path());
    let service = OpenShellService::new(state.clone());
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_status: true,
            follow_logs: true,
            resume_after_cursor: format!("sl1:{}:00000000000000000001", uuid::Uuid::new_v4()),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let _snapshot = stream.next().await.unwrap().unwrap();
    let warning = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(warning.payload, Some(Payload::Warning(_))));
    state.sandbox_watch_bus.notify("sb-a");
    let update = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(update.payload, Some(Payload::Sandbox(_))));
}

#[tokio::test]
async fn combined_watch_reconnects_logs_after_the_last_delivered_cursor() {
    let state = test_server_state().await;
    seed(&state).await;
    let root = tempfile::tempdir().unwrap();
    let mut owner = owner(&state, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "before reconnect".into(),
        ..Default::default()
    });
    let service = OpenShellService::new(state.clone());
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_status: true,
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let _snapshot = stream.next().await.unwrap().unwrap();
    let first = stream.next().await.unwrap().unwrap();
    assert!(matches!(first.payload, Some(Payload::Log(_))));
    owner.relay.abort();
    state
        .supervisor_sessions
        .remove_if_current("sb-a", "log-session");
    let warning = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(warning.payload, Some(Payload::Warning(_))));
    owner.relay = owner_relay(&state, owner.sink.runtime.clone().unwrap());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "after reconnect".into(),
        ..Default::default()
    });
    let next = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(next.cursor > first.cursor);
    let Some(Payload::Log(line)) = next.payload else {
        panic!("expected resumed logs");
    };
    assert_eq!(line.message, "after reconnect");
}

#[tokio::test]
async fn wrapped_watch_advances_an_existing_supervisor_cursor_before_reconnecting() {
    let state = test_server_state().await;
    seed(&state).await;
    let root = tempfile::tempdir().unwrap();
    let mut owner = owner(&state, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "before reconnect".into(),
        ..Default::default()
    });
    let mut raw = open(
        &state,
        "sb-a",
        Operation::Watch(WatchSandboxRequest {
            follow_logs: true,
            log_tail_lines: 1,
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let raw_cursor = read_reply(&mut raw).await.unwrap().event.unwrap().cursor;
    drop(raw);
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "before wrapped reconnect".into(),
        ..Default::default()
    });
    let service = OpenShellService::new(state.clone());
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_status: true,
            follow_logs: true,
            follow_events: true,
            resume_after_cursor: raw_cursor,
            log_tail_lines: 1,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let _snapshot = stream.next().await.unwrap().unwrap();
    let first = stream.next().await.unwrap().unwrap();
    assert!(matches!(first.payload, Some(Payload::Log(_))));
    owner.relay.abort();
    state
        .supervisor_sessions
        .remove_if_current("sb-a", "log-session");
    let warning = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(warning.payload, Some(Payload::Warning(_))));
    owner.relay = owner_relay(&state, owner.sink.runtime.clone().unwrap());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        message: "after reconnect".into(),
        ..Default::default()
    });
    let next = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(next.cursor > first.cursor);
    let Some(Payload::Log(line)) = next.payload else {
        panic!("expected resumed logs");
    };
    assert_eq!(line.message, "after reconnect");
}

#[allow(deprecated)]
async fn legacy_push(state: &Arc<ServerState>, id: &str, marker: &str) -> Result<(), Status> {
    use crate::auth::principal::{Principal, SandboxIdentitySource, SandboxPrincipal};
    let principal = Principal::Sandbox(SandboxPrincipal {
        sandbox_id: id.into(),
        source: SandboxIdentitySource::BootstrapJwt {
            issuer: "test".into(),
            auth_epoch: None,
        },
        trust_domain: None,
    });
    crate::legacy_logs::ingest(
        state,
        principal,
        tokio_stream::iter([Ok(openshell_core::proto::PushSandboxLogsRequest {
            sandbox_id: "sb-a".into(),
            logs: vec![SandboxLogLine {
                sandbox_id: "untrusted".into(),
                source: "gateway".into(),
                level: "INFO".into(),
                message: marker.into(),
                ..Default::default()
            }],
        })]),
    )
    .await
}

#[tokio::test]
async fn legacy_push_history_precedes_a_live_supervisor_and_filters_do_not_change_owner() {
    let state = test_server_state().await;
    seed(&state).await;
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&state, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        level: "ERROR".into(),
        message: "supervisor only".into(),
        ..Default::default()
    });
    let mut supervisor_watch = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            follow_logs: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let supervisor_cursor = read_reply(&mut supervisor_watch)
        .await
        .unwrap()
        .event
        .unwrap()
        .cursor;
    drop(supervisor_watch);
    legacy_push(&state, "sb-a", "legacy only").await.unwrap();
    assert_eq!(
        watch(
            &state,
            "sb-a",
            WatchSandboxRequest {
                follow_logs: true,
                resume_after_cursor: supervisor_cursor,
                ..Default::default()
            }
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::OutOfRange
    );
    let service = OpenShellService::new(state.clone());
    let response = service
        .get_sandbox_logs(authed_request(history_request()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.logs.len(), 1);
    assert_eq!(response.logs[0].message, "legacy only");
    assert_eq!(response.logs[0].source, "sandbox");
    assert_eq!(response.logs[0].sandbox_id, "sb-a");
    let mut filtered = history_request();
    filtered.min_level = "ERROR".into();
    assert!(
        service
            .get_sandbox_logs(authed_request(filtered))
            .await
            .unwrap()
            .into_inner()
            .logs
            .is_empty(),
        "an empty filtered gateway response must not expose supervisor records"
    );
    state.supervisor_sessions.legacy_logs.remove("sb-a");
    assert_eq!(
        service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap()
            .into_inner()
            .logs[0]
            .message,
        "supervisor only"
    );
    assert!(!state.supervisor_sessions.legacy_logs.contains("sb-a"));
}

#[tokio::test]
async fn accepted_legacy_owner_supports_a_watch_before_its_first_push() {
    for routed in [false, true] {
        let state = test_server_state().await;
        seed(&state).await;
        let (tx, _rx) = mpsc::channel(16);
        state.supervisor_sessions.register(
            "sb-a".into(),
            "legacy-session".into(),
            tx,
            oneshot::channel().0,
        );
        state
            .supervisor_sessions
            .accept_log_owner("sb-a", "legacy-session");
        let request = WatchSandboxRequest {
            follow_logs: true,
            follow_events: true,
            ..Default::default()
        };
        let mut stream = legacy_watch(&state, request, routed).await;
        assert!(
            history(&state, "sb-a", history_request())
                .await
                .unwrap()
                .logs
                .is_empty()
        );
        crate::record_forwarder::forward_record(
            &state,
            "sb-a",
            SandboxStreamEvent {
                payload: Some(Payload::Log(SandboxLogLine {
                    sandbox_id: "sb-a".into(),
                    source: "gateway".into(),
                    message: "gateway before first push".into(),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let gateway = read_reply(&mut stream).await.unwrap().event.unwrap();
        assert!(matches!(&gateway.payload, Some(Payload::Log(line)) if line.source == "gateway"));
        legacy_push(&state, "sb-a", "first after reconnect")
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(1), read_reply(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .event
            .unwrap();
        assert!(
            matches!(&first.payload, Some(Payload::Log(line)) if line.message == "first after reconnect")
        );
        assert!(first.cursor > gateway.cursor);
        crate::record_forwarder::forward_record(
            &state,
            "sb-a",
            SandboxStreamEvent {
                payload: Some(Payload::Event(openshell_core::proto::PlatformEvent {
                    reason: "LegacyStartupEvent".into(),
                    ..Default::default()
                })),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let next = tokio::time::timeout(Duration::from_secs(1), read_reply(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .event
            .unwrap();
        assert!(matches!(next.payload, Some(Payload::Event(_))));
        assert!(next.cursor > first.cursor);
    }
}

#[tokio::test]
async fn legacy_push_without_supervisor_supports_history_follow_and_resume() {
    let state = test_server_state().await;
    seed(&state).await;
    legacy_push(&state, "sb-a", "legacy first").await.unwrap();
    let service = OpenShellService::new(state.clone());
    let mut stream = service
        .watch_sandbox(authed_request(WatchSandboxRequest {
            sandbox: "demo".into(),
            workspace_scope: history_request().workspace_scope,
            follow_logs: true,
            follow_events: true,
            event_tail: 50,
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(Payload::Sandbox(_))
    ));
    let first = stream.next().await.unwrap().unwrap();
    assert!(matches!(&first.payload, Some(Payload::Log(line)) if line.message == "legacy first"));
    legacy_push(&state, "sb-a", "legacy second").await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(next.cursor > first.cursor);
    let mut resumed = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            follow_logs: true,
            resume_after_cursor: first.cursor,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(read_reply(&mut resumed).await.unwrap().event.unwrap(), next);
    crate::record_forwarder::forward_record(
        &state,
        "sb-a",
        SandboxStreamEvent {
            payload: Some(Payload::Event(openshell_core::proto::PlatformEvent {
                reason: "LegacyDriverEvent".into(),
                ..Default::default()
            })),
            cursor: String::new(),
        },
    )
    .await
    .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(event.cursor > next.cursor);
    assert!(matches!(event.payload, Some(Payload::Event(_))));
    assert_eq!(
        service
            .get_sandbox_logs(authed_request(history_request()))
            .await
            .unwrap()
            .into_inner()
            .logs
            .len(),
        2
    );
}

#[tokio::test]
async fn legacy_ingestion_cannot_cross_sandboxes_or_recreate_deleted_buffers() {
    let state = test_server_state().await;
    seed(&state).await;
    assert_eq!(
        legacy_push(&state, "different-sandbox", "forged")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert!(!state.supervisor_sessions.legacy_logs.contains("sb-a"));
    legacy_push(&state, "sb-a", "valid").await.unwrap();
    state.supervisor_sessions.cleanup_sandbox("sb-a");
    assert_eq!(
        legacy_push(&state, "sb-a", "late")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );
    assert!(!state.supervisor_sessions.legacy_logs.contains("sb-a"));
}

#[tokio::test]
async fn upgrading_a_legacy_owner_retires_history_and_fences_late_pushes_until_rollback() {
    let state = test_server_state().await;
    seed(&state).await;
    legacy_push(&state, "sb-a", "old history").await.unwrap();
    let mut old = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            follow_logs: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let old_cursor = read_reply(&mut old).await.unwrap().event.unwrap().cursor;
    let root = tempfile::tempdir().unwrap();
    let owner = owner(&state, root.path());
    owner.sink.capture(SandboxLogLine {
        sandbox_id: "sb-a".into(),
        source: "sandbox".into(),
        message: "new history".into(),
        ..Default::default()
    });
    assert!(!state.supervisor_sessions.legacy_logs.contains("sb-a"));
    assert_eq!(
        read_reply(&mut old).await.unwrap_err().code(),
        tonic::Code::OutOfRange
    );
    assert_eq!(
        legacy_push(&state, "sb-a", "late old push")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(
        history(&state, "sb-a", history_request())
            .await
            .unwrap()
            .logs[0]
            .message,
        "new history"
    );
    assert_eq!(
        watch(
            &state,
            "sb-a",
            WatchSandboxRequest {
                follow_logs: true,
                resume_after_cursor: old_cursor,
                ..Default::default()
            }
        )
        .await
        .unwrap_err()
        .code(),
        tonic::Code::OutOfRange
    );
    state
        .supervisor_sessions
        .accept_log_owner("sb-a", "superseded-session");
    assert_eq!(
        legacy_push(&state, "sb-a", "stale owner")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    state
        .supervisor_sessions
        .set_log_retrieval("sb-a", "log-session", false);
    state
        .supervisor_sessions
        .accept_log_owner("sb-a", "log-session");
    let mut rollback = watch(
        &state,
        "sb-a",
        WatchSandboxRequest {
            follow_logs: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    legacy_push(&state, "sb-a", "rollback").await.unwrap();
    let Some(Payload::Log(line)) = read_reply(&mut rollback)
        .await
        .unwrap()
        .event
        .unwrap()
        .payload
    else {
        panic!("expected first rollback log");
    };
    assert_eq!(line.message, "rollback");
    assert_eq!(
        history(&state, "sb-a", history_request())
            .await
            .unwrap()
            .logs[0]
            .message,
        "rollback"
    );
}
