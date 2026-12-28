// SPDX-License-Identifier: Apache-2.0

//! Gateway-independent startup progress with a retry-safe handoff to disk.
//! The journal cursor and supervisor cursor travel together in one opaque token.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as _;
use openshell_core::proto::{
    SandboxStreamEvent, SupervisorLogReply, SupervisorProvisioningEvents, WatchSandboxRequest,
    sandbox_stream_event::Payload, supervisor_log_request::Operation,
};
use openshell_core::supervisor_logs::{ProvisioningCursor as Cursor, read_reply, write_reply};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tonic::Status;

use crate::ServerState;
use crate::persistence::provisioning_events::{EVENT_ID_KEY, JournalEvent};
use crate::supervisor_drain::RelayStream;

fn db_error(_: crate::persistence::PersistenceError) -> Status {
    Status::unavailable("provisioning event journal unavailable")
}

/// Retrying this operation is safe even if the reply or database ACK was lost:
/// supervisor import deduplicates retained event IDs before syncing its files.
async fn handoff(
    state: &Arc<ServerState>,
    id: &str,
    records: &[JournalEvent],
) -> Result<(), Status> {
    let Some(last) = records.last() else {
        return Ok(());
    };
    let events = records.iter().map(|r| r.event.clone()).collect();
    if state.supervisor_sessions.legacy_logs.contains(id) {
        // Older supervisors retain their original gateway-memory contract.
        // Keep the DB copy until TTL/deletion rather than claiming disk receipt.
        return Ok(());
    }
    let mut stream = crate::log_proxy::open(
        state,
        id,
        Operation::ProvisioningEvents(SupervisorProvisioningEvents { events }),
    )
    .await?;
    let reply = read_reply(&mut stream).await?;
    if !reply.end {
        return Err(Status::data_loss(
            "invalid provisioning handoff acknowledgement",
        ));
    }
    state
        .store
        .acknowledge_provisioning_events(id, last.sequence)
        .await
        .map_err(db_error)?;
    metrics::counter!("openshell_provisioning_journal_handoffs_total", "outcome" => "synced")
        .increment(1);
    Ok(())
}

pub fn spawn_handoff(state: &Arc<ServerState>) {
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        let mut after = String::new();
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let Some(state) = weak.upgrade() else {
                return;
            };
            let Ok(pending) = state.store.pending_provisioning_journals(&after).await else {
                metrics::counter!("openshell_provisioning_journal_handoffs_total", "outcome" => "database_error").increment(1);
                continue;
            };
            after = pending.last().cloned().unwrap_or_default();
            futures::stream::iter(pending).for_each_concurrent(8, |id| {
                let state = state.clone();
                async move {
                    let attempt = async {
                        let records = state.store.provisioning_events(&id).await.map_err(db_error)?;
                        handoff(&state, &id, &records).await
                    };
                    if !matches!(tokio::time::timeout(Duration::from_secs(12), attempt).await, Ok(Ok(()))) {
                        metrics::counter!("openshell_provisioning_journal_handoffs_total", "outcome" => "retry").increment(1);
                    }
                }
            }).await;
        }
    });
}

pub async fn watch(
    state: &Arc<ServerState>,
    id: &str,
    request: WatchSandboxRequest,
) -> Result<RelayStream, Status> {
    let cursor = Cursor::parse(&request.resume_after_cursor)?;
    // Capture this before reading the journal or waiting for a session. A
    // durable last-owner marker survives disconnects, gateway changes, and
    // restarts; an absent live session alone does not mean first startup.
    let startup_watch = if request.resume_after_cursor.is_empty() {
        state
            .store
            .get_message::<openshell_core::proto::Sandbox>(id)
            .await
            .map_err(db_error)?
            .and_then(|sandbox| sandbox.metadata)
            .is_none_or(|metadata| {
                !metadata
                    .annotations
                    .contains_key(crate::supervisor_owner::SUPERVISOR_INSTANCE_ANNOTATION)
            })
    } else {
        false
    };
    let records = state
        .store
        .provisioning_events(id)
        .await
        .map_err(db_error)?;
    let (reader, writer) = tokio::io::duplex(64 * 1024);
    let reader = state.supervisor_sessions.track_relay_stream(id, reader);
    let state = state.clone();
    let sandbox_id = id.to_string();
    tokio::spawn(async move {
        let (mut closed, mut writer) = tokio::io::split(writer);
        tokio::select! {
            _ = closed.read_u8() => {},
            result = serve_watch(&state, &sandbox_id, request, cursor, records, startup_watch, &mut writer) => {
                if let Err(error) = result {
                    let _ = write_reply(&mut writer, SupervisorLogReply {
                        error_code: error.code() as i32,
                        error: error.message().into(), end: true, ..Default::default()
                    }).await;
                }
                let _ = writer.shutdown().await;
            }
        }
    });
    Ok(reader)
}

async fn serve_watch(
    state: &Arc<ServerState>,
    id: &str,
    mut request: WatchSandboxRequest,
    mut cursor: Cursor,
    mut records: Vec<JournalEvent>,
    startup_watch: bool,
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> Result<(), Status> {
    let fresh = request.resume_after_cursor.is_empty();
    let skip = if fresh {
        records.len().saturating_sub(request.event_tail as usize)
    } else {
        0
    };
    if skip > 0 {
        cursor.journal = records[skip - 1].sequence;
    }
    let mut resume_from_journal = !fresh;
    loop {
        // Import before opening the supervisor snapshot. A racing late append
        // is also picked up by the independent handoff worker and appears live.
        let imported = !state.supervisor_sessions.legacy_logs.contains(id)
            && matches!(
                tokio::time::timeout(Duration::from_secs(12), handoff(state, id, &records)).await,
                Ok(Ok(()))
            );
        // An established startup watch is a resume even before its first
        // supervisor cursor. Preserve that position instead of applying a
        // fresh supervisor tail, which can omit events around the handoff.
        if resume_from_journal
            && cursor.supervisor.is_empty()
            && !state.supervisor_sessions.legacy_logs.contains(id)
        {
            request.resume_after_cursor = cursor.encode();
        } else {
            request.resume_after_cursor.clone_from(&cursor.supervisor);
        }
        match crate::log_proxy::open(state, id, Operation::Watch(request.clone())).await {
            Ok(mut stream) => {
                // A live modern supervisor supplies replay from disk,
                // including imports. Do not add a second DB replay.
                if !imported {
                    emit_journal(&records, &request, &mut cursor, writer).await?;
                }
                // The database snapshot is transient read state, not a retained
                // per-sandbox gateway log buffer.
                records.clear();
                records.shrink_to_fit();
                loop {
                    let mut frame = read_reply(&mut stream).await?;
                    if let Some(event) = &mut frame.event {
                        if !event.cursor.is_empty() {
                            cursor.supervisor.clone_from(&event.cursor);
                        }
                        if let Some(Payload::Event(platform)) = &event.payload
                            && let Some(sequence) = platform
                                .metadata
                                .get(EVENT_ID_KEY)
                                .and_then(|id| id.parse::<i64>().ok())
                        {
                            if sequence <= cursor.journal {
                                continue;
                            }
                            cursor.journal = sequence;
                        }
                        event.cursor = cursor.encode();
                    }
                    let end = frame.end;
                    write_reply(writer, frame).await?;
                    if end {
                        return Ok(());
                    }
                }
            }
            Err(error) if error.code() == tonic::Code::Unavailable => {
                resume_from_journal |= startup_watch;
                // Deletion cascades to the journal. An empty journal can also
                // mean provisioning has not emitted an event yet, so confirm
                // deletion before ending an events-only watch. Use the shared
                // store so deletion on another gateway is observed as well.
                if records.is_empty()
                    && state
                        .store
                        .existing_ids("sandbox", &[id.to_string()])
                        .await
                        .map_err(db_error)?
                        .is_empty()
                {
                    return Err(Status::cancelled("sandbox deleted"));
                }
                // Absence of a supervisor is normal during cold provisioning.
                emit_journal(&records, &request, &mut cursor, writer).await?;
                tokio::time::sleep(Duration::from_millis(500)).await;
                records = state
                    .store
                    .provisioning_events(id)
                    .await
                    .map_err(db_error)?;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn emit_journal(
    records: &[JournalEvent],
    request: &WatchSandboxRequest,
    cursor: &mut Cursor,
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> Result<(), Status> {
    for record in records {
        if record.sequence > cursor.journal {
            cursor.journal = record.sequence;
            if request.follow_events {
                write_reply(
                    writer,
                    SupervisorLogReply {
                        event: Some(SandboxStreamEvent {
                            payload: Some(Payload::Event(record.event.clone())),
                            cursor: cursor.encode(),
                        }),
                        ..Default::default()
                    },
                )
                .await?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_resumes_both_sources_and_rejects_malformed_envelopes() {
        let original = "sl1:4df34eef-a7ed-4855-b403-27db6ba33de7:00000000000000000009";
        let cursor = Cursor {
            journal: 42,
            supervisor: original.into(),
        };
        let restored = Cursor::parse(&cursor.encode()).unwrap();
        assert_eq!(restored.journal, 42);
        assert_eq!(restored.supervisor, original);
        assert_eq!(Cursor::parse(original).unwrap().supervisor, original);
        for invalid in [
            "pj1:",
            "pj1:0000000000000000000x:",
            "pj1:99999999999999999999:",
            "pj1:42:",
        ] {
            assert_eq!(
                Cursor::parse(invalid).err().unwrap().code(),
                tonic::Code::InvalidArgument
            );
        }
    }
}
