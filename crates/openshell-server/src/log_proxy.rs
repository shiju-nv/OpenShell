// SPDX-License-Identifier: Apache-2.0

//! Authorized reads prefer deprecated gateway history, then the owning supervisor.

use std::sync::Arc;
use std::time::Duration;

use openshell_core::proto::{
    GetSandboxLogsRequest, GetSandboxLogsResponse, SandboxStreamEvent, SupervisorLogRequest,
    WatchSandboxRequest, relay_open, sandbox_stream_event::Payload,
    supervisor_log_request::Operation,
};
use openshell_core::supervisor_logs::read_reply;
use tonic::Status;

use crate::ServerState;
use crate::supervisor_drain::RelayStream;

#[cfg(test)]
mod tests;

pub async fn open(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    operation: Operation,
) -> Result<RelayStream, Status> {
    if !matches!(operation, Operation::ProvisioningEvents(_))
        && let Some(stream) = state.supervisor_sessions.legacy_logs.open(
            sandbox_id,
            SupervisorLogRequest {
                operation: Some(operation.clone()),
            },
        )?
    {
        return Ok(state
            .supervisor_sessions
            .track_relay_stream(sandbox_id, stream));
    }
    if !state.supervisor_sessions.has_session(sandbox_id)
        && crate::supervisor_session::remote_supervisor_owner(state, sandbox_id)
            .await?
            .is_none()
    {
        return Err(Status::unavailable(
            "sandbox has no live supervisor session",
        ));
    }
    let (channel_id, receiver) = crate::supervisor_session::open_routed_relay_with_target(
        state,
        sandbox_id,
        relay_open::Target::Logs(SupervisorLogRequest {
            operation: Some(operation),
        }),
        String::new(),
        Duration::from_secs(5),
    )
    .await?;
    if let Ok(Ok(result)) = tokio::time::timeout(Duration::from_secs(5), receiver).await {
        result
    } else {
        state
            .supervisor_sessions
            .fail_pending_relay(&channel_id, "supervisor log relay unavailable".into());
        Err(Status::unavailable("supervisor log relay unavailable"))
    }
}

pub async fn history(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    request: GetSandboxLogsRequest,
) -> Result<GetSandboxLogsResponse, Status> {
    if let Some(response) = state
        .supervisor_sessions
        .legacy_logs
        .history(sandbox_id, &request)
    {
        return Ok(response);
    }
    let mut stream = open(state, sandbox_id, Operation::History(request)).await?;
    let mut response = GetSandboxLogsResponse::default();
    let mut bytes = 0;
    loop {
        let frame = read_reply(&mut stream).await?;
        response.buffer_total = response.buffer_total.max(frame.buffer_total);
        if let Some(SandboxStreamEvent {
            payload: Some(Payload::Log(line)),
            ..
        }) = frame.event
        {
            use prost::Message as _;
            bytes += line.encoded_len();
            if response.logs.len() >= 2000 || bytes > 1024 * 1024 {
                return Err(Status::resource_exhausted(
                    "supervisor log response exceeds limit",
                ));
            }
            response.logs.push(line);
        }
        if frame.end {
            return Ok(response);
        }
    }
}

pub async fn watch(
    state: &Arc<ServerState>,
    sandbox_id: &str,
    request: WatchSandboxRequest,
) -> Result<RelayStream, Status> {
    if request.follow_events || request.resume_after_cursor.starts_with("pj1:") {
        crate::provisioning_journal::watch(state, sandbox_id, request).await
    } else {
        open(state, sandbox_id, Operation::Watch(request)).await
    }
}
