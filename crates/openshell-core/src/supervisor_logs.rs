// SPDX-License-Identifier: Apache-2.0

//! Bounded framing for the authenticated supervisor log reverse relay.

use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tonic::Status;

use crate::proto::SupervisorLogReply;

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Paired startup-journal and supervisor positions carried by a watch cursor.
#[derive(Default)]
pub struct ProvisioningCursor {
    pub journal: i64,
    pub supervisor: String,
}

impl ProvisioningCursor {
    pub fn parse(raw: &str) -> Result<Self, Status> {
        if raw.len() > 256 {
            return Err(Status::invalid_argument(
                "invalid provisioning watch cursor",
            ));
        }
        let Some(rest) = raw.strip_prefix("pj1:") else {
            return Ok(Self {
                journal: 0,
                supervisor: raw.into(),
            });
        };
        let (sequence, supervisor) = rest
            .split_once(':')
            .ok_or_else(|| Status::invalid_argument("invalid provisioning watch cursor"))?;
        if sequence.len() != 20 || !sequence.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Status::invalid_argument(
                "invalid provisioning watch cursor",
            ));
        }
        let journal = sequence
            .parse::<i64>()
            .map_err(|_| Status::invalid_argument("invalid provisioning watch cursor"))?;
        Ok(Self {
            journal,
            supervisor: supervisor.into(),
        })
    }

    pub fn encode(&self) -> String {
        format!("pj1:{:020}:{}", self.journal, self.supervisor)
    }
}

pub async fn write_reply(
    writer: &mut (impl AsyncWrite + Unpin),
    reply: SupervisorLogReply,
) -> Result<(), Status> {
    let bytes = reply.encode_to_vec();
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Status::resource_exhausted(
            "supervisor log frame exceeds limit",
        ));
    }
    let size =
        u32::try_from(bytes.len()).map_err(|_| Status::resource_exhausted("log frame size"))?;
    writer
        .write_u32(size)
        .await
        .map_err(|_| Status::unavailable("log reader disconnected"))?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|_| Status::unavailable("log reader disconnected"))
}

pub async fn read_reply(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<SupervisorLogReply, Status> {
    let size = reader
        .read_u32()
        .await
        .map_err(|_| Status::unavailable("supervisor log stream disconnected"))?
        as usize;
    if size > MAX_FRAME_BYTES {
        return Err(Status::data_loss("invalid supervisor log frame length"));
    }
    let mut bytes = vec![0; size];
    reader
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Status::unavailable("supervisor log stream disconnected mid-frame"))?;
    let reply = SupervisorLogReply::decode(bytes.as_slice())
        .map_err(|_| Status::data_loss("invalid supervisor log frame"))?;
    if reply.error_code != 0 {
        return Err(Status::new(
            tonic::Code::from_i32(reply.error_code),
            reply.error,
        ));
    }
    Ok(reply)
}

/// Check if a log line's source matches the filter list.
/// Empty source is treated as "gateway" for backward compatibility.
pub fn source_matches(log_source: &str, filters: &[String]) -> bool {
    let effective = if log_source.is_empty() {
        "gateway"
    } else {
        log_source
    };
    filters.iter().any(|f| f == effective)
}

/// Check if a log line's level meets the minimum level threshold.
/// Empty `min_level` means no filtering (all levels pass).
pub fn level_matches(log_level: &str, min_level: &str) -> bool {
    if min_level.is_empty() {
        return true;
    }
    let to_num = |s: &str| match s.to_uppercase().as_str() {
        "ERROR" => 0,
        "WARN" => 1,
        "INFO" | "OCSF" => 2,
        "DEBUG" => 3,
        "TRACE" => 4,
        _ => 5, // unknown levels always pass
    };
    to_num(log_level) <= to_num(min_level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_and_terminal_frames_round_trip() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        write_reply(&mut writer, SupervisorLogReply::default())
            .await
            .unwrap();
        assert!(!read_reply(&mut reader).await.unwrap().end);
        write_reply(
            &mut writer,
            SupervisorLogReply {
                end: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(read_reply(&mut reader).await.unwrap().end);
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_before_allocating_its_body() {
        let (mut writer, mut reader) = tokio::io::duplex(8);
        writer
            .write_u32(u32::try_from(MAX_FRAME_BYTES).unwrap() + 1)
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut reader).await.unwrap_err().code(),
            tonic::Code::DataLoss
        );
    }

    #[tokio::test]
    async fn interrupted_frame_is_retryable_without_delivering_a_partial_record() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_u32(8).await.unwrap();
        writer.write_all(&[1, 2]).await.unwrap();
        drop(writer);
        assert_eq!(
            read_reply(&mut reader).await.unwrap_err().code(),
            tonic::Code::Unavailable
        );
    }

    #[tokio::test]
    async fn remote_status_is_preserved() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        write_reply(
            &mut writer,
            SupervisorLogReply {
                error_code: tonic::Code::OutOfRange as i32,
                error: "history expired".into(),
                end: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            read_reply(&mut reader).await.unwrap_err().code(),
            tonic::Code::OutOfRange
        );
    }
}
