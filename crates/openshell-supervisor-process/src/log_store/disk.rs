// SPDX-License-Identifier: Apache-2.0

//! Bounded journal reads without a resident history cache.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

use super::{
    Entry, LocalLogStore, MAX_RECORD_BYTES, Record, SCHEMA_VERSION, invalid_data, private_read,
};

#[derive(Default)]
pub(super) struct TailSelection {
    log_start: Option<u64>,
    event_start: Option<u64>,
    pub(super) log_count: usize,
}

impl TailSelection {
    pub(super) fn after(&self, epoch: &str) -> Option<String> {
        self.log_start
            .into_iter()
            .chain(self.event_start)
            .min()
            .map(|first| format!("sl1:{epoch}:{:020}", first - 1))
    }

    pub(super) fn contains(&self, record: &Record) -> bool {
        match record.entry {
            Entry::Log { .. } => self.log_start,
            Entry::Platform { .. } => self.event_start,
        }
        .is_some_and(|first| record.sequence >= first)
    }
}

impl LocalLogStore {
    /// A journal-only cursor has not delivered any supervisor records yet.
    /// Replay retained disk history, leaving journal-ID deduplication to the
    /// gateway. Starting after the imported anchor would omit native events
    /// written before the import. Refuse a missing anchor rather than silently
    /// turning a resume into a fresh tail.
    pub(super) fn provisioning_replay_start(&self, journal: i64) -> io::Result<(String, bool)> {
        if journal == 0 {
            self.check_disk_position(0)?;
        } else {
            let expected = journal.to_string();
            let mut found = false;
            self.visit_reverse(|record, _| {
                if let Entry::Platform { metadata, .. } = record.entry {
                    found = metadata.get("openshell.provisioning_event_id") == Some(&expected);
                }
                !found
            })?;
            if !found {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "provisioning resume position is outside retained history",
                ));
            }
        }
        let first = self.segments.front().map_or(1, |segment| segment.first);
        Ok((format!("sl1:{}:{:020}", self.epoch, first - 1), first > 1))
    }

    /// Read a temporary tail from disk, bounded by the configured read budget.
    pub fn tail(&self, limit: usize) -> io::Result<Vec<Arc<Record>>> {
        self.tail_with_bytes(limit, self.limits.memory_bytes)
    }

    pub(super) fn tail_with_bytes(
        &self,
        limit: usize,
        max_bytes: usize,
    ) -> io::Result<Vec<Arc<Record>>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        let mut bytes = 0;
        self.visit_reverse(|record, size| {
            // Previously valid records can exceed a lowered read budget. One
            // format-bounded record is admitted, as with read_after pages.
            if !records.is_empty() && bytes + size > max_bytes {
                return false;
            }
            bytes += size;
            records.push(Arc::new(record));
            records.len() < limit
        })?;
        records.reverse();
        Ok(records)
    }

    /// Find independent log/event tail boundaries, retaining only cursors.
    /// Callers page forward from the oldest boundary with a snapshot watermark.
    pub(super) fn select_tail(
        &self,
        mut logs: usize,
        mut events: usize,
    ) -> io::Result<TailSelection> {
        let mut selection = TailSelection::default();
        if logs == 0 && events == 0 {
            return Ok(selection);
        }
        self.visit_reverse(|record, _| {
            match record.entry {
                Entry::Log { .. } if logs > 0 => {
                    logs -= 1;
                    selection.log_count += 1;
                    selection.log_start = Some(record.sequence);
                }
                Entry::Platform { .. } if events > 0 => {
                    events -= 1;
                    selection.event_start = Some(record.sequence);
                }
                _ => {}
            }
            logs > 0 || events > 0
        })?;
        Ok(selection)
    }

    pub(super) fn visit_reverse(
        &self,
        mut visit: impl FnMut(Record, usize) -> bool,
    ) -> io::Result<()> {
        let mut expected = self.sequence;
        for segment in self.segments.iter().rev() {
            let mut reader = ReverseRecords::new(private_read(&segment.path)?)?;
            while let Some((record, size)) = reader.next()? {
                if record.schema_version != SCHEMA_VERSION
                    || record.sandbox_id != self.sandbox_id
                    || record.epoch != self.epoch
                    || record.sequence != expected
                    || record.sequence == 0
                {
                    return Err(invalid_data("invalid journal identity or sequence"));
                }
                expected -= 1;
                if !visit(record, size) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// Read NDJSON backwards in fixed blocks, with at most one format-bounded
/// record in flight. Recent tails need not scan older journal segments.
struct ReverseRecords {
    file: File,
    position: u64,
    block: [u8; 8192],
    end: usize,
}

impl ReverseRecords {
    fn new(file: File) -> io::Result<Self> {
        let position = file.metadata()?.len();
        Ok(Self {
            file,
            position,
            block: [0; 8192],
            end: 0,
        })
    }

    fn previous_byte(&mut self) -> io::Result<Option<u8>> {
        if self.end == 0 {
            if self.position == 0 {
                return Ok(None);
            }
            let size = usize::try_from(self.position.min(self.block.len() as u64))
                .expect("bounded by block size");
            self.position -= size as u64;
            self.file.seek(SeekFrom::Start(self.position))?;
            self.file.read_exact(&mut self.block[..size])?;
            self.end = size;
        }
        self.end -= 1;
        Ok(Some(self.block[self.end]))
    }

    fn next(&mut self) -> io::Result<Option<(Record, usize)>> {
        match self.previous_byte()? {
            None => return Ok(None),
            Some(b'\n') => {}
            Some(_) => return Err(invalid_data("incomplete journal record")),
        }
        let mut bytes = Vec::new();
        while let Some(byte) = self.previous_byte()? {
            if byte == b'\n' {
                // This delimiter also terminates the preceding record.
                self.end += 1;
                break;
            }
            bytes.push(byte);
            if bytes.len() >= MAX_RECORD_BYTES {
                return Err(invalid_data("oversized journal record"));
            }
        }
        let size = bytes.len() + 1;
        bytes.reverse();
        Ok(Some((serde_json::from_slice(&bytes)?, size)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_store::Limits;
    use openshell_core::proto::SandboxLogLine;

    #[test]
    fn reverse_tail_preserves_records_across_blocks_and_utf8_boundaries() {
        let root = tempfile::tempdir().unwrap();
        let mut store = LocalLogStore::open(root.path(), "sandbox", Limits::default()).unwrap();
        let mut expected = Vec::new();
        for index in 0..8 {
            expected.push(
                store
                    .append_log(
                        SandboxLogLine {
                            sandbox_id: "sandbox".into(),
                            message: format!("{index}:{}🦀\nend", "x".repeat(10_000 + index)),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap(),
            );
        }
        assert_eq!(store.tail(8).unwrap(), expected);
        assert_eq!(store.tail(2).unwrap(), expected[6..]);
        assert!(store.tail(0).unwrap().is_empty());
    }

    #[test]
    fn disk_tail_surfaces_an_incomplete_record_instead_of_using_cached_data() {
        let root = tempfile::tempdir().unwrap();
        let mut store = LocalLogStore::open(root.path(), "sandbox", Limits::default()).unwrap();
        store
            .append_log(
                SandboxLogLine {
                    sandbox_id: "sandbox".into(),
                    message: "original".into(),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        std::fs::write(&store.segments[0].path, b"incomplete").unwrap();
        assert_eq!(
            store.tail(1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
