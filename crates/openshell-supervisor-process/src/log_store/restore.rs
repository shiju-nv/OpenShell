// SPDX-License-Identifier: Apache-2.0

//! Recover a mirror before opening API reads, with rollback after interrupted import.

use super::{
    LocalLogStore, Record, budget, invalid_data, private_directory, private_file, private_read,
    read_record, segment_name,
};
use std::{
    fs::{self, File},
    io::{self, BufReader, Write},
    path::Path,
    sync::Arc,
};

const BACKUP: &str = ".recovery-backup";
const PENDING: &str = ".recovery-pending";

pub(super) fn repair(directory: &Path, budget: Option<&Arc<budget::DiskBudget>>) -> io::Result<()> {
    let backup = directory.join(BACKUP);
    if !backup.exists() {
        if directory.join(PENDING).exists() {
            return Err(invalid_data("log recovery backup missing"));
        }
        return Ok(());
    }
    private_directory(&backup)?;
    // Never recursively remove a directory containing files we do not own.
    for entry in fs::read_dir(&backup)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || !segment_name(&entry.file_name().to_string_lossy()) {
            return Err(invalid_data("unexpected file in log recovery backup"));
        }
    }
    let pending = directory.join(PENDING);
    if pending.exists() {
        for file in segments(directory)? {
            let bytes = file.metadata()?.len();
            fs::remove_file(file.path())?;
            if let Some(budget) = budget {
                budget.release(bytes);
            }
        }
        for file in segments(&backup)? {
            fs::rename(file.path(), directory.join(file.file_name()))?;
        }
        fs::remove_file(pending)?;
    } else {
        for file in segments(&backup)? {
            if let Some(budget) = budget {
                budget.release(file.metadata()?.len());
            }
        }
    }
    fs::remove_dir_all(backup)?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn segments(directory: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let mut files = Vec::new();
    for file in fs::read_dir(directory)? {
        let file = file?;
        if segment_name(&file.file_name().to_string_lossy()) {
            if !file.file_type()?.is_file() {
                return Err(invalid_data("invalid log recovery segment"));
            }
            files.push(file);
        }
    }
    Ok(files)
}

impl LocalLogStore {
    pub(super) fn restore_records(&mut self, records: Vec<Record>) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "local log store requires reopen before mirror recovery",
            ));
        }
        self.sync()?;
        let backup = self.directory.join(BACKUP);
        private_directory(&backup)?;
        let old_bytes: u64 = self.segments.iter().map(|s| s.bytes).sum();
        if let Some(budget) = &self.budget {
            budget.reserve(old_bytes)?;
        }
        let prepared = (|| {
            for segment in &self.segments {
                let mut source = private_read(&segment.path)?;
                let mut target = private_file(
                    &backup.join(segment.path.file_name().expect("segment file")),
                    true,
                )?;
                io::copy(&mut source, &mut target)?;
                target.sync_all()?;
            }
            #[cfg(unix)]
            File::open(&backup)?.sync_all()?;
            let mut marker = private_file(&self.directory.join(PENDING), true)?;
            marker.write_all(b"rollback\n")?;
            marker.sync_all()?;
            #[cfg(unix)]
            File::open(&self.directory)?.sync_all()?;
            Ok::<_, io::Error>(())
        })();
        if let Err(error) = prepared {
            if self.directory.join(PENDING).exists() {
                self.active = None;
                repair(&self.directory, self.budget.as_ref())?;
                self.segments.clear();
                self.last_integrity_tag.clear();
                self.last_record_bytes = 0;
                self.sequence = 0;
                self.recover()?;
            } else if fs::remove_dir_all(&backup).is_ok()
                && let Some(budget) = &self.budget
            {
                budget.release(old_bytes);
            }
            return Err(error);
        }
        self.active = None;
        self.importing = true;
        let imported = (|| {
            for segment in &self.segments {
                fs::remove_file(&segment.path)?;
                if let Some(budget) = &self.budget {
                    budget.release(segment.bytes);
                }
            }
            self.segments.clear();
            self.last_integrity_tag.clear();
            self.last_record_bytes = 0;
            // An authentic mirror can still be stale. Its owner may have
            // issued later cursors, so never reuse that owner's cursor space.
            self.sequence = 0;
            self.epoch = uuid::Uuid::new_v4().simple().to_string();
            for mut record in records {
                record.epoch.clone_from(&self.epoch);
                record.sequence = self.sequence + 1;
                self.append_record(record)?;
            }
            // Replay all retained startup records from the backup, rather than
            // only the recent memory window, with one bounded record in flight.
            let mut startup = segments(&backup)?;
            startup.sort_by_key(fs::DirEntry::file_name);
            for segment in startup {
                let mut reader = BufReader::new(private_read(&segment.path())?);
                while let Some((record, _)) = read_record(&mut reader, super::MAX_RECORD_BYTES)? {
                    self.append(record.entry)?;
                }
            }
            self.sync()?;
            fs::remove_file(self.directory.join(PENDING))?;
            #[cfg(unix)]
            File::open(&self.directory)?.sync_all()?;
            Ok::<_, io::Error>(())
        })();
        self.importing = false;
        if let Err(error) = imported {
            self.active = None;
            repair(&self.directory, self.budget.as_ref())?;
            self.segments.clear();
            self.last_integrity_tag.clear();
            self.last_record_bytes = 0;
            self.sequence = 0;
            self.failed = false;
            self.recover()?;
            return Err(error);
        }
        if fs::remove_dir_all(backup).is_ok()
            && let Some(budget) = &self.budget
        {
            budget.release(old_bytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_store::Limits;
    use openshell_core::proto::SandboxLogLine;

    #[test]
    fn stale_authentic_mirror_never_reuses_a_previously_observed_cursor() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        let line = || SandboxLogLine {
            sandbox_id: "sandbox-a".into(),
            message: "record".into(),
            ..Default::default()
        };
        let mut source = LocalLogStore::open(old.path(), "sandbox-a", Limits::default()).unwrap();
        source.install_integrity("private identity").unwrap();
        source.append_log(line(), None).unwrap();
        let stale = source.mirror().unwrap();
        let later = source.append_log(line(), None).unwrap();
        let mut destination =
            LocalLogStore::open(new.path(), "sandbox-a", Limits::default()).unwrap();
        destination.install_integrity("private identity").unwrap();
        destination.import_mirror(&stale).unwrap();
        for _ in 0..4 {
            destination.append_log(line(), None).unwrap();
        }
        assert!(destination.sequence > later.sequence);
        assert!(
            destination
                .tail(10)
                .unwrap()
                .iter()
                .all(|r| r.epoch != later.epoch)
        );
        assert_eq!(
            destination
                .read_after(Some(&later.cursor()), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let cursor = destination.tail(1).unwrap()[0].cursor();
        drop(destination);
        let destination = LocalLogStore::open(new.path(), "sandbox-a", Limits::default()).unwrap();
        assert_eq!(destination.tail(1).unwrap()[0].cursor(), cursor);
    }

    #[test]
    fn recovery_preserves_startup_records_beyond_one_read_budget() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_record_bytes: 2048,
            memory_bytes: 2048,
            segment_bytes: 4096,
            ..Limits::default()
        };
        let line = |message: String| SandboxLogLine {
            sandbox_id: "sandbox-a".into(),
            message,
            ..Default::default()
        };
        let mut source = LocalLogStore::open(old.path(), "sandbox-a", limits.clone()).unwrap();
        source.install_integrity("private identity").unwrap();
        source.append_log(line("history".into()), None).unwrap();
        let mirror = source.mirror().unwrap();
        let mut destination = LocalLogStore::open(new.path(), "sandbox-a", limits).unwrap();
        destination.install_integrity("private identity").unwrap();
        for _ in 0..10 {
            destination.append_log(line("s".repeat(512)), None).unwrap();
        }
        assert!(destination.tail(100).unwrap().len() < 10);
        destination.import_mirror(&mirror).unwrap();
        assert_eq!(destination.sequence, 11);
        assert_eq!(
            destination.read_after(None, 1).unwrap().records[0].sequence,
            1
        );
    }

    #[test]
    fn interrupted_import_rolls_back_before_reopening_authoritative_history() {
        let root = tempfile::tempdir().unwrap();
        let mut store = LocalLogStore::open(root.path(), "sandbox-a", Limits::default()).unwrap();
        let old = store
            .append_log(
                SandboxLogLine {
                    sandbox_id: "sandbox-a".into(),
                    message: "authoritative startup".into(),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        store.sync().unwrap();
        let directory = store.directory.clone();
        let original = store.segments[0].path.clone();
        drop(store);
        let backup = directory.join(BACKUP);
        private_directory(&backup).unwrap();
        fs::copy(&original, backup.join(original.file_name().unwrap())).unwrap();
        fs::write(directory.join(PENDING), b"rollback\n").unwrap();
        fs::write(&original, b"partial imported history").unwrap();
        let store = LocalLogStore::open(root.path(), "sandbox-a", Limits::default()).unwrap();
        assert_eq!(store.tail(10).unwrap()[0].cursor(), old.cursor());
        assert_eq!(store.tail(10).unwrap()[0].entry, old.entry);
        assert!(!backup.exists());
        assert!(!directory.join(PENDING).exists());
    }
}
