// SPDX-License-Identifier: Apache-2.0

//! Aggregate disk accounting and inactive-history collection for one process root.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime};

static ROOTS: OnceLock<Mutex<HashMap<PathBuf, Weak<DiskBudget>>>> = OnceLock::new();

pub struct DiskBudget {
    _lock: fs::File,
    used: AtomicU64,
    limit: u64,
    collecting: AtomicBool,
}

impl DiskBudget {
    pub fn for_root(root: &Path, limit: u64) -> io::Result<Arc<Self>> {
        let mut roots = ROOTS
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| io::Error::other("log root registry lock poisoned"))?;
        roots.retain(|_, value| value.strong_count() != 0);
        if let Some(budget) = roots.get(root).and_then(Weak::upgrade) {
            if budget.limit != limit {
                return Err(io::Error::other(
                    "log root disk budget changed while active",
                ));
            }
            return Ok(budget);
        }
        let lock = super::private_file(&root.join("owner.lock"), false)?;
        lock.try_lock().map_err(io::Error::other)?;
        let mut used = 0_u64;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                used = used.saturating_add(segment_bytes(&entry.path())?);
            }
        }
        let budget = Arc::new(Self {
            _lock: lock,
            used: AtomicU64::new(used),
            limit,
            collecting: AtomicBool::new(false),
        });
        roots.insert(root.to_path_buf(), Arc::downgrade(&budget));
        Ok(budget)
    }

    pub fn reserve(&self, bytes: u64) -> io::Result<()> {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|value| *value <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::StorageFull,
                    "supervisor log root disk budget reached",
                )
            })
    }

    pub fn release(&self, bytes: u64) {
        let _ = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(bytes))
            });
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    pub(super) fn limit(&self) -> u64 {
        self.limit
    }

    pub fn start_collection(self: &Arc<Self>, root: PathBuf, retention: Duration) {
        self.start_collection_every(root, retention, Duration::from_mins(1));
    }

    fn start_collection_every(
        self: &Arc<Self>,
        root: PathBuf,
        retention: Duration,
        period: Duration,
    ) {
        if self.collecting.swap(true, Ordering::AcqRel) {
            return;
        }
        let budget = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let root = root.clone();
                let budget = budget.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    match budget.collect_inactive(&root, retention) {
                        Ok(removed) => metrics::counter!(
                            "openshell_supervisor_log_directories_collected_total"
                        )
                        .increment(removed as u64),
                        Err(_) => {
                            metrics::counter!("openshell_supervisor_log_collection_errors_total")
                                .increment(1);
                        }
                    }
                    #[allow(clippy::cast_precision_loss)]
                    let bytes = budget.used() as f64;
                    metrics::gauge!("openshell_supervisor_log_disk_bytes").set(bytes);
                })
                .await;
            }
        });
    }

    /// Only inactive stores can be renamed and removed. A held writer lock
    /// prevents collection, including while its supervisor session reconnects.
    pub fn collect_inactive(&self, root: &Path, retention: Duration) -> io::Result<usize> {
        let mut removed = 0;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() || entry.file_name().to_string_lossy().starts_with('.')
            {
                continue;
            }
            let directory = entry.path();
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !super::check_store_identity(&directory, &id).unwrap_or(false) {
                continue;
            }
            let lock = super::private_file(&directory.join("writer.lock"), false)?;
            if lock.try_lock().is_err() {
                continue;
            }
            let mut owned = true;
            let mut newest = fs::metadata(&directory)?.modified()?;
            for file in fs::read_dir(&directory)? {
                let file = file?;
                let name = file.file_name();
                let name = name.to_string_lossy();
                if !matches!(
                    name.as_ref(),
                    "writer.lock" | "store.identity" | ".recovery-pending" | ".recovery-backup"
                ) && !super::segment_name(&name)
                {
                    owned = false;
                    break;
                }
                if file.file_type()?.is_symlink() {
                    owned = false;
                    break;
                }
                if name == ".recovery-backup" {
                    if !file.file_type()?.is_dir() {
                        owned = false;
                        break;
                    }
                    for backup in fs::read_dir(file.path())? {
                        let backup = backup?;
                        if !backup.file_type()?.is_file()
                            || !super::segment_name(&backup.file_name().to_string_lossy())
                        {
                            owned = false;
                            break;
                        }
                        newest = newest.max(backup.metadata()?.modified()?);
                    }
                } else if !file.file_type()?.is_file() {
                    owned = false;
                    break;
                }
                newest = newest.max(file.metadata()?.modified()?);
            }
            if !owned {
                continue;
            }
            if SystemTime::now().duration_since(newest).unwrap_or_default() < retention {
                continue;
            }
            let bytes = segment_bytes(&directory)?;
            let trash = root.join(format!(".expired-{}", uuid::Uuid::new_v4().simple()));
            fs::rename(&directory, &trash)?;
            fs::remove_dir_all(&trash)?;
            self.release(bytes);
            removed += 1;
        }
        Ok(removed)
    }
}

fn segment_bytes(directory: &Path) -> io::Result<u64> {
    let mut bytes = 0_u64;
    for file in fs::read_dir(directory)? {
        let file = file?;
        if file.file_type()?.is_file() && file.file_name().to_string_lossy().starts_with("segment-")
        {
            bytes = bytes.saturating_add(file.metadata()?.len());
        } else if file.file_type()?.is_dir() && file.file_name() == ".recovery-backup" {
            bytes = bytes.saturating_add(segment_bytes(&file.path())?);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_store::Limits;

    #[tokio::test]
    async fn process_collector_survives_the_first_hosted_runtime() {
        let root = tempfile::tempdir().unwrap();
        let budget = DiskBudget::for_root(root.path(), 1024 * 1024 * 1024).unwrap();
        budget.start_collection_every(
            root.path().to_path_buf(),
            Duration::ZERO,
            Duration::from_millis(20),
        );
        let second =
            super::super::LocalLogStore::open(root.path(), "second", Limits::default()).unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let instance_root = root.path().to_path_buf();
        let instance = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let (sink, worker) =
                    super::super::runtime::LogRuntime::prepare(&instance_root, "first").unwrap();
                let worker = tokio::spawn(worker.run());
                ready_tx.send(()).unwrap();
                stop_rx.await.unwrap();
                drop(sink);
                worker.await.unwrap();
            });
        });
        ready_rx.await.unwrap();
        assert!(root.path().join("first").exists());
        stop_tx.send(()).unwrap();
        instance.join().unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while root.path().join("first").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("process collector must survive hosted runtime shutdown");
        assert!(root.path().join("second").exists());
        drop(second);
    }

    #[test]
    fn collection_preserves_unowned_files_and_unexpected_backup_contents() {
        let root = tempfile::tempdir().unwrap();
        let unrelated = root.path().join("unrelated");
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("important"), b"keep").unwrap();
        for name in ["unexpected-file", "unexpected-backup"] {
            let store =
                super::super::LocalLogStore::open(root.path(), name, Limits::default()).unwrap();
            drop(store);
        }
        fs::write(root.path().join("unexpected-file/important"), b"keep").unwrap();
        let backup = root.path().join("unexpected-backup/.recovery-backup");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("important"), b"keep").unwrap();
        let budget = DiskBudget::for_root(root.path(), 1024).unwrap();
        assert_eq!(
            budget
                .collect_inactive(root.path(), Duration::ZERO)
                .unwrap(),
            0
        );
        assert!(unrelated.join("important").exists());
        assert!(root.path().join("unexpected-file/important").exists());
        assert!(backup.join("important").exists());
    }

    #[test]
    fn roots_share_a_quota_and_active_writers_survive_collection() {
        let root = tempfile::tempdir().unwrap();
        let mut store =
            super::super::LocalLogStore::open(root.path(), "sandbox", Limits::default()).unwrap();
        let budget = DiskBudget::for_root(root.path(), 1024).unwrap();
        assert!(Arc::ptr_eq(
            &budget,
            &DiskBudget::for_root(root.path(), 1024).unwrap()
        ));
        budget.reserve(1024).unwrap();
        assert_eq!(
            budget.reserve(1).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        budget.release(1024);
        store.set_budget(budget.clone());
        assert_eq!(
            budget
                .collect_inactive(root.path(), Duration::ZERO)
                .unwrap(),
            0
        );
        drop(store);
        assert_eq!(
            budget
                .collect_inactive(root.path(), Duration::ZERO)
                .unwrap(),
            1
        );
    }
}
