// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared executable-identity resolution for RFC 0012 isolation backends.
//!
//! Runtime-specific observation remains inside each isolation backend. Once an
//! observer has an authoritative PID in its procfs view, this crate
//! canonicalizes the executable path, hashes the live executable object, and
//! collects its process ancestry. Backends bind the returned identity to the
//! intercepted connection before constructing a `MediatedConnection`.

use openshell_isolation_interface::contract::{BinaryIdentity, ResolveError};
#[cfg(target_os = "linux")]
use openshell_isolation_interface::contract::{ExecutableIdentity, ProcessInstance, Sha256Digest};
#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
const EXECUTABLE_DIGEST_CACHE_CAPACITY: usize = 1_024;

/// One slot per executable that an in-flight resolve is hashing or has hashed
/// but not yet published. Entries live only while a caller holds them, so the
/// map is bounded by concurrent resolutions.
#[cfg(target_os = "linux")]
type HashSlots = Mutex<HashMap<ExecutableCacheKey, HashSlot>>;

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct HashSlot {
    digest: Arc<Mutex<Option<Sha256Digest>>>,
    holders: usize,
}

/// One resolve's hold on a [`HashSlot`]; the last hold to drop removes it,
/// including when the resolve fails or panics.
#[cfg(target_os = "linux")]
struct SlotHold<'a> {
    slots: &'a HashSlots,
    key: ExecutableCacheKey,
}

#[cfg(target_os = "linux")]
impl Drop for SlotHold<'_> {
    fn drop(&mut self) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(&self.key) {
            slot.holders -= 1;
            if slot.holders == 0 {
                slots.remove(&self.key);
            }
        }
    }
}

/// Bounds the total cmdline bytes read from `/proc/<pid>/cmdline`. This is a
/// diagnostic-read cap on the whole command line, not a per-argument limit:
/// the kernel allows a single argument larger than this cap, so one
/// maximum-size argument plus argv[0] already exceeds it and is truncated.
#[cfg(target_os = "linux")]
const CMDLINE_READ_LIMIT: usize = 128 * 1024;

/// Resolves executable identity from a Linux procfs process identifier.
///
/// The configured scope bounds ancestry and cmdline collection to the observed
/// PID namespace or a known workload process tree.
#[derive(Clone, Debug)]
pub struct ProcfsIdentityResolver {
    ancestry_scope: AncestryScope,
    #[cfg(target_os = "linux")]
    cache: Arc<Mutex<HashMap<ExecutableCacheKey, Sha256Digest>>>,
    #[cfg(target_os = "linux")]
    hash_slots: Arc<HashSlots>,
}

#[derive(Clone, Copy, Debug)]
enum AncestryScope {
    PidNamespace,
    ProcessTree(u32),
}

impl Default for ProcfsIdentityResolver {
    fn default() -> Self {
        Self::for_pid_namespace()
    }
}

impl ProcfsIdentityResolver {
    /// Build a resolver that discovers a nested PID namespace's init process
    /// and never reports host-runtime ancestors outside that namespace.
    #[must_use]
    pub fn for_pid_namespace() -> Self {
        Self {
            ancestry_scope: AncestryScope::PidNamespace,
            #[cfg(target_os = "linux")]
            cache: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(target_os = "linux")]
            hash_slots: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Build a resolver bounded by the workload's trusted process-tree root.
    #[must_use]
    pub fn for_process_tree(ancestor_root: u32) -> Self {
        Self {
            ancestry_scope: AncestryScope::ProcessTree(ancestor_root),
            #[cfg(target_os = "linux")]
            cache: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(target_os = "linux")]
            hash_slots: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Resolve the identity for an authoritative process ID.
    pub fn resolve(&self, pid: u32) -> Result<BinaryIdentity, ResolveError> {
        #[cfg(target_os = "linux")]
        {
            let ancestor_root = match self.ancestry_scope {
                AncestryScope::PidNamespace => nested_pid_namespace_init(pid),
                AncestryScope::ProcessTree(root) => Some(root),
            };
            resolve_linux_process(pid, ancestor_root, &self.cache, &self.hash_slots)
        }

        #[cfg(not(target_os = "linux"))]
        {
            match self.ancestry_scope {
                AncestryScope::PidNamespace => {}
                AncestryScope::ProcessTree(ancestor_root) => {
                    let _ = ancestor_root;
                }
            }
            let _ = pid;
            Err(ResolveError::Failed(
                "procfs binary identity is only available on Linux".to_string(),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_linux_process(
    pid: u32,
    ancestor_root: Option<u32>,
    cache: &Mutex<HashMap<ExecutableCacheKey, Sha256Digest>>,
    hash_slots: &HashSlots,
) -> Result<BinaryIdentity, ResolveError> {
    // The whole chain is captured before any hash, so a process that execs
    // during a slow hash fails validation instead of being captured after it.
    let snapshot = capture_process_snapshot(pid)?;
    let ancestor_processes = collect_ancestor_processes(&snapshot, ancestor_root)?;

    // Digests computed during this call. They reach the shared cache only after
    // every snapshot validates, but later processes in the chain reuse them.
    let mut pending_cache_entries = HashMap::new();
    // Kept until the digests are published, so overlapping resolves of the
    // same executable reuse a hash instead of repeating it.
    let mut slot_holds = Vec::new();
    let executable_identity = resolve_executable(
        &snapshot,
        cache,
        hash_slots,
        &mut slot_holds,
        &mut pending_cache_entries,
    )?;
    let mut ancestors = Vec::with_capacity(ancestor_processes.len());
    for ancestor in &ancestor_processes {
        ancestors.push(resolve_executable(
            ancestor,
            cache,
            hash_slots,
            &mut slot_holds,
            &mut pending_cache_entries,
        )?);
    }

    let mut excluded_paths = ancestor_processes
        .iter()
        .map(|snapshot| snapshot.binary_path.clone())
        .collect::<Vec<_>>();
    excluded_paths.push(snapshot.binary_path.clone());
    let cmdline_paths = collect_cmdline_paths(
        &snapshot.cmdline,
        ancestor_processes
            .iter()
            .map(|snapshot| snapshot.cmdline.as_slice()),
        &excluded_paths,
    );

    validate_process_snapshot(pid, &snapshot)?;
    for ancestor in &ancestor_processes {
        validate_process_snapshot(ancestor.pid, ancestor)?;
    }
    for (key, digest) in pending_cache_entries {
        cache_executable_digest(cache, key, digest);
    }
    drop(slot_holds);

    Ok(BinaryIdentity {
        executable: executable_identity,
        ancestors,
        cmdline_paths,
        process: process_instance(&snapshot),
    })
}

/// The process `pid` names, as procfs reports it now. `None` when procfs does
/// not report it.
#[cfg(target_os = "linux")]
#[must_use]
pub fn observe_process(pid: u32) -> Option<ProcessInstance> {
    let (parent_pid, start_time) = process_stat(pid).ok()?;
    Some(ProcessInstance {
        pid: thread_group_id(pid).ok()?,
        parent_pid,
        start_time_ms: start_time_ms(start_time)?,
    })
}

/// The process that owns `snapshot`'s task. A connection's task can be any
/// thread, so the PID and start time are the thread-group leader's. Audit
/// context only: unreadable values leave the identity without a process.
#[cfg(target_os = "linux")]
fn process_instance(snapshot: &ProcessSnapshot) -> Option<ProcessInstance> {
    let pid = snapshot.thread_group;
    let start_time = if pid == snapshot.pid {
        snapshot.start_time
    } else {
        process_stat(pid).ok()?.1
    };
    Some(ProcessInstance {
        pid,
        parent_pid: snapshot.parent_pid,
        start_time_ms: start_time_ms(start_time)?,
    })
}

#[cfg(target_os = "linux")]
fn thread_group_id(tid: u32) -> Result<u32, ResolveError> {
    let path = format!("/proc/{tid}/status");
    std::fs::read_to_string(&path)
        .map_err(|error| ResolveError::Failed(format!("read {path}: {error}")))?
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| ResolveError::Failed(format!("parse {path}: missing Tgid")))
}

/// Convert a `/proc/<pid>/stat` start time, in clock ticks since boot, to
/// milliseconds since the Unix epoch.
#[cfg(target_os = "linux")]
fn start_time_ms(ticks: u64) -> Option<i64> {
    static BOOT_TIME_SECS: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    let boot_secs = (*BOOT_TIME_SECS.get_or_init(|| {
        std::fs::read_to_string("/proc/stat")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()
    }))?;
    let ticks_per_sec = clock_ticks_per_second();
    let since_boot_ms = ticks.checked_mul(1_000)?.checked_div(ticks_per_sec)?;
    i64::try_from(boot_secs.checked_mul(1_000)?.checked_add(since_boot_ms)?).ok()
}

/// The `/proc` clock tick rate defined by the Linux ABI.
///
/// Every Linux architecture reports `/proc` stat fields in `USER_HZ` units,
/// fixed at 100 regardless of the kernel's internal `CONFIG_HZ`.
#[cfg(target_os = "linux")]
const PROCFS_CLOCK_TICKS_PER_SECOND: u64 = 100;

/// Clock ticks per second for `/proc` stat fields, resolved without auxv.
///
/// `rustix::param::clock_ticks_per_second` initialises the auxv and panics
/// when the kernel lacks `PR_GET_AUXV` (added in Linux 6.4) and
/// `/proc/self/auxv` cannot be opened, which is the case for the sandbox
/// network broker on RHEL 9 nodes (#6069). `sysconf(_SC_CLK_TCK)` is the
/// conversion `/proc/<pid>/stat` documents its fields against and cannot
/// fail on Linux, but degrade to the ABI constant anyway rather than risk a
/// panic on an identity path.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn clock_ticks_per_second() -> u64 {
    // SAFETY: `sysconf` takes a read-only selector and returns a scalar.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    match u64::try_from(ticks) {
        Ok(ticks) if ticks > 0 => ticks,
        _ => PROCFS_CLOCK_TICKS_PER_SECOND,
    }
}

#[cfg(target_os = "linux")]
fn resolve_executable<'a>(
    snapshot: &ProcessSnapshot,
    cache: &Mutex<HashMap<ExecutableCacheKey, Sha256Digest>>,
    hash_slots: &'a HashSlots,
    slot_holds: &mut Vec<SlotHold<'a>>,
    pending: &mut HashMap<ExecutableCacheKey, Sha256Digest>,
) -> Result<ExecutableIdentity, ResolveError> {
    let key = snapshot.executable_cache_key();
    let known = pending
        .get(&key)
        .copied()
        .or_else(|| cached_executable_digest(cache, key));
    let digest = if let Some(digest) = known {
        digest
    } else {
        let digest = hash_once(hash_slots, slot_holds, cache, key, || {
            hash_executable(snapshot.pid, &mut reopen_executable(snapshot)?)
        })?;
        pending.insert(key, digest);
        digest
    };
    Ok(ExecutableIdentity {
        path: snapshot.binary_path.clone(),
        digest: Some(digest),
    })
}

/// Hash the executable named by `key` at most once across overlapping
/// resolves, while other executables hash in parallel. The slot stays
/// available while any caller holds it in `slot_holds`, so callers reuse its
/// digest until their resolves publish or fail.
///
/// A shared digest is unvalidated: every caller keeps it pending until its own
/// process snapshots validate, which detects a file changed during the hash
/// because the change also changes the metadata in `key`. A failed hash leaves
/// the slot empty, so the next waiter hashes itself.
#[cfg(target_os = "linux")]
fn hash_once<'a>(
    hash_slots: &'a HashSlots,
    slot_holds: &mut Vec<SlotHold<'a>>,
    cache: &Mutex<HashMap<ExecutableCacheKey, Sha256Digest>>,
    key: ExecutableCacheKey,
    hash: impl FnOnce() -> Result<Sha256Digest, ResolveError>,
) -> Result<Sha256Digest, ResolveError> {
    let slot = {
        let mut slots = hash_slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = slots.entry(key).or_default();
        slot.holders += 1;
        Arc::clone(&slot.digest)
    };
    slot_holds.push(SlotHold {
        slots: hash_slots,
        key,
    });
    let mut shared = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let known = shared.or_else(|| cached_executable_digest(cache, key));
    known.map_or_else(|| hash().inspect(|digest| *shared = Some(*digest)), Ok)
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
struct ProcessSnapshot {
    pid: u32,
    thread_group: u32,
    parent_pid: u32,
    binary_path: std::path::PathBuf,
    executable_device: u64,
    executable_inode: u64,
    executable_size: u64,
    executable_mtime: i64,
    executable_mtime_nsec: i64,
    executable_ctime: i64,
    executable_ctime_nsec: i64,
    start_time: u64,
    cmdline: Vec<u8>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ExecutableCacheKey {
    device: u64,
    inode: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[cfg(target_os = "linux")]
impl ExecutableCacheKey {
    fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;

        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

#[cfg(target_os = "linux")]
impl ProcessSnapshot {
    fn executable_cache_key(&self) -> ExecutableCacheKey {
        ExecutableCacheKey {
            device: self.executable_device,
            inode: self.executable_inode,
            size: self.executable_size,
            mtime: self.executable_mtime,
            mtime_nsec: self.executable_mtime_nsec,
            ctime: self.executable_ctime,
            ctime_nsec: self.executable_ctime_nsec,
        }
    }
}

#[cfg(target_os = "linux")]
fn cached_executable_digest(
    cache: &Mutex<HashMap<ExecutableCacheKey, Sha256Digest>>,
    key: ExecutableCacheKey,
) -> Option<Sha256Digest> {
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
}

#[cfg(target_os = "linux")]
fn cache_executable_digest(
    cache: &Mutex<HashMap<ExecutableCacheKey, Sha256Digest>>,
    key: ExecutableCacheKey,
    digest: Sha256Digest,
) {
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() >= EXECUTABLE_DIGEST_CACHE_CAPACITY {
        // Evict a single arbitrary entry: clearing the whole cache would
        // force a rehash of every live executable after one capacity crossing.
        if let Some(evict) = cache.keys().next().copied() {
            cache.remove(&evict);
        }
    }
    cache.insert(key, digest);
}

#[cfg(target_os = "linux")]
fn capture_process_snapshot(pid: u32) -> Result<ProcessSnapshot, ResolveError> {
    use std::os::unix::fs::MetadataExt as _;

    let path = format!("/proc/{pid}/exe");
    let binary_path = executable_path(pid)?;
    let metadata = std::fs::metadata(&path)
        .map_err(|error| ResolveError::Failed(format!("stat {path}: {error}")))?;
    let (parent_pid, start_time) = process_stat(pid)?;
    let snapshot = ProcessSnapshot {
        pid,
        thread_group: thread_group_id(pid)?,
        parent_pid,
        binary_path,
        executable_device: metadata.dev(),
        executable_inode: metadata.ino(),
        executable_size: metadata.size(),
        executable_mtime: metadata.mtime(),
        executable_mtime_nsec: metadata.mtime_nsec(),
        executable_ctime: metadata.ctime(),
        executable_ctime_nsec: metadata.ctime_nsec(),
        start_time,
        cmdline: read_process_cmdline(pid)?,
    };
    validate_process_snapshot(pid, &snapshot)?;
    Ok(snapshot)
}

/// Open `snapshot`'s executable for hashing, failing if the process now runs
/// a different executable than the one captured.
#[cfg(target_os = "linux")]
fn reopen_executable(snapshot: &ProcessSnapshot) -> Result<std::fs::File, ResolveError> {
    let pid = snapshot.pid;
    let path = format!("/proc/{pid}/exe");
    let executable = std::fs::File::open(&path)
        .map_err(|error| ResolveError::Failed(format!("open {path}: {error}")))?;
    let metadata = executable
        .metadata()
        .map_err(|error| ResolveError::Failed(format!("stat {path}: {error}")))?;
    if ExecutableCacheKey::of(&metadata) != snapshot.executable_cache_key() {
        return Err(ResolveError::Failed(format!(
            "process {pid} changed while its executable identity was collected"
        )));
    }
    Ok(executable)
}

#[cfg(target_os = "linux")]
fn validate_process_snapshot(pid: u32, expected: &ProcessSnapshot) -> Result<(), ResolveError> {
    use std::os::unix::fs::MetadataExt as _;

    let path = format!("/proc/{pid}/exe");
    let metadata = std::fs::metadata(&path)
        .map_err(|error| ResolveError::Failed(format!("stat {path}: {error}")))?;
    let (parent_pid, start_time) = process_stat(pid)?;
    let current = ProcessSnapshot {
        pid,
        thread_group: thread_group_id(pid)?,
        parent_pid,
        binary_path: executable_path(pid)?,
        executable_device: metadata.dev(),
        executable_inode: metadata.ino(),
        executable_size: metadata.size(),
        executable_mtime: metadata.mtime(),
        executable_mtime_nsec: metadata.mtime_nsec(),
        executable_ctime: metadata.ctime(),
        executable_ctime_nsec: metadata.ctime_nsec(),
        start_time,
        cmdline: read_process_cmdline(pid)?,
    };
    if &current == expected {
        Ok(())
    } else {
        Err(ResolveError::Failed(format!(
            "process {pid} changed while its executable identity was collected"
        )))
    }
}

#[cfg(target_os = "linux")]
fn process_stat(pid: u32) -> Result<(u32, u64), ResolveError> {
    let path = format!("/proc/{pid}/stat");
    let stat = std::fs::read_to_string(&path)
        .map_err(|error| ResolveError::Failed(format!("read {path}: {error}")))?;
    let fields = stat
        .rsplit_once(") ")
        .map(|(_, fields)| fields)
        .ok_or_else(|| ResolveError::Failed(format!("parse {path}: missing command field")))?;
    let mut fields = fields.split_whitespace();
    let _state = fields.next();
    let parent_pid = fields
        .next()
        .ok_or_else(|| ResolveError::Failed(format!("parse {path}: missing parent PID")))?
        .parse()
        .map_err(|error| ResolveError::Failed(format!("parse {path} parent PID: {error}")))?;
    let start_time = fields
        .nth(17)
        .ok_or_else(|| ResolveError::Failed(format!("parse {path}: missing start time")))?
        .parse()
        .map_err(|error| ResolveError::Failed(format!("parse {path} start time: {error}")))?;
    Ok((parent_pid, start_time))
}

#[cfg(target_os = "linux")]
fn read_process_cmdline(pid: u32) -> Result<Vec<u8>, ResolveError> {
    use std::io::Read as _;

    let path = format!("/proc/{pid}/cmdline");
    let file = std::fs::File::open(&path)
        // Keep the message prefix std::fs::read produced, so denial-path
        // strings downstream stay byte-identical.
        .map_err(|error| ResolveError::Failed(format!("read {path}: {error}")))?;
    // Reading one byte past the limit makes the truncation predicate exact:
    // a cmdline of exactly CMDLINE_READ_LIMIT bytes is kept whole.
    let mut buffer = Vec::new();
    file.take(CMDLINE_READ_LIMIT as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|error| ResolveError::Failed(format!("read {path}: {error}")))?;
    Ok(cap_cmdline(buffer))
}

#[cfg(target_os = "linux")]
fn cap_cmdline(mut buffer: Vec<u8>) -> Vec<u8> {
    if buffer.len() <= CMDLINE_READ_LIMIT {
        return buffer;
    }
    buffer.truncate(CMDLINE_READ_LIMIT);
    // Drop the last argument whether it is partial or happens to end exactly
    // at the cap: a truncated fragment must not reach cmdline_absolute_paths,
    // and diagnostic-only data does not justify boundary-case recovery.
    if buffer.last().is_some_and(|byte| *byte == 0) {
        buffer.pop();
    }
    match buffer.iter().rposition(|byte| *byte == 0) {
        Some(index) => buffer.truncate(index + 1),
        None => buffer.clear(),
    }
    buffer
}

#[cfg(target_os = "linux")]
fn executable_path(pid: u32) -> Result<std::path::PathBuf, ResolveError> {
    use std::ffi::OsString;
    use std::io::ErrorKind;
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    const DELETED_SUFFIX: &[u8] = b" (deleted)";

    let link = format!("/proc/{pid}/exe");
    let target = std::fs::read_link(&link)
        .map_err(|error| ResolveError::Failed(format!("read {link}: {error}")))?;
    let target_missing =
        matches!(std::fs::metadata(&target), Err(error) if error.kind() == ErrorKind::NotFound);
    let bytes = target.as_os_str().as_bytes();

    if target_missing && bytes.ends_with(DELETED_SUFFIX) {
        let stripped = bytes[..bytes.len() - DELETED_SUFFIX.len()].to_vec();
        return Ok(std::path::PathBuf::from(OsString::from_vec(stripped)));
    }

    Ok(target)
}

#[cfg(target_os = "linux")]
// Stack buffer by design: no heap allocation per cache miss. The array is
// zeroed on each call, a negligible cost next to hashing the executable.
// The 64 KiB size exceeds clippy's 16 KiB large_stack_arrays default, which
// is far below every thread stack in this call path.
#[allow(clippy::large_stack_arrays)]
fn hash_executable(pid: u32, executable: &mut std::fs::File) -> Result<Sha256Digest, ResolveError> {
    use std::fmt::Write as _;
    use std::io::Read as _;

    let path = format!("/proc/{pid}/exe");
    let crypto_error = |error| ResolveError::Failed(format!("hash executable: {error}"));
    let mut digest = openshell_crypto::sha256_digest().map_err(crypto_error)?;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let length = executable
            .read(&mut buffer)
            .map_err(|error| ResolveError::Failed(format!("hash {path}: {error}")))?;
        if length == 0 {
            break;
        }
        digest.update(&buffer[..length]).map_err(crypto_error)?;
    }
    let bytes = digest.finish().map_err(crypto_error)?;
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
    }
    hex.parse()
}

#[cfg(target_os = "linux")]
fn collect_ancestor_processes(
    process: &ProcessSnapshot,
    ancestor_root: Option<u32>,
) -> Result<Vec<ProcessSnapshot>, ResolveError> {
    const MAX_DEPTH: usize = 64;

    // A thread of the root process has the root's ancestry.
    if ancestor_root == Some(process.thread_group) {
        return Ok(Vec::new());
    }

    let mut ancestors: Vec<ProcessSnapshot> = Vec::new();
    let mut parent = process.parent_pid;
    for _ in 0..MAX_DEPTH {
        if parent == 0 || ancestors.iter().any(|current| current.pid == parent) {
            break;
        }

        // PID 1 is host or guest init rather than workload ancestry unless it
        // is the explicitly supplied process-tree root.
        if parent == 1 && ancestor_root != Some(1) {
            break;
        }

        let snapshot = capture_process_snapshot(parent)?;
        let next_parent = snapshot.parent_pid;
        ancestors.push(snapshot);
        if ancestor_root == Some(parent) || parent == 1 {
            break;
        }
        parent = next_parent;
    }
    Ok(ancestors)
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default, PartialEq, Eq)]
struct ProcessStatus {
    ppid: Option<u32>,
    innermost_nspid: Option<u32>,
}

#[cfg(target_os = "linux")]
fn read_process_status(pid: u32) -> Option<ProcessStatus> {
    let path = format!("/proc/{pid}/status");
    Some(parse_process_status(&std::fs::read_to_string(path).ok()?))
}

#[cfg(target_os = "linux")]
fn parse_process_status(status: &str) -> ProcessStatus {
    let mut parsed = ProcessStatus::default();
    for line in status.lines() {
        match line.split_once(':') {
            Some(("PPid", value)) => parsed.ppid = value.trim().parse().ok(),
            Some(("NSpid", value)) => {
                parsed.innermost_nspid = value
                    .split_whitespace()
                    .next_back()
                    .and_then(|nspid| nspid.parse().ok());
            }
            _ => {}
        }
    }
    parsed
}

#[cfg(target_os = "linux")]
fn nested_pid_namespace_init(pid: u32) -> Option<u32> {
    const MAX_DEPTH: usize = 64;

    let mut current = pid;
    for _ in 0..MAX_DEPTH {
        // One status read per hop carries both the namespace PID check and
        // the parent PID for the next hop.
        let status = read_process_status(current)?;
        if status.innermost_nspid == Some(1) {
            // Host PID 1 is outside every workload. A nested namespace init
            // has a distinct host PID and is a valid workload ancestry root.
            return (current != 1).then_some(current);
        }
        current = status
            .ppid
            .filter(|parent| *parent > 0 && *parent != current)?;
    }
    None
}

#[cfg(target_os = "linux")]
fn cmdline_absolute_paths(cmdline: &[u8]) -> Vec<std::path::PathBuf> {
    cmdline
        .split(|byte| *byte == 0)
        .filter(|argument| argument.first() == Some(&b'/'))
        .map(|argument| std::path::PathBuf::from(String::from_utf8_lossy(argument).into_owned()))
        .collect()
}

#[cfg(target_os = "linux")]
fn collect_cmdline_paths<'a>(
    own_cmdline: &'a [u8],
    ancestor_cmdlines: impl Iterator<Item = &'a [u8]>,
    excluded_paths: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    // Insertion order is load-bearing: consumers compare the collected
    // vectors wholesale, so the own cmdline comes first and ancestors follow
    // nearest-first. The excluded-paths scan stays a bounded linear check
    // over binary paths only. Candidates stream one cmdline at a time, and a
    // PathBuf is cloned only for unique survivors, never for duplicates or
    // excluded paths.
    let mut paths = Vec::new();
    let mut seen_paths: HashSet<std::path::PathBuf> = HashSet::new();
    for cmdline in std::iter::once(own_cmdline).chain(ancestor_cmdlines) {
        for path in cmdline_absolute_paths(cmdline) {
            if excluded_paths.contains(&path) || seen_paths.contains(&path) {
                continue;
            }
            seen_paths.insert(path.clone());
            paths.push(path);
        }
    }
    paths
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const IDENTITY_HELPER_READY: &str = "identity helper ready\n";

    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolver_cache_is_owned_and_only_explicit_clones_share_it() {
        let pid = std::process::id();
        let first = ProcfsIdentityResolver::for_process_tree(pid);
        let shared = first.clone();
        let separate = ProcfsIdentityResolver::for_process_tree(pid);
        assert!(Arc::ptr_eq(&first.cache, &shared.cache));
        assert!(!Arc::ptr_eq(&first.cache, &separate.cache));
        first.resolve(pid).unwrap();
        assert!(!shared.cache.lock().unwrap().is_empty());
        assert!(separate.cache.lock().unwrap().is_empty());
    }

    #[test]
    fn resolves_current_process_from_live_executable() {
        let pid = std::process::id();
        let identity = ProcfsIdentityResolver::for_process_tree(pid)
            .resolve(pid)
            .expect("resolve current process");

        assert!(identity.executable.path.is_absolute());
        assert!(identity.executable.digest.is_some());
    }

    #[test]
    #[ignore = "subprocess fixture for executable identity tests"]
    fn identity_helper_process() {
        let mut stdout = std::io::stdout();
        std::io::Write::write_all(&mut stdout, IDENTITY_HELPER_READY.as_bytes())
            .expect("signal helper readiness");
        std::io::Write::flush(&mut stdout).expect("flush helper readiness");

        // Stay alive until the parent closes stdin or ChildGuard terminates us.
        let _ = std::io::Read::read(&mut std::io::stdin(), &mut [0_u8]);
    }

    /// Spawns `identity_helper_process` with optional extra argv entries and
    /// waits for its readiness signal. Only the spawn itself reports errors:
    /// callers decide how to react (the long-cmdline test skips on E2BIG).
    fn spawn_identity_helper(extra_args: &[String]) -> std::io::Result<ChildGuard> {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::identity_helper_process"])
            .args(extra_args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        let mut child_stdout = std::io::BufReader::new(child.stdout.take().expect("child stdout"));
        let mut line = String::new();
        // Wait until the helper has entered the test before taking the
        // fail-closed procfs snapshot of the newly spawned process.
        loop {
            line.clear();
            let bytes_read = std::io::BufRead::read_line(&mut child_stdout, &mut line)
                .expect("read child readiness");
            assert_ne!(bytes_read, 0, "child exited before signaling readiness");
            if line == IDENTITY_HELPER_READY {
                break;
            }
        }
        Ok(ChildGuard(child))
    }

    #[test]
    fn resolves_child_and_hashes_ancestor_chain() {
        let parent_pid = std::process::id();
        let child = spawn_identity_helper(&[]).expect("spawn child");

        let identity = ProcfsIdentityResolver::for_process_tree(parent_pid)
            .resolve(child.0.id())
            .expect("resolve child identity");

        assert!(identity.executable.path.is_absolute());
        assert!(identity.executable.digest.is_some());
        let parent = identity.ancestors.last().expect("process-tree root");
        assert_eq!(parent.path, std::env::current_exe().unwrap());
        assert!(parent.digest.is_some());
    }

    #[test]
    fn process_that_execs_after_capture_is_not_hashed() {
        let mut process = std::process::Command::new("sh")
            .args(["-c", "read _; exec sleep 1000"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let mut stdin = process.stdin.take().expect("sh stdin");
        let process = ChildGuard(process);
        let pid = process.0.id();
        let snapshot = capture_process_snapshot(pid).unwrap();

        // Stands in for an ancestor that execs while an earlier process in
        // its chain is still hashing.
        std::io::Write::write_all(&mut stdin, b"\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::fs::read_link(format!("/proc/{pid}/exe")).ok().as_ref()
            == Some(&snapshot.binary_path)
        {
            assert!(std::time::Instant::now() < deadline, "sh did not exec");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());
        let mut slot_holds = Vec::new();
        let mut pending = HashMap::new();
        let error = resolve_executable(
            &snapshot,
            &cache,
            &hash_slots,
            &mut slot_holds,
            &mut pending,
        )
        .unwrap_err();
        assert!(
            matches!(&error, ResolveError::Failed(message) if message.contains("changed")),
            "{error:?}"
        );
        assert!(pending.is_empty());
    }

    #[test]
    fn executable_is_hashed_once_per_resolution() {
        let pid = std::process::id();
        let snapshot = capture_process_snapshot(pid).unwrap();
        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());
        let mut slot_holds = Vec::new();
        let mut pending = HashMap::new();

        let hashed = resolve_executable(
            &snapshot,
            &cache,
            &hash_slots,
            &mut slot_holds,
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending.len(), 1);

        // A sentinel proves a pending digest is reused instead of rehashed.
        let sentinel: Sha256Digest = "ab".repeat(32).parse().unwrap();
        assert_ne!(hashed.digest, Some(sentinel));
        pending.insert(snapshot.executable_cache_key(), sentinel);
        let reused = resolve_executable(
            &snapshot,
            &cache,
            &hash_slots,
            &mut slot_holds,
            &mut pending,
        )
        .unwrap();
        assert_eq!(reused.digest, Some(sentinel));
        assert!(cache.lock().unwrap().is_empty());
        assert_eq!(slot_holds.len(), 1);
        drop(slot_holds);
        assert!(hash_slots.lock().unwrap().is_empty());
    }

    #[test]
    fn concurrent_callers_hash_one_executable_once() {
        const CALLERS: usize = 8;
        let digest: Sha256Digest = "ab".repeat(32).parse().unwrap();
        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());
        let hashes = std::sync::atomic::AtomicUsize::new(0);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);

        std::thread::scope(|scope| {
            let callers = (0..CALLERS)
                .map(|_| {
                    let started_tx = started_tx.clone();
                    let (cache, hash_slots, hashes, release_rx) =
                        (&cache, &hash_slots, &hashes, &release_rx);
                    scope.spawn(move || {
                        let mut slot_holds = Vec::new();
                        hash_once(
                            hash_slots,
                            &mut slot_holds,
                            cache,
                            synthetic_cache_key(7),
                            || {
                                hashes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                started_tx.send(()).unwrap();
                                let _ = release_rx.lock().unwrap().recv();
                                Ok(digest)
                            },
                        )
                    })
                })
                .collect::<Vec<_>>();
            // Hold the first hash until every caller has joined its slot.
            started_rx.recv().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while hash_slots.lock().unwrap()[&synthetic_cache_key(7)].holders < CALLERS {
                assert!(std::time::Instant::now() < deadline, "callers never joined");
                std::thread::yield_now();
            }
            drop(release_tx);
            for caller in callers {
                assert_eq!(caller.join().unwrap().unwrap(), digest);
            }
        });

        assert_eq!(hashes.load(std::sync::atomic::Ordering::SeqCst), 1);
        // The unvalidated digest stays out of the shared cache.
        assert!(cache.lock().unwrap().is_empty());
        assert!(hash_slots.lock().unwrap().is_empty());
    }

    #[test]
    fn different_executables_hash_in_parallel() {
        let digest: Sha256Digest = "ab".repeat(32).parse().unwrap();
        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());
        let (first_tx, first_rx) = std::sync::mpsc::channel();
        let (second_tx, second_rx) = std::sync::mpsc::channel();
        let timeout = std::time::Duration::from_secs(10);

        // Each hash finishes only once the other has started, so serialized
        // hashing would time out.
        std::thread::scope(|scope| {
            let (cache, hash_slots) = (&cache, &hash_slots);
            let first = scope.spawn(move || {
                hash_once(
                    hash_slots,
                    &mut Vec::new(),
                    cache,
                    synthetic_cache_key(1),
                    || {
                        first_tx.send(()).unwrap();
                        second_rx.recv_timeout(timeout).unwrap();
                        Ok(digest)
                    },
                )
            });
            let second = scope.spawn(move || {
                hash_once(
                    hash_slots,
                    &mut Vec::new(),
                    cache,
                    synthetic_cache_key(2),
                    || {
                        second_tx.send(()).unwrap();
                        first_rx.recv_timeout(timeout).unwrap();
                        Ok(digest)
                    },
                )
            });
            assert_eq!(first.join().unwrap().unwrap(), digest);
            assert_eq!(second.join().unwrap().unwrap(), digest);
        });
        assert!(hash_slots.lock().unwrap().is_empty());
    }

    #[test]
    fn hash_is_reused_until_its_resolve_publishes() {
        let digest: Sha256Digest = "ab".repeat(32).parse().unwrap();
        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());
        let key = synthetic_cache_key(5);

        // The first resolve has hashed but not yet published to the cache.
        let mut first_holds = Vec::new();
        let first = hash_once(&hash_slots, &mut first_holds, &cache, key, || Ok(digest));
        assert_eq!(first.unwrap(), digest);
        let mut second_holds = Vec::new();
        let second = hash_once(&hash_slots, &mut second_holds, &cache, key, || {
            panic!("an overlapping resolve must reuse the unpublished hash")
        });
        assert_eq!(second.unwrap(), digest);
        assert!(cache.lock().unwrap().is_empty());

        // The slot lives until the last holder's resolve finishes.
        drop(first_holds);
        assert!(hash_slots.lock().unwrap().contains_key(&key));
        drop(second_holds);
        assert!(hash_slots.lock().unwrap().is_empty());
    }

    #[test]
    fn panicking_hash_releases_its_slot() {
        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut slot_holds = Vec::new();
            hash_once(
                &hash_slots,
                &mut slot_holds,
                &cache,
                synthetic_cache_key(6),
                || panic!("hash failed"),
            )
        }));
        assert!(panicked.is_err());
        assert!(hash_slots.lock().unwrap().is_empty());
    }

    #[test]
    fn failed_hash_is_retried_by_the_next_caller() {
        let digest: Sha256Digest = "ab".repeat(32).parse().unwrap();
        let cache = Mutex::new(HashMap::new());
        let hash_slots = Mutex::new(HashMap::new());
        let key = synthetic_cache_key(3);

        let mut failed_holds = Vec::new();
        let failed = hash_once(&hash_slots, &mut failed_holds, &cache, key, || {
            Err(ResolveError::Failed("read failed".to_string()))
        });
        assert!(matches!(failed, Err(ResolveError::Failed(message)) if message == "read failed"));

        let retried = hash_once(&hash_slots, &mut Vec::new(), &cache, key, || Ok(digest));
        assert_eq!(retried.unwrap(), digest);
        drop(failed_holds);
        assert!(hash_slots.lock().unwrap().is_empty());
    }

    #[test]
    fn hash_once_reuses_a_digest_cached_while_waiting() {
        let cached: Sha256Digest = "cd".repeat(32).parse().unwrap();
        let cache = Mutex::new(HashMap::from([(synthetic_cache_key(4), cached)]));
        let hash_slots = Mutex::new(HashMap::new());

        let digest = hash_once(
            &hash_slots,
            &mut Vec::new(),
            &cache,
            synthetic_cache_key(4),
            || panic!("a cached executable must not be rehashed"),
        );
        assert_eq!(digest.unwrap(), cached);
    }

    #[test]
    fn hash_executable_matches_one_shot_sha256_over_the_same_file() {
        let current_exe = std::env::current_exe().unwrap();
        let mut executable = std::fs::File::open(&current_exe).unwrap();

        let streamed = hash_executable(std::process::id(), &mut executable).unwrap();
        let one_shot = openshell_crypto::sha256(&std::fs::read(&current_exe).unwrap()).unwrap();

        assert_eq!(streamed.as_bytes(), &one_shot);
    }

    #[test]
    fn cache_executable_digest_evicts_one_entry_at_capacity() {
        let sentinel: Sha256Digest = "ab".repeat(32).parse().unwrap();
        let cache = Mutex::new(HashMap::new());
        for index in 0..EXECUTABLE_DIGEST_CACHE_CAPACITY as u64 {
            cache_executable_digest(&cache, synthetic_cache_key(index), sentinel);
        }
        assert_eq!(
            cache.lock().unwrap().len(),
            EXECUTABLE_DIGEST_CACHE_CAPACITY
        );

        let newest_key = synthetic_cache_key(EXECUTABLE_DIGEST_CACHE_CAPACITY as u64);
        let newest_sentinel: Sha256Digest = "cd".repeat(32).parse().unwrap();
        cache_executable_digest(&cache, newest_key, newest_sentinel);

        // Crossing the capacity evicts exactly one entry, not the whole cache.
        // Which entry drops is arbitrary, so only the size and the newest
        // mapping are asserted.
        let cache = cache.lock().unwrap();
        assert_eq!(cache.len(), EXECUTABLE_DIGEST_CACHE_CAPACITY);
        assert_eq!(cache.get(&newest_key), Some(&newest_sentinel));
    }

    #[test]
    fn identity_names_the_process_that_owns_a_thread() {
        let pid = std::process::id();
        let resolver = ProcfsIdentityResolver::for_process_tree(pid);
        let leader = resolver
            .resolve(pid)
            .expect("resolve leader")
            .process
            .expect("leader process");

        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let link = std::fs::read_link("/proc/thread-self").expect("read thread-self");
            let tid: u32 = link
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.parse().ok())
                .expect("thread ID");
            tid_tx.send(tid).unwrap();
            let _ = done_rx.recv();
        });
        let tid = tid_rx.recv().unwrap();
        let from_thread = resolver.resolve(tid).expect("resolve thread");
        done_tx.send(()).unwrap();
        thread.join().unwrap();

        assert_ne!(tid, pid);
        assert!(from_thread.ancestors.is_empty());
        assert_eq!(from_thread.process, Some(leader));
        assert_eq!(leader.pid, pid);
        assert_eq!(leader.parent_pid, std::os::unix::process::parent_id());
        let now_ms = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        // btime has one-second resolution.
        assert!(leader.start_time_ms <= now_ms + 1_000);
        assert!(now_ms - leader.start_time_ms < 600_000);
    }

    #[test]
    fn observed_process_matches_the_resolved_identity() {
        let pid = std::process::id();
        let resolved = ProcfsIdentityResolver::for_process_tree(pid)
            .resolve(pid)
            .expect("resolve")
            .process;
        assert!(resolved.is_some());
        assert_eq!(observe_process(pid), resolved);
        assert_eq!(observe_process(u32::MAX), None);
    }

    #[test]
    fn process_tree_root_does_not_escape_into_host_ancestry() {
        let pid = std::process::id();
        let identity = ProcfsIdentityResolver::for_process_tree(pid)
            .resolve(pid)
            .expect("resolve process-tree root");

        assert!(identity.ancestors.is_empty());
    }

    fn synthetic_cache_key(index: u64) -> ExecutableCacheKey {
        ExecutableCacheKey {
            device: 1,
            inode: index,
            size: 1,
            mtime: 0,
            mtime_nsec: 0,
            ctime: 0,
            ctime_nsec: 0,
        }
    }

    #[test]
    fn resolves_child_with_cmdline_beyond_the_read_limit() {
        // The kernel caps a single argument at a size that already reaches
        // the whole-cmdline cap, so one oversized argument fails spawn with
        // E2BIG before the child ever runs. The cmdline is instead pushed
        // past CMDLINE_READ_LIMIT with several arguments that each stay under
        // the per-argument limit. Separately, the whole argv+env list is
        // capped at RLIMIT_STACK/4, so a host with a small stack limit can
        // still reject the filler list with E2BIG; that skips the test
        // instead of failing it.
        let filler = "x".repeat(64 * 1024);
        let fillers = [filler.clone(), filler.clone(), filler];
        let parent_pid = std::process::id();
        let child = match spawn_identity_helper(&fillers) {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::ArgumentListTooLong => {
                eprintln!(
                    "skipping: host argv+env limit (RLIMIT_STACK/4) too small for the filler arguments"
                );
                return;
            }
            Err(error) => panic!("spawn child: {error}"),
        };

        let identity = ProcfsIdentityResolver::for_process_tree(parent_pid)
            .resolve(child.0.id())
            .expect("resolve child identity");
        assert!(identity.executable.digest.is_some());

        let cmdline = read_process_cmdline(child.0.id()).expect("read capped cmdline");
        assert!(cmdline.len() <= CMDLINE_READ_LIMIT);
        // The capped cmdline ends on an argument boundary, not mid-argument.
        assert_eq!(cmdline.last(), Some(&0));
        // Every surviving filler argument is complete: the argv prefix
        // (executable path plus harness flags) is far below one filler, so
        // the cut lands inside the second filler and only the first one,
        // which ends before the cap, survives whole.
        let complete_fillers = cmdline
            .split(|byte| *byte == 0)
            .filter(|argument| !argument.is_empty() && argument.iter().all(|byte| *byte == b'x'))
            .count();
        assert_eq!(complete_fillers, 1);
    }

    #[test]
    fn cap_cmdline_keeps_cmdline_at_the_limit_whole() {
        let mut buffer = b"/bin/one\0".to_vec();
        buffer.extend(vec![b'a'; CMDLINE_READ_LIMIT - buffer.len() - 1]);
        buffer.push(0);
        assert_eq!(buffer.len(), CMDLINE_READ_LIMIT);

        assert_eq!(cap_cmdline(buffer.clone()), buffer);
    }

    #[test]
    fn cap_cmdline_truncates_over_limit_cmdline_and_drops_last_argument() {
        let mut buffer = b"/bin/one\0".to_vec();
        buffer.extend(vec![b'a'; CMDLINE_READ_LIMIT - buffer.len() - 1]);
        buffer.push(0);
        buffer.push(b'x');
        assert_eq!(buffer.len(), CMDLINE_READ_LIMIT + 1);

        assert_eq!(cap_cmdline(buffer), b"/bin/one\0");
    }

    #[test]
    fn cap_cmdline_drops_argument_terminated_at_the_cut_point() {
        // The NUL terminating the second argument is the last byte of the
        // cut region: the argument is complete, but the cap deliberately
        // drops it rather than recover boundary-case arguments.
        let mut buffer = b"/bin/one\0".to_vec();
        buffer.extend(vec![b'a'; CMDLINE_READ_LIMIT - buffer.len() - 1]);
        buffer.push(0);
        buffer.extend(b"/bin/two\0");
        assert!(buffer.len() > CMDLINE_READ_LIMIT);

        assert_eq!(cap_cmdline(buffer), b"/bin/one\0");
    }

    #[test]
    fn cap_cmdline_drops_sole_argument_over_the_limit_entirely() {
        let buffer = vec![b'a'; CMDLINE_READ_LIMIT + 1];

        assert_eq!(cap_cmdline(buffer), Vec::<u8>::new());
    }

    #[test]
    fn cap_cmdline_passes_short_cmdlines_through() {
        let without_trailing_nul = b"/bin/one\0/bin/two".to_vec();
        assert_eq!(
            cap_cmdline(without_trailing_nul.clone()),
            without_trailing_nul
        );

        assert_eq!(cap_cmdline(Vec::new()), Vec::<u8>::new());
    }

    #[test]
    fn read_process_cmdline_maps_a_missing_process_to_a_read_error() {
        // u32::MAX - 1 is beyond the kernel PID ceiling, so reading
        // /proc/<pid>/cmdline fails. The message prefix must match what
        // std::fs::read produced, since the string reaches identity-source
        // denial paths downstream.
        let pid = u32::MAX - 1;
        match read_process_cmdline(pid) {
            Err(ResolveError::Failed(message)) => {
                let expected = format!("read /proc/{pid}/cmdline: ");
                assert!(
                    message.starts_with(&expected),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected a failed cmdline read, got {other:?}"),
        }
    }

    #[test]
    fn parse_process_status_reads_ppid_and_innermost_nspid() {
        let status = "Name:\tbash\nUmask:\t0022\nState:\tS\nPPid:\t1234\n\
                      NSpid:\t5678\t9\n";
        let parsed = parse_process_status(status);
        assert_eq!(parsed.ppid, Some(1234));
        // The last NSpid field is the innermost namespace PID.
        assert_eq!(parsed.innermost_nspid, Some(9));
    }

    #[test]
    fn parse_process_status_keeps_a_zero_ppid_distinct_from_a_missing_one() {
        // Some(0) vs None is load-bearing: the ancestry walk's `parent > 0`
        // termination filter relies on a present-but-zero PPid being Some.
        let parsed = parse_process_status("Name:\tkthreadd\nPPid:\t0\nNSpid:\t2\n");
        assert_eq!(parsed.ppid, Some(0));
        assert_eq!(parsed.innermost_nspid, Some(2));
    }

    #[test]
    fn parse_process_status_reports_missing_fields_as_none() {
        let parsed = parse_process_status("Name:\tbash\nState:\tS\n");
        assert_eq!(parsed.ppid, None);
        assert_eq!(parsed.innermost_nspid, None);
    }

    #[test]
    fn parse_process_status_reports_garbage_as_none() {
        let parsed = parse_process_status("");
        assert_eq!(parsed.ppid, None);
        assert_eq!(parsed.innermost_nspid, None);

        let parsed = parse_process_status("PPid:\tnot-a-pid\nNSpid:\talso not pids\n");
        assert_eq!(parsed.ppid, None);
        assert_eq!(parsed.innermost_nspid, None);
    }

    #[test]
    fn read_process_status_returns_none_for_a_missing_process() {
        // u32::MAX - 1 is beyond the kernel PID ceiling, so the status file
        // cannot be read and the namespace walk terminates on this hop.
        // parse_process_status alone never yields None: only the failed read
        // does, which keeps a garbage status distinct from an absent one.
        assert_eq!(read_process_status(u32::MAX - 1), None);
    }

    #[test]
    fn collect_cmdline_paths_preserves_order_and_deduplicates() {
        let own = b"/own/exe\0/usr/bin/dupe\0relative\0".to_vec();
        let ancestors = [
            b"/anc/one\0/usr/bin/dupe\0".to_vec(),
            b"/anc/one\0/anc/two\0".to_vec(),
        ];
        let excluded_paths = vec![std::path::PathBuf::from("/own/exe")];

        let paths =
            collect_cmdline_paths(&own, ancestors.iter().map(Vec::as_slice), &excluded_paths);

        let expected = [
            std::path::PathBuf::from("/usr/bin/dupe"),
            std::path::PathBuf::from("/anc/one"),
            std::path::PathBuf::from("/anc/two"),
        ];
        assert_eq!(paths, expected);
    }

    #[test]
    fn clock_ticks_per_second_matches_linux_abi() {
        // `USER_HZ` is 100 on every Linux ABI, which is also the fallback
        // value, so sysconf and the constant must agree.
        assert_eq!(clock_ticks_per_second(), PROCFS_CLOCK_TICKS_PER_SECOND);
        assert_eq!(clock_ticks_per_second(), 100);
    }

    #[test]
    fn start_time_ms_survives_unavailable_auxv() {
        // Regression test for #6069: with `PR_GET_AUXV` unavailable and
        // `/proc/self/auxv` unreadable, the old rustix-based tick lookup
        // panicked on the broker thread and every mediated connect() was
        // answered EIO. The child must resolve a start time instead.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "tests::auxv_denied_child",
                "--nocapture",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn auxv-denied child");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while child.try_wait().expect("poll auxv-denied child").is_none() {
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let result = child.wait_with_output().expect("reap child after deadline");
                panic!(
                    "auxv-denied child exceeded the 10-second deadline\n{}\n{}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let result = child.wait_with_output().expect("reap auxv-denied child");
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            result.status.success(),
            "auxv-denied child failed\n{stdout}\n{stderr}"
        );
        // The child reports whether it exercised the denial or skipped on an
        // unavailable control, so a vacuous pass cannot hide as a green test.
        // The marker is matched anywhere in a line because single-threaded
        // libtest output prefixes it with the test name.
        let sentinel = stdout
            .lines()
            .find(|line| line.contains("auxv-fixture:"))
            .unwrap_or_default();
        assert!(
            !sentinel.is_empty(),
            "auxv-denied child printed no fixture outcome\n{stdout}\n{stderr}"
        );
        eprintln!("{sentinel}");
    }

    /// Child half of [`start_time_ms_survives_unavailable_auxv`].
    ///
    /// Installs a Landlock ruleset that only leaves `/proc/stat` readable and
    /// a seccomp filter that answers `prctl(PR_GET_AUXV)` with `ENOSYS`,
    /// reproducing the kernel < 6.4 sandbox conditions from #6069, then
    /// resolves a start time. Landlock is the only way to make
    /// `/proc/self/auxv` unreadable while keeping `/proc/stat` readable, and
    /// seccomp is the only way to hide `PR_GET_AUXV` from a kernel >= 6.4,
    /// so the test is skipped when a control is unavailable (RHEL 9 kernels,
    /// for instance, ship without the Landlock LSM) and fails when a control
    /// is rejected or does not engage. The seccomp half is redundant on
    /// kernels < 6.4, which fail `PR_GET_AUXV` natively, so the test still
    /// runs there when only the filter is unavailable.
    #[test]
    #[ignore = "subprocess fixture for the auxv regression test"]
    fn auxv_denied_child() {
        if !auxv_denied::landlock_restrict_proc_reads_to_proc_stat().expect("enforce Landlock") {
            println!("auxv-fixture: skipped: Landlock unavailable");
            return;
        }
        // The denial must actually be established, or the fixture silently
        // degrades the regression test to a vacuous pass.
        assert!(
            std::fs::read("/proc/self/auxv").is_err(),
            "/proc/self/auxv stayed readable; the Landlock fixture did not engage"
        );
        if !auxv_denied::install_prctl_get_auxv_enosys().expect("install prctl ENOSYS filter")
            && auxv_denied::pr_get_auxv_is_served_natively()
        {
            println!("auxv-fixture: skipped: cannot hide PR_GET_AUXV on this kernel");
            return;
        }
        println!("auxv-fixture: exercised");
        let start = start_time_ms(100).expect("resolve start time without auxv");
        assert!(start > 0);
    }

    mod auxv_denied {
        //! Raw syscall fixtures for `auxv_denied_child`, local to the test
        //! binary so this crate keeps its small dependency surface.

        #![allow(unsafe_code)]

        use std::io;
        use std::mem::size_of;

        /// `PR_GET_AUXV`, `include/uapi/linux/prctl.h`, added in Linux 6.4
        /// (the option word spells `AUXV` in ASCII). Older kernels (RHEL 9
        /// runs 5.14) answer it with `EINVAL`.
        pub const PR_GET_AUXV: libc::c_int = 0x4155_5856;

        const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_JMP_JEQ_K: u16 = 0x15;
        const BPF_RET_K: u16 = 0x06;
        const SECCOMP_DATA_NR_OFFSET: u32 = 0;
        const SECCOMP_DATA_ARGS_OFFSET: u32 = 16;

        const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;
        const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;

        #[repr(C)]
        struct LandlockRulesetAttr {
            handled_access_fs: u64,
        }

        #[repr(C)]
        struct LandlockPathBeneathAttr {
            allowed_access: u64,
            parent_fd: libc::c_int,
        }

        const fn stmt(code: u16, value: u32) -> libc::sock_filter {
            libc::sock_filter {
                code,
                jt: 0,
                jf: 0,
                k: value,
            }
        }

        const fn jump(code: u16, value: u32, jt: u8, jf: u8) -> libc::sock_filter {
            libc::sock_filter {
                code,
                jt,
                jf,
                k: value,
            }
        }

        const fn errno(value: i32) -> libc::sock_filter {
            stmt(BPF_RET_K, SECCOMP_RET_ERRNO | value.cast_unsigned())
        }

        /// Answer `prctl(PR_GET_AUXV)` with `ENOSYS`, like a pre-6.4 kernel,
        /// and allow every other `prctl` use.
        ///
        /// Returns `Ok(false)`, like the Landlock fixture, when seccomp
        /// filtering itself is unavailable (`ENOSYS`), blocked by an outer
        /// profile (`EPERM`), or no-new-privileges cannot be set, so the
        /// caller can skip instead of fail. Any other error means the filter
        /// was rejected and is propagated.
        pub fn install_prctl_get_auxv_enosys() -> io::Result<bool> {
            if set_no_new_privileges().is_err() {
                eprintln!("skipping: cannot set no_new_privs for the seccomp filter");
                return Ok(false);
            }
            let prctl = u32::try_from(libc::SYS_prctl)
                .map_err(|_| io::Error::other("negative prctl syscall number"))?;
            // The option value fits in 32 bits, so matching either half of
            // the first argument covers both byte orders: the low word sits
            // at offset 16 on little-endian targets and at offset 20 on
            // big-endian ones.
            let instructions = [
                stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR_OFFSET),
                jump(BPF_JMP_JEQ_K, prctl, 0, 5),
                stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS_OFFSET),
                jump(BPF_JMP_JEQ_K, PR_GET_AUXV.cast_unsigned(), 2, 0),
                stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS_OFFSET + 4),
                jump(BPF_JMP_JEQ_K, PR_GET_AUXV.cast_unsigned(), 0, 1),
                errno(libc::ENOSYS),
                stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
            ];
            let mut program = libc::sock_fprog {
                len: u16::try_from(instructions.len()).expect("seccomp filter fits"),
                filter: instructions.as_ptr().cast_mut(),
            };
            // SAFETY: `program` references the instruction array for the
            // complete syscall; no TSYNC flag is used.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER,
                    0,
                    std::ptr::addr_of_mut!(program),
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::ENOSYS | libc::EPERM) => {
                        eprintln!("skipping: seccomp filtering is unavailable ({error})");
                        Ok(false)
                    }
                    _ => Err(error),
                }
            } else {
                Ok(true)
            }
        }

        /// Whether the running kernel serves `PR_GET_AUXV` natively, which
        /// only Linux >= 6.4 does. On older kernels `prctl(PR_GET_AUXV)`
        /// fails on its own, so the seccomp half of the fixture is
        /// redundant there.
        pub fn pr_get_auxv_is_served_natively() -> bool {
            let mut buffer = [0_u8; 1024];
            // SAFETY: `prctl` writes at most `buffer.len()` bytes into the
            // stack buffer passed as the second argument.
            let result = unsafe {
                libc::prctl(
                    PR_GET_AUXV,
                    buffer.as_mut_ptr().cast::<libc::c_void>(),
                    buffer.len(),
                    0,
                    0,
                )
            };
            result >= 0
        }

        fn set_no_new_privileges() -> io::Result<()> {
            // SAFETY: `PR_SET_NO_NEW_PRIVS` with a nonzero third argument
            // only affects privilege escalation on later exec.
            let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        /// Restrict file reads to `/proc/stat` (the `btime` source
        /// `start_time_ms` needs).
        ///
        /// Returns `Ok(false)` when Landlock is unavailable, so the caller
        /// can skip instead of fail: `ENOSYS` (kernel without Landlock),
        /// `EOPNOTSUPP` (built but not enabled), or `EPERM` (blocked by an
        /// outer seccomp profile). Any other error, including a rejected
        /// rule, is an enforcement failure and is propagated so the caller
        /// fails rather than passing vacuously.
        pub fn landlock_restrict_proc_reads_to_proc_stat() -> io::Result<bool> {
            if set_no_new_privileges().is_err() {
                eprintln!("skipping: cannot set no_new_privs for Landlock");
                return Ok(false);
            }
            let attr = LandlockRulesetAttr {
                handled_access_fs: LANDLOCK_ACCESS_FS_READ_FILE,
            };
            // SAFETY: `attr` is referenced for the syscall only; flags are
            // zero, so a ruleset fd is created instead of probing the ABI.
            let ruleset_fd = unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    std::ptr::addr_of!(attr),
                    size_of::<LandlockRulesetAttr>(),
                    0,
                )
            };
            if ruleset_fd < 0 {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM) => {
                        eprintln!("skipping: Landlock is unavailable ({error})");
                        Ok(false)
                    }
                    _ => Err(error),
                };
            }
            let ruleset_fd = libc::c_int::try_from(ruleset_fd).expect("ruleset fd fits in c_int");
            // SAFETY: the fd stays open for the lifetime of the child.
            let proc_stat =
                unsafe { libc::open(c"/proc/stat".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if proc_stat < 0 {
                let error = io::Error::last_os_error();
                // SAFETY: `ruleset_fd` is an open descriptor or -1 here;
                // closing a ruleset fd only detaches the ruleset.
                unsafe { libc::close(ruleset_fd) };
                // An outer sandbox that already denies `/proc/stat` cannot
                // host this fixture (and `start_time_ms` needs the file
                // anyway), so treat that like any other unavailability.
                if let Some(libc::EACCES | libc::EPERM | libc::ENOSYS) = error.raw_os_error() {
                    eprintln!("skipping: /proc/stat is unreadable ({error})");
                    return Ok(false);
                }
                eprintln!("cannot open /proc/stat for the Landlock rule: {error}");
                return Err(error);
            }
            let rule = LandlockPathBeneathAttr {
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE,
                parent_fd: proc_stat,
            };
            // SAFETY: `rule` is referenced for the syscall only. The
            // trailing flags argument must be zero and is passed explicitly:
            // a variadic syscall leaves unpassed argument registers
            // uninitialized, so the kernel would read garbage flags and
            // reject the rule with EINVAL.
            let added = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    libc::c_long::from(ruleset_fd),
                    libc::c_long::from(LANDLOCK_RULE_PATH_BENEATH),
                    std::ptr::addr_of!(rule),
                    0,
                )
            };
            // Snapshot the error before any other libc call can overwrite it.
            let added_error = (added < 0).then(io::Error::last_os_error);
            // SAFETY: closing a ruleset fd only detaches the already
            // enforced ruleset.
            let restricted = unsafe {
                libc::syscall(
                    libc::SYS_landlock_restrict_self,
                    libc::c_long::from(ruleset_fd),
                    0,
                )
            };
            let restricted_error = (restricted < 0).then(io::Error::last_os_error);
            // SAFETY: `ruleset_fd` is a valid open descriptor; closing it
            // after enforcement only detaches the ruleset.
            unsafe { libc::close(ruleset_fd) };
            if let Some(error) = added_error.or(restricted_error) {
                eprintln!("cannot enforce the Landlock ruleset: {error}");
                return Err(error);
            }
            Ok(true)
        }
    }
}
