// SPDX-License-Identifier: Apache-2.0

//! Thin guest PID 1 (`openshell-sandbox vm-init`) for VM-backed sandboxes.
//!
//! Runs directly as guest PID 1 inside libkrun (`KRUN_INIT_PID1=1`) and QEMU
//! (`init=/opt/openshell/bin/openshell-sandbox -- vm-init`), mounts the overlay
//! rootfs and system filesystems, stages bootstrap material, forks and execs
//! `openshell-sandbox` as PID 2, reaps orphans until PID 2 exits, then syncs,
//! unmounts `/overlay`, and triggers a clean guest reboot (`RB_AUTOBOOT`) to
//! terminate the VMM without a kernel panic.

#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const SANDBOX_BINARY_PATH: &str = "/opt/openshell/bin/openshell-sandbox";
const SANDBOX_BINARY_IN_CHROOT: &str = "/.openshell-bootstrap/opt/openshell/bin/openshell-sandbox";
const UMOCI_BINARY_PATH: &str = "/opt/openshell/bin/umoci";
const DEFAULT_SANDBOX_UID: u32 = 1000;
const DEFAULT_SANDBOX_GID: u32 = 1000;
const DEFAULT_HOSTNAME: &str = "openshell-sandbox-vm";
const DEFAULT_BOOTSTRAP_PATH: &str = "/.openshell/state/bootstrap.json";
const LOOPBACK_HOSTS: &str = "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n";
const RESOLV_CONF: &str = "nameserver 127.0.0.53\noptions timeout:2 attempts:2\n";

static SANDBOX_CHILD_PID: AtomicI32 = AtomicI32::new(0);

struct Logger {
    start: Instant,
}

impl Logger {
    fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    fn log(&self, msg: &str) {
        let elapsed = self.start.elapsed();
        let secs = elapsed.as_secs();
        let millis = elapsed.subsec_millis();
        println!("[{secs}.{millis:03}s] {msg}");
    }
}

struct ChildLaunchSpec {
    chroot_dir: Option<CString>,
    exec_path: CString,
    argv: Vec<CString>,
}

/// Entrypoint for `openshell-sandbox vm-init`.
pub fn run_vm_init() -> miette::Result<()> {
    // libkrun consumes this driver-owned switch before exec'ing us as PID 1.
    // Remove it before spawning any children.
    // SAFETY: vm-init is single-threaded at startup.
    unsafe {
        std::env::remove_var("KRUN_INIT_PID1");
    }

    let log = Logger::new();
    // SAFETY: `getpid` has no preconditions and never fails.
    let is_pid1 = unsafe { libc::getpid() } == 1;

    match run_vm_init_inner(&log, is_pid1) {
        Ok(exit_code) => {
            if is_pid1 {
                shutdown_and_reboot(&log, exit_code);
            }
            if exit_code == 0 {
                Ok(())
            } else {
                std::process::exit(exit_code);
            }
        }
        Err(err) => {
            log.log(&format!("FATAL: {err}"));
            if is_pid1 {
                shutdown_and_reboot(&log, 1);
            }
            Err(miette::miette!("{err}"))
        }
    }
}

fn run_vm_init_inner(log: &Logger, is_pid1: bool) -> Result<i32, String> {
    log.log("setting up writable overlay root");
    mount_initial_fs(log)?;

    if !is_block_device(Path::new("/dev/vdb")) {
        return Err("writable overlay disk /dev/vdb not found".to_string());
    }

    for dir in ["/overlay", "/lower", "/newroot", "/image-cache"] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
    }
    let _ = mount_call(
        None,
        Path::new("/"),
        None,
        libc::MS_REMOUNT | libc::MS_RDONLY,
        None,
    );
    mount_call(
        Some("/dev/vdb"),
        Path::new("/overlay"),
        Some("ext4"),
        0,
        None,
    )
    .map_err(|e| format!("mount /dev/vdb -> /overlay: {e}"))?;
    fs::create_dir_all("/overlay/upper").map_err(|e| format!("mkdir /overlay/upper: {e}"))?;
    fs::create_dir_all("/overlay/work").map_err(|e| format!("mkdir /overlay/work: {e}"))?;

    // Only load QEMU-injected boot metadata from driver-owned `/overlay/config`,
    // never from `/overlay/upper` which the workload can write to.
    load_env_file_if_present(Path::new("/overlay/config/openshell-env.sh"));

    let init_mode = env_or_default("OPENSHELL_VM_INIT_MODE", "sandbox");
    if init_mode == "image-prep" {
        prepare_guest_image_rootfs(log)?;
        // SAFETY: `sync` has no preconditions.
        unsafe {
            libc::sync();
        }
        umount_call(Path::new("/overlay"), 0).map_err(|e| {
            format!(
                "failed to unmount /overlay cleanly after image-prep; refusing to produce a dirty image-cache disk: {e}"
            )
        })?;
        log.log("image-prep complete");
        return Ok(0);
    }

    mount_call(Some("/"), Path::new("/lower"), None, libc::MS_BIND, None)
        .map_err(|e| format!("bind-mount / -> /lower: {e}"))?;
    let _ = mount_call(
        None,
        Path::new("/lower"),
        None,
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
        None,
    );

    let mut lower_root = PathBuf::from("/lower");
    if is_block_device(Path::new("/dev/vdc")) {
        mount_call(
            Some("/dev/vdc"),
            Path::new("/image-cache"),
            Some("ext4"),
            libc::MS_RDONLY,
            Some("noload"),
        )
        .map_err(|e| format!("mount /dev/vdc -> /image-cache: {e}"))?;
        let candidate = PathBuf::from("/image-cache/image-rootfs");
        if candidate.is_dir() {
            lower_root = candidate;
            log.log("using prepared image rootfs lowerdir");
        } else {
            return Err("prepared image disk missing /image-rootfs".to_string());
        }
    }

    // Overlayfs takes the root's owner and mode from upper, which the host
    // creates under the gateway's umask. Normalize before mounting overlayfs.
    chown_path(Path::new("/overlay/upper"), 0, 0)
        .map_err(|e| format!("chown /overlay/upper: {e}"))?;
    chmod_path(Path::new("/overlay/upper"), 0o755)
        .map_err(|e| format!("chmod /overlay/upper: {e}"))?;

    let overlay_opts = format!(
        "lowerdir={},upperdir=/overlay/upper,workdir=/overlay/work",
        lower_root.display()
    );
    mount_call(
        Some("overlay"),
        Path::new("/newroot"),
        Some("overlay"),
        0,
        Some(&overlay_opts),
    )
    .map_err(|e| format!("mount overlay -> /newroot: {e}"))?;

    let bootstrap_mp = Path::new("/newroot/.openshell-bootstrap");
    fs::create_dir_all(bootstrap_mp)
        .map_err(|e| format!("mkdir {}: {e}", bootstrap_mp.display()))?;
    mount_call(Some("/lower"), bootstrap_mp, None, libc::MS_BIND, None)
        .map_err(|e| format!("bind-mount /lower -> {}: {e}", bootstrap_mp.display()))?;

    if std::env::var("GPU_ENABLED").as_deref() == Ok("true")
        && let Err(err) = setup_gpu(log)
    {
        log.log(&format!(
            "WARNING: GPU init failed ({err}); continuing without GPU"
        ));
    }

    let root = Path::new("/newroot");
    for path in ["/proc", "/sys", "/tmp", "/dev", "/run"] {
        bind_mount_into_root(Path::new(path), root);
    }
    for (rel, fstype) in [
        ("dev/pts", "devpts"),
        ("dev/shm", "tmpfs"),
        ("sys/fs/cgroup", "cgroup2"),
    ] {
        let target = root.join(rel);
        let _ = fs::create_dir_all(&target);
        let _ = mount_call(Some(fstype), &target, Some(fstype), 0, None);
    }

    reconcile_sandbox_account_from_env(root, log)?;
    setup_sandbox_workdir(root, log)?;
    configure_hostname(root, log);
    configure_hosts(root, log);

    crate::linux::netif::loopback_up()
        .map_err(|e| format!("failed to bring up the loopback interface: {e}"))?;

    fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", b"0\n")
        .map_err(|e| format!("failed to permit the unprivileged DNS relay to bind port 53: {e}"))?;
    fs::write(root.join("etc/resolv.conf"), RESOLV_CONF)
        .map_err(|e| format!("write /etc/resolv.conf: {e}"))?;

    // SAFETY: single-threaded prior to spawning child processes.
    unsafe {
        std::env::set_var("HOME", "/sandbox");
        std::env::set_var("USER", "sandbox");
    }

    run_openshell_init_dropins(root, Path::new("/overlay/config"), log)?;
    mount_virtiofs_shares(root, log)?;

    if let Ok(sandbox_id) = std::env::var("OPENSHELL_SANDBOX_ID")
        && !sandbox_id.is_empty()
    {
        log.log(&format!("OPENSHELL_SANDBOX_ID={sandbox_id}"));
    }

    log.log("starting OpenShell VM sandbox");
    let bootstrap_guest = env_or_default("OPENSHELL_VM_SANDBOX_BOOTSTRAP", DEFAULT_BOOTSTRAP_PATH);
    let bootstrap_in_root = root_path(root, &bootstrap_guest);
    if !bootstrap_in_root.is_file() {
        return Err("sandbox bootstrap is missing".to_string());
    }
    let state_dir_in_root = bootstrap_in_root
        .parent()
        .ok_or_else(|| format!("bootstrap path '{bootstrap_guest}' has no parent"))?;

    let launch =
        prepare_capability_free_launch(root, &init_mode, &bootstrap_guest, state_dir_in_root, log)?;

    let sandbox_pid = spawn_sandbox_child(&launch)?;
    if is_pid1 {
        SANDBOX_CHILD_PID.store(sandbox_pid, Ordering::Release);
        install_signal_forwarders();
    }

    let exit_code = reap_until_child_exits(sandbox_pid);
    SANDBOX_CHILD_PID.store(0, Ordering::Release);
    Ok(exit_code)
}

fn prepare_capability_free_launch(
    root: &Path,
    init_mode: &str,
    bootstrap_guest: &str,
    state_dir_in_root: &Path,
    log: &Logger,
) -> Result<ChildLaunchSpec, String> {
    let (uid, gid) = sandbox_owner_for_root(root);
    chown_path(state_dir_in_root, uid, gid)
        .map_err(|e| format!("chown {}: {e}", state_dir_in_root.display()))?;
    chmod_path(state_dir_in_root, 0o700)
        .map_err(|e| format!("chmod {}: {e}", state_dir_in_root.display()))?;

    for entry in fs::read_dir(state_dir_in_root)
        .map_err(|e| format!("read {}: {e}", state_dir_in_root.display()))?
    {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        chown_path(&path, uid, gid).map_err(|e| format!("chown {}: {e}", path.display()))?;
        chmod_path(&path, 0o600).map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }

    let uid_str = uid.to_string();
    let gid_str = gid.to_string();
    let argv = if init_mode == "capability-probe" {
        log.log(&format!(
            "starting capability-free VM qualification as {uid}:{gid}"
        ));
        vec![
            to_cstring(SANDBOX_BINARY_IN_CHROOT)?,
            to_cstring("capability-probe-launch")?,
            to_cstring(&uid_str)?,
            to_cstring(&gid_str)?,
        ]
    } else {
        vec![
            to_cstring(SANDBOX_BINARY_IN_CHROOT)?,
            to_cstring("launch-capability-free")?,
            to_cstring(&uid_str)?,
            to_cstring(&gid_str)?,
            to_cstring(bootstrap_guest)?,
        ]
    };

    Ok(ChildLaunchSpec {
        chroot_dir: Some(to_cstring(
            root.to_str()
                .ok_or_else(|| "non-UTF-8 chroot dir".to_string())?,
        )?),
        exec_path: to_cstring(SANDBOX_BINARY_IN_CHROOT)?,
        argv,
    })
}

fn spawn_sandbox_child(spec: &ChildLaunchSpec) -> Result<libc::pid_t, String> {
    let mut argv_ptrs: Vec<*const libc::c_char> = spec.argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let slash = CString::new("/").map_err(|e| format!("cstring /: {e}"))?;

    // SAFETY: vm-init is single-threaded here; child performs only async-signal-safe
    // syscalls (chroot, chdir, execv, _exit) using pre-allocated CStrings.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!(
            "fork sandbox child: {}",
            io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        if let Some(chroot_dir) = &spec.chroot_dir {
            // SAFETY: chroot_dir and slash are valid NUL-terminated paths.
            let ok = unsafe {
                libc::chroot(chroot_dir.as_ptr()) == 0 && libc::chdir(slash.as_ptr()) == 0
            };
            if !ok {
                // SAFETY: immediate termination in forked child on setup failure.
                unsafe { libc::_exit(127) };
            }
        }
        // SAFETY: exec_path and argv_ptrs are valid NUL-terminated C strings.
        unsafe {
            libc::execv(spec.exec_path.as_ptr(), argv_ptrs.as_ptr());
            libc::_exit(127);
        }
    }
    Ok(pid)
}

extern "C" fn forward_signal_to_sandbox(sig: libc::c_int) {
    let pid = SANDBOX_CHILD_PID.load(Ordering::Acquire);
    if pid > 0 {
        // SAFETY: `kill` is async-signal-safe and `pid > 0` targets only the sandbox child.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

fn install_signal_forwarders() {
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: `forward_signal_to_sandbox` only performs an atomic load and `kill(2)`.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = forward_signal_to_sandbox as *const () as libc::sighandler_t;
            libc::sigemptyset(&raw mut action.sa_mask);
            action.sa_flags = libc::SA_RESTART;
            libc::sigaction(sig, &raw const action, std::ptr::null_mut());
        }
    }
}

fn reap_until_child_exits(sandbox_pid: libc::pid_t) -> i32 {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid(-1, ...)` reaps any child or adopted orphan.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if pid == sandbox_pid {
            if libc::WIFEXITED(status) {
                return libc::WEXITSTATUS(status);
            }
            if libc::WIFSIGNALED(status) {
                return 128 + libc::WTERMSIG(status);
            }
            return 1;
        }
        if pid < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                return 0;
            }
        }
    }
}

fn shutdown_and_reboot(log: &Logger, exit_code: i32) -> ! {
    // Signal any remaining guest processes, wait briefly, then SIGKILL stragglers.
    // SAFETY: PID 1 shutting down the guest VM.
    unsafe {
        libc::kill(-1, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        let mut status: libc::c_int = 0;
        // SAFETY: non-blocking waitpid drains exited processes during shutdown.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if pid < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            break;
        }
        if pid <= 0 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    // SAFETY: PID 1 final termination sweep before unmounting and rebooting.
    unsafe {
        libc::kill(-1, libc::SIGKILL);
        let mut status: libc::c_int = 0;
        while libc::waitpid(-1, &raw mut status, libc::WNOHANG) > 0 {}
        libc::sync();
    }

    let _ = umount_call(Path::new("/newroot"), libc::MNT_DETACH);
    if umount_call(Path::new("/overlay"), 0).is_err() {
        let _ = umount_call(Path::new("/overlay"), libc::MNT_DETACH);
    }
    // SAFETY: final sync + guest reboot (`RB_AUTOBOOT`) terminates libkrun and QEMU `-no-reboot`.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_AUTOBOOT);
    }
    log.log(&format!(
        "reboot() returned unexpectedly (exit_code={exit_code})"
    ));
    std::process::exit(exit_code);
}

fn mount_initial_fs(log: &Logger) -> Result<(), String> {
    for (source, target, fstype) in [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("tmpfs", "/tmp", "tmpfs"),
        ("tmpfs", "/run", "tmpfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
    ] {
        let _ = mount_call(Some(source), Path::new(target), Some(fstype), 0, None);
    }
    setup_fd_links(Path::new("/dev"), log)
}

/// Ensure `/dev/{fd,stdin,stdout,stderr}` resolve to `/proc/self/fd*`.
///
/// Preserves valid existing aliases, fails closed if an existing entry points
/// somewhere else, and warns without aborting if symlink creation fails (for
/// example when `devtmpfs` could not be mounted).
fn setup_fd_links(dev_dir: &Path, log: &Logger) -> Result<(), String> {
    let dev_prefix = dev_dir.to_string_lossy();
    for (name, target, fd_num) in [
        ("fd", "/proc/self/fd", None),
        ("stdin", "/proc/self/fd/0", Some("0")),
        ("stdout", "/proc/self/fd/1", Some("1")),
        ("stderr", "/proc/self/fd/2", Some("2")),
    ] {
        let path = dev_dir.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            let link = fs::read_link(&path).ok();
            let valid = link.as_deref().is_some_and(|existing| {
                if existing == Path::new(target) {
                    return true;
                }
                fd_num.is_some_and(|num| {
                    existing == Path::new(&format!("fd/{num}"))
                        || existing == Path::new(&format!("{dev_prefix}/fd/{num}"))
                })
            });
            if !valid {
                return Err(format!("{} must refer to {target}", path.display()));
            }
        } else if let Err(err) = std::os::unix::fs::symlink(target, &path) {
            log.log(&format!(
                "WARNING: could not link {} to {target} ({err})",
                path.display()
            ));
        }
    }
    Ok(())
}

fn bind_mount_into_root(source: &Path, newroot: &Path) {
    let rel = source.strip_prefix("/").unwrap_or(source);
    let target = newroot.join(rel);
    let _ = fs::create_dir_all(&target);
    let Some(src_str) = source.to_str() else {
        return;
    };
    if mount_call(
        Some(src_str),
        &target,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )
    .is_err()
    {
        let _ = mount_call(Some(src_str), &target, None, libc::MS_BIND, None);
    }
}

fn remove_path_entry(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("lstat {}: {e}", path.display()))?;
    if meta.file_type().is_dir() {
        fs::remove_dir_all(path).map_err(|e| format!("remove_dir_all {}: {e}", path.display()))?;
    } else {
        fs::remove_file(path).map_err(|e| format!("remove_file {}: {e}", path.display()))?;
    }
    Ok(())
}

fn prepare_guest_image_rootfs(log: &Logger) -> Result<(), String> {
    let payload_dir = Path::new("/overlay/config/openshell-image");
    if !payload_dir.is_dir() {
        return Ok(());
    }
    let image_root = Path::new("/overlay/image-rootfs");
    let partial_root = Path::new("/overlay/image-rootfs.partial");
    let source = fs::read_to_string(payload_dir.join("source"))
        .unwrap_or_default()
        .trim()
        .to_string();

    log.log(&format!(
        "preparing sandbox image rootfs in guest ({})",
        if source.is_empty() {
            "unknown"
        } else {
            &source
        }
    ));

    for dir in [image_root, partial_root] {
        if fs::symlink_metadata(dir).is_ok() {
            remove_path_entry(dir)?;
        }
    }

    match source.as_str() {
        "local-docker" => {
            fs::create_dir_all(partial_root)
                .map_err(|e| format!("mkdir {}: {e}", partial_root.display()))?;
            let status = Command::new("tar")
                .arg("-xpf")
                .arg(payload_dir.join("source-rootfs.tar"))
                .arg("-C")
                .arg(partial_root)
                .status()
                .map_err(|e| format!("exec tar: {e}"))?;
            if !status.success() {
                return Err(format!("tar extract failed with {status}"));
            }
        }
        "oci-layout" => {
            if !Path::new(UMOCI_BINARY_PATH).is_file() {
                return Err("umoci not found in VM bootstrap image".to_string());
            }
            let image_arg = format!("{}:openshell", payload_dir.join("oci").display());
            let status = Command::new(UMOCI_BINARY_PATH)
                .args(["raw", "unpack", "--image", &image_arg])
                .arg(partial_root)
                .status()
                .map_err(|e| format!("exec umoci: {e}"))?;
            if !status.success() {
                return Err(format!("umoci raw unpack failed with {status}"));
            }
            if !partial_root.is_dir() {
                return Err("umoci unpack did not produce a rootfs directory".to_string());
            }
        }
        _ => {
            return Err(format!(
                "unknown guest image payload source: {}",
                if source.is_empty() {
                    "missing"
                } else {
                    &source
                }
            ));
        }
    }

    ensure_target_runtime(partial_root)?;
    let identity_src = payload_dir.join("identity");
    if identity_src.is_file() {
        fs::copy(
            &identity_src,
            partial_root.join(".openshell-rootfs-variant"),
        )
        .map_err(|e| format!("copy identity: {e}"))?;
    }
    fs::remove_dir_all(payload_dir)
        .map_err(|e| format!("remove {}: {e}", payload_dir.display()))?;
    fs::rename(partial_root, image_root).map_err(|e| format!("rename prepared rootfs: {e}"))?;
    Ok(())
}

fn ensure_target_runtime(image_root: &Path) -> Result<(), String> {
    for rel in ["srv", "opt/openshell/bin", "sandbox", "etc"] {
        fs::create_dir_all(image_root.join(rel))
            .map_err(|e| format!("mkdir {}/{rel}: {e}", image_root.display()))?;
    }

    if Path::new(SANDBOX_BINARY_PATH).is_file() {
        let dst = image_root.join("opt/openshell/bin/openshell-sandbox");
        fs::copy(SANDBOX_BINARY_PATH, &dst)
            .map_err(|e| format!("copy openshell-sandbox -> {}: {e}", dst.display()))?;
        chmod_path(&dst, 0o755).map_err(|e| format!("chmod {}: {e}", dst.display()))?;
    }

    let requested_user_id = parse_optional_env_u32("OPENSHELL_VM_SANDBOX_UID")?;
    let requested_group_id = parse_optional_env_u32("OPENSHELL_VM_SANDBOX_GID")?;
    let passwd_path = image_root.join("etc/passwd");
    let has_sandbox_account = fs::read_to_string(&passwd_path)
        .is_ok_and(|s| s.lines().any(|line| line.starts_with("sandbox:")));

    if requested_user_id.is_some() || requested_group_id.is_some() {
        let uid = requested_user_id.unwrap_or(DEFAULT_SANDBOX_UID);
        let gid = requested_group_id.unwrap_or(uid);
        reconcile_sandbox_account(image_root, uid, gid, false)?;
    } else if !has_sandbox_account {
        reconcile_sandbox_account(image_root, DEFAULT_SANDBOX_UID, DEFAULT_SANDBOX_GID, false)?;
    }

    let (uid, gid) = sandbox_owner_for_root(image_root);
    let sandbox_dir = image_root.join("sandbox");
    chown_recursive(&sandbox_dir, uid, gid)
        .map_err(|e| format!("failed to apply sandbox image ownership ({uid}:{gid}): {e}"))?;
    chmod_path(&sandbox_dir, 0o755).map_err(|e| format!("chmod {}: {e}", sandbox_dir.display()))?;
    Ok(())
}

fn setup_gpu(log: &Logger) -> Result<(), String> {
    log.log("GPU_ENABLED=true — initializing GPU passthrough");

    let fw_src = Path::new("/lib/firmware/nvidia");
    if fw_src.is_dir() {
        log.log("staging GPU firmware to tmpfs");
        let fw_dst = Path::new("/run/firmware/nvidia");
        fs::create_dir_all(fw_dst).map_err(|e| format!("mkdir {}: {e}", fw_dst.display()))?;
        copy_dir_contents(fw_src, fw_dst)?;
        let fw_param = Path::new("/sys/module/firmware_class/parameters/path");
        if fw_param.exists() {
            let _ = fs::write(fw_param, b"/run/firmware");
        }
    }

    log.log("loading nvidia kernel modules");
    let status = Command::new("modprobe")
        .arg("nvidia")
        .status()
        .map_err(|e| format!("modprobe nvidia: {e}"))?;
    if !status.success() {
        return Err(format!("modprobe nvidia exited with {status}"));
    }
    let _ = Command::new("modprobe").arg("nvidia_uvm").status();
    let _ = Command::new("modprobe").arg("nvidia_modeset").status();
    let _ = fs::remove_dir_all("/run/firmware");

    match Command::new("nvidia-smi").output() {
        Ok(out) if out.status.success() => {
            log.log("GPU initialization successful");
        }
        Ok(out) => {
            log.log(&format!(
                "WARNING: nvidia-smi failed ({}); falling back to mknod",
                out.status
            ));
            create_gpu_device_nodes_mknod(log);
        }
        Err(_) => {
            log.log("nvidia-smi not found; creating device nodes via mknod");
            create_gpu_device_nodes_mknod(log);
        }
    }
    Ok(())
}

fn create_gpu_device_nodes_mknod(log: &Logger) {
    let devices = fs::read_to_string("/proc/devices").unwrap_or_default();
    let find_major = |name: &str| -> Option<u32> {
        devices.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let major = parts.next()?.parse::<u32>().ok()?;
            let dev = parts.next()?;
            (dev == name).then_some(major)
        })
    };

    let Some(nv_major) = find_major("nvidia") else {
        log.log("WARNING: 'nvidia' not in /proc/devices; device nodes unavailable");
        return;
    };
    let _ = mknod_char(Path::new("/dev/nvidiactl"), nv_major, 255, 0o666);

    let mut gpu_count = 0u32;
    if let Ok(entries) = fs::read_dir("/proc/driver/nvidia/gpus") {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                let _ = mknod_char(
                    Path::new(&format!("/dev/nvidia{gpu_count}")),
                    nv_major,
                    gpu_count,
                    0o666,
                );
                gpu_count += 1;
            }
        }
    }
    if gpu_count == 0 {
        let _ = mknod_char(Path::new("/dev/nvidia0"), nv_major, 0, 0o666);
    }
    if let Some(modeset_major) = find_major("nvidia-modeset") {
        let _ = mknod_char(Path::new("/dev/nvidia-modeset"), modeset_major, 254, 0o666);
    }
    if let Some(uvm_major) = find_major("nvidia-uvm") {
        let _ = mknod_char(Path::new("/dev/nvidia-uvm"), uvm_major, 0, 0o666);
        let _ = mknod_char(Path::new("/dev/nvidia-uvm-tools"), uvm_major, 1, 0o666);
    }
    if let Some(caps_major) = find_major("nvidia-caps") {
        let _ = fs::create_dir_all("/dev/nvidia-caps");
        let _ = mknod_char(
            Path::new("/dev/nvidia-caps/nvidia-cap1"),
            caps_major,
            1,
            0o666,
        );
        let _ = mknod_char(
            Path::new("/dev/nvidia-caps/nvidia-cap2"),
            caps_major,
            2,
            0o666,
        );
    }
    log.log(&format!(
        "GPU device nodes created via mknod ({gpu_count} GPU(s), major={nv_major})"
    ));
}

fn mknod_char(path: &Path, major: u32, minor: u32, mode: u32) -> io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let dev = libc::makedev(major, minor);
    // SAFETY: cpath is a valid NUL-terminated path; mknod creates a char device node.
    if unsafe { libc::mknod(cpath.as_ptr(), libc::S_IFCHR | mode, dev) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn reconcile_sandbox_account_from_env(root: &Path, log: &Logger) -> Result<(), String> {
    let uid = parse_optional_env_u32("OPENSHELL_VM_SANDBOX_UID")?;
    let gid = parse_optional_env_u32("OPENSHELL_VM_SANDBOX_GID")?;
    let (Some(uid), Some(gid)) = (uid, gid) else {
        return Ok(());
    };
    reconcile_sandbox_account(root, uid, gid, true)?;
    log.log(&format!("reconciled sandbox account ({uid}:{gid})"));
    Ok(())
}

fn reconcile_sandbox_account(
    root: &Path,
    uid: u32,
    gid: u32,
    preserve_passwd_metadata: bool,
) -> Result<(), String> {
    let etc = root.join("etc");
    fs::create_dir_all(&etc).map_err(|e| format!("mkdir {}: {e}", etc.display()))?;

    let group_path = etc.join("group");
    let group_content = fs::read_to_string(&group_path).unwrap_or_default();
    let new_group = update_colon_record(&group_content, "sandbox", |fields| {
        if fields.len() >= 3 {
            let mut updated: Vec<String> = fields.iter().map(|s| (*s).to_string()).collect();
            updated[2] = gid.to_string();
            updated.join(":")
        } else {
            format!("sandbox:x:{gid}:")
        }
    })
    .unwrap_or_else(|| append_line(&group_content, &format!("sandbox:x:{gid}:")));
    write_file_atomic(&group_path, &new_group)?;

    let passwd_path = etc.join("passwd");
    let passwd_content = fs::read_to_string(&passwd_path).unwrap_or_default();
    let default_passwd_line = format!("sandbox:x:{uid}:{gid}:OpenShell Sandbox:/sandbox:/bin/sh");
    let new_passwd = update_colon_record(&passwd_content, "sandbox", |fields| {
        if preserve_passwd_metadata && fields.len() >= 4 {
            let mut updated: Vec<String> = fields.iter().map(|s| (*s).to_string()).collect();
            updated[2] = uid.to_string();
            updated[3] = gid.to_string();
            updated.join(":")
        } else {
            default_passwd_line.clone()
        }
    })
    .unwrap_or_else(|| append_line(&passwd_content, &default_passwd_line));
    write_file_atomic(&passwd_path, &new_passwd)?;

    for (file, default_line) in [
        ("gshadow", "sandbox:!::"),
        ("shadow", "sandbox:!:20123:0:99999:7:::"),
    ] {
        let path = etc.join(file);
        let content = fs::read_to_string(&path).unwrap_or_default();
        if !content.lines().any(|line| line.starts_with("sandbox:")) {
            write_file_atomic(&path, &append_line(&content, default_line))?;
        }
    }
    Ok(())
}

fn update_colon_record<F>(content: &str, name: &str, rewrite: F) -> Option<String>
where
    F: Fn(&[&str]) -> String,
{
    let mut found = false;
    let mut out = String::with_capacity(content.len() + 32);
    for line in content.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first().copied() == Some(name) {
            found = true;
            out.push_str(&rewrite(&fields));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    found.then_some(out)
}

fn append_line(content: &str, line: &str) -> String {
    let mut out = content.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(line);
    out.push('\n');
    out
}

fn write_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    let tmp = path.with_extension("openshell");
    fs::write(&tmp, content).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))
}

fn sandbox_owner_for_root(root: &Path) -> (u32, u32) {
    sandbox_owner_from_passwd(&root.join("etc/passwd"))
}

fn sandbox_owner_from_passwd(passwd_path: &Path) -> (u32, u32) {
    if let Ok(content) = fs::read_to_string(passwd_path) {
        for line in content.lines() {
            let mut fields = line.split(':');
            if fields.next() == Some("sandbox")
                && fields.next().is_some()
                && let Some(uid) = fields.next().and_then(|v| v.parse::<u32>().ok())
                && let Some(gid) = fields.next().and_then(|v| v.parse::<u32>().ok())
            {
                return (uid, gid);
            }
        }
    }
    (DEFAULT_SANDBOX_UID, DEFAULT_SANDBOX_GID)
}

fn setup_sandbox_workdir(root: &Path, log: &Logger) -> Result<(), String> {
    let sandbox_dir = root.join("sandbox");
    let (uid, gid) = sandbox_owner_for_root(root);
    fs::create_dir_all(&sandbox_dir)
        .map_err(|e| format!("mkdir {}: {e}", sandbox_dir.display()))?;
    if uid == 10001 && gid == 10001 {
        log.log("preserving legacy sandbox ownership (10001:10001)");
    }
    let meta =
        fs::metadata(&sandbox_dir).map_err(|e| format!("stat {}: {e}", sandbox_dir.display()))?;
    if (meta.uid() != uid || meta.gid() != gid)
        && let Err(err) = chown_recursive(&sandbox_dir, uid, gid)
    {
        if err.kind() == io::ErrorKind::PermissionDenied {
            log.log(&format!(
                "WARNING: could not chown /sandbox to ({uid}:{gid}) ({err}); continuing"
            ));
        } else {
            return Err(format!(
                "failed to apply sandbox ownership ({uid}:{gid}): {err}"
            ));
        }
    }
    chmod_path(&sandbox_dir, 0o755).map_err(|e| format!("chmod {}: {e}", sandbox_dir.display()))?;
    log.log(&format!("prepared /sandbox ownership ({uid}:{gid})"));
    Ok(())
}

fn sanitize_hostname(raw: &str) -> String {
    let replaced: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = replaced.trim_matches(|c| c == '.' || c == '-');
    let truncated: String = trimmed.chars().take(63).collect();
    if truncated.is_empty() {
        DEFAULT_HOSTNAME.to_string()
    } else {
        truncated
    }
}

fn configure_hostname(root: &Path, log: &Logger) {
    let raw = std::env::var("OPENSHELL_SANDBOX").unwrap_or_else(|_| DEFAULT_HOSTNAME.to_string());
    let hostname = sanitize_hostname(&raw);
    // SAFETY: hostname bytes are valid UTF-8/ASCII and length matches buffer.
    let _ = unsafe { libc::sethostname(hostname.as_ptr().cast(), hostname.len()) };
    let _ = fs::write(root.join("etc/hostname"), format!("{hostname}\n"));
    log.log(&format!("hostname={hostname}"));
}

fn configure_hosts(root: &Path, log: &Logger) {
    let hosts_file = root.join("etc/hosts");
    if let Ok(meta) = fs::symlink_metadata(&hosts_file) {
        if meta.file_type().is_symlink() {
            log.log(&format!(
                "WARN: {} is a symlink; leaving it unchanged",
                hosts_file.display()
            ));
            return;
        }
        if meta.len() > 0 {
            return;
        }
    }
    if let Err(err) = fs::write(&hosts_file, LOOPBACK_HOSTS) {
        log.log(&format!(
            "WARN: could not write {} ({err}); localhost will not resolve",
            hosts_file.display()
        ));
        return;
    }
    log.log("populated empty /etc/hosts with loopback names");
}

fn validate_dropin_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(format!("unsafe init drop-in manifest entry '{name}'"));
    }
    Ok(())
}

fn run_openshell_init_dropins(root: &Path, config_dir: &Path, log: &Logger) -> Result<(), String> {
    let init_dir = config_dir.join("init.d");
    let manifest = config_dir.join("init.d.manifest");
    if !manifest.is_file() {
        if init_dir.is_dir() {
            log.log("no OpenShell VM init drop-in manifest present; skipping init.d");
        }
        return Ok(());
    }

    let content =
        fs::read_to_string(&manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
    let mut names = BTreeSet::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        validate_dropin_name(line)?;
        names.insert(line.to_string());
    }

    let root_str = root
        .to_str()
        .ok_or_else(|| "non-UTF-8 ROOT_PREFIX".to_string())?;
    for name in names {
        let dropin = init_dir.join(&name);
        let meta = fs::symlink_metadata(&dropin)
            .map_err(|_| format!("init drop-in '{name}' listed in manifest but not found"))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "init drop-in '{name}' must be a regular file (symlinks are rejected)"
            ));
        }
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!("init drop-in '{name}' is not executable"));
        }
        log.log(&format!("running OpenShell VM init drop-in {name}"));
        let status = Command::new(&dropin)
            .env("OPENSHELL_VM_INIT_PHASE", "before-supervisor")
            .env("ROOT_PREFIX", root_str)
            .status()
            .map_err(|e| format!("exec OpenShell VM init drop-in {name}: {e}"))?;
        if !status.success() {
            return Err(format!(
                "OpenShell VM init drop-in {name} failed with exit code {}",
                status.code().unwrap_or(1)
            ));
        }
    }
    Ok(())
}

/// Create a virtiofs mount point under `root` without following symlinks,
/// so an image cannot redirect a validated target onto another guest path.
/// Directories created under `/sandbox` are handed to `(owner_uid, owner_gid)`.
fn prepare_virtiofs_target(
    root: &Path,
    target: &str,
    uid: u32,
    gid: u32,
) -> Result<PathBuf, String> {
    let mut path = root.to_path_buf();
    let mut rel = String::new();
    for component in target.trim_start_matches('/').split('/') {
        if component.is_empty() {
            continue;
        }
        if component == "." || component == ".." {
            return Err(format!("virtiofs mount target {target} contains traversal"));
        }
        path.push(component);
        rel.push('/');
        rel.push_str(component);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "virtiofs mount target {target} traverses symlink {rel}"
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!("virtiofs mount target {target} is not a directory"));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&path)
                    .map_err(|e| format!("failed to create virtiofs mount point {target}: {e}"))?;
                if rel.starts_with("/sandbox/") {
                    chown_path(&path, uid, gid).map_err(|e| {
                        format!(
                            "failed to hand virtiofs mount point parent {rel} to {uid}:{gid}: {e}"
                        )
                    })?;
                }
            }
            Err(err) => {
                return Err(format!(
                    "failed to stat virtiofs mount point {target}: {err}"
                ));
            }
        }
    }
    Ok(path)
}

fn mount_virtiofs_shares(root: &Path, log: &Logger) -> Result<(), String> {
    let manifest = root.join(".openshell/mounts.manifest");
    let content = match fs::read_to_string(&manifest) {
        Ok(c) if !c.trim().is_empty() => c,
        _ => return Ok(()),
    };

    log.log("mounting virtiofs shares");
    let (uid, gid) = sandbox_owner_for_root(root);
    for line in content.lines() {
        let mut fields = line.split('\t');
        let Some(tag) = fields.next() else {
            continue;
        };
        if tag.is_empty() {
            continue;
        }
        let target = fields
            .next()
            .ok_or_else(|| format!("malformed mounts.manifest entry for tag {tag}"))?;
        let mode = fields
            .next()
            .ok_or_else(|| format!("missing mode in mounts.manifest for tag {tag}"))?;
        let flags = match mode {
            "ro" => libc::MS_RDONLY,
            "rw" => 0,
            other => {
                return Err(format!(
                    "unknown virtiofs mount mode '{other}' for tag {tag}"
                ));
            }
        };
        let guest_target = prepare_virtiofs_target(root, target, uid, gid)?;
        mount_call(Some(tag), &guest_target, Some("virtiofs"), flags, None)
            .map_err(|e| format!("failed to mount virtiofs {tag} at {target}: {e}"))?;
        log.log(&format!("  mounted virtiofs {tag} -> {target} ({mode})"));
    }
    Ok(())
}

/// Parse QEMU-injected `export KEY="VALUE"` environment lines produced by
/// `openshell-driver-vm::runtime::write_guest_env_file`.
fn parse_env_file(content: &str) -> Vec<(String, String)> {
    let mut vars = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("export ") else {
            continue;
        };
        let Some((key, raw_val)) = rest.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let value = raw_val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .map_or_else(|| raw_val.to_string(), unescape_shell_double_quoted);
        vars.push((key.to_string(), value));
    }
    vars
}

fn unescape_shell_double_quoted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn load_env_file_if_present(path: &Path) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    for (key, value) in parse_env_file(&content) {
        // SAFETY: vm-init is single-threaded.
        unsafe {
            std::env::set_var(key, value);
        }
    }
}

fn parse_optional_env_u32(name: &str) -> Result<Option<u32>, String> {
    match std::env::var(name) {
        Ok(val) if !val.is_empty() => val
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("invalid requested sandbox identity in {name}")),
        _ => Ok(None),
    }
}

fn env_or_default(name: &str, default: &str) -> String {
    match std::env::var(name) {
        Ok(val) if !val.is_empty() => val,
        _ => default.to_string(),
    }
}

fn root_path(root: &Path, guest_path: &str) -> PathBuf {
    root.join(guest_path.trim_start_matches('/'))
}

fn is_block_device(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
}

fn to_cstring(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|e| format!("invalid C string '{s}': {e}"))
}

fn mount_call(
    source: Option<&str>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let source_c = source
        .map(CString::new)
        .transpose()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount source"))?;
    let target_c = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount target"))?;
    let fstype_c = fstype
        .map(CString::new)
        .transpose()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount fstype"))?;
    let data_c = data
        .map(CString::new)
        .transpose()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount data"))?;

    let src_ptr = source_c.as_deref().map_or(std::ptr::null(), CStr::as_ptr);
    let fs_ptr = fstype_c.as_deref().map_or(std::ptr::null(), CStr::as_ptr);
    let data_ptr = data_c
        .as_deref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast::<libc::c_void>());

    // SAFETY: all non-null pointers reference valid NUL-terminated CStrings for the duration of mount(2).
    if unsafe { libc::mount(src_ptr, target_c.as_ptr(), fs_ptr, flags, data_ptr) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn umount_call(target: &Path, flags: libc::c_int) -> io::Result<()> {
    let target_c = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in umount target"))?;
    // SAFETY: target_c is a valid NUL-terminated path for umount2(2).
    if unsafe { libc::umount2(target_c.as_ptr(), flags) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in chown path"))?;
    // SAFETY: cpath is a valid NUL-terminated path; lchown avoids following symlinks.
    if unsafe { libc::lchown(cpath.as_ptr(), uid, gid) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn chown_recursive(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    chown_path(path, uid, gid)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            chown_recursive(&entry.path(), uid, gid)?;
        }
    }
    Ok(())
}

fn chmod_path(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn copy_dir_contents(src: &Path, dst: &Path) -> Result<(), String> {
    for entry in fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            fs::create_dir_all(&to).map_err(|e| format!("mkdir {}: {e}", to.display()))?;
            copy_dir_contents(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_hosts_populates_missing_or_empty_and_keeps_image_hosts_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        fs::create_dir_all(&etc).unwrap();
        let hosts = etc.join("hosts");
        let log = Logger::new();

        // Missing hosts file.
        configure_hosts(dir.path(), &log);
        assert_eq!(fs::read_to_string(&hosts).unwrap(), LOOPBACK_HOSTS);

        // Empty hosts file.
        fs::write(&hosts, "").unwrap();
        configure_hosts(dir.path(), &log);
        assert_eq!(fs::read_to_string(&hosts).unwrap(), LOOPBACK_HOSTS);

        // Image-authored hosts file is preserved.
        let authored = "10.1.2.3 build-host\n";
        fs::write(&hosts, authored).unwrap();
        configure_hosts(dir.path(), &log);
        assert_eq!(fs::read_to_string(&hosts).unwrap(), authored);

        // Symlink is left untouched and target outside root is not written.
        let outside = dir.path().join("outside-hosts");
        fs::write(&outside, "").unwrap();
        fs::remove_file(&hosts).unwrap();
        std::os::unix::fs::symlink(&outside, &hosts).unwrap();
        configure_hosts(dir.path(), &log);
        assert_eq!(fs::read_to_string(&outside).unwrap(), "");
        assert!(
            fs::symlink_metadata(&hosts)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn prepare_virtiofs_target_creates_dirs_and_rejects_symlinks_and_files() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("sandbox")).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        let created = prepare_virtiofs_target(root.path(), "/sandbox/a/b", uid, gid).unwrap();
        assert!(created.is_dir());
        assert_eq!(created, root.path().join("sandbox/a/b"));

        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("sandbox/link")).unwrap();
        let err = prepare_virtiofs_target(root.path(), "/sandbox/link/x", uid, gid).unwrap_err();
        assert!(err.contains("traverses symlink"), "{err}");
        assert!(!elsewhere.path().join("x").exists());

        fs::write(root.path().join("sandbox/file"), b"").unwrap();
        let err = prepare_virtiofs_target(root.path(), "/sandbox/file/x", uid, gid).unwrap_err();
        assert!(err.contains("is not a directory"), "{err}");
    }

    #[test]
    fn parse_env_file_round_trips_shell_escaped_values() {
        let content = "\
export GPU_ENABLED=\"true\"
export OPENSHELL_MSG=\"hello \\\"world\\\" \\$1 \\\\path\\nline2\"
";
        let vars = parse_env_file(content);
        assert_eq!(
            vars,
            vec![
                ("GPU_ENABLED".to_string(), "true".to_string()),
                (
                    "OPENSHELL_MSG".to_string(),
                    "hello \"world\" $1 \\path\nline2".to_string()
                ),
            ]
        );
    }

    #[test]
    fn sanitize_hostname_matches_rfc1123_rules() {
        assert_eq!(sanitize_hostname("my_sandbox!"), "my-sandbox");
        assert_eq!(sanitize_hostname("..."), DEFAULT_HOSTNAME);
        assert_eq!(sanitize_hostname(&"a".repeat(80)).len(), 63);
    }

    #[test]
    fn reconcile_sandbox_account_updates_and_preserves_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh\nsandbox:x:1000:1000:Custom:/home/sb:/bin/bash\n",
        )
        .unwrap();
        fs::write(etc.join("group"), "root:x:0:\nsandbox:x:1000:\n").unwrap();

        reconcile_sandbox_account(dir.path(), 20001, 20002, true).unwrap();
        assert_eq!(sandbox_owner_for_root(dir.path()), (20001, 20002));
        let passwd = fs::read_to_string(etc.join("passwd")).unwrap();
        assert!(passwd.contains("sandbox:x:20001:20002:Custom:/home/sb:/bin/bash"));
    }

    #[test]
    fn run_openshell_init_dropins_reads_only_from_driver_config_dir() {
        let root = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        let log = Logger::new();

        // Plant a malicious drop-in inside the workload root overlay; it must
        // never be consulted or executed.
        fs::create_dir_all(root.path().join("opt/openshell/init.d")).unwrap();
        let poisoned_marker = root.path().join("poisoned");
        let poisoned = root.path().join("opt/openshell/init.d/00-poison.sh");
        fs::write(
            &poisoned,
            format!("#!/bin/sh\necho bad > {}\n", poisoned_marker.display()),
        )
        .unwrap();
        fs::set_permissions(&poisoned, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            root.path().join("opt/openshell/init.d.manifest"),
            b"00-poison.sh\n",
        )
        .unwrap();

        // Stage a legitimate driver drop-in in `config_dir`.
        fs::create_dir_all(config.path().join("init.d")).unwrap();
        let ok_marker = root.path().join("driver-ran");
        let ok_dropin = config.path().join("init.d/10-driver.sh");
        fs::write(
            &ok_dropin,
            "#!/bin/sh\necho ok > \"$ROOT_PREFIX/driver-ran\"\n",
        )
        .unwrap();
        fs::set_permissions(&ok_dropin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(config.path().join("init.d.manifest"), b"10-driver.sh\n").unwrap();

        run_openshell_init_dropins(root.path(), config.path(), &log).unwrap();
        assert!(ok_marker.is_file());
        assert!(!poisoned_marker.exists());
    }

    #[test]
    fn setup_fd_links_creates_preserves_rejects_and_warns() {
        let dev = tempfile::tempdir().unwrap();
        let log = Logger::new();
        setup_fd_links(dev.path(), &log).unwrap();
        assert_eq!(
            fs::read_link(dev.path().join("fd")).unwrap(),
            Path::new("/proc/self/fd")
        );
        assert_eq!(
            fs::read_link(dev.path().join("stderr")).unwrap(),
            Path::new("/proc/self/fd/2")
        );

        // Equivalent relative alias is preserved.
        let stdin = dev.path().join("stdin");
        fs::remove_file(&stdin).unwrap();
        std::os::unix::fs::symlink("fd/0", &stdin).unwrap();
        setup_fd_links(dev.path(), &log).unwrap();
        assert_eq!(fs::read_link(&stdin).unwrap(), Path::new("fd/0"));

        // Conflicting target fails closed without replacing the entry.
        let stderr = dev.path().join("stderr");
        fs::remove_file(&stderr).unwrap();
        std::os::unix::fs::symlink("/proc/self/fd/1", &stderr).unwrap();
        let err = setup_fd_links(dev.path(), &log).unwrap_err();
        assert!(err.contains("must refer to /proc/self/fd/2"), "{err}");
        assert_eq!(
            fs::read_link(&stderr).unwrap(),
            Path::new("/proc/self/fd/1")
        );

        // Missing directory warns and continues.
        setup_fd_links(&dev.path().join("missing"), &log).unwrap();
    }
}
