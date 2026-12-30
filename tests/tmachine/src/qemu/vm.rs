// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

use super::setup::EnvironmentDisk;

use super::cleanup;
use super::img::QemuImage;

/// The host port forwarded to the guest's SSH server unless
/// `TMACHINE_SSH_PORT` says otherwise.
const DEFAULT_SSH_PORT: u16 = 2222;

/// How long a guest being saved as a cached layer has to power off. A heavily
/// provisioned guest (Docker, k3s) can take minutes to stop its services, and
/// a layer that is killed instead is not cached. It still bounds a guest that
/// never stops.
pub(super) const LAYER_POWER_OFF_TIMEOUT: Duration = Duration::from_secs(600);

/// The host port forwarded to the guest's SSH server.
///
/// Concurrent tmachine runs on one host need different ports; set
/// `TMACHINE_SSH_PORT` to run them side by side.
///
/// # Panics
///
/// If `TMACHINE_SSH_PORT` is set but is not a port from 1 to 65535.
pub fn ssh_port() -> u16 {
    static PORT: OnceLock<u16> = OnceLock::new();
    *PORT.get_or_init(|| {
        let value = std::env::var("TMACHINE_SSH_PORT").ok();
        parse_ssh_port(value.as_deref())
            .unwrap_or_else(|| panic!("TMACHINE_SSH_PORT={value:?} is not a port from 1 to 65535"))
    })
}

fn parse_ssh_port(value: Option<&str>) -> Option<u16> {
    match value {
        None => Some(DEFAULT_SSH_PORT),
        Some(value) => value.trim().parse().ok().filter(|port| *port != 0),
    }
}

pub(super) struct QemuVm {
    child: Child,
    runtime_dir: TempDir,
}

impl QemuVm {
    pub(super) async fn start(
        env_disk: &EnvironmentDisk,
        image: &QemuImage,
        first_boot: bool,
    ) -> Result<Self> {
        let port = ssh_port();
        // QEMU reports a taken port only by exiting, and Ansible would then
        // provision whatever VM already holds the port. The check can race
        // another process, but it catches a second tmachine run.
        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).with_context(|| {
            format!(
                "host port {port} is not available for the VM's SSH forward; is another tmachine VM running? Set TMACHINE_SSH_PORT to use another port"
            )
        })?;

        let runtime_dir = tempdir().context("create VM runtime directory")?;
        let qmp_socket = runtime_dir.path().join("qmp.sock");
        ensure!(
            qmp_socket.as_os_str().as_encoded_bytes().len() < 108,
            "QMP socket path is too long: {} (set TMPDIR to a shorter path)",
            qmp_socket.display()
        );
        let child = command(env_disk, image, &qmp_socket, port, first_boot)
            .stdout(std::fs::File::create(runtime_dir.path().join("console"))?)
            .spawn()
            .context("start QEMU")?;

        Ok(Self { child, runtime_dir })
    }

    pub(super) fn console_tail(&self) -> String {
        let bytes = std::fs::read(self.runtime_dir.path().join("console")).unwrap_or_default();
        String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(4096)..]).into_owned()
    }

    /// The exit status, if QEMU has already exited.
    pub(super) fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// Wait for QEMU to exit after a power-off request, and check it exited
    /// cleanly. QEMU is killed if it does not exit within `timeout`.
    pub(super) async fn wait(mut self, timeout: Duration) -> Result<()> {
        match tokio::time::timeout(timeout, self.child.wait()).await {
            Ok(status) => {
                let status = status.context("wait for QEMU")?;
                ensure!(status.success(), "QEMU exited with {status}");
                Ok(())
            }
            Err(_) => {
                self.kill().await;
                bail!("QEMU did not exit within {timeout:?} of the power-off request; killed it")
            }
        }
    }

    /// Stop QEMU immediately and reap it.
    pub(super) async fn kill(&mut self) {
        let _ = self.child.kill().await;
    }

    /// Ask the guest to power off over QMP (used as fallback if SSH poweroff
    /// cannot be delivered).
    pub(super) async fn shutdown_qmp(&mut self) -> Result<()> {
        // SSH 255 can mean either a transport failure or sshd stopping mid-reply.
        // Give a shutting-down guest a chance to exit before sending ACPI poweroff.
        if let Ok(status) = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await {
            status.context("wait for QEMU after SSH disconnect")?;
            return Ok(());
        }
        let stream = UnixStream::connect(self.runtime_dir.path().join("qmp.sock"))
            .await
            .context("connect to QMP")?;
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut response = String::new();

        reader
            .read_line(&mut response)
            .await
            .context("read QMP greeting")?;

        writer
            .write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n")
            .await
            .context("negotiate QMP capabilities")?;
        response.clear();
        reader
            .read_line(&mut response)
            .await
            .context("read QMP capabilities response")?;
        ensure!(
            response.contains("\"return\""),
            "unexpected QMP response: {response}"
        );

        writer
            .write_all(b"{\"execute\":\"system_powerdown\"}\r\n")
            .await
            .context("send system_powerdown")?;

        loop {
            response.clear();
            let bytes_read = reader
                .read_line(&mut response)
                .await
                .context("read system_powerdown response")?;
            ensure!(
                bytes_read != 0,
                "QMP closed before system_powerdown returned"
            );

            if response.contains("\"return\"") {
                return Ok(());
            }
        }
    }
}

fn command(
    env_disk: &EnvironmentDisk,
    image: &QemuImage,
    qmp_socket: &Path,
    ssh_port: u16,
    first_boot: bool,
) -> Command {
    let qemu = if cfg!(target_arch = "aarch64") {
        "qemu-system-aarch64"
    } else {
        "qemu-system-x86_64"
    };
    let arch_machine = if cfg!(target_arch = "aarch64") {
        "virt"
    } else {
        "q35"
    };
    let accelerator = if cfg!(target_os = "macos") {
        "hvf"
    } else {
        "kvm"
    };
    let console = if cfg!(target_arch = "aarch64") {
        "ttyAMA0"
    } else {
        "ttyS0"
    };
    let mut append = format!("{} rw console={console}", env_disk.root_args.trim());
    if first_boot {
        let digest = &env_disk.layers;
        append.push_str(&format!(
            " panic=1 init=/usr/local/sbin/tmachine-init tmachine.layers={digest}"
        ));
    }

    let mut command = Command::new(qemu);

    command
        .arg("-machine")
        .arg(format!("{arch_machine},accel={accelerator}"))
        .arg("-cpu")
        .arg("host")
        .arg("-m")
        .arg("4G")
        .arg("-smp")
        .arg("4")
        .arg("-nodefaults")
        .arg("-no-user-config")
        .arg("-display")
        .arg("none")
        .arg("-serial")
        .arg("stdio")
        .arg("-monitor")
        .arg("none")
        .arg("-qmp")
        .arg(format!("unix:{},server=on,wait=off", qmp_socket.display()))
        .arg("-kernel")
        .arg(env_disk.kernel())
        .arg("-initrd")
        .arg(env_disk.initrd())
        .arg("-append")
        .arg(append)
        .arg("-drive")
        .arg(format!(
            "id=rootfs,file={},format=qcow2,if=none",
            image.path().display()
        ))
        .arg("-device")
        .arg("virtio-blk-pci,drive=rootfs");

    if let Some(inputs) = env_disk.inputs() {
        command
            .arg("-drive")
            .arg(format!(
                "id=inputs,file={},format=raw,readonly=on,if=none",
                inputs.display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=inputs,serial=tmachine-inputs");
    }

    if first_boot {
        command
            .arg("-drive")
            .arg(format!(
                "id=layers,file={},format=raw,readonly=on,if=none",
                env_disk.path().join("layers.tar").display()
            ))
            .arg("-device")
            .arg("virtio-blk-pci,drive=layers,serial=tmachine-layers");
    }
    command
        .arg("-device")
        .arg("virtio-rng-pci")
        // A unique local IPv6 prefix instead of user networking's default
        // site-local fec0::/64. Linux ranks a site-local source below any
        // global address, so on an IPv6 K3s guest it picks flannel's
        // address to reach an IPv6 Service and never gets the reply.
        .arg("-netdev")
        .arg(format!(
            "user,id=net0,ipv6-net=fd00:10::/64,hostfwd=tcp:127.0.0.1:{ssh_port}-:22"
        ))
        .arg("-device")
        .arg("virtio-net-pci,netdev=net0");

    command.stdin(Stdio::null()).stderr(Stdio::inherit());
    // Dropping the handle stops QEMU; the parent-death signal covers the
    // cases where no destructor runs.
    command.kill_on_drop(true);
    cleanup::die_with_parent(&mut command);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_port_defaults_and_overrides() {
        assert_eq!(parse_ssh_port(None), Some(DEFAULT_SSH_PORT));
        assert_eq!(parse_ssh_port(Some(" 2301 ")), Some(2301));
        assert_eq!(parse_ssh_port(Some("0")), None);
        assert_eq!(parse_ssh_port(Some("70000")), None);
    }
}
