// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::{File, metadata};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use blake3::Hasher;
use directories::ProjectDirs;

use crate::ansible::ExtraVars;

use super::img::QemuImage;
use super::session::{poweroff_guest, wait_for_guest_ready};
use super::setup::EnvironmentDisk;
use super::vm::{LAYER_POWER_OFF_TIMEOUT, QemuVm};

/// Where install layers are kept. They hold the build under test, so CI leaves
/// them out of its cache.
const INSTALL_DISKS: &str = "disks/install";

pub(super) async fn cached_install_disk(
    env_disk: &EnvironmentDisk,
    hash: &str,
    playbooks: &[PathBuf],
    extra_vars: &ExtraVars,
) -> Result<PathBuf> {
    let project_dirs =
        ProjectDirs::from("com", "nvidia", "tmachine").context("resolve tmachine cache dir")?;
    let disks_dir = project_dirs.cache_dir().join(INSTALL_DISKS);
    std::fs::create_dir_all(&disks_dir)
        .with_context(|| format!("create layer cache directory {}", disks_dir.display()))?;

    let disk = disks_dir.join(format!("{hash}.qcow2"));
    if disk.exists() {
        return Ok(disk);
    }

    // Same filesystem for atomic publication; drop cleans up even on cancellation.
    let staging = tempfile::tempdir_in(&disks_dir)?;
    let temporary_disk = staging.path().join("install.qcow2");
    let image = QemuImage::create(&env_disk.rootfs(), temporary_disk.clone()).await?;
    let mut vm = QemuVm::start(env_disk, &image, true).await?;
    let provision = async {
        wait_for_guest_ready(&mut vm, env_disk).await?;
        run_playbooks(playbooks, extra_vars).await?;
        // A layer is only cached after a clean power-off, so failing here is an
        // error rather than something to log and move past.
        if poweroff_guest().await.is_err() {
            vm.shutdown_qmp()
                .await
                .context("power off the VM via QMP")?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if let Err(err) = provision {
        vm.kill().await;
        return Err(err);
    }

    vm.wait(LAYER_POWER_OFF_TIMEOUT).await?;

    std::fs::rename(&temporary_disk, &disk).with_context(|| {
        format!(
            "move cached layer {} to {}",
            temporary_disk.display(),
            disk.display()
        )
    })?;
    Ok(disk)
}

pub(super) async fn run_playbooks(playbooks: &[PathBuf], extra_vars: &ExtraVars) -> Result<()> {
    for playbook in playbooks {
        crate::ansible::run(playbook, extra_vars)
            .await
            .with_context(|| format!("failed to run playbook {}", playbook.display()))?;
    }
    Ok(())
}

/// Hashes the input files' names and contents and the literal vars.
pub(super) fn hash_extra_vars(hasher: &mut Hasher, extra_vars: &ExtraVars) -> Result<()> {
    hasher.update(&(extra_vars.inputs.len() as u64).to_le_bytes());
    for (name, file) in &extra_vars.inputs {
        hash_bytes(hasher, name.as_bytes());
        hash_file(hasher, file)
            .with_context(|| format!("failed to hash input {name:?} from {}", file.display()))?;
    }
    hasher.update(&(extra_vars.vars.len() as u64).to_le_bytes());
    for (name, value) in &extra_vars.vars {
        hash_bytes(hasher, name.as_bytes());
        hash_bytes(hasher, value.as_bytes());
    }
    Ok(())
}

fn hash_bytes(hasher: &mut Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(super) fn hash_files(hasher: &mut Hasher, files: &[PathBuf]) -> Result<()> {
    hasher.update(&(files.len() as u64).to_le_bytes());

    for file in files {
        let path = file.as_os_str().as_encoded_bytes();
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path);
        hash_file(hasher, file)?;
    }
    Ok(())
}

pub(super) fn hash_file(hasher: &mut Hasher, file: &Path) -> Result<()> {
    let size = metadata(file)
        .with_context(|| format!("failed to read metadata for {}", file.display()))?
        .len();
    hasher.update(&size.to_le_bytes());
    let file_handle =
        File::open(file).with_context(|| format!("failed to open {}", file.display()))?;
    hasher
        .update_reader(file_handle)
        .with_context(|| format!("failed to read {} while hashing", file.display()))?;
    Ok(())
}
