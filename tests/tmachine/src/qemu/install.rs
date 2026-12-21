// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::{Context, Result};
use blake3::Hasher;

use crate::ansible::ExtraVars;
use crate::config::{Environment, Installer};

use super::ansible_hash::hash_sources;
use super::layer::{cached_install_disk, hash_extra_vars, hash_files};
use super::setup::EnvironmentDisk;

const INSTALL_CACHE_VERSION: &[u8] = b"tmachine-install-blake3-v6";

/// Install OpenShell on an overlay of the distro disk (reusing
/// a cached install disk). Returns the installed disk.
pub async fn install(
    env_disk: &EnvironmentDisk,
    environment: &Environment,
    installer: &Installer,
) -> Result<PathBuf> {
    let hooks = environment.install.iter().chain([&installer.hook]);
    let playbooks: Vec<_> = hooks
        .clone()
        .flat_map(|hook| &hook.playbooks)
        .cloned()
        .collect();
    let extra_vars = ExtraVars::resolve(
        hooks.clone().flat_map(|hook| &hook.inputs),
        hooks.flat_map(|hook| &hook.vars),
    )
    .with_context(|| format!("installer {}", installer.name))?;

    if playbooks.is_empty() && extra_vars.is_empty() {
        return Ok(env_disk.rootfs());
    }

    let hash = install_hash(env_disk, &playbooks, &extra_vars)?;
    cached_install_disk(env_disk, &hash, &playbooks, &extra_vars).await
}

fn install_hash(
    env_disk: &EnvironmentDisk,
    playbooks: &[PathBuf],
    extra_vars: &ExtraVars,
) -> Result<String> {
    let mut hasher = Hasher::new();
    hasher.update(INSTALL_CACHE_VERSION);
    // Covers the backing disk, boot files, ordered layers and optional inputs.
    let setup = env_disk.identity()?;
    hasher.update(&(setup.len() as u64).to_le_bytes());
    hasher.update(&setup);
    hash_sources(&mut hasher).context("failed to hash Ansible sources")?;
    hash_files(&mut hasher, playbooks).context("failed to hash install playbooks")?;
    hash_extra_vars(&mut hasher, extra_vars)?;
    Ok(hasher.finalize().to_hex().to_string())
}
