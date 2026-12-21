// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

pub(super) struct QemuImage {
    path: PathBuf,
}

impl QemuImage {
    pub(super) async fn create(base_image: &Path, path: PathBuf) -> Result<Self> {
        let base_image = std::fs::canonicalize(base_image)
            .with_context(|| format!("canonicalize backing disk {}", base_image.display()))?;
        let status = Command::new("qemu-img")
            .kill_on_drop(true)
            .args(["create", "-f", "qcow2", "-F", "qcow2", "-b"])
            .arg(&base_image)
            .arg(&path)
            .status()
            .await
            .context("run qemu-img create")?;

        ensure!(
            status.success(),
            "qemu-img create failed for {} (backing {}): {status}",
            path.display(),
            base_image.display()
        );
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}
