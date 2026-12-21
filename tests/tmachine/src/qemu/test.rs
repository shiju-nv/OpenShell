// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};

use crate::ansible::ExtraVars;
use crate::config::{Environment, Installer, Testsuite};

use super::layer::run_playbooks;
use super::session::Session;
use super::setup::EnvironmentDisk;

pub async fn test(
    env_disk: &EnvironmentDisk,
    environment: &Environment,
    installer: &Installer,
    testsuite: &Testsuite,
) -> Result<()> {
    let extra_vars = ExtraVars::resolve(&testsuite.hook.inputs, &testsuite.hook.vars)
        .with_context(|| format!("testsuite {}", testsuite.name))?;
    let session = Session::up(env_disk, environment, installer).await?;
    run_playbooks(&testsuite.hook.playbooks, &extra_vars).await?;

    if testsuite.interactive {
        println!("Opening an SSH shell in the tmachine VM.");
        let ssh_status = session.shell().await;
        session.down().await;
        let ssh_status = ssh_status?;
        anyhow::ensure!(ssh_status.success(), "SSH shell exited with {ssh_status}");
        return Ok(());
    }

    session.down().await;
    Ok(())
}
