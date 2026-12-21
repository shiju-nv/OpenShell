// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tmachine::config::Config;
use tmachine::{EnvironmentDisk, install, test};

#[derive(Parser)]
#[command(name = "tmachine")]
struct Cli {
    #[arg(long, default_value = "config.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the environment's directory, from TMACHINE_RESOLVE_ENVIRONMENT.
    Setup { environment: String },
    Install {
        /// The environment's boot files: `rootfs.qcow2`, `vmlinuz`, `initrd`,
        /// `root-args`, `layers.tar`, `identity` and optional `inputs.ext4`. Without it, tmachine runs the program
        /// named by TMACHINE_RESOLVE_ENVIRONMENT with the environment's name
        /// and uses the directory it prints.
        #[arg(long, value_name = "DIR")]
        environment_dir: Option<PathBuf>,
        environment: String,
        installer: String,
    },
    Test {
        /// As for `install`.
        #[arg(long, value_name = "DIR")]
        environment_dir: Option<PathBuf>,
        environment: String,
        installer: String,
        testsuite: String,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // A SIGTERM from CI cancellation must not leave QEMU holding the SSH port.
    tmachine::until_signal(run(cli))
        .await
        .unwrap_or_else(|status| std::process::exit(status))
}

async fn run(cli: Cli) -> Result<()> {
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Setup { environment } => {
            config.environment(&environment)?;
            let disk = EnvironmentDisk::resolve(&environment, None).await?;
            println!("{}", disk.path().display());
        }
        Command::Install {
            environment_dir,
            environment,
            installer,
        } => {
            let environment = config.environment(&environment)?;
            let installer = config.installer(&installer)?;
            let env_disk =
                EnvironmentDisk::resolve(&environment.name, environment_dir.as_deref()).await?;
            install(&env_disk, environment, installer).await?;
        }
        Command::Test {
            environment_dir,
            environment,
            installer,
            testsuite,
        } => {
            let environment = config.environment(&environment)?;
            let installer = config.installer(&installer)?;
            let testsuite = config.testsuite(&testsuite)?;
            let env_disk =
                EnvironmentDisk::resolve(&environment.name, environment_dir.as_deref()).await?;
            test(&env_disk, environment, installer, testsuite).await?;
        }
    }

    Ok(())
}
