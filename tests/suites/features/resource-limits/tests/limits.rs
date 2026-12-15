// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Declared sandbox CPU and memory limits are enforced by the workload's
//! cgroup, not just stored and returned by the API.
//!
//! Conformance checks that a template stores its resources. It can't check
//! enforcement: not every driver enforces limits, and those that do report it
//! in their gateway info capabilities. These tests run where the driver
//! reports both limits, and read the cgroup v2 files from inside the sandbox.

use testkit::sdk::raw::proto;
use testkit::{Context, Error, Sandbox};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const CGROUP_READ_POLICY: &str = "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /lib64, /proc, /etc, /sys/fs/cgroup]
  read_write: [/sandbox, /tmp, /dev/null]
landlock:
  compatibility: best_effort
network_policies: {}
";

const CPU_REQUEST: &str = "500m";
const MEMORY_REQUEST: &str = "512Mi";
/// A 50000us quota over a 100000us CFS period, what `--cpus=0.5` gives a
/// container.
const EXPECTED_CPU_MAX: &str = "50000 100000";
/// 512 * 1024 * 1024 bytes.
const EXPECTED_MEMORY_MAX: &str = "536870912";

async fn require_cpu_and_memory_limit_support(cx: &Context) -> testkit::Result {
    let info = cx.gateway_info().await?;
    let resources = info
        .compute_drivers
        .first()
        .and_then(|driver| driver.capabilities.as_ref())
        .and_then(|capabilities| capabilities.resource_capabilities.as_ref())
        .ok_or_else(|| Error::msg("the gateway reports no compute driver resource capabilities"))?;
    let cpu = resources
        .cpu
        .as_ref()
        .is_some_and(|cpu| cpu.limit_supported);
    let memory = resources
        .memory
        .as_ref()
        .is_some_and(|memory| memory.limit_supported);
    testkit::ensure!(
        cpu && memory,
        "this suite needs a driver that enforces CPU and memory limits; the gateway reports cpu={cpu}, memory={memory}"
    );
    Ok(())
}

async fn assert_declared_cgroup_limits(sandbox: &Sandbox) -> testkit::Result {
    for (file, expected, request) in [
        ("memory.max", EXPECTED_MEMORY_MAX, MEMORY_REQUEST),
        ("cpu.max", EXPECTED_CPU_MAX, CPU_REQUEST),
    ] {
        let path = format!("/sys/fs/cgroup/{file}");
        let output = sandbox.exec(["cat", path.as_str()]).await?.success()?;
        let value = output.stdout.trim();
        testkit::ensure!(
            value == expected,
            "{path} reads {value:?}; expected {expected:?} for the declared {request} limit"
        );
    }
    Ok(())
}

/// A sandbox created with `--cpu 500m --memory 512Mi` reads those limits from
/// its own `cpu.max` and `memory.max`.
#[testkit::test]
async fn declared_limits_are_enforced_by_the_sandbox_cgroup(cx: &mut Context) -> testkit::Result {
    require_cpu_and_memory_limit_support(cx).await?;

    let sandbox = cx
        .cli_sandbox("rl")
        .args(["--cpu", CPU_REQUEST, "--memory", MEMORY_REQUEST])
        .policy_yaml(CGROUP_READ_POLICY)
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;

    assert_declared_cgroup_limits(&sandbox).await
}

/// A sandbox created from an image with no embedded policy and without
/// `--policy` receives the restrictive default policy, enforces Landlock on
/// ungranted paths, and reads its declared limits from `cpu.max` and
/// `memory.max`.
#[testkit::test]
async fn default_policy_reads_declared_limits_from_sandbox_cgroup(
    cx: &mut Context,
) -> testkit::Result {
    require_cpu_and_memory_limit_support(cx).await?;

    let name = cx.name("rld");
    let image = testkit::base_image();
    cx.track(&name);
    cx.cli_handle()
        .without_env("OPENSHELL_SANDBOX_POLICY")
        .run([
            "sandbox",
            "create",
            "--name",
            &name,
            "--no-tty",
            "--detach",
            "--from",
            &image,
            "--cpu",
            CPU_REQUEST,
            "--memory",
            MEMORY_REQUEST,
            "--",
            "sleep",
            "infinity",
        ])
        .await?
        .success()?;
    let sandbox = cx.adopt(&name).await?;
    sandbox.wait_ready().await?;

    for policy_path in ["/etc/openshell/policy.yaml", "/etc/navigator/policy.yaml"] {
        let embedded = sandbox.exec(["test", "-e", policy_path]).await?;
        testkit::ensure!(
            embedded.exit_code == 1,
            "image {image} must not embed {policy_path}; `test -e` exited {} (stderr: {:?})",
            embedded.exit_code,
            embedded.stderr.trim()
        );
    }

    let config = sandbox.config().await?;
    testkit::ensure!(
        config.policy_source == proto::PolicySource::Sandbox as i32,
        "expected sandbox-scoped default policy, got policy_source={}",
        config.policy_source
    );
    let read_only = config
        .policy
        .as_ref()
        .and_then(|policy| policy.filesystem.as_ref())
        .map(|fs| fs.read_only.as_slice())
        .unwrap_or_default();
    testkit::ensure!(
        read_only.iter().any(|path| path == "/sys/fs/cgroup"),
        "expected restrictive default policy read_only to include /sys/fs/cgroup; got {read_only:?}"
    );

    // `best_effort` lets the workload start even if Landlock degrades. Probe
    // world-readable directories outside the default grants (`/opt` and parent
    // `/sys`) to prove Landlock is actively enforcing while `/sys/fs/cgroup`
    // remains readable.
    for denied_dir in ["/opt", "/sys"] {
        let output = sandbox.exec(["env", "LC_ALL=C", "ls", denied_dir]).await?;
        testkit::ensure!(
            output.exit_code != 0
                && output
                    .stderr
                    .to_ascii_lowercase()
                    .contains("permission denied"),
            "expected Landlock to deny reading {denied_dir}, got exit {} stdout={:?} stderr={:?}",
            output.exit_code,
            output.stdout.trim(),
            output.stderr.trim()
        );
    }

    assert_declared_cgroup_limits(&sandbox).await
}
