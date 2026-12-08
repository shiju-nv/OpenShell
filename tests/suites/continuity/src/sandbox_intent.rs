// SPDX-License-Identifier: Apache-2.0

//! A disruption keeps each sandbox's running or stopped intent.
//!
//! Every disruption restarts the gateway, and a gateway that shuts down stops
//! the sandboxes it runs. When it comes back, it starts the running sandbox
//! again, so that sandbox's processes start after `seed`, with the same SSH
//! host key. It leaves the stopped sandbox stopped.

use testkit::sdk::{SandboxPhase, SandboxRef};
use testkit::{Context, ResultExt as _};

use crate::probe::Probe;
use crate::scenario::{name, sandbox};

/// The time `seed` ran, in seconds since the epoch on the sandbox's clock,
/// and the sandbox's SSH host key fingerprint, one per line.
const MARKER: &str = "/sandbox/.continuity-intent";
/// How much later than `seed` the restarted sandbox's first process must
/// have started. Both times are whole seconds, and the kernel's boot time,
/// from which the start time is computed, can move by a second when the
/// clock is adjusted. A restart takes longer than this.
const RESTART_MARGIN_SECS: u64 = 2;

/// Creates a running sandbox that records when `seed` ran and its host key,
/// and a sandbox that is stopped.
#[testkit::test]
async fn seed(cx: &mut Context) -> testkit::Result {
    sandbox(cx, "stop")?.create_ready().await?.stop().await?;

    let running = sandbox(cx, "run")?.create_ready().await?;
    let fingerprint = host_key(&running.get().await?)?;
    running
        .exec([
            "sh",
            "-c",
            "printf '%s\\n%s\\n' \"$(date +%s)\" \"$1\" > \"$2\" && sync",
            "sh",
            &fingerprint,
            MARKER,
        ])
        .await?
        .success()
        .context("record the seed time and host key")?;
    Ok(())
}

/// The running sandbox's processes started after `seed`, it kept its host
/// key, and the stopped sandbox is still stopped.
#[testkit::test]
async fn verify(cx: &mut Context) -> testkit::Result {
    // Adopting tracks the sandboxes, so cleanup deletes them after this test.
    let running = cx
        .adopt(&name("run")?)
        .await
        .context("find the running sandbox")?;
    let stopped = cx
        .adopt(&name("stop")?)
        .await
        .context("find the stopped sandbox")?;
    let ready = running.wait_ready().await?;

    // The marker, the kernel's boot time, the clock tick rate, and the stat
    // line of the sandbox's first process.
    let script = format!(
        "cat '{MARKER}' && grep '^btime ' /proc/stat \
         && (getconf CLK_TCK 2>/dev/null || echo 100) && cat /proc/1/stat"
    );
    let probe = running.exec(["sh", "-c", &script]).await?.success()?;
    let observed =
        Probe::parse(&probe.stdout).context(format!("read the probe output {:?}", probe.stdout))?;
    testkit::ensure!(
        observed.started >= observed.seeded + RESTART_MARGIN_SECS,
        "sandbox {} has run since {}, within {RESTART_MARGIN_SECS}s of seed recording {}: the \
         disruption didn't restart it",
        running.name(),
        observed.started,
        observed.seeded
    );
    let fingerprint = host_key(&ready)?;
    testkit::ensure!(
        fingerprint == observed.fingerprint,
        "sandbox {}'s host key changed from {} to {fingerprint}",
        running.name(),
        observed.fingerprint
    );

    // The running sandbox is ready, so the gateway has reconciled both.
    stopped
        .expect_listed(SandboxPhase::Stopped)
        .await
        .context("the sandbox stopped before the disruption")?;

    if cx.compute_driver().await? == "vm" {
        vm_support::ensure_token_live(&vm_support::StateDir::from_env()?, running.name())?;
    }
    Ok(())
}

/// A sandbox's SSH host key fingerprint.
fn host_key(sandbox: &SandboxRef) -> testkit::Result<String> {
    sandbox.host_key_fingerprint.clone().ok_or_else(|| {
        testkit::Error::msg(format!(
            "sandbox {} has no host key fingerprint",
            sandbox.name
        ))
    })
}
