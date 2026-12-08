// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A sandbox and its workspace survive a disruption.

use testkit::{Context, ResultExt as _};

use crate::scenario::{id, name, sandbox};

const MARKER: &str = "/sandbox/.continuity-marker";

/// Creates a sandbox, waits until it runs commands, and writes the run id to a
/// file in its workspace.
#[testkit::test]
async fn seed(cx: &mut Context) -> testkit::Result {
    sandbox(cx, "ws")?
        .create_ready()
        .await?
        .exec([
            "sh",
            "-c",
            "printf '%s\\n' \"$1\" > \"$2\" && sync",
            "sh",
            &id()?,
            MARKER,
        ])
        .await?
        .success()
        .context("write the marker")?;
    Ok(())
}

/// The sandbox is still listed and ready, its file is intact, and a sandbox
/// created after the disruption runs commands.
#[testkit::test]
async fn verify(cx: &mut Context) -> testkit::Result {
    let (sandbox, id) = (name("ws")?, id()?);
    // Adopting tracks the sandbox, so cleanup deletes it after this test.
    let existing = cx
        .adopt(&sandbox)
        .await
        .context("find the seeded sandbox")?;
    existing.wait_ready().await?;
    existing
        .exec(["cat", MARKER])
        .await?
        .expect_stdout(&format!("{id}\n"))
        .context("read the marker after the disruption")?;

    let fresh = cx.sandbox("after").create_ready().await?;
    fresh
        .exec(["true"])
        .await?
        .success()
        .context("run a command in a new sandbox")?;
    Ok(())
}
