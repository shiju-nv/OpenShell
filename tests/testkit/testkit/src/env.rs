// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::error::{Error, Result};

/// The value of the environment variable `name`, or an error that it is not
/// set and that the suite needs `needs`. An empty value counts as not set.
/// Support crates read the services an environment publishes with this, so
/// a missing service fails the test instead of skipping it.
pub fn required_env(name: &str, needs: &str) -> Result<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::msg(format!("{name} is not set; this suite needs {needs}")))
}

/// The variable an environment sets to `1` to say its gateway may be changed
/// for every sandbox: scaled, restarted, upgraded, or given global settings.
pub const DISPOSABLE_GATEWAY_ENV: &str = "OPENSHELL_TEST_DISPOSABLE_GATEWAY";

/// Fails unless [`DISPOSABLE_GATEWAY_ENV`] is `1`. A destructive test calls
/// this first, so it never changes a gateway that other people or tests use.
pub fn require_disposable_gateway() -> Result {
    match std::env::var(DISPOSABLE_GATEWAY_ENV).as_deref() {
        Ok("1") => Ok(()),
        _ => Err(Error::msg(format!(
            "{DISPOSABLE_GATEWAY_ENV} is not 1; this test changes the gateway for every sandbox, so it runs only against a disposable gateway"
        ))),
    }
}
