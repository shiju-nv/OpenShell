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
