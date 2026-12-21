// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

pub(crate) mod cache;
pub(crate) mod config;
pub(crate) mod discovery;
pub(crate) mod filter;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_pki;

use envoy_proxy_dynamic_modules_rust_sdk::declare_all_init_functions;

declare_all_init_functions!(
    init,
    network: filter::new_network_filter_config_fn,
);

fn init() -> bool {
    true
}
