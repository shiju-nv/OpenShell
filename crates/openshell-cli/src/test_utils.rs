// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

#[path = "../../../tests/support/environment.rs"]
mod environment;
pub use environment::Environment;

/// Return a free port for a test that must name its port before binding it.
///
/// A port from binding port 0 can be handed to another socket once released.
/// These candidates lie below the default ephemeral range of supported systems,
/// so only an explicit bind can take one.
pub fn free_fixed_port() -> u16 {
    const FIRST: u32 = 10_240;
    const COUNT: u32 = 32_768 - FIRST;
    static NEXT: AtomicU32 = AtomicU32::new(0);

    let start = std::process::id().wrapping_mul(61);
    (0..COUNT)
        .map(|_| {
            let offset = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % COUNT;
            u16::try_from(FIRST + offset).expect("candidate port fits u16")
        })
        .find(|port| TcpListener::bind((Ipv4Addr::UNSPECIFIED, *port)).is_ok())
        .expect("a free port below the ephemeral range")
}

pub fn with_tmp_xdg(tmp: &Path, f: impl FnOnce(&Path)) {
    with_tmp_xdg_env(tmp, Environment::new(), f);
}

pub fn with_tmp_xdg_env(tmp: &Path, env: Environment, f: impl FnOnce(&Path)) {
    env.set("XDG_CONFIG_HOME", tmp).run(|| {
        let root = PathBuf::from(std::env::var_os("XDG_CONFIG_HOME").unwrap());
        f(&root);
    });
}
