// SPDX-License-Identifier: Apache-2.0

//! `openshell-continuity`: the continuity suite as one program.
//!
//! The tests are registered by `#[testkit::test]` in this crate's library;
//! see `testkit::program` for the commands.

use std::process::ExitCode;

// A dependency that is never named is not linked, and its tests would be
// missing.
use continuity as _;

fn main() -> ExitCode {
    testkit::program::main_for(env!("CARGO_PKG_NAME"), env!("CARGO_BIN_NAME"))
}
