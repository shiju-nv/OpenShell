# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  lib,
  rustPlatform,
}:

rustPlatform.buildRustPackage {
  pname = "tmachine";
  version = "0.1.0";

  # Only the crate files, so edits to the Ansible and Nix config beside it
  # do not rebuild tmachine.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
    ];
  };
  cargoLock.lockFile = ./Cargo.lock;
  # `qemu::cleanup::tests` sends SIGHUP to the test process.
  checkFlags = [ "--test-threads=1" ];
}
