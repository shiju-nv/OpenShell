# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  description = "OpenShell development environment";

  nixConfig = {
    extra-substituters = [ "https://openshell.cachix.org" ];
    extra-trusted-public-keys = [
      "openshell.cachix.org-1:OAr5MunsfH5PZvUsfD08OtGx5RtcwdNZGJdU5FqLm5w="
    ];
  };

  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Keep the QEMU and OVMF runtime used by Apple Silicon test guests on a
    # known-good release. Development shells and cross toolchains use nixpkgs.
    nixpkgs-test-guest.url = "github:NixOS/nixpkgs/0954f7ee2f6bb3dc7d4e3d0d8bcb8fd4bde4cfc5";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Only for checks.tmachine-flake-module, which evaluates a consumer of
    # flakeModules.tmachine the way other repositories use it.
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };

  };

  outputs =
    {
      self,
      flake-utils,
      flake-parts,
      nixpkgs,
      nixpkgs-test-guest,
      treefmt-nix,
      rust-overlay,
      ...
    }:
    let
      # A flake-parts module for repositories with their own tmachine
      # environments (tests/tmachine/flake-module.nix).
      tmachineModule = import ./tests/tmachine/flake-module.nix {
        tmachineFor = system: self.lib.${system}.tmachine;
      };
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      eachSystem =
        f:
        let
          perSystem = flake-utils.lib.eachSystem systems f;
        in
        perSystem
        // {
          flakeModules.tmachine = tmachineModule;
          lib = perSystem.lib // {
            # Exclude large delivery archives, intermediate builder disks and
            # inputs cheaply rebuilt from pinned registry images and k3s releases.
            cachixPushFilter = "(-tmachine-env-|-tmachine-package-builder-|-tmachine-layer-package-builder-|-tmachine-inputs-|-docker-image-|-k3s-airgap-images-)";
          };
        };
    in
    eachSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };
        testGuestPkgs = import nixpkgs-test-guest { inherit system; };
        tmachineRuntimePkgs = if pkgs.stdenv.hostPlatform.isDarwin then testGuestPkgs else pkgs;
        commonDevShellPackages = with pkgs; [
          actionlint
          cargo-auditable
          cargo-deny
          cargo-nextest
          # The gateway's e2fsprogs preflight (openshell_core::e2fsprogs).
          e2fsprogs
          git
          # Required to find packages.
          pkg-config
          # Coverage.
          lcov
          # mise dependencies
          mise
          cmakeMinimal
          zlib
          openssl_3_5
          xz
          gh
          kubernetes-helm
          syft
          trivy
          uv
          yq-go
          zizmor
          zstd
          buf
        ];
        # rust-overlay's macOS cargo wrapper exports DYLD_LIBRARY_PATH, which
        # makes dyld skip launch closures for every process Cargo starts
        # (~25 ms each, more than doubling the workspace tests' CPU time). The
        # unwrapped binary links the system libcurl, as rustup's cargo does.
        # Listed before rustToolchain so it wins on PATH.
        devShellRust =
          pkgs.lib.optional pkgs.stdenv.hostPlatform.isDarwin rustToolchain.availableComponents.cargo
          ++ [ rustToolchain ];
        commonDevShell = {
          packages = devShellRust ++ commonDevShellPackages;
          env = pkgs.lib.foldl' (env: toolchain: env // toolchain.env) { } (builtins.attrValues toolchains);
        };
        treefmtEval = treefmt-nix.lib.evalModule pkgs {
          projectRootFile = "flake.nix";
          programs.nixfmt.enable = true;
        };
        rustToolchain =
          ((pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
            targets = map (toolchain: toolchain.target) (builtins.attrValues toolchains);
          }).overrideAttrs
            {
              propagatedBuildInputs = [ ];
              depsHostHostPropagated = [ ];
              depsTargetTargetPropagated = [ ];
            };
        buildInputs = { pkgs, stdenv }: [
          (pkgs.callPackage ./nix/pkgs/z3.nix { inherit stdenv; })
          (pkgs.callPackage ./nix/pkgs/aws-lc.nix { inherit stdenv; })
        ];
        inherit (import ./nix/toolchain) mkToolchain;
        toolchains = {
          x86_64-gnu = mkToolchain {
            pkgs = pkgs.pkgsCross.gnu64;
            inherit buildInputs;
          };
          x86_64-musl = mkToolchain {
            pkgs = pkgs.pkgsCross.musl64;
            inherit buildInputs;
          };
          aarch64-gnu = mkToolchain {
            pkgs = pkgs.pkgsCross.aarch64-multiplatform;
            inherit buildInputs;
          };
          aarch64-musl = mkToolchain {
            pkgs = pkgs.pkgsCross.aarch64-multiplatform-musl;
            inherit buildInputs;
          };
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          aarch64-darwin = mkToolchain {
            inherit pkgs buildInputs;
          };
        };
        vmRuntime = pkgs.callPackage ./nix/pkgs/vm-runtime.nix { };
        testGuest = import ./nix/test-guest {
          inherit pkgs;
          qemuPkgs = testGuestPkgs;
          firmwarePkgs = testGuestPkgs;
        };
        testMachines = import ./tests/tmachine/config.nix {
          inherit pkgs toolchains rustToolchain;
          qemuPkgs = tmachineRuntimePkgs;
          firmwarePkgs = tmachineRuntimePkgs;
        };
        artifacts = pkgs.callPackage ./tests/tmachine/artifacts.nix { inherit rustToolchain toolchains; };
        checkProtobufCompatibility = pkgs.writeShellApplication {
          name = "check-protobuf-compatibility";
          runtimeInputs = [
            pkgs.buf
            pkgs.git
          ];
          text = ''
            exec ${pkgs.python3}/bin/python3 ${./tasks/scripts}/check_proto_compatibility.py "$@"
          '';
        };
      in
      {
        apps = {
          check-protobuf-compatibility = {
            type = "app";
            program = "${checkProtobufCompatibility}/bin/check-protobuf-compatibility";
          };
          build-artifacts = {
            type = "app";
            program = "${artifacts.all}/bin/build-artifacts";
          };
          build-artifacts-binaries = {
            type = "app";
            program = "${artifacts.binaries}/bin/build-artifacts-binaries";
          };
          build-artifacts-test-archives = {
            type = "app";
            program = "${artifacts.testArchives}/bin/build-artifacts-test-archives";
          };
          build-artifacts-test-images = {
            type = "app";
            program = "${artifacts.testImages}/bin/build-artifacts-test-images";
          };
          build-artifacts-helm = {
            type = "app";
            program = "${artifacts.helm}/bin/build-artifacts-helm";
          };
          build-artifacts-images = {
            type = "app";
            program = "${artifacts.images}/bin/build-artifacts-images";
          };
          test-guest = testGuest.app;
          test-guest-cache = testGuest.cacheApp;
        };

        packages = {
          # Expose app derivations so CI can prepare them before executing once.
          check-protobuf-compatibility = checkProtobufCompatibility;
          build-artifacts-test-archives = artifacts.testArchives;
          build-artifacts-test-images = artifacts.testImages;
          workload-images = artifacts.workloadImages;
          build-artifacts-helm = artifacts.helm;
          vm-runtime = vmRuntime;
          tmachine = testMachines.package;
          tmachine-config = testMachines.config;
          tmachine-unwrapped = testMachines.unwrapped;
          openshell-test-runner = testMachines.testRunner;
          # The runner without the Rust toolchains, for prebuilt tests.
          openshell-test-runner-prebuilt = testMachines.testRunnerPrebuilt;
          # The runner without the VM tools `run` and `build` need, for
          # `matrix`, which only reads the matrix file.
          openshell-test-matrix = testMachines.testRunnerUnwrapped;
        };

        # Each tmachine environment's boot files, which tmachine builds on
        # demand (`nix build .#tmachine-envs.<environment>`).
        legacyPackages.tmachine-envs = testMachines.environments;

        # The tmachine library, for repositories that define their own
        # environments (tests/tmachine/README.md, "Using tmachine from
        # another repository").
        lib.tmachine = testMachines.lib // {
          inherit toolchains;
        };

        checks = testMachines.checks {
          inherit flake-parts system tmachineModule;
          inherit (self.lib.${system}.tmachine) toolchains;
        };

        devShells = {
          default = pkgs.mkShellNoCC commonDevShell;

          # Crypto backend tests need native OpenSSL and Cargo's symbol-prefixed
          # AWS-LC build. The release toolchains expose an unprefixed system
          # AWS-LC libcrypto/libssl that collides with OpenSSL when both link.
          # Cargo builds in a crypto/ subdirectory of the target directory:
          # this shell links differently, and Cargo's fingerprints would
          # otherwise make each shell rebuild the other's dependencies.
          crypto = pkgs.mkShell {
            packages = devShellRust ++ [
              pkgs.cmakeMinimal
              pkgs.pkg-config
              pkgs.uv
            ];
            buildInputs = [ pkgs.openssl_3_5 ];
            env = {
              OPENSSL_LIB_DIR = "${pkgs.lib.getLib pkgs.openssl_3_5}/lib";
              OPENSSL_INCLUDE_DIR = "${pkgs.lib.getDev pkgs.openssl_3_5}/include";
              OPENSSL_NO_VENDOR = "1";
              OPENSSL_STATIC = "0";
              AWS_LC_SYS_USE_SYSTEM = "0";
            };
            shellHook = ''
              export CARGO_TARGET_DIR="''${CARGO_TARGET_DIR:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)/target}/crypto"
            '';
          };

          testing = pkgs.mkShellNoCC (
            commonDevShell
            // {
              packages = commonDevShell.packages ++ [
                pkgs.ansible
                pkgs.skopeo
                pkgs.sshpass
                testMachines.package
              ];
            }
          );
        };

        formatter = treefmtEval.config.build.wrapper;
      }
    );
}
