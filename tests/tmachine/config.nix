# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  toolchains,
  rustToolchain,
  qemuPkgs ? pkgs,
  firmwarePkgs ? pkgs,
}:

let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  gnuTarget = toolchains.${if isAarch64 then "aarch64-gnu" else "x86_64-gnu"}.target;
  muslTarget = toolchains.${if isAarch64 then "aarch64-musl" else "x86_64-musl"}.target;
  images = import ./images.nix {
    inherit
      pkgs
      qemuPkgs
      firmwarePkgs
      ;
  };
  guestInputs = import ./guest-inputs.nix {
    inherit pkgs isAarch64;
  };
  # Headless QEMU (no GUI, audio or USB redirection): about half the
  # download of the default build, and cached by cache.nixos.org.
  qemu = qemuPkgs.qemu_test;
  assemble = import ./assemble.nix { inherit pkgs; };
  layers = import ./layers.nix {
    inherit pkgs guestInputs;
  };
  autoscaling = import ./runtimes/k3s-autoscaling.nix {
    inherit pkgs guestInputs layers;
  };
  packages = import ./packages.nix {
    inherit
      pkgs
      images
      layers
      assemble
      qemu
      ;
    inherit (guestInputs) pick;
  };
  # What feature files (features/<name>.nix, features/<name>/default.nix)
  # build with. They get only these, not layers.nix or guest-inputs.nix, so
  # they stay self-contained.
  tmachineLib = {
    inherit (layers)
      unit
      homeDirs
      testEnvFile
      gatewayOverrideFile
      containerFile
      ;
    inherit (packages) mkPackageLayer;
    # A pinned container image: { name, tag, digest, hash.{aarch64,x86_64} }.
    inherit (guestInputs) image;
    inherit (library) workload;
    # Core's Ansible tree, for install hooks: "${ansible}/playbooks/...".
    inherit ansible;
  };
  tmachine = pkgs.callPackage ./. { };
  testRunnerUnwrapped = pkgs.callPackage ../runner { };
  library = import ./lib.nix {
    distroImages = images;
    inherit
      pkgs
      qemu
      assemble
      tmachine
      testRunnerUnwrapped
      ;
    inherit (layers) mkInputsDisk applyFeature;
  };
  inherit (library) ansible mkEnvironment mkTmachine;

  installers = import ./installers.nix {
    inherit
      pkgs
      guestInputs
      ansible
      gnuTarget
      muslTarget
      ;
  };

  python = tmachineLib.workload "e2e-python";
  bases = {
    # The stock distro and the boot layers only, with no runtime or other
    # packages: for testing that installing OpenShell's packages pulls in
    # their dependencies. The stock Fedora image ships Podman.
    ubuntu = {
      machine = "ubuntu";
      layers = [ layers.boot.ubuntu ];
    };
    fedora = {
      machine = "fedora";
      layers = [ layers.boot.fedora ];
    };
    ubuntu-docker-rootful = {
      machine = "ubuntu";
      runtime = "docker";
      images = [ python ];
      rootless = false;
      layers = [
        layers.boot.ubuntu
        packages.ubuntuDocker
        layers.baseDocker
      ];
    };
    ubuntu-k3s = {
      machine = "ubuntu";
      layers = [
        layers.boot.ubuntu
        layers.baseK3s
      ];
      runtime = "k3s";
      images = layers.k3sImages ++ [ python ];
    };
    ubuntu-k3s-autoscaling = {
      machine = "ubuntu";
      runtime = "k3s";
      layers = [
        layers.boot.ubuntu
        layers.baseK3s
        autoscaling.fixtures
      ];
      images = autoscaling.images ++ [ python ];
    };
    fedora-podman-rootful = {
      machine = "fedora";
      runtime = "podman";
      images = [ python ];
      rootless = false;
      layers = [
        layers.boot.fedora
        packages.fedora
        layers.basePodmanRootful
      ];
    };
    fedora-podman-rootless = {
      machine = "fedora";
      runtime = "podman";
      images = [ python ];
      rootless = true;
      layers = [
        layers.boot.fedora
        packages.fedora
        layers.basePodmanRootless
      ];
    };
  };
  # Features: features/<name>.nix, or features/<name>/default.nix when it has
  # files beside it. Each is a feature attrset (apply-feature.nix) or a
  # list of them (oidc), built only with tmachineLib.
  featureFiles = pkgs.lib.filterAttrs (
    file: type:
    (type == "regular" && pkgs.lib.hasSuffix ".nix" file)
    || (type == "directory" && builtins.pathExists (./features + "/${file}/default.nix"))
  ) (builtins.readDir ./features);
  features = pkgs.lib.mapAttrs' (
    file: _:
    pkgs.lib.nameValuePair (pkgs.lib.removeSuffix ".nix" file) (
      import (./features + "/${file}") { inherit pkgs muslTarget tmachineLib; }
    )
  ) featureFiles;

  # Core boot-tests the bases and runs each feature on k3s. Desktop
  # composes its own environments from the container bases.
  environments =
    pkgs.lib.mapAttrsToList (name: base: mkEnvironment { inherit name base; }) (
      removeAttrs bases [ "ubuntu-k3s-autoscaling" ]
    )
    ++ [
      (mkEnvironment {
        name = "ubuntu-k3s-autoscaling";
        base = bases.ubuntu-k3s-autoscaling;
        features = [ features.postgres ];
      })
      (mkEnvironment {
        name = "ubuntu-k3s-ipv6-postgres";
        base = bases.ubuntu-k3s;
        features = [
          features.ipv6
          features.postgres
        ];
      })
    ]
    ++ pkgs.lib.mapAttrsToList (
      name: feature:
      mkEnvironment {
        name = "ubuntu-k3s-${name}";
        base = bases.ubuntu-k3s;
        features = [ feature ];
      }
    ) features;

  testsuites = [
    {
      name = "shell";
      playbooks = [ "${ansible}/playbooks/shell.yaml" ];
      inputs = { };
      interactive = true;
    }
    {
      # Passes once the machine is up: tmachine has already waited for
      # tmachine-ready.target. CI's boot smoke rows run it.
      name = "boot";
      playbooks = [ "${ansible}/playbooks/boot.yaml" ];
      inputs = { };
    }
  ];

  # Core's wrappers, built with the same library other repositories use.
  core = mkTmachine { inherit environments installers testsuites; };
  # Runs a test family in a tmachine environment with tests/runner
  # (`nix run .#openshell-test-runner -- run --environment ubuntu-k3s
  # --installer k3s --family conformance`). It cross-builds guest test
  # bundles, so it needs the toolchains; `core.testRunner` (prebuilt) leaves
  # them (about 1 GiB) out, for runs given `--bundle` or `--program`.
  testRunner = core.mkTestRunner {
    runtimeInputs = [ rustToolchain ];
    runtimeEnv = pkgs.lib.foldl' (env: toolchain: env // toolchain.env) { } (
      builtins.attrValues toolchains
    );
  };
in
{
  package = core.tmachine;
  unwrapped = tmachine;
  inherit (core) config environments;
  inherit testRunner testRunnerUnwrapped;
  testRunnerPrebuilt = core.testRunner;
  checks = import ./checks.nix {
    inherit (core) environments;
    inherit
      assemble
      pkgs
      layers
      library
      bases
      features
      ;
  };
  # The library other repositories build their environments and wrappers
  # with (the flake's `lib.<system>.tmachine`). Core's installers and
  # testsuites are by name, e.g. `installers.binaries`.
  lib = {
    # The nixpkgs core builds with. Give it to feature files (`pkgs`) so their
    # layers are core's derivations, which core's Cachix has.
    inherit pkgs;
    inherit (library) ansible mkEnvironment mkTmachine;
    inherit tmachineLib bases features;
    # The runner without VM tools, for `openshell-test-runner matrix`.
    testMatrix = testRunnerUnwrapped;
    installers = pkgs.lib.listToAttrs (map (x: pkgs.lib.nameValuePair x.name x) installers);
    testsuites = pkgs.lib.listToAttrs (map (x: pkgs.lib.nameValuePair x.name x) testsuites);
  };
}
