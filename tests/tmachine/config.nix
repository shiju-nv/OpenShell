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
    # Core's Ansible tree, for install hooks: "${ansible}/playbooks/...".
    inherit ansible;
  };
  tmachine = pkgs.callPackage ./. { };
  testRunnerUnwrapped = pkgs.callPackage ../runner { };
  library = import ./lib.nix {
    inherit
      pkgs
      qemu
      images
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
      images = layers.k3sImages;
    };
    fedora-podman-rootful = {
      machine = "fedora";
      runtime = "podman";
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
      rootless = true;
      layers = [
        layers.boot.fedora
        packages.fedora
        layers.basePodmanRootless
      ];
    };
  };
  # Features: features/<name>.nix, or features/<name>/default.nix when it has
  # files beside it. Each is a feature attrset (apply-feature.nix), a
  # list of them (oidc), or an attrset of them (podman-userns' modes), built
  # only with tmachineLib; it says nothing about which environments use it.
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

  # The environments core builds: every base, <base>-<feature> for the bases
  # each feature is used on, and <podman base>-userns-<mode>. Another
  # repository lists its own with mkEnvironment and core's features.
  dockerBases = [ "ubuntu-docker-rootful" ];
  podmanBases = [
    "fedora-podman-rootful"
    "fedora-podman-rootless"
  ];
  containerBases = dockerBases ++ podmanBases;
  featureBases = {
    additional-ca = containerBases;
    cdi = containerBases;
    config-push = dockerBases;
    corporate-proxy = containerBases;
    driver-config = containerBases;
    ipv6 = [ "ubuntu-k3s" ];
    keycloak = containerBases;
    mcp-conformance = [ "ubuntu-k3s" ];
    middleware-http-hooks = dockerBases;
    oidc = dockerBases;
    otlp = podmanBases;
    spiffe = podmanBases;
  };
  # Expand to the same base + ordered features shape consumers declare.
  combination = baseName: suffix: selected: {
    name = baseName + suffix;
    base = bases.${baseName};
    features = selected;
  };
  combinations =
    map (base: combination base "" [ ]) (builtins.attrNames bases)
    ++ pkgs.lib.concatLists (
      pkgs.lib.mapAttrsToList (
        feature: baseNames: map (base: combination base "-${feature}" [ features.${feature} ]) baseNames
      ) featureBases
    )
    # Desktop checks destination CA delivery in every Podman userns mode.
    ++ pkgs.lib.concatMap (
      base:
      pkgs.lib.mapAttrsToList (
        mode: modeFeature:
        combination base "-userns-${mode}" [
          modeFeature
          features.additional-ca
        ]
      ) features.podman-userns
    ) podmanBases;
  environments = map mkEnvironment combinations;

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
