# SPDX-License-Identifier: Apache-2.0

# Declarative Nix-built PAX file layers (.tar.zst) and read-only ext4 inputs
# disks for tmachine environments. File layers build offline on both
# x86_64-linux and aarch64-darwin without booting a VM or requiring root.
# Package-manager layers are in packages.nix.
{
  pkgs,
  guestInputs,
}:

let
  lib = pkgs.lib;

  unit =
    {
      name,
      text ? null,
      source ? "/etc/systemd/system/${name}",
      wantedBy ? [ ],
      requiredBy ? [ ],
    }:
    {
      files = lib.optional (text != null) {
        path = "etc/systemd/system/${name}";
        content = text;
        mode = "0644";
      };
      symlinks =
        map (target: {
          path = "etc/systemd/system/${target}.wants/${name}";
          target = source;
        }) wantedBy
        ++ map (target: {
          path = "etc/systemd/system/${target}.requires/${name}";
          target = source;
        }) requiredBy;
    };

  # Owner-1000 directories from home/tmachine down to `path`, for dirs.
  homeDirs =
    path:
    let
      parts = lib.splitString "/" (lib.removePrefix "home/tmachine/" path);
    in
    lib.genList (i: {
      path = "home/tmachine/" + lib.concatStringsSep "/" (lib.take (i + 1) parts);
      uid = 1000;
      gid = 1000;
    }) (lib.length parts);

  mkLayer =
    {
      name,
      files ? [ ],
      dirs ? [ ],
      symlinks ? [ ],
      units ? [ ],
      nativeBuildInputs ? [ ],
      extraBuild ? "",
    }:
    let
      check =
        kind: fields: item:
        let
          unknown = lib.subtractLists fields (builtins.attrNames item);
        in
        if unknown != [ ] then
          throw "layer ${name}: unknown ${kind}.${builtins.head unknown}"
        else if kind == "files" && (item ? src) == (item ? content) then
          throw "layer ${name}: ${item.path} needs exactly one of src or content"
        else
          item;
      owner = [
        "path"
        "uid"
        "gid"
      ];
      metadata = owner ++ [
        "mode"
        "xattrs"
      ];
      checkedUnits = map (check "units" [
        "files"
        "symlinks"
      ]) units;
      spec = {
        dirs = map (check "dirs" metadata) dirs;
        files = map (check "files" (
          metadata
          ++ [
            "src"
            "content"
          ]
        )) (files ++ lib.concatMap (u: u.files or [ ]) checkedUnits);
        symlinks = map (check "symlinks" (owner ++ [ "target" ])) (
          symlinks ++ lib.concatMap (u: u.symlinks or [ ]) checkedUnits
        );
      };
      specFile = pkgs.writeText "tmachine-layer-${name}-spec.json" (builtins.toJSON spec);
    in
    pkgs.runCommand "tmachine-layer-${name}.tar.zst"
      {
        # Caller inputs first, so a python3 with extra packages wins.
        nativeBuildInputs = nativeBuildInputs ++ [
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        ${extraBuild}
        python3 ${./scripts/build-layer.py} --spec "${specFile}" --output "$out"
      '';

  # A read-only ext4 inputs disk holding `images`, a list of
  # `{ path; src; zstd ? false; }`: `src` copied (or zstd-compressed) to `path`
  # on the disk. Environments get one built from their base's and layers'
  # images; identical lists share one derivation.
  mkInputsDisk =
    images:
    let
      stage = image: ''
        mkdir -p "staging/$(dirname ${lib.escapeShellArg image.path})"
        ${
          if image.zstd or false then
            "zstd -T0 -3 -q -c ${image.src} > staging/${lib.escapeShellArg image.path}"
          else
            "cp ${image.src} staging/${lib.escapeShellArg image.path}"
        }
        chmod 0644 staging/${lib.escapeShellArg image.path}
      '';
    in
    # .github/actions/setup-nix/action.yml excludes this prefix from Cachix.
    pkgs.runCommand "tmachine-inputs-disk.ext4"
      {
        nativeBuildInputs = [
          pkgs.e2fsprogs
          pkgs.zstd
        ];
        # For reproducibility use a fixed UUID, hash
        # seed and time, and the staged files' times pinned too.
        E2FSPROGS_FAKE_TIME = "315532800";
      }
      ''
        mkdir -p staging
        ${lib.concatMapStrings stage images}
        find staging -exec touch -h -d @315532800 {} +
        size_mb=$(( $(du -sm staging | cut -f1) + 64 ))
        mkfs.ext4 -q -F -L TMACHINE_IN \
          -U 0d3a9f2e-7c41-4f0b-8b6e-2a5c9e1d4f70 -E hash_seed=0d3a9f2e-7c41-4f0b-8b6e-2a5c9e1d4f70 \
          -d staging "$out" "''${size_mb}M"
      '';

  gatewayOverrideFile = name: body: {
    path = "etc/openshell-test/gateway-overrides.d/${name}.toml";
    content = "[openshell]\nversion = 2\n\n${body}";
    mode = "0644";
  };

  # The container runtime a base layer provides, as an Ansible local fact
  # (ansible_local.tmachine) for the Layer 2 installers.
  runtimeFact = runtime: {
    path = "etc/ansible/facts.d/tmachine.fact";
    content = builtins.toJSON runtime + "\n";
  };

  # Lets a fixture container use a host path the layer ships. Layer paths
  # with a label keep it; the boot-time relabel skips them.
  containerFile = {
    xattrs."security.selinux" = "system_u:object_r:container_file_t:s0";
  };

  testEnvFile = name: vars: {
    path = "etc/openshell-test/env.d/${name}.env";
    content = lib.concatStrings (lib.mapAttrsToList (k: v: "${k}=${v}\n") vars);
    mode = "0600";
    uid = 1000;
    gid = 1000;
  };

  boot = import ./boot.nix {
    inherit
      pkgs
      guestInputs
      unit
      testEnvFile
      ;
    inherit mkLayer;
  };
  # Both ExecStart and Quadlet's word lists accept double-quoted C escapes.
  # The resulting systemd command still expands variables and specifiers.
  quoteWord = value: builtins.toJSON (lib.replaceStrings [ "$" "%" ] [ "$$" "%%" ] value);
  docker = import ./runtimes/docker.nix {
    inherit quoteWord;
    inherit
      lib
      unit
      mkLayer
      runtimeFact
      testEnvFile
      ;
  };
  podman = import ./runtimes/podman.nix {
    inherit quoteWord;
    inherit
      lib
      mkLayer
      unit
      homeDirs
      runtimeFact
      testEnvFile
      ;
  };
  k3s = import ./runtimes/k3s.nix {
    inherit
      pkgs
      guestInputs
      mkLayer
      unit
      ;
  };
in
{
  inherit
    mkLayer
    mkInputsDisk
    homeDirs
    containerFile
    gatewayOverrideFile
    testEnvFile
    unit
    ;
  inherit boot;
  inherit (podman) basePodmanRootful basePodmanRootless;
  inherit (k3s) baseK3s k3sImages;
  inherit (docker) baseDocker;
  applyFeature = import ./apply-feature.nix {
    inherit pkgs mkLayer;
    fixtures = {
      docker = docker.dockerFixture;
      podman = podman.podmanFixture;
    };
  };
}
