# SPDX-License-Identifier: Apache-2.0

# The tmachine Nix library: what another repository needs to define its own
# tmachine environments and wrappers. The flake exports it as
# `lib.<system>.tmachine`; core's own environments and wrappers
# (config.nix) are built with it too.
{
  pkgs,
  qemu,
  distroImages,
  assemble,
  mkInputsDisk,
  applyFeature,
  tmachine,
  testRunnerUnwrapped,
}:

rec {
  # Core's Ansible tree. Installers and testsuites name playbooks in it as
  # "${ansible}/playbooks/<playbook>.yaml". Its ansible.cfg finds the
  # inventory and roles next to itself, in the store.
  ansible = ./ansible;

  # Host-built images arrive through install inputs, after the boot disk is built.
  workload =
    name:
    let
      images = import ../workload/images.nix { inherit (pkgs) lib; };
      image = images.${name} or (throw "tmachine: unknown workload ${name}");
    in
    {
      install.inputs."openshell_workload_${image.key}" = image.archive;
      install.vars."openshell_test_env_${image.override}" = image.local;
    };

  # An environment: a base plus features.
  #
  # - base: one of `bases`, or the same shape: `machine` ("ubuntu" or
  #   "fedora"), `layers` (file layers), and optional `runtime` ("docker",
  #   "podman", "k3s"), `rootless` and `images` (as in feature.images).
  # - features: feature attrsets (`features`, or your own; see
  #   README.md, Adding a feature, for the fields); nested lists are flattened.
  #   A feature that can't run on the base fails here, naming both.
  # - install: an optional hook ({ playbooks; inputs; vars; }) run when
  #   OpenShell is installed, merged with the features' hooks.
  # - images: additional images in the same format as feature.images.
  #
  # `disk` links the distro disk, kernel, initrd and optional image inputs
  # alongside the ordered files to extract on first boot.
  mkEnvironment =
    {
      name,
      base,
      features ? [ ],
      images ? [ ],
      install ? null,
    }:
    let
      lib = pkgs.lib;
      image = distroImages.${base.machine};
      target = {
        runtime = base.runtime or null;
        rootless = base.rootless or false;
      };
      applied = map (feature: applyFeature feature target) (lib.flatten features);
      dependencies = base.images or [ ] ++ lib.concatMap (a: a.images) applied ++ images;
      diskImages = lib.filter (entry: !(entry ? install)) dependencies;
      installImages = lib.filter (entry: entry ? install) dependencies;
      checkFields =
        kind: fields: item:
        let
          unknown = lib.subtractLists fields (builtins.attrNames item);
        in
        if unknown == [ ] then
          item
        else
          throw "environment ${name}: unknown ${kind}.${builtins.head unknown}";
      checkImage = checkFields "images" [
        "path"
        "src"
        "zstd"
      ];
      invalidPart = part: part == "" || part == "." || part == "..";
      # k3s implementations give OpenShell's chart values in their own files,
      # and Helm keeps only the last value at a path (a list is replaced
      # whole), so two features must not set the same path. Merge trees whose
      # leaves name the feature, failing where both sides have a leaf.
      helmOwners =
        let
          owner =
            tree: if builtins.isString tree then tree else lib.head (lib.collect builtins.isString tree);
          claim =
            path: taken: new:
            lib.foldl' (
              acc: key:
              if !(acc ? ${key}) then
                acc // { ${key} = new.${key}; }
              else if builtins.isAttrs acc.${key} && builtins.isAttrs new.${key} then
                acc // { ${key} = claim (path ++ [ key ]) acc.${key} new.${key}; }
              else
                throw "environment ${name}: ${owner acc.${key}} and ${owner new.${key}} both set Helm value ${
                  lib.concatStringsSep "." (path ++ [ key ])
                }"
            ) taken (builtins.attrNames new);
        in
        lib.foldl' (
          taken: a:
          claim [ ] taken (
            lib.mapAttrsRecursiveCond (value: !lib.isDerivation value) (_: _: a.name) a.helmValues
          )
        ) { } applied;
      # One entry per path; the same path from two layers must be the same
      # file.
      imageList = lib.foldl' (
        acc: imageEntry:
        let
          entry = checkImage imageEntry;
          seen = lib.findFirst (other: other.path == entry.path) null acc;
        in
        if lib.any invalidPart (lib.splitString "/" entry.path) then
          throw "environment ${name}: expected a canonical relative inputs path, got ${entry.path}"
        else if seen == null then
          acc ++ [ entry ]
        else if
          toString seen.src == toString entry.src && (seen.zstd or false) == (entry.zstd or false)
        then
          acc
        else
          throw "environment ${name}: two features put different files at ${entry.path} on the inputs disk"
      ) [ ] diskImages;
      inputs = if imageList == [ ] then null else mkInputsDisk imageList;
      checkHook = checkFields "install" [
        "playbooks"
        "inputs"
        "vars"
      ];
      hooks = map checkHook (lib.filter (hook: hook != null) ([ install ] ++ map (a: a.install) applied));
      imageHooks = map (entry: (checkFields "images" [ "install" ] entry).install) installImages;
      mergeHookValues =
        group: field:
        lib.zipAttrsWith (
          key: values:
          let
            first = builtins.head values;
            rest = builtins.tail values;
          in
          if !lib.all (v: builtins.toJSON v == builtins.toJSON first) rest then
            throw "environment ${name}: conflicting install.${field}.${key}"
          else if field == "inputs" && rest != [ ] then
            # Equal filenames can carry different Nix store dependencies.
            lib.foldl' (path: v: builtins.appendContext path (builtins.getContext "${v}")) "${first}" rest
          else
            first
        ) (map (hook: hook.${field} or { }) group);
      mergeHooks = group: {
        playbooks = lib.concatMap (hook: hook.playbooks or [ ]) group;
        inputs = mergeHookValues group "inputs";
        vars = mergeHookValues group "vars";
      };
      setup =
        lib.optionalAttrs (hooks != [ ]) { install = mergeHooks hooks; }
        // lib.optionalAttrs (imageHooks != [ ]) { images = mergeHooks imageHooks; };
    in
    builtins.deepSeq [ helmOwners setup ] (
      {
        inherit name;
        disk = assemble.mkBootFiles {
          # .github/actions/setup-nix/action.yml excludes this prefix from Cachix.
          name = "tmachine-env-${name}";
          inherit image inputs;
          layers = base.layers ++ lib.concatMap (a: a.layers) applied;
        };
      }
      // setup
    );

  # A repository's tmachine: its config and the `tmachine` and
  # `openshell-test-runner` wrappers.
  #
  # - environments: a list of `mkEnvironment` results. The flake must also
  #   expose them as `legacyPackages.<system>.${envsAttr}` (`environments`
  #   below), which the wrappers build on demand, so a job fetches only the
  #   environment it runs.
  # - installers, testsuites: lists of { name; playbooks; inputs; vars; }
  #   (`vars` is optional; testsuites may set `interactive`). Playbooks are
  #   store paths. Both maps become Ansible extra-vars: `inputs` are files,
  #   store paths or paths relative to the artifacts directory
  #   (TMACHINE_ARTIFACTS, `<repository root>/artifacts` by default), and a
  #   missing one is an error; `vars` are literal values, passed as they are.
  #
  # The wrappers run from the repository's checkout (they use its root to
  # find the flake and the artifacts) and need `nix` on PATH, as under
  # `nix run`.
  mkTmachine =
    {
      environments,
      installers,
      testsuites,
      envsAttr ? "tmachine-envs",
      name ? "tmachine",
    }:
    let
      config = (pkgs.formats.yaml { }).generate "${name}-config.yaml" {
        # Only names and install hooks: each environment's files are built on
        # demand, not pulled in by the config.
        environments = map (env: removeAttrs env [ "disk" ]) environments;
        inherit installers testsuites;
      };

      # Prints an environment's boot files, for TMACHINE_RESOLVE_ENVIRONMENT:
      # it builds `${envsAttr}.<environment>` from the checkout's flake.
      # tmachine runs it when it isn't given --environment-dir; the binary
      # makes no git or Nix calls itself.
      resolveEnvironment = pkgs.writeShellApplication {
        name = "${name}-resolve-environment";
        runtimeInputs = [ pkgs.git ];
        text = ''
          root=$(git rev-parse --show-toplevel)
          # nix comes from PATH: the wrappers run under `nix run`.
          exec nix build --out-link "$TMACHINE_ENVIRONMENT_OUT_LINK" --print-out-paths "$root#${envsAttr}.$1"
        '';
      };

      env = {
        ANSIBLE_CONFIG = "${ansible}/ansible.cfg";
        TMACHINE_CONFIG = "${config}";
        TMACHINE_RESOLVE_ENVIRONMENT = "${resolveEnvironment}/bin/${name}-resolve-environment";
      };
      # Inputs default to the checkout's artifacts directory.
      setArtifacts = ''
        : "''${TMACHINE_ARTIFACTS:=$(git rev-parse --show-toplevel)/artifacts}"
        export TMACHINE_ARTIFACTS
      '';
      vmTools = [
        qemu
        pkgs.ansible
        pkgs.git
        pkgs.sshpass
      ];

      # `runtimeInputs` and `runtimeEnv` add to the runner, e.g. toolchains
      # for building test bundles.
      mkTestRunner =
        {
          runtimeInputs ? [ ],
          runtimeEnv ? { },
        }:
        pkgs.writeShellApplication {
          name = "openshell-test-runner";
          runtimeInputs =
            vmTools
            ++ [
              pkgs.cargo-nextest
              pkgs.coreutils
            ]
            ++ runtimeInputs;
          runtimeEnv = env // runtimeEnv;
          text = setArtifacts + ''
            exec ${testRunnerUnwrapped}/bin/openshell-test-runner "$@"
          '';
        };
    in
    {
      inherit config mkTestRunner;
      tmachine = pkgs.writeShellApplication {
        inherit name;
        runtimeInputs = vmTools;
        runtimeEnv = env;
        text = setArtifacts + ''
          exec ${tmachine}/bin/tmachine --config ${config} "$@"
        '';
      };
      # Without toolchains: for runs given `--bundle` or `--program`.
      testRunner = mkTestRunner { };
      environments = pkgs.lib.listToAttrs (
        map (env: pkgs.lib.nameValuePair env.name env.disk) environments
      );
    };
}
