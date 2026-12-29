# SPDX-License-Identifier: Apache-2.0

# A flake-parts module for repositories that run OpenShell's tmachine with
# their own environments; the flake exports it as `flakeModules.tmachine`:
#
#   imports = [ inputs.openshell.flakeModules.tmachine ];
#   perSystem.tmachine = {
#     environments.ubuntu-docker-rootful-additional-ca = {
#       base = "ubuntu-docker-rootful";   # core's base by name, or an attrset
#       features = [ "additional-ca" ];   # core's features by name, or attrsets
#     };
#     installers = [ "binaries" ];
#   };
#
# It sets legacyPackages.tmachine-envs and packages.tmachine,
# openshell-test-runner, openshell-test-runner-prebuilt and
# openshell-test-matrix, built with core's nixpkgs. Options are loosely typed:
# applyFeature (apply-feature.nix) validates features, so errors name the
# feature and runtime. README.md, "Using tmachine from another repository",
# has the full example.
{ tmachineFor }:
{ lib, flake-parts-lib, ... }:
let
  inherit (lib) mkOption types;
  # A name of one of core's, or your own attrset.
  coreOrOwn = types.either types.str types.raw;
in
{
  options.perSystem = flake-parts-lib.mkPerSystemOption (
    { config, system, ... }:
    {
      options.tmachine = {
        environments = mkOption {
          description = "Environments, by name: a base plus features.";
          default = { };
          type = types.attrsOf (
            types.submodule {
              options = {
                base = mkOption {
                  description = "A base: the name of one of core's (`ubuntu-docker-rootful`, ...) or a base attrset.";
                  type = coreOrOwn;
                };
                features = mkOption {
                  description = "Features: names of core's (`additional-ca`, `otlp`) or feature attrsets.";
                  type = types.listOf coreOrOwn;
                  default = [ ];
                };
                images = mkOption {
                  description = "Additional images, as in feature.images.";
                  type = types.listOf types.raw;
                  default = [ ];
                };
                install = mkOption {
                  description = "An install hook, { playbooks; inputs; vars; }.";
                  type = types.nullOr types.raw;
                  default = null;
                };
              };
            }
          );
        };
        installers = mkOption {
          description = "Installers: names of core's (`binaries`, `none`, `k3s`, ...) or installer attrsets.";
          type = types.listOf coreOrOwn;
          default = [ "none" ];
        };
        testsuites = mkOption {
          description = "Testsuites: names of core's (`boot`, `shell`) or testsuite attrsets. Default: core's.";
          type = types.nullOr (types.listOf coreOrOwn);
          default = null;
        };
        runner = {
          runtimeInputs = mkOption {
            description = "Extra packages for openshell-test-runner, e.g. toolchains for building test bundles.";
            type = types.listOf types.package;
            default = [ ];
          };
          runtimeEnv = mkOption {
            description = "Extra environment variables for openshell-test-runner.";
            type = types.attrsOf types.str;
            default = { };
          };
        };
      };

      config =
        let
          t = tmachineFor system;
          cfg = config.tmachine;
          named =
            kind: attrs: value:
            if builtins.isString value then
              lib.attrByPath (lib.splitString "." value)
                (throw "tmachine: no ${kind} named ${value} in OpenShell's tmachine")
                attrs
            else
              value;
          machines = t.mkTmachine {
            environments = lib.mapAttrsToList (
              name: env:
              t.mkEnvironment {
                inherit name;
                base = named "base" t.bases env.base;
                features = map (named "feature" t.features) env.features;
                inherit (env) install images;
              }
            ) cfg.environments;
            installers = map (named "installer" t.installers) cfg.installers;
            testsuites =
              if cfg.testsuites == null then
                builtins.attrValues t.testsuites
              else
                map (named "testsuite" t.testsuites) cfg.testsuites;
          };
        in
        lib.mkIf (cfg.environments != { }) {
          legacyPackages.tmachine-envs = machines.environments;
          packages = {
            inherit (machines) tmachine;
            openshell-test-runner = machines.mkTestRunner { inherit (cfg.runner) runtimeInputs runtimeEnv; };
            openshell-test-runner-prebuilt = machines.testRunner;
            # Lists a matrix file's rows; needs no VM tools.
            openshell-test-matrix = t.testMatrix;
          };
        };
    }
  );
}
