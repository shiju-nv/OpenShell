# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  layers,
  assemble,
  library,
  bases,
  environments,
  features,
}:
{
  flake-parts,
  system,
  tmachineModule,
  toolchains,
}:
let
  consumerFile = {
    name = "consumer-file";
    files = [
      {
        path = "etc/consumer";
        content = "ok\n";
      }
    ];
  };
in
{
  # Checks of the layer model (flake check tmachine-layers):
  # features run where they say and throw elsewhere, and an environment
  # composed only through the exported library evaluates.
  tmachine-layers =
    let
      lib = pkgs.lib;
      private = layers.mkLayer {
        name = "private";
        dirs = [
          {
            path = "opt/private";
            mode = "0700";
          }
          { path = "opt/override"; }
        ];
      };
      child = layers.mkLayer {
        name = "child";
        dirs = [
          (
            {
              path = "opt/override";
              mode = "0710";
            }
            // layers.containerFile
          )
        ];
        files = [
          {
            path = "opt/private/added";
            content = "ok";
          }
        ];
      };
      targets = {
        docker = {
          runtime = "docker";
          rootless = false;
        };
        podman = {
          runtime = "podman";
          rootless = true;
        };
        k3s = {
          runtime = "k3s";
          rootless = false;
        };
        none = {
          runtime = null;
          rootless = false;
        };
      };
      # Applies a feature (or a list of them) and forces its layers.
      applies =
        feature: target:
        (builtins.tryEval (
          builtins.deepSeq (map (f: map (d: d.drvPath) (layers.applyFeature f target).layers) (
            lib.flatten [ feature ]
          )) true
        )).success;
      expect =
        feature: runtime: supported:
        lib.assertMsg (
          applies feature targets.${runtime} == supported
        ) "tmachine-layers: expected ${runtime} ${if supported then "to run" else "to reject"} the layer";
      # Distinct hooks and images must come from exactly one implementation.
      split = {
        name = "split";
        docker.install.vars.mode = "local";
        k3s.images = [
          {
            path = "cluster";
            src = ./checks.nix;
          }
        ];
      };
      local = layers.applyFeature split targets.docker;
      cluster = layers.applyFeature split targets.k3s;
      # The library alone, as another repository uses it.
      consumer = library.mkEnvironment {
        name = "consumer";
        base = bases.ubuntu-docker-rootful;
        features = [
          features.keycloak
          consumerFile
        ];
      };
      withHooks =
        install: extra:
        library.mkEnvironment {
          name = "hook-test";
          base = bases.ubuntu;
          inherit install;
          features = [
            {
              name = "hook";
              install = extra;
            }
          ];
        };
      hooksAgree =
        field: value:
        (builtins.tryEval (withHooks { ${field}.key = "first"; } { ${field}.key = value; })).success;
      fixture = "${./checks.nix}";
      plain = builtins.unsafeDiscardStringContext fixture;
      sharesFixture =
        first: second:
        let
          shared = withHooks { inputs.file = first; } { inputs.file = second; };
          file = shared.install.inputs.file;
        in
        file == fixture && builtins.getContext file == builtins.getContext fixture;
      words =
        rootless:
        builtins.head
          (layers.applyFeature
            {
              name = "words";
              podman.container = {
                name = "words";
                image.ref = "example";
                args = [
                  "first word"
                  ""
                  "last"
                ];
                ready = "true";
              };
            }
            {
              runtime = "podman";
              inherit rootless;
            }
          ).layers;
      duplicateImage =
        path: zstd:
        library.mkEnvironment {
          name = "duplicate-image";
          base = bases.ubuntu // {
            images = [
              {
                path = "fixture";
                src = ./checks.nix;
              }
              {
                inherit path zstd;
                src = ./checks.nix;
              }
            ];
          };
        };
    in
    # Evaluate even the environments outside the CI matrix without building them.
    assert builtins.deepSeq (map (env: env.drvPath) (builtins.attrValues environments)) true;
    assert (builtins.tryEval (duplicateImage "fixture" false).disk.drvPath).success;
    assert !(builtins.tryEval (duplicateImage "fixture" true).disk.drvPath).success;
    assert lib.all (path: !(builtins.tryEval (duplicateImage path false).disk.drvPath).success) [
      "./fixture"
      "/fixture"
      "a/../fixture"
      "a//fixture"
      "fixture/"
    ];
    assert !(builtins.tryEval (withHooks { } { playbook = [ ]; })).success;
    assert sharesFixture ./checks.nix fixture;
    assert sharesFixture plain ./checks.nix;
    assert sharesFixture ./checks.nix plain;
    assert expect (
      consumerFile
      // {
        files = [
          {
            path = "etc/test";
            contents = "oops";
          }
        ];
      }
    ) "none" false;
    assert local.install.vars.mode == "local" && local.images == [ ];
    assert cluster.install == null && cluster.images == split.k3s.images;
    assert hooksAgree "inputs" "first";
    assert !(hooksAgree "inputs" "other");
    assert !(hooksAgree "vars" "other");
    assert expect features.config-push "k3s" false;
    assert expect features.middleware-http-hooks "k3s" false;
    assert expect split "none" false;
    assert expect (split // { files = [ ]; }) "docker" false;
    assert expect (split // { podman.fiels = [ ]; }) "docker" false;
    assert expect (consumerFile // { runtimes = [ "docker" ]; }) "docker" false;
    assert expect (consumerFile // { driverSettings = { }; }) "docker" false;
    assert expect {
      name = "wrong-engine";
      k3s.container = { };
    } "k3s" false;
    assert expect features.keycloak "docker" true;
    assert expect features.keycloak "podman" true;
    assert expect features.keycloak "k3s" false;
    assert expect features.otlp "podman" true;
    assert expect features.otlp "docker" false;
    assert expect features.ipv6 "k3s" true;
    assert expect features.ipv6 "podman" false;
    assert expect features.additional-ca "none" true;
    assert expect features.additional-ca "k3s" true;
    assert expect features.oidc "docker" true;
    assert expect features.oidc "podman" false;
    assert expect features.podman-userns.auto "podman" true;
    assert expect features.podman-userns.auto "docker" false;
    assert expect features.cdi "none" false;
    assert expect features.cdi "k3s" false;
    assert expect features.driver-config "podman" true;
    assert expect {
      name = "my_driver";
      docker.driverSettings = { };
    } "docker" false;
    assert expect {
      name = "typo";
      contianer = { };
    } "docker" false;
    pkgs.runCommand "tmachine-layers-check"
      {
        nativeBuildInputs = [
          pkgs.libarchive
          pkgs.gnutar
          pkgs.python3
        ];
      }
      ''
        echo etc > dirs
        ${assemble.archive "dirs" [
          private
          child
          (words false)
          (words true)
        ]}
        mkdir -m 0711 etc
        tar -xpf layers.tar
        for unit in etc/containers/systemd/words.container home/tmachine/.config/containers/systemd/words.container; do
          grep -Fx 'Exec="first word" ''${TMACHINE_EMPTY_ARG} "last"' "$unit"
          grep -Fx 'Environment=TMACHINE_EMPTY_ARG=' "$unit"
        done
        test "$(stat -c %a etc)" = 711
        test "$(stat -c %a opt)" = 755
        test "$(cat opt/private/added)" = ok
        test "$(stat -c %a opt/private)" = 700
        test "$(stat -c %a opt/override)" = 710
        rules=etc/tmpfiles.d/90-tmachine-layers.conf
        grep -q '^z /opt ' "$rules"
        if grep -q '^z /opt/override ' "$rules"; then exit 1; fi
        echo "consumer environment: ${builtins.unsafeDiscardStringContext consumer.disk.drvPath}" > "$out"
      '';

  # Evaluates a flake-parts consumer of flakeModules.tmachine: core's
  # base and features by name, its own feature, and the outputs the
  # module sets.
  tmachine-flake-module =
    let
      guest = toolchains."${pkgs.stdenv.hostPlatform.parsed.cpu.name}-musl";
      consumerWith =
        environments:
        flake-parts.lib.mkFlake { inputs.self = { }; } {
          systems = [ system ];
          imports = [ tmachineModule ];
          perSystem.tmachine = {
            inherit environments;
            installers = [ "binaries" ];
            runner.runtimeEnv = guest.env;
          };
        };
      consumer = consumerWith {
        docker = {
          base = "ubuntu-docker-rootful";
          features = [
            "additional-ca"
            consumerFile
          ];
        };
        podman = {
          base = "fedora-podman-rootless";
          features = [ "podman-userns.auto" ];
        };
      };
      envs = consumer.legacyPackages.${system}.tmachine-envs;
      # A feature on a runtime it doesn't run on fails evaluation.
      rejected =
        (builtins.tryEval
          (consumerWith {
            wrong = {
              base = "ubuntu-docker-rootful";
              features = [ "otlp" ];
            };
          }).legacyPackages.${system}.tmachine-envs.wrong.drvPath
        ).success;
    in
    assert pkgs.lib.assertMsg (!rejected) "tmachine-flake-module: otlp on Docker should fail";
    pkgs.writeText "tmachine-flake-module-check" ''
      docker: ${builtins.unsafeDiscardStringContext envs.docker.drvPath}
      podman: ${builtins.unsafeDiscardStringContext envs.podman.drvPath}
      tmachine: ${builtins.unsafeDiscardStringContext consumer.packages.${system}.tmachine.drvPath}
      runner: ${
        builtins.unsafeDiscardStringContext consumer.packages.${system}.openshell-test-runner.drvPath
      }
      matrix: ${
        builtins.unsafeDiscardStringContext consumer.packages.${system}.openshell-test-matrix.drvPath
      }
    '';
}
