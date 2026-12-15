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
    inherit pkgs qemuPkgs firmwarePkgs;
  };
  tmachine = pkgs.callPackage ./. {
    OVMF = firmwarePkgs.OVMF;
  };
  testRunnerUnwrapped = pkgs.callPackage ../runner {
    OVMF = firmwarePkgs.OVMF;
  };
  qemu = qemuPkgs.qemu.override { hostCpuOnly = true; };
  nextestVersion =
    let
      version = "0.9.143";
    in
    assert pkgs.lib.assertMsg (
      pkgs.cargo-nextest.version == version
    ) "the guest cargo-nextest (${version}) must match the host's (${pkgs.cargo-nextest.version})";
    version;
  # Release assets for the guest, whose architecture matches the host's.
  guestArch = if isAarch64 then "aarch64" else "x86_64";
  nextestAsset =
    {
      aarch64 = {
        name = "cargo-nextest-${nextestVersion}-aarch64-unknown-linux-musl.tar.gz";
        sha256 = "0560ce0ce017f368c54b5db86588370fc03b470985490fa81200e62a657dda05";
      };
      x86_64 = {
        name = "cargo-nextest-${nextestVersion}-x86_64-unknown-linux-musl.tar.gz";
        sha256 = "6d891c18105ec2d33f6e441a4f92b7ccab47ba263e22055c8bb66884243f3389";
      };
    }
    .${guestArch};
  setupInputs = {
    cargo_nextest_archive = "${pkgs.fetchurl {
      url = "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${nextestVersion}/${nextestAsset.name}";
      inherit (nextestAsset) sha256;
    }}";
  };
  k3sVersion = "1.33.13+k3s2";
  k3sRelease = "https://github.com/k3s-io/k3s/releases/download/v${pkgs.lib.escapeURL k3sVersion}";
  k3sAsset =
    {
      aarch64 = {
        name = "k3s-arm64";
        sha256 = "cf6afb3944f9ecf120fa2837b542479018c08f9ea1d1d181d4a68445e7717a8d";
      };
      x86_64 = {
        name = "k3s";
        sha256 = "1572f0f23bd5a844bd405b71875877aacacc7ab79e279d3d73735654c37c7735";
      };
    }
    .${guestArch};
  k3sSetupInputs = {
    k3s_binary = "${pkgs.fetchurl {
      url = "${k3sRelease}/${k3sAsset.name}";
      inherit (k3sAsset) sha256;
    }}";
    # The install script from the same release tag (get.k3s.io serves the latest).
    k3s_installer = "${pkgs.fetchurl {
      url = "https://raw.githubusercontent.com/k3s-io/k3s/v${pkgs.lib.escapeURL k3sVersion}/install.sh";
      sha256 = "9ca7930c31179d83bc13de20078fd8ad3e1ee00875b31f39a7e524ca4ef7d9de";
    }}";
    # What k3s installers deploy besides OpenShell, staged in the cached setup
    # layer with the images it uses (ansible/playbooks/k3s.yaml).
    # Agent Sandbox v0.5.0 is the v1beta1 baseline every installer uses
    # unless it picks another release (k3sInstaller's agentSandbox).
    agent_sandbox_manifest = "${pkgs.fetchurl {
      url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v0.5.0/manifest.yaml";
      sha256 = "ccfe3649de8b33f0ee0ec635e2c7b40e1c468ad9fde6aac7c7379501327d9c4c";
    }}";
    # The last release that serves only v1alpha1, for the driver's fallback.
    agent_sandbox_manifest_v1alpha1 = "${pkgs.fetchurl {
      url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v0.4.6/manifest.yaml";
      sha256 = "db8424b2901cef57f71757b5ae5499eda0b6ef0dfd71a50dffeeb44326517967";
    }}";
    # The newest v1 release, also the local development default
    # (tasks/scripts/install-agent-sandbox.sh).
    agent_sandbox_manifest_v1 = "${pkgs.fetchurl {
      url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.3/sandbox.yaml";
      sha256 = "725fafdabe6aac202a89dc57f1cfe0e2e92f3164c8c2bd343fffca52f7039d96";
    }}";
    openbao_chart = "${pkgs.fetchurl {
      url = "https://github.com/openbao/openbao-helm/releases/download/openbao-0.28.3/openbao-0.28.3.tgz";
      sha256 = "8612ab52ca1383b61dbf54c0a40691aaeba2bb9f4e542134c9ad06fce15a907c";
    }}";
    openbao_fixture_values = "../support/kube/fixtures/openbao-values.yaml";
    spire_chart = "${pkgs.fetchurl {
      url = "https://github.com/spiffe/helm-charts-hardened/releases/download/spire-0.30.3/spire-0.30.3.tgz";
      sha256 = "9e52f523dfb755b0d64b245be04d4085b0cff893aa939270a89b78e56ac62f6f";
    }}";
    spire_crds_chart = "${pkgs.fetchurl {
      url = "https://github.com/spiffe/helm-charts-hardened/releases/download/spire-crds-0.6.1/spire-crds-0.6.1.tgz";
      sha256 = "ce982e63fc375e392b014fc99e621a55442ab886052413e9bb052f72d66580a8";
    }}";
    spire_fixture_values = "../../deploy/helm/openshell/ci/values-spire-broker-stack.yaml";
    postgres_fixture = "../support/kube/fixtures/postgres.yaml";
    otlp_collector_fixture = "../support/kube/fixtures/otlp-collector.yaml";
  };
  # The setup of an environment built on `parent`: its playbooks and inputs,
  # then `extra`'s. A parent with a compute driver also passes it as
  # `environment_driver`, for setup that configures the gateway's driver table.
  setupOf = parent: extra: {
    inherit (parent) use_galaxy;
    playbooks = parent.playbooks ++ (extra.playbooks or [ ]);
    inputs =
      setupInputs
      // (parent.inputs or { })
      // (if parent ? driver then { environment_driver = parent.driver; } else { })
      // (extra.inputs or { });
  };
  # Every installer loads the sandbox workload image tests run python3 in.
  e2ePythonImage = "../../artifacts/images/openshell-e2e-python-dev.tar";
  k3sInputs = {
    openshell_cli_binary = "../../artifacts/binaries/${muslTarget}/openshell";
    openshell_e2e_python_image = e2ePythonImage;
    openshell_gateway_image = "../../artifacts/images/openshell-gateway-tmachine.tar";
    openshell_helm_chart = "../../artifacts/helm/openshell-0.0.0.tgz";
    openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
    openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
  };
  # An installer that deploys OpenShell on k3s with the Helm chart
  # (ansible/playbooks/openshell-k3s.yaml). Each `fixtures` entry names a
  # playbook, ansible/playbooks/k3s-<fixture>.yaml, that stages something the
  # gateway depends on first. `values` are Helm values files applied in order
  # after the base values, `tls` serves the gateway over mTLS, and `testEnv`
  # is published to tests. `agentSandbox` names a staged Agent Sandbox
  # release other than the baseline (`v1alpha1` or `v1`, after
  # k3sSetupInputs' agent_sandbox_manifest_<name>). Each installer is one disk
  # layer, so installers share playbooks, not work.
  k3sInstaller =
    {
      name,
      fixtures ? [ ],
      values ? [ ],
      tls ? false,
      agentSandbox ? null,
      testEnv ? { },
      inputs ? { },
    }:
    assert agentSandbox == null || k3sSetupInputs ? "agent_sandbox_manifest_${agentSandbox}";
    {
      inherit name;
      use_galaxy = false;
      playbooks = map (fixture: "ansible/playbooks/k3s-${fixture}.yaml") fixtures ++ [
        "ansible/playbooks/openshell-k3s.yaml"
      ];
      inputs =
        k3sInputs
        // inputs
        // pkgs.lib.optionalAttrs tls { openshell_k3s_tls = "true"; }
        // pkgs.lib.optionalAttrs (agentSandbox != null) {
          openshell_k3s_agent_sandbox = agentSandbox;
        }
        // builtins.listToAttrs (
          pkgs.lib.imap0 (index: file: {
            name = "openshell_k3s_values_${pkgs.lib.fixedWidthNumber 2 index}";
            value = file;
          }) values
        )
        // pkgs.lib.mapAttrs' (name: pkgs.lib.nameValuePair "openshell_k3s_test_env_${name}") testEnv;
    };
  chartValues = file: "../../deploy/helm/openshell/ci/${file}";
  # A k3s installer for the app-listener suites
  # (tests/suites/drivers/kubernetes/app-listener*): the listener's TLS
  # Secret, its settings, and `topology`'s supervisors, then `values`, which
  # come last so they can override the listener settings. The domain and port
  # published to tests must match k3s-values-app-listener.yaml and the
  # certificate k3s-app-listener-tls.yaml issues. Shared supervisors receive
  # their token only over TLS.
  appListenerInstaller =
    {
      name,
      topology,
      values ? [ ],
    }:
    k3sInstaller {
      inherit name;
      fixtures = [ "app-listener-tls" ];
      values = [
        "ansible/playbooks/files/k3s-values-app-listener.yaml"
      ]
      ++ pkgs.lib.optional (
        topology == "shared"
      ) "ansible/playbooks/files/k3s-values-app-listener-shared.yaml"
      ++ values;
      tls = topology == "shared";
      testEnv = {
        OPENSHELL_TEST_APP_LISTENER_CA = "/etc/openshell-test/app-listener-ca.crt";
        OPENSHELL_TEST_APP_LISTENER_DOMAIN = "services.example.com";
        OPENSHELL_TEST_APP_LISTENER_PORT = "9443";
        OPENSHELL_TEST_APP_LISTENER_TOPOLOGY = topology;
      };
    };
  fedoraPodman = podman: {
    machine = "fedora";
    driver = "podman";
    use_galaxy = false;
    playbooks = [
      "ansible/playbooks/nextest.yaml"
      "ansible/playbooks/test-tools.yaml"
      "ansible/playbooks/selinux.yaml"
      "ansible/playbooks/podman-${podman}.yaml"
    ];
  };
  # Base environments, keyed by name: a machine and the playbooks that set up
  # its container engine (or k3s), with the inputs they read. Core's own rows
  # (tests/suites/ci-matrix.yaml) use only the k3s environments. The Docker and
  # Podman environments, and the feature and userns environments built on
  # them, are for ai-openshell/desktop, whose driver suites run on them with the
  # binaries installer. Keep them while desktop does.
  bases = {
    ubuntu-docker-rootful = {
      machine = "ubuntu";
      driver = "docker";
      use_galaxy = true;
      playbooks = [
        "ansible/playbooks/disable-unattended-upgrades.yaml"
        "ansible/playbooks/nextest.yaml"
        "ansible/playbooks/test-tools.yaml"
        "ansible/playbooks/docker.yaml"
      ];
    };
    ubuntu-k3s = {
      machine = "ubuntu";
      use_galaxy = false;
      playbooks = [
        "ansible/playbooks/disable-unattended-upgrades.yaml"
        "ansible/playbooks/nextest.yaml"
        "ansible/playbooks/test-tools.yaml"
        "ansible/playbooks/k3s.yaml"
      ];
      inputs = k3sSetupInputs;
    };
    fedora-podman-rootful = fedoraPodman "rootful";
    fedora-podman-rootless = fedoraPodman "rootless";
  };
  dockerBases = [ "ubuntu-docker-rootful" ];
  podmanBases = [
    "fedora-podman-rootful"
    "fedora-podman-rootless"
  ];
  # An environment named <base>-<suffix>: a base with more setup playbooks and
  # the inputs they read, run after the base's own.
  withSetup =
    base: suffix: setup:
    let
      parent = bases.${base};
    in
    {
      name = "${base}-${suffix}";
      inherit (parent) machine;
      setup = setupOf parent setup;
    };
  # Feature environments, <base>-<feature>, one per base the feature supports.
  # A suite that needs a feature's setup runs in that environment, so the setup
  # lands in a cached layer and other suites don't carry it. Each feature is a
  # file, features/<feature>.nix, that takes the base lists and the musl
  # target and returns the bases it supports and its setup.
  featureFiles = pkgs.lib.filterAttrs (
    file: type: type == "regular" && pkgs.lib.hasSuffix ".nix" file
  ) (builtins.readDir ./features);
  features = pkgs.lib.mapAttrs' (
    file: _:
    pkgs.lib.nameValuePair (pkgs.lib.removeSuffix ".nix" file) (
      import (./features + "/${file}") { inherit dockerBases podmanBases muslTarget; }
    )
  ) featureFiles;
  featureEnvironments = pkgs.lib.concatMap (
    feature: map (base: withSetup base feature features.${feature}.setup) features.${feature}.bases
  ) (builtins.attrNames features);
  # <podman base>-userns-{default,auto,keep-id,private} configure the Podman
  # gateway's user-namespace mode, for the Podman driver suite. Every installer
  # applies the mode through /etc/openshell-test/gateway-overrides.d. They
  # also configure an additional destination CA, whose delivery the Podman
  # driver suite in ai-openshell/desktop checks in each mode.
  podmanUsernsEnvironments = pkgs.lib.concatMap (
    base:
    map (
      userns:
      withSetup base "userns-${userns}" {
        playbooks = [
          "ansible/playbooks/drivers/podman/userns.yaml"
          "ansible/playbooks/additional-ca.yaml"
        ];
        inputs.podman_userns_mode = userns;
      }
    ) podmanUsernsModes
  ) podmanBases;
  podmanUsernsModes = [
    "default"
    "auto"
    "keep-id"
    "private"
  ];
  config = (pkgs.formats.yaml { }).generate "tmachine-config.yaml" {
    machines = [
      {
        name = "ubuntu";
        base_image = "${images.ubuntu}";
      }
      {
        name = "fedora";
        base_image = "${images.fedora}";
      }
    ];

    environments =
      pkgs.lib.mapAttrsToList (name: base: {
        inherit name;
        inherit (base) machine;
        setup = setupOf base { };
      }) bases
      ++ featureEnvironments
      ++ podmanUsernsEnvironments;

    installers = [
      (k3sInstaller { name = "k3s"; })
      (k3sInstaller {
        name = "k3s-ha";
        fixtures = [ "postgres" ];
        values = [ "ansible/playbooks/files/k3s-values-ha.yaml" ];
        tls = true;
      })
      # The default install on the other Agent Sandbox releases CI tests.
      (k3sInstaller {
        name = "k3s-agent-sandbox-v1alpha1";
        agentSandbox = "v1alpha1";
      })
      (k3sInstaller {
        name = "k3s-agent-sandbox-v1";
        agentSandbox = "v1";
      })
      # A six-member shared supervisor pool behind the HA gateway. The shared
      # supervisor requires gateway TLS.
      (k3sInstaller {
        name = "k3s-shared-supervisor-ha";
        fixtures = [ "postgres" ];
        values = [
          "ansible/playbooks/files/k3s-values-ha.yaml"
          (chartValues "values-supervisor-ha.yaml")
          "ansible/playbooks/files/k3s-values-supervisor-spread.yaml"
        ];
        tls = true;
      })
      # A one-member shared supervisor pool behind one gateway.
      (k3sInstaller {
        name = "k3s-shared-supervisor";
        values = [ (chartValues "values-supervisor.yaml") ];
        tls = true;
      })
      # Sandbox egress through an authenticated, TLS-intercepting corporate
      # proxy on the node, for the corporate-proxy feature suite.
      (k3sInstaller {
        name = "k3s-corporate-proxy";
        fixtures = [ "corporate-proxy" ];
        values = [ (chartValues "values-corporate-proxy.yaml") ];
      })
      # Exercise the same proxy and CA with a gateway-managed shared supervisor.
      (k3sInstaller {
        name = "k3s-shared-supervisor-proxy";
        fixtures = [ "corporate-proxy" ];
        values = [
          (chartValues "values-supervisor.yaml")
          (chartValues "values-corporate-proxy.yaml")
        ];
        tls = true;
      })
      # A gateway trusting an additional destination CA whose key the tests
      # read.
      (k3sInstaller {
        name = "k3s-additional-ca";
        fixtures = [ "additional-ca" ];
        values = [ "ansible/playbooks/files/k3s-values-additional-ca.yaml" ];
      })
      # A gateway exporting traces to an OTLP collector.
      (k3sInstaller {
        name = "k3s-otlp";
        fixtures = [ "otlp" ];
        values = [ (chartValues "values-otlp.yaml") ];
      })
      # A one-member shared supervisor pool that tests scale with Helm.
      (k3sInstaller {
        name = "k3s-shared-supervisor-scaling";
        values = [ (chartValues "values-supervisor-ha-scaling.yaml") ];
        tls = true;
      })
      # One shared supervisor per node. Its tests need two nodes or more.
      (k3sInstaller {
        name = "k3s-shared-supervisor-node";
        values = [ (chartValues "values-supervisor-node.yaml") ];
        tls = true;
      })
      # Warm pools, with dedicated and with shared supervisors.
      (k3sInstaller {
        name = "k3s-warm-pool";
        values = [ (chartValues "values-warm-pool.yaml") ];
        tls = true;
      })
      (k3sInstaller {
        name = "k3s-warm-pool-shared-supervisor";
        values = [
          (chartValues "values-supervisor.yaml")
          (chartValues "values-warm-pool.yaml")
        ];
        tls = true;
      })
      # SPIRE serving the SPIFFE Broker API to a gateway with two shared
      # supervisors, through a Service in front of every agent or, for
      # node-local, through the agent on the gateway's node.
      (k3sInstaller {
        name = "k3s-spire";
        fixtures = [ "spire" ];
        values = [ (chartValues "values-supervisor-spiffe.yaml") ];
        tls = true;
      })
      (k3sInstaller {
        name = "k3s-spire-node-local";
        fixtures = [
          "postgres"
          "spire"
        ];
        values = [
          (chartValues "values-supervisor-spiffe-node-local.yaml")
          "ansible/playbooks/files/k3s-values-spire-node-local.yaml"
        ];
        tls = true;
        inputs.spire_node_local = "true";
      })
      (k3sInstaller {
        name = "k3s-session-migration";
        fixtures = [ "postgres" ];
        values = [
          (chartValues "values-gateway-session-migration.yaml")
          "ansible/playbooks/files/k3s-values-session-migration.yaml"
        ];
        tls = true;
        testEnv.OPENSHELL_TEST_BASE_IMAGE = "openshell/e2e-python:dev";
      })
      (k3sInstaller {
        name = "k3s-workspace-managed";
        fixtures = [ "regcred" ];
        values = [
          (chartValues "values-workspace-managed.yaml")
          (chartValues "values-credential-driver-kubernetes-secrets.yaml")
        ];
        # The supervisor reads the client certificate only with TLS on.
        tls = true;
        testEnv.OPENSHELL_TEST_KUBE_IMAGE_PULL_SECRET = "e2e-regcred";
      })
      (k3sInstaller {
        name = "k3s-workspace-empty-dir";
        values = [ (chartValues "values-workspace-empty-dir.yaml") ];
      })
      (k3sInstaller {
        name = "k3s-workspace-operator";
        fixtures = [ "workspace-chart" ];
        values = [ (chartValues "values-workspace-operator.yaml") ];
        inputs.openshell_workspace_helm_chart = "../../artifacts/helm/openshell-workspace-0.0.0.tgz";
      })
      (k3sInstaller {
        name = "k3s-credentials-secrets";
        values = [ (chartValues "values-credential-driver-kubernetes-secrets.yaml") ];
        testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "kubernetes-secrets";
      })
      (k3sInstaller {
        name = "k3s-credentials-vault";
        fixtures = [ "openbao" ];
        values = [ (chartValues "values-credential-driver-vault.yaml") ];
        testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "vault";
      })
      (appListenerInstaller {
        name = "k3s-app-listener";
        topology = "dedicated";
      })
      (appListenerInstaller {
        name = "k3s-app-listener-push";
        topology = "dedicated";
        values = [ "ansible/playbooks/files/k3s-values-config-push.yaml" ];
      })
      (appListenerInstaller {
        name = "k3s-app-listener-shared";
        topology = "shared";
        values = [ "ansible/playbooks/files/k3s-values-config-push.yaml" ];
      })
      (appListenerInstaller {
        name = "k3s-app-listener-disabled";
        topology = "dedicated";
        values = [ "ansible/playbooks/files/k3s-values-app-listener-disabled.yaml" ];
      })
      (appListenerInstaller {
        name = "k3s-app-listener-disabled-shared";
        topology = "shared";
        values = [ "ansible/playbooks/files/k3s-values-app-listener-disabled.yaml" ];
      })
      (k3sInstaller {
        # The Kubernetes compute driver run as an external service on the
        # node, built from the same revision as the gateway.
        name = "k3s-external-driver";
        fixtures = [ "external-driver" ];
        values = [ "ansible/playbooks/files/k3s-values-external-driver.yaml" ];
        inputs.openshell_k3s_external_driver_binary = "../../artifacts/binaries/${gnuTarget}/openshell-driver-kubernetes";
      })
      {
        name = "none";
        use_galaxy = false;
        playbooks = [ ];
        inputs = { };
      }
      {
        # Installs the gateway and CLI binaries and runs the gateway on the
        # environment's Docker or Podman engine. ai-openshell/desktop runs its
        # driver suites on this installer: it stages the openshell-driver-docker
        # and openshell-driver-podman binaries it builds at the driver inputs
        # below, and the installer puts the one for the environment's engine
        # where the gateway launches it. It fails if that driver is missing;
        # core builds neither, so core has no rows on this installer.
        name = "binaries";
        use_galaxy = false;
        playbooks = [
          "ansible/playbooks/openshell.yaml"
          "ansible/playbooks/gateway.yaml"
        ];
        inputs = {
          openshell_cli_binary = "../../artifacts/binaries/${muslTarget}/openshell";
          openshell_gateway_binary = "../../artifacts/binaries/${gnuTarget}/openshell-gateway";
          openshell_driver_docker_binary = "../../artifacts/drivers/${gnuTarget}/openshell-driver-docker";
          openshell_driver_podman_binary = "../../artifacts/drivers/${gnuTarget}/openshell-driver-podman";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
    ];

    testsuites = [
      {
        name = "shell";
        playbooks = [ "ansible/playbooks/shell.yaml" ];
        inputs = { };
        interactive = true;
      }
    ];
  };

  runner = pkgs.writeShellApplication {
    name = "tmachine";
    runtimeInputs = [
      qemu
      pkgs.ansible
      pkgs.git
      pkgs.sshpass
    ];
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root/tests/tmachine"
      export ANSIBLE_CONFIG="$PWD/ansible/ansible.cfg"
      exec ${tmachine}/bin/tmachine --config ${config} "$@"
    '';
  };

  # Runs a test family in a tmachine environment with tests/runner
  # (`nix run .#openshell-test-runner -- run --environment ubuntu-k3s
  # --installer k3s --family conformance`). It cross-builds guest test bundles
  # and drives tmachine sessions, so it needs the toolchains and the VM tools.
  testRunner = pkgs.writeShellApplication {
    name = "openshell-test-runner";
    runtimeInputs = [
      qemu
      pkgs.ansible
      pkgs.cargo-nextest
      pkgs.coreutils
      pkgs.git
      pkgs.sshpass
      rustToolchain
    ];
    runtimeEnv =
      pkgs.lib.foldl' (env: toolchain: env // toolchain.env) { } (builtins.attrValues toolchains)
      // {
        TMACHINE_CONFIG = "${config}";
      };
    text = ''
      root=$(git rev-parse --show-toplevel)
      export ANSIBLE_CONFIG="$root/tests/tmachine/ansible/ansible.cfg"
      exec ${testRunnerUnwrapped}/bin/openshell-test-runner "$@"
    '';
  };
in
{
  package = runner;
  unwrapped = tmachine;
  inherit config testRunner testRunnerUnwrapped;
}
