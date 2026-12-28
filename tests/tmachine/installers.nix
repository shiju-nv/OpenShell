# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  guestInputs,
  ansible,
  gnuTarget,
  muslTarget,
}:
let
  # Every installer loads the sandbox workload image tests run python3 in.
  e2ePythonImage = "images/openshell-e2e-python-dev.tar";
  k3sInputs = {
    openshell_cli_binary = "binaries/${muslTarget}/openshell";
    openshell_e2e_python_image = e2ePythonImage;
    openshell_gateway_image = "images/openshell-gateway-tmachine.tar";
    openshell_helm_chart = "helm/openshell-0.0.0.tgz";
    openshell_sandbox_image = "images/openshell-sandbox-tmachine.tar";
    openshell_supervisor_image = "images/openshell-supervisor-tmachine.tar";
  };
  # An installer that deploys OpenShell on k3s with the Helm chart
  # (playbooks/openshell-k3s.yaml). Each `fixtures` entry names a
  # playbook, playbooks/k3s-<fixture>.yaml, that stages something the
  # gateway depends on first. `values` are Helm values files applied in order
  # after the base values and the environment's features' values
  # (helm-values.d), `tls` serves the gateway over mTLS, and `testEnv`
  # is published to tests. `agentSandbox` names a staged Agent Sandbox
  # release other than the baseline (`v1alpha1` or `v1`, after
  # guest-inputs.nix's agentSandboxReleases). `inputs` adds files and `vars`
  # literal values for the fixture playbooks. Each installer is one disk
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
      vars ? { },
    }:
    assert agentSandbox == null || guestInputs.agentSandboxReleases ? ${agentSandbox};
    {
      inherit name;
      playbooks = map (fixture: "${ansible}/playbooks/k3s-${fixture}.yaml") fixtures ++ [
        "${ansible}/playbooks/openshell-k3s.yaml"
      ];
      inputs =
        k3sInputs
        // inputs
        // builtins.listToAttrs (
          pkgs.lib.imap0 (index: file: {
            name = "openshell_k3s_values_${pkgs.lib.fixedWidthNumber 2 index}";
            value = file;
          }) values
        );
      vars =
        vars
        // pkgs.lib.optionalAttrs tls { openshell_k3s_tls = "true"; }
        // pkgs.lib.optionalAttrs (agentSandbox != null) {
          openshell_k3s_agent_sandbox = agentSandbox;
        }
        // pkgs.lib.mapAttrs' (name: pkgs.lib.nameValuePair "openshell_k3s_test_env_${name}") testEnv;
    };
  sandboxNodeSelectorValues = "${ansible}/playbooks/files/k3s-values-sandbox-node-selector.yaml";
  serviceRouterInstaller =
    name: shared:
    k3sInstaller {
      inherit name;
      fixtures = [
        "app-listener-tls"
        "service-router-pki"
        "envoy-gateway"
      ];
      values = [
        "${ansible}/playbooks/files/k3s-values-app-listener.yaml"
      ]
      ++ pkgs.lib.optional shared "${ansible}/playbooks/files/k3s-values-app-listener-shared.yaml"
      ++ [
        "${ansible}/playbooks/files/k3s-values-config-push.yaml"
        "${ansible}/playbooks/files/k3s-values-service-router-envoy.yaml"
      ];
      tls = true;
      inputs.openshell_service_router_envoy_image = "images/openshell-service-router-envoy-tmachine.tar";
      testEnv.OPENSHELL_TEST_APP_LISTENER_CA = "/etc/openshell-test/app-listener-ca.crt";
    };
  chartValues = file: "${../../deploy/helm/openshell/ci}/${file}";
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
        "${ansible}/playbooks/files/k3s-values-app-listener.yaml"
      ]
      ++ pkgs.lib.optional (
        topology == "shared"
      ) "${ansible}/playbooks/files/k3s-values-app-listener-shared.yaml"
      ++ values;
      tls = topology == "shared";
      testEnv = {
        OPENSHELL_TEST_APP_LISTENER_CA = "/etc/openshell-test/app-listener-ca.crt";
        OPENSHELL_TEST_APP_LISTENER_DOMAIN = "services.example.com";
        OPENSHELL_TEST_APP_LISTENER_PORT = "9443";
        OPENSHELL_TEST_APP_LISTENER_TOPOLOGY = topology;
      };
    };

  # `binaries`: installs the CLI, gateway and sandbox binaries and runs the
  # gateway on the environment's Docker or Podman engine. The gateway must
  # have the engine's compute driver built in, as ai-openshell/desktop's
  # openshelld does (desktop stages it as the gateway binary); core builds no
  # such gateway, so core has no rows on this installer.
  binariesInstaller = {
    name = "binaries";
    playbooks = [
      "${ansible}/playbooks/openshell.yaml"
      "${ansible}/playbooks/gateway.yaml"
    ];
    inputs = {
      openshell_cli_binary = "binaries/${muslTarget}/openshell";
      openshell_sandbox_binary = "binaries/${muslTarget}/openshell-sandbox";
      openshell_gateway_binary = "binaries/${gnuTarget}/openshell-gateway";
      openshell_e2e_python_image = e2ePythonImage;
      openshell_supervisor_image = "images/openshell-supervisor-tmachine.tar";
      openshell_sandbox_image = "images/openshell-sandbox-tmachine.tar";
    };
  };

in
[
  (k3sInstaller {
    name = "k3s";
    values = [ sandboxNodeSelectorValues ];
  })
  (k3sInstaller {
    name = "k3s-ha";
    fixtures = [ "postgres" ];
    values = [
      "${ansible}/playbooks/files/k3s-values-ha.yaml"
      sandboxNodeSelectorValues
    ];
    tls = true;
  })
  (k3sInstaller {
    name = "k3s-autoscaling";
    fixtures = [
      "postgres"
      "autoscaling"
    ];
    values = [
      (chartValues "values-keda.yaml")
      (chartValues "values-keda-e2e.yaml")
      "${ansible}/playbooks/files/k3s-values-config-push.yaml"
    ];
    tls = true;
  })
  # The default install on the other Agent Sandbox releases CI tests.
  (k3sInstaller {
    name = "k3s-agent-sandbox-v1alpha1";
    agentSandbox = "v1alpha1";
    values = [ sandboxNodeSelectorValues ];
  })
  (k3sInstaller {
    name = "k3s-agent-sandbox-v1";
    agentSandbox = "v1";
    values = [ sandboxNodeSelectorValues ];
  })
  # A six-member shared supervisor pool behind the HA gateway. The shared
  # supervisor requires gateway TLS.
  (k3sInstaller {
    name = "k3s-shared-supervisor-ha";
    fixtures = [ "postgres" ];
    values = [
      "${ansible}/playbooks/files/k3s-values-ha.yaml"
      (chartValues "values-supervisor-ha.yaml")
      "${ansible}/playbooks/files/k3s-values-supervisor-spread.yaml"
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
  # The default install served over mTLS, with no unauthenticated users:
  # for gateway-mtls, and for environments whose features set gateway values
  # that need it (ubuntu-k3s-oidc).
  (k3sInstaller {
    name = "k3s-tls";
    values = [ "${ansible}/playbooks/files/k3s-values-authenticated.yaml" ];
    tls = true;
  })
  # The example content-guard middleware on the node, registered for
  # supervisors, for the middleware-http-hooks suite. The guard is built from
  # the commit under test, so it is an install-time choice.
  (k3sInstaller {
    name = "k3s-middleware-http-hooks";
    fixtures = [ "content-guard" ];
    inputs.content_guard_binary = "test-fixtures/${muslTarget}/supervisor-middleware-content-guard";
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
    name = "k3s-spire-dedicated";
    fixtures = [ "spire" ];
    values = [ (chartValues "values-dedicated-spiffe.yaml") ];
    tls = true;
    testEnv.OPENSHELL_TEST_SPIRE_DEDICATED = "true";
  })
  (k3sInstaller {
    name = "k3s-spire-node-local";
    fixtures = [
      "postgres"
      "spire"
    ];
    values = [
      (chartValues "values-supervisor-spiffe-node-local.yaml")
      "${ansible}/playbooks/files/k3s-values-spire-node-local.yaml"
    ];
    tls = true;
    vars.spire_node_local = "true";
  })
  (k3sInstaller {
    name = "k3s-session-migration";
    fixtures = [ "postgres" ];
    values = [
      (chartValues "values-gateway-session-migration.yaml")
      "${ansible}/playbooks/files/k3s-values-session-migration.yaml"
    ];
    tls = true;
    testEnv.OPENSHELL_TEST_BASE_IMAGE = "openshell/e2e-python:dev";
  })
  (k3sInstaller {
    name = "k3s-naming-upgrade-shared";
    values = [ "${ansible}/playbooks/files/k3s-values-naming-upgrade.yaml" ];
    testEnv.OPENSHELL_TEST_KUBE_NAMING_UPGRADE_MODE = "shared";
  })
  (k3sInstaller {
    name = "k3s-naming-upgrade-managed";
    fixtures = [ "regcred" ];
    values = [
      "${ansible}/playbooks/files/k3s-values-naming-upgrade.yaml"
      (chartValues "values-workspace-managed.yaml")
    ];
    testEnv.OPENSHELL_TEST_KUBE_NAMING_UPGRADE_MODE = "managed";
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
    inputs.openshell_workspace_helm_chart = "helm/openshell-workspace-0.0.0.tgz";
  })
  # Child sandboxes on, with the gateway's OCSF events written as JSONL to a
  # directory on the node, where the child-sandboxes suite reads them.
  (k3sInstaller {
    name = "k3s-child-sandboxes";
    fixtures = [ "gateway-ocsf" ];
    values = [ (chartValues "values-child-sandboxes.yaml") ];
    testEnv.OPENSHELL_TEST_GATEWAY_OCSF_DIR = "/var/lib/openshell-test/ocsf";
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
    values = [ "${ansible}/playbooks/files/k3s-values-config-push.yaml" ];
  })
  (appListenerInstaller {
    name = "k3s-app-listener-shared";
    topology = "shared";
    values = [ "${ansible}/playbooks/files/k3s-values-config-push.yaml" ];
  })
  (serviceRouterInstaller "k3s-service-router-envoy" true)
  (serviceRouterInstaller "k3s-service-router-envoy-dedicated" false)
  (appListenerInstaller {
    name = "k3s-app-listener-disabled";
    topology = "dedicated";
    values = [ "${ansible}/playbooks/files/k3s-values-app-listener-disabled.yaml" ];
  })
  (appListenerInstaller {
    name = "k3s-app-listener-disabled-shared";
    topology = "shared";
    values = [ "${ansible}/playbooks/files/k3s-values-app-listener-disabled.yaml" ];
  })
  (k3sInstaller {
    # The Kubernetes compute driver run as an external service on the
    # node, built from the same revision as the gateway.
    name = "k3s-external-driver";
    fixtures = [ "external-driver" ];
    values = [ "${ansible}/playbooks/files/k3s-values-external-driver.yaml" ];
    inputs.openshell_k3s_external_driver_binary = "binaries/${gnuTarget}/openshell-driver-kubernetes";
  })
  {
    name = "none";
    playbooks = [ ];
    inputs = { };
  }
  binariesInstaller
]
