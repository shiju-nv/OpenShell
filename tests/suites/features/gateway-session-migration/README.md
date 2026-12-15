<!-- SPDX-License-Identifier: Apache-2.0 -->

# Gateway session migration

This testkit suite owns gateway scale and rollout changes in an exclusive
Kubernetes installation. It requires one gateway Deployment, external
PostgreSQL, four shared supervisors, metrics on port 9090, TLS, and the default
rollout/drain settings. The `k3s-session-migration` tmachine installer provides
this fixture; `features/gateway-session-migration` selects it in the CI matrix.
The installer selects its preloaded workload image through
`OPENSHELL_TEST_BASE_IMAGE`, so the suite needs no workload image pull.

Cluster access follows the environment contract in `tests/support/kube`:
`OPENSHELL_TEST_KUBECONFIG`, `OPENSHELL_TEST_KUBE_NAMESPACE`, and
`OPENSHELL_TEST_KUBE_RELEASE`. The gateway and CLI follow the testkit contract.
The suite never installs OpenShell or reads ambient Kubernetes configuration.

Run locally with a Helm-managed fixture:

```shell
mise run e2e:kubernetes:gateway-session-migration
```

Run in the tmachine environment used by CI:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/gateway-session-migration \
  --environment ubuntu-k3s --installer k3s-session-migration
```

The test creates sandboxes with testkit, checks established session counts
after scaling gateways from one to two to three, and holds local and peer
streams open during a surge rollout. It verifies unchanged workload PIDs and
workload/supervisor Pod UIDs and restart counts. Testkit cleanup hooks delete
the owned sandboxes through a current gateway and restore the replica count.
