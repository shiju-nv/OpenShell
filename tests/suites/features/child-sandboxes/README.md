<!-- SPDX-License-Identifier: Apache-2.0 -->

# Child sandbox tests

The suite checks child sandboxes and the MCP tools that manage them: the CLI
creates, lists and deletes children, a child follows its parent's policy and
providers, an agent in a sandbox calls `http://openshell.local/mcp`, and a host
client calls `openshell mcp serve`.

It needs a gateway with `experimental_enable_child_sandboxes = true` that
writes its OCSF events as JSONL (`OPENSHELL_OCSF_JSON=1`) to a directory the
tests can read, named by `OPENSHELL_TEST_GATEWAY_OCSF_DIR`, where the suite
reads the audit event of an MCP tool call.

The `ubuntu-k3s-gateway-ocsf` environment creates `/var/lib/openshell-test/ocsf`
for the gateway user and publishes its path to the tests.
The `k3s-child-sandboxes` installer's Helm values
([`values-child-sandboxes.yaml`](../../../../deploy/helm/openshell/ci/values-child-sandboxes.yaml))
enable child sandboxes and mount that directory into the gateway Pod.

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/child-sandboxes --environment ubuntu-k3s-gateway-ocsf \
  --installer k3s-child-sandboxes
```
