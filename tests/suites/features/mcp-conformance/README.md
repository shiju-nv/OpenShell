# MCP conformance

The suite runs the upstream
[`modelcontextprotocol/conformance`](https://github.com/modelcontextprotocol/conformance)
client scenarios `initialize`, `tools_call` and
`elicitation-sep1034-client-defaults` under MCP revision `2025-11-25`, with
the reference client in a sandbox, so its traffic crosses the sandbox's MCP
proxy. Each test runs one scenario.

The upstream runner runs on the test host and starts its MCP test server on a
random port. Its client command, `image/runner-shim.mjs`, posts the server URL
to a bridge the test serves on loopback. The test sets the sandbox's policy to
allow that server, runs the reference client in the sandbox against
`host.openshell.internal`, and returns the client's output to the runner,
which checks it. The runner gets a clean environment, without gateway
configuration or credentials.

## Image

`image/Dockerfile` builds the runner and the reference clients from a pinned
upstream commit, patched by `image/patch-fixtures.mjs` for the fixture drift
in modelcontextprotocol/conformance#345. Remove the patch when the pin
includes those fixes. `nix run .#build-artifacts-test-images` builds it as
`openshell/e2e-mcp-conformance:dev`, and packs the runner for the host into
`artifacts/test-fixtures/mcp-conformance-runner.tar.gz`, laid out as the test
expects:

| Path | From the image |
|---|---|
| `bin/node` | `/usr/local/bin/node` |
| `conformance/` | `/opt/mcp-conformance`, the built upstream checkout |
| `openshell/` | `/opt/openshell`: `runner-shim.mjs` and `expected-failures.yml` |

Add a scenario OpenShell can't pass yet to `image/expected-failures.yml`. The
runner allows a listed failure and fails a listed scenario that passes.

To list the scenarios the pinned runner has:

```shell
docker run --rm openshell/e2e-mcp-conformance:dev \
  node dist/index.js list --client --spec-version 2025-11-25
```

## Running

The suite runs in `ubuntu-k3s-mcp-conformance`, whose install hook imports the image
into k3s and unpacks the runner in `/opt/openshell-mcp-conformance`. Build the
inputs with `nix run .#build-artifacts`, then run:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s-mcp-conformance --installer k3s \
  --family features --package mcp-conformance
```

For a standalone run on Linux, extract the host runner from the same image
the sandbox will use. Only use a trusted image: the suite runs its Node
binary and JavaScript directly on the host. On Kubernetes the rolling
`mcp-conformance-latest` tag requires `image_pull_policy = "always"` under
`[openshell.drivers.kubernetes]` to avoid a stale client. To keep the runner
and client together even if the tag moves during a run, use a published
commit for both. From the repository root at that commit:

```shell
export OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE="ghcr.io/ai-openshell/openshell/e2e-workloads:mcp-conformance-$(git rev-parse HEAD)"
docker pull "$OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE"
export OPENSHELL_TEST_MCP_CONFORMANCE_RUNNER="$(mktemp -d)/runner"
nix run .#workload-images -- runner \
  "$OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE" "$OPENSHELL_TEST_MCP_CONFORMANCE_RUNNER"
```

For an offline build, load the same `openshell/e2e-mcp-conformance:dev` image
into Docker and the driver's image store. Set `OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE`
to that local tag and skip the pull.
Use a new directory when switching images. The sandbox must reach the test
host at `host.openshell.internal`.
