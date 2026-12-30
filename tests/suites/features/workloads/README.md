# Workloads

Real tools doing realistic tasks in sandboxes, such as building a C project
with `make`. Conformance checks the contract every driver must meet; a
workload checks that a tool users run actually works.

| Tool | Test | Covers |
|---|---|---|
| `litellm` | `litellm::litellm_proxies_a_chat_request` | A client calls LiteLLM on localhost. Only the model whose upstream port the policy allows reaches its fake chat API. |
| `make` | `make::make_builds_a_c_program` | `make` builds a C program, it runs, and `make -q` finds nothing to rebuild. Skipped in CI until [#4102](https://github.com/ai-openshell/openshell/issues/4102) is fixed (see [`unsupported.yaml`](../../unsupported.yaml)) |

Each tool has its own image, built from `<tool>/` and listed in
[`tests/workload/images.nix`](../../../workload/README.md) as `e2e-<tool>`.
The tmachine `ubuntu-k3s-workloads` environment loads the images built from
the checkout.

## Running it

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/workloads --environment ubuntu-k3s-workloads --installer k3s
```

Against your own gateway, the tests use the published images. For LiteLLM,
the sandbox must reach the machine running nextest at `host.openshell.internal`.
If your gateway runs elsewhere and cannot reach that machine, append
`--test make` to run only the make workload.

```shell
cargo nextest run --locked --manifest-path tests/suites/features/Cargo.toml \
  -p workloads
```

## Adding a tool

1. Add `<tool>/Dockerfile` and the files it copies.
2. Add `e2e-<tool>` to [`images.nix`](../../../workload/README.md#add-a-suite-image),
   to `images` in `tests/tmachine/features/workloads.nix`, and a
   `checkWorkload` assertion to `tests/tmachine/checks.nix`.
3. Add `tests/<tool>.rs` as a `[[test]]` in `Cargo.toml`, and a row above.

## Next workloads

- Run a small Bazel build ([#5546](https://github.com/ai-openshell/openshell/issues/5546), [#2819](https://github.com/ai-openshell/openshell/issues/2819)).
- Run Claude Code with bubblewrap ([#5370](https://github.com/ai-openshell/openshell/issues/5370)).
- Run Gradle with parallel test processes ([#5486](https://github.com/ai-openshell/openshell/issues/5486)).
- Launch Chromium with its own sandbox enabled ([#4098](https://github.com/ai-openshell/openshell/issues/4098)). Its image is about 2 GB and runs as `pwuser`.
- Pin threads in a parallel build ([#5185](https://github.com/ai-openshell/openshell/issues/5185)).
