# Running E2E suites

Start with the [local run example](../../TESTING.md#validating-a-new-test).

## Run without the matrix

Before adding a CI row, try the full package in a VM. Substitute your
environment, installer, workspace path under `tests/suites/` and package:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family features --package host-gateway
```

- `--filter` takes a nextest filterset. `--keep` holds the VM until you press Enter.
- `build --family <family> --out <dir>` builds without booting a VM.
  Reuse the result with `run --bundle <dir>`.
- `run --program <path>` runs a prebuilt [testkit program](../testkit/README.md#test-programs)
  built as a static `*-unknown-linux-musl` binary for the guest architecture.
  The program must support `nextest`. Omit `--package` and filter by name
  substring instead.
- `--gateway` selects the registered gateway (default `openshell`). Concurrent
  VMs need distinct `TMACHINE_SSH_PORT` values (default 2222).

Find `junit.xml`, `nextest.log` and failure diagnostics in `artifacts/test-results/`
(`--results`). Exit 1 means a test failed; 2 means the run couldn't complete.

## Adding a CI row

In [ci-matrix.yaml](../suites/ci-matrix.yaml):

1. Reuse a suite or define its `family` and optional `package` under `suites`.
   `test_threads` defaults to 1. `test_timeout` sets seconds per test (default
   120, below the 45-minute run limit). Programs use a fixed 15-minute limit.
2. Register new installers under `installers`. Add the suite, environment and
   installer under `rows`. CI runs one job per row.
3. Check the row appears below. A successful `run --matrix` alone only checks
   the suite settings, not whether CI schedules that combination.

```shell
nix run .#openshell-test-runner -- matrix --file tests/suites/ci-matrix.yaml
```

Add `--kubernetes-driver` to include rows that require the standalone
Kubernetes driver binary, such as `k3s-external-driver`. Branch E2E builds
that binary and includes those rows. The command above omits them by default.
