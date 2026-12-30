# Conformance suites

Conformance checks the public contract every compute driver must meet.
Browse [the modules](src/) or use `list` below for current tests and descriptions.

## Running it

Conformance follows the CLI's [gateway selection rules](https://docs.nvidia.com/openshell/latest/how-it-works/gateways/authentication#gateway-resolution).
It uses the active gateway by default. Set `OPENSHELL_GATEWAY` to select a
different registered gateway. `OPENSHELL_GATEWAY_ENDPOINT` takes precedence.

Tests create and delete sandboxes. Check that `ready` names the intended
test gateway before running the suite.

```shell
openshell-conformance ready
openshell-conformance list
openshell-conformance run --junit results.xml
```

### Prerequisites

- Use a registered gateway configured with your compute driver. Conformance
  supports plaintext and mTLS. See
  [gateway registration](https://docs.nvidia.com/openshell/latest/how-it-works/gateways/overview#register-an-existing-gateway)
  and [authentication](https://docs.nvidia.com/openshell/latest/how-it-works/gateways/authentication).
- On the Unix test host, put `openshell` and `openshell-conformance` from the
  gateway's OpenShell release tag or commit on `PATH`. Install `git`, `ssh`
  and `ssh-keygen`.
- Sandboxes must reach temporary HTTP servers on the test host at
  `host.openshell.internal`. A remote Kubernetes cluster generally cannot do
  this ([#5409](https://github.com/ai-openshell/openshell/issues/5409)).
- The driver must be able to start the default sandbox image and the
  [Python workload image](../../workload/README.md).

#### Build from source

After installing the [build prerequisites](../../../CONTRIBUTING.md), run in Bash:

```shell
read -rp 'Gateway release tag or commit: ' revision
git clone https://github.com/ai-openshell/openshell.git
cd openshell
git checkout --detach "$revision"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked -p openshell-cli --bin openshell
cargo build --locked --manifest-path tests/suites/conformance/Cargo.toml --bin openshell-conformance
export PATH="$CARGO_TARGET_DIR/debug:$PATH"
```

#### Select the workload image

Conformance uses `ghcr.io/ai-openshell/openshell/e2e-workloads:python-latest`
by default. On Kubernetes, set `image_pull_policy = "always"` under
`[openshell.drivers.kubernetes]` to refresh this rolling tag on each run.
To use a different image, set
`OPENSHELL_TEST_PYTHON_IMAGE` on the test host to the full image reference.

For offline use, build and select the local image:

```shell
export OPENSHELL_TEST_PYTHON_IMAGE=openshell/e2e-python:dev
tasks/scripts/e2e-build-workload.sh
```

If the driver uses a separate image store, load `openshell/e2e-python:dev`
there or push it to a registry the driver can pull from and update the override.

### Understand the results

- If `ready` fails, check the endpoint, credentials and CLI.
- `run` exits 0 on success, 1 for test failures and 2 for usage or execution errors.
- Check `results.xml` for failed and skipped tests. Rule out image pull and
  connectivity problems before attributing failures to the driver.

To rerun a test, pass part of its name:

```shell
openshell-conformance run cli_create_exec_list_delete
```

### Run in parallel with nextest

[Install cargo-nextest](https://nexte.st/docs/installation/) on `PATH`.
The shortcut forwards arguments to `cargo-nextest nextest run`, streams
its output and returns its exit status.

```shell
openshell-conformance nextest --test-threads 4
openshell-conformance nextest -E 'test(cli_create_exec_list_delete)'
```

Nextest runs in a temporary workspace. If you override `OPENSHELL_BIN`, use
an absolute path. To keep a JUnit report, give it an absolute path too:

```shell
cat > conformance-nextest.toml <<EOF
[profile.default.junit]
path = "$PWD/results.xml"
EOF
openshell-conformance nextest --config-file "$PWD/conformance-nextest.toml" --test-threads 4
```

Ctrl-C cancels the foreground job. In automation, signal the job's process
group. Signaling only the wrapper PID can leave nextest running.

### Other ways to run

**Older binaries:** If the program has `nextest-metadata` but no `nextest`, use
the config file above and keep the binary in place until nextest finishes:

```shell
metadata=$(mktemp -d "$PWD/conformance.XXXXXXXX")
openshell-conformance nextest-metadata "$metadata"
cargo-nextest nextest run --cargo-metadata "$metadata/cargo-metadata.json" \
  --binaries-metadata "$metadata/binaries-metadata.json" \
  --config-file "$PWD/conformance-nextest.toml"
```

Remove the metadata directory when finished.

**From a checkout:** Build and run the suite with Cargo:

```shell
cargo nextest run --locked --manifest-path tests/suites/conformance/Cargo.toml
```

**Libtest:** Without a subcommand, the binary accepts libtest arguments:

```shell
openshell-conformance --list --format terse
openshell-conformance cli::cli_create_exec_list_delete --exact --nocapture
```

See [test programs](../../testkit/README.md#test-programs) for filters and exit
codes and [unsupported tests](../../testkit/README.md#unsupported-tests) for CI exceptions.

## Adding a test

Add a `#[testkit::test]` function to an existing module. For a new area, declare
its module in [src/lib.rs](src/lib.rs). Follow the [shared gateway rules](../../../TESTING.md#sharing-a-gateway).

## What a test may assert

- Assert only what the public contract promises: the proto comments and the
  published docs.
- Assert `phase` and `exit_code`. Don't assert condition reasons.
- Check that something did not happen by reading state, not by sleeping.
- Don't test behavior that only some drivers have. A test that can't pass on
  every environment isn't conformance; put it in `tests/suites/features` or `tests/suites/drivers`. The Docker,
  Podman and VM driver suites live in `ai-openshell/desktop`.
- Use the CLI for upload, download, connect and forward. Rely on its exit code
  and `--output json`.
- Add a testkit helper instead of calling raw gRPC from a test.
