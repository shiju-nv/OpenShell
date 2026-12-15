# Testing

## Running Tests

```bash
mise run test          # Rust unit tests and Python script tests
mise run e2e:kubernetes  # End-to-end tests against a Helm-deployed gateway
mise run ci            # Everything: lint, compile checks, and tests
```

## Test Layout

```text
crates/*/src/          # Inline #[cfg(test)] modules
crates/*/tests/        # Rust integration tests
e2e/rust/              # Rust CLI E2E tests
tests/testkit/         # Support library for SDK-driven E2E suites
tests/suites/          # E2E suites, grouped by test family
tests/tmachine/        # QEMU test machines, Ansible playbooks, and the Session API
tests/runner/          # openshell-test-runner: runs a test family in a tmachine environment
tests/workload/        # E2E Python image the sandboxes run python3, curl, and git from
```

## E2E suite quickstart

The suites in `tests/suites/` run against a real OpenShell gateway. Tests use
`#[testkit::test]` to get a gateway client, run CLI commands, and clean up
sandboxes. Testkit doesn't install the gateway or its dependencies.

- **Conformance** checks public behavior that must work on every driver.
  Tests [share a gateway](#what-a-conformance-test-may-assert) and run with
  four nextest workers in CI, except on the VM host lane.
- **Feature suites** check behavior that needs a service or gateway setting,
  such as Keycloak. Each feature is a package in the `features` workspace.
- **Driver suites** check behavior specific to one compute driver. The Docker,
  Podman and VM driver suites live in `ai-openshell/desktop`
  (`tests/suites/drivers`), with the drivers.

See [Where a new test goes](#where-a-new-test-goes) before adding coverage.

### Run against a local gateway

To run conformance against a gateway you've already set up, select it with
`OPENSHELL_GATEWAY` (or use the active gateway) and run conformance with nextest:

```shell
cargo nextest run --locked --manifest-path tests/suites/conformance/Cargo.toml --test-threads 1
```

For a feature with extra dependencies, you must also provide its settings and
fixtures. The [testkit README](tests/testkit/README.md) explains how tests
find the gateway and CLI.

### Run in the same environment as CI

**tmachine** boots a VM, sets up the engine and any add-ons, and installs
OpenShell. **`openshell-test-runner`** runs your selected suite in that VM
using nextest. The [CI matrix](tests/suites/ci-matrix.yaml) lists the suites
CI runs and the environment and installer of each run (a row).

On a host with virtualization support, build the installer inputs once with
`nix run .#build-artifacts`. Then run a feature or driver suite:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family features --package host-gateway
```

To run a suite with the settings CI uses, name it in the CI matrix instead:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/host-gateway --environment ubuntu-k3s --installer k3s
```

Docker and Podman environments also need a staged compute driver; see
[Docker and Podman environments](#docker-and-podman-environments).

Results and logs go to `artifacts/test-results/` by default. See
[Running suites in a tmachine environment](#running-suites-in-a-tmachine-environment-testsrunner)
for prerequisites and options.

## Rust Tests

Unit tests live inline with `#[cfg(test)] mod tests` blocks. Integration tests
go in `crates/*/tests/` and are named `*_integration.rs`.

Use `#[tokio::test]` for anything async:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_round_trip() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        store.put("sandbox", "abc", "my-sandbox", b"payload").await.unwrap();
        let record = store.get("sandbox", "abc").await.unwrap().unwrap();
        assert_eq!(record.payload, b"payload");
    }
}
```

Run Rust tests only:

```bash
mise run test:rust     # cargo test --workspace
```

Rust validation checks tracked Cargo lockfiles; run `mise run rust:lockfiles:check` to check them directly. If one is stale, refresh it with Cargo using its adjacent manifest, review the diff, and commit the update.

### TCP ports in tests

Let test servers bind port `0` and keep the resulting listener alive. Binding a
temporary listener, reading its port, and dropping it lets a parallel test claim
the port before the test uses it.

For a generic connection failure, use destination `127.0.0.1:0`: port zero cannot
host a TCP listener. The error kind differs by OS, so do not assert a specific
refusal error. For handshake or acquisition timeouts, keep a listener bound and
never serve its connections. When a separate process must bind a selected port,
retry only bind collisions with a fresh port and a bounded attempt count.

### PostgreSQL-backed tests

Tests that need a real PostgreSQL server, such as advisory-lock concurrency
across two stores, are `#[ignore]`d and named `postgres_*`. Run them with:

```shell
mise run test:rust:postgres
```

The task starts a disposable PostgreSQL container with Docker or Podman
(set `CONTAINER_ENGINE` to choose), runs the tests one at a time, and removes
the container. Each test works in its own temporary schema, except the replay
and provider refresh lock tests, which use the default schema. To use your own
disposable database, set `OPENSHELL_TEST_POSTGRES_URL`. The task overrides
`OPENSHELL_REPLAY_TEST_DATABASE_URL` so legacy tests use that same database.
Never point it at a database that a running gateway uses: the tests take
fleet-wide advisory locks.
Branch Checks runs them on x86_64 Linux.
Load-sensitive capacity checks are named `bench_postgres_*` instead, so that
task skips them. Run them on an idle machine with
`mise run test:rust:postgres:bench`.

### Native Windows validation

Start with the [Windows build prerequisites](WINDOWS.md#build) in a checkout
based on `windows`. Run the lane matching the native host:

```powershell
# Native x64 host
mise run --skip-tools windows:lint:x64
mise run --skip-tools windows:build:x64
mise run --skip-tools windows:test:x64
mise run --skip-tools windows:test:unsupported:x64

# Native ARM64 host
mise run --skip-tools windows:lint:arm64
mise run --skip-tools windows:build:arm64
mise run --skip-tools windows:test:arm64
mise run --skip-tools windows:test:unsupported:arm64
```

The test tasks use the CI nextest profile and server test support. They reject
a target that does not match the host architecture. `windows:ci` is the x64-host
aggregate, including ARM64 cross-check/build unless explicitly skipped; it
does not establish native ARM64 test coverage.

For runtime validation, provision a capable MXC host and build its native
release binaries first. On x64, run:

```powershell
mise run --skip-tools windows:test:mxc-real:x64
mise run --skip-tools windows:e2e:mxc
```

Use `windows:test:mxc-real:arm64` on ARM64. The real-runtime unit tests can
report `SKIP` when the executor or backend is absent; E2E returns nonzero
when required runtime coverage is missing. Report passed, failed, and
skipped/ignored executions separately, including why any probe gated coverage.
Passing E2E does not qualify the [known Windows enforcement gaps](WINDOWS.md#runtime-and-current-limits).
See the [Windows test task definitions](https://github.com/ai-openshell/openshell/blob/windows/tasks/windows.toml)
for boundary, loopback, network, and audit suites.

Use `mise run --skip-tools pre-commit` with the existing Rust/MSVC toolchain.
Windows now checks tracked Cargo lockfiles through PowerShell rather than
skipping them.

Windows token-file tests explicitly skip POSIX
mode-bit assertions; those skips do not establish Windows ACL protection.
Use a checkout with LF text files when running Unix-shell fixture checks.

## Python Script Tests

Tests for the repository's Python scripts use the `*_test.py` suffix and live
next to the script they test. `mise run test:python-scripts` runs the release,
E2E gateway config, and license header script tests; other script tests
have their own `test:*` tasks in `tasks/test.toml`.

## E2E Tests

E2E tests run against a live gateway. The testkit suites run in tmachine
environments (see [Running suites in a tmachine environment](#running-suites-in-a-tmachine-environment-testsrunner)),
and `mise run e2e:kubernetes` runs the `e2e/rust` suite against a
Helm-deployed gateway (see [Kubernetes E2E](#kubernetes-e2e-e2eruste2e-kubernetessh)).

### testkit (`tests/testkit/`)

`testkit` is the support library for SDK-driven end-to-end suites. Tests are
`#[testkit::test]` functions with a required doc comment. They find the
gateway the same way the CLI does, through `OPENSHELL_GATEWAY_ENDPOINT`,
`OPENSHELL_GATEWAY`, or the active gateway, and `cx.cli` runs the CLI named
by `OPENSHELL_BIN`. See
[tests/testkit/README.md](tests/testkit/README.md) for how to write and run
tests.

To run Python in a testkit sandbox, use `Sandbox::run_python` with a sandbox
from `testkit::python_image()`. [Writing a sandbox client](tests/testkit/README.md#writing-a-sandbox-client)
covers scripts that probe the network from inside a sandbox.

The conformance crate also builds `openshell-conformance`, a program that
runs the conformance suite against a gateway without cargo or nextest
(`openshell-conformance list`, `ready`, `run`). It covers only the
conformance suite. See
[tests/suites/conformance/README.md](tests/suites/conformance/README.md).

Suites live under `tests/suites/`, in Cargo workspaces with their own
lockfiles: `conformance`, `features`, and the driver suites, which live in
`ai-openshell/desktop`.

Workspaces that build root crates through path dependencies must lock shared
crates at the versions in the root `Cargo.lock`; otherwise CI can build against
dependencies the Nix toolchain doesn't support. `mise run rust:lockfiles:check`
verifies this, and `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix`
re-locks a workspace from the root lockfile. Add new testkit workspaces to
`ALIGNED_WORKSPACES` in that script.

#### What a conformance test may assert

Conformance tests must work concurrently on a shared gateway. Use
`Context::name` (or testkit's sandbox builder) for gateway resource names,
use test-unique selector values and host fixtures, and scope assertions and
cleanup to resources the test owns. Do not change gateway-wide settings or
routes.

Conformance tests run on every compute driver, so they check the public
contract and nothing a driver is free to change.

- Assert only what the public contract promises: the comments in `proto/` and
  the published docs.
- Assert on `phase` and `exit_code`. Don't assert on condition reasons or
  messages.
- To check that something did not happen, read the state that shows it. Don't
  sleep and hope.
- If a behavior isn't documented, open an issue to document it. Don't write a
  test for it. A behavior that only some drivers have belongs in
  `tests/suites/features`. A behavior of the Docker, Podman or VM driver belongs
  in `ai-openshell/desktop`.
- The only way to skip a test is `#[ignore = "<issue link>"]`, for a broken or
  flaky test.

Adapted from the handover notes in ai-openshell/openshell#4629 by Evan Lezar.

### Running suites in a tmachine environment (`tests/runner/`)

`openshell-test-runner run` runs a test family inside a tmachine VM, against the
OpenShell that the VM's installer set up. `--family` is the path of the
workspace under `tests/suites/`, such as `conformance` or `features`, and
`--package` narrows it to some of its packages. It must name a workspace. The
`family` input of the `E2E Suites` workflow instead selects every row whose family
is that name or lies under it.

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family conformance --package conformance
```

It needs KVM on Linux or the Hypervisor framework on macOS, and tmachine only
boots guests of the host's architecture. The runner points the tests at the
installed CLI and the gateway the installer registered (`--gateway`, default
`openshell`). A run passes if nextest succeeds; nextest fails a run with no
tests. The runner exits with 1 when a test failed and 2 when the run could not
complete, for example because the environment didn't come up. It writes
`junit.xml`, `nextest.log` and, after a failure, the guest's diagnostics to
`artifacts/test-results/` (`--results`), even when the run timed out.

`--filter <filterset>` narrows the tests with a nextest filterset, and
`--keep` leaves the VM running until you press Enter. `--program <path>` runs a
prebuilt testkit program, such as a static `openshell-conformance` for the
guest's architecture, instead of building the family's tests; it can't be
combined with `--package`. With it, `--filter` (repeatable) takes parts of test
names, as the program does, such as `--filter policy_advisor::`, rather than a
nextest filterset. The runner runs the program's `ready` command in the
guest, then uses nextest to run the prebuilt binary. It writes `junit.xml`
and `nextest.log` to the results directory. Branch E2E builds
`openshell-conformance` once and passes it to every conformance row this way.
`--test-threads N` runs up to N tests concurrently in the guest, whether
the runner builds the suite or uses `--bundle` or `--program`. The default
is one. CI rows can opt in with `test_threads`.

The runner terminates a test after two minutes, or after 15 minutes for
`--program`. `--test-timeout <secs>` sets the limit (below the run's 45-minute
limit) for a built or `--bundle` run, and CI suites set it with
`test_timeout`. The limit applies to every test in the row, so a
row runs at its slowest test's limit: put slow tests in rows of their own.
Keep it above the test's own step timeouts, so those report first.

`openshell-test-runner build --family <family> --out <dir>` builds a family's
test bundle for the guest without booting a VM, and `run --bundle <dir>` runs
it instead of building one. `--package` then selects the tests to run from the
bundle, which must hold those packages. Branch E2E builds the `features`
bundle once and passes it to their rows this way. Two runs on one host
need different `TMACHINE_SSH_PORT` values (default 2222). The installer
inputs, such as the binaries and the images, come from `artifacts/`,
built by `nix run .#build-artifacts` or downloaded by CI.

#### Docker and Podman environments

Core builds no Docker or Podman compute driver. The `binaries` installer
installs the driver for the environment's engine from
`artifacts/drivers/<target>/openshell-driver-docker` or
`openshell-driver-podman` (for example `x86_64-unknown-linux-gnu`) and fails if
it is missing, so to run a suite in a Docker or Podman environment, put a
driver built in `ai-openshell/desktop` there first. Core's own CI rows use only
the k3s environments.

A flaky or broken test is marked `#[ignore = "<issue link>"]`, which takes it
out of every environment until it's fixed.

**CI.** `tests/suites/ci-matrix.yaml` names each suite by the `run` flags it
takes (`family`, `package`, `test_threads` and so on) and lists the rows: a
suite, an environment and an installer. `.github/workflows/e2e-suites.yml`
runs one job per row: `openshell-test-runner matrix` lists them, rejecting
undefined names and flags `run` would refuse, and each job runs
`run --matrix`. The workflow, not the file, picks the
machine. Branch E2E calls it once per family when the `test:e2e` label is set,
and a failure fails the Core E2E result. Release Dev and Release Qualification
run the conformance and feature families. To run a suite in another
environment on CI, add a row.

### Adding a feature suite

Feature suites live in the `tests/suites/features` workspace, one crate per
suite, with a name that says what the suite tests.
`tests/suites/features/keycloak-provider-refresh` is the example to copy.

1. Add a crate under `tests/suites/features/<name>` that depends on
   `openshell-testkit`. The workspace picks up every directory under
   `tests/suites/features`, so the crate needs no `members` entry.
2. Write the tests in `tests/*.rs` as `#[testkit::test]` functions and use
   [testkit's harness](tests/testkit/README.md#unsupported-tests) so the suite
   can skip unsupported tests per environment.
3. Re-lock the workspace: `cargo metadata --manifest-path
   tests/suites/features/Cargo.toml`, then
   `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix`. `cargo fmt`
   and `cargo clippy` already cover every package in the workspace.
4. In `tests/suites/ci-matrix.yaml`, add
   `features/<name>: { family: features, package: <name> }` under `suites` and
   a row for each environment it runs in.

If the feature only needs the gateway, run the suite in an existing
environment such as `ubuntu-k3s`, and skip the rest of this section.

**Suites that need a service.** A feature that needs something besides the
gateway, such as an OIDC issuer, runs in a tmachine environment that provides
it. The environment and the suite share a contract: a set of
`OPENSHELL_TEST_<SERVICE>_*` environment variables that say how to reach the
service.

- **Environment.** Add a feature environment, described below, whose
  setup playbook starts the service (with a restart policy, since setup is
  cached as a disk) and writes the variables as `KEY=VALUE` lines to
  `/etc/openshell-test/env.d/<service>.env`. Pass files the playbook needs
  through the environment's setup `inputs`; they are part of the setup layer's
  hash, which CI's disk cache keys on too. The runner rejects names without
  the `OPENSHELL_TEST_` prefix, and the tests get the variables in the guest,
  so values never appear in a runner command. Values are taken literally,
  without quoting.
- **Fixture.** Put the service's fixture in a support crate under
  `tests/support/<service>`, named `<service>-support`, so any suite can
  depend on it, or reuse the existing one. The `tests/support` workspace picks
  up every directory, so the crate needs no `members` entry. It defines the variable names as constants and a
  `<Service>Context::new(cx)` that reads them, waits for the service, and
  wraps the testkit `Context`. Each test calls it on its first line.
  Nextest runs each test in its own process, so the fixture builds its
  clients there from the variables. A missing variable fails the test; it
  never skips it.
- **Documentation.** Document the variables, and the environment that sets
  them, in the fixture's module docs, so anyone can run the suite against
  their own deployment by setting them. Don't add them to a shared list; see
  the [environment contract](tests/support/README.md#environment-contract).

The Keycloak fixture is `tests/support/keycloak`. Run the suite that uses it
with the following, after staging the Docker driver (see
[Docker and Podman environments](#docker-and-podman-environments)):

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful-keycloak --installer binaries \
  --family features --package keycloak-provider-refresh
```

The `oidc-auth` suite needs `ubuntu-docker-rootful-oidc`, which adds a gateway
that trusts the Keycloak realm and gives testkit an operator client certificate.
Its setup configures the gateway's systemd user unit with mTLS, and no installer
in core runs that unit, so the suite has no environment that can run it.

A suite that needs setup beyond a container engine runs in a feature
environment, named `<base>-<feature>`, such as `ubuntu-docker-rootful-keycloak`
or `ubuntu-docker-rootful-cdi`. Each feature is a file,
`tests/tmachine/features/<feature>.nix`, that lists the feature's setup
playbooks, the inputs they read, and the bases it supports. To add one, add a
file there (`git add` it, since the flake only sees tracked files) and use the
generated environment name in the suite's rows in
`tests/suites/ci-matrix.yaml`. The CDI suite
(`tests/suites/features/cdi`) runs in `ubuntu-docker-rootful-cdi`, which creates
hardware-free CDI devices and the host files they reference. The environment
tells the suite where its scenarios are with `OPENSHELL_TEST_CDI_SCENARIOS`, the
path of a document that names the device kind, each scenario and the checks it
expects. Any environment that creates matching devices and sets the variable
can run the suite. The expectations characterize the sandbox's behavior today,
not a specification, and the `echo-socket` check needs `perl` in the workload
image, which the default image has.

The `<base>-driver-config` environments let callers pass driver config with
volume and bind mounts, and turn off resource admission, which blocks bind
mounts. The driver-config suite (`tests/suites/features/driver-config`) runs
there on Docker and Podman.

### Continuity suites (`tests/suites/continuity/`)

A continuity scenario checks that state created before a disruption survives it.
Each scenario is a module with a `seed` test and a `verify` test that share a
run id through `CONTINUITY_RUN_ID` and derive resource names from it
(`scenario::name`). `seed` creates state through the CLI, so testkit's cleanup
leaves it in place. `verify` adopts it and checks it, then does something new.

`openshell-test-runner run --disruption <name>` runs the `seed` tests, applies the
disruption in the guest, waits for the gateway, and runs the `verify` tests.
Scenarios run under every disruption. The installer provides each disruption as an
executable in `/var/lib/openshell-qualification/disruptions/<name>`, because how to
restart OpenShell depends on how it is installed. The runner stops
before seeding if the installer doesn't provide the one you ask for. The k3s
installers provide `gateway-restart` as a rollout restart of the gateway
workload, and the `binaries` installer as a restart of its service:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family continuity --disruption gateway-restart
```

### Destructive suites (`tests/suites/destructive/`)

A destructive test changes the gateway for every sandbox: it sets global
settings, scales or restarts the gateway or supervisors, upgrades the Helm
release, or reconfigures SPIRE. If the runner applies the change between test
phases instead, the test is a continuity scenario.

Each test calls `testkit::require_disposable_gateway()` first. It fails unless
`OPENSHELL_TEST_DISPOSABLE_GATEWAY=1`, which every tmachine environment sets, so
a destructive test never runs against a shared gateway. Restore anything the
test changes, even when it fails, with `cx.on_cleanup`. Each package is its own
suite in `tests/suites/ci-matrix.yaml` with `test_threads: 1`, so its tests
never overlap:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite destructive/kubernetes-ha --environment ubuntu-k3s --installer k3s-ha
```

### E2E Python image (`tests/workload/`)

`tasks/scripts/e2e-build-workload.sh` builds `openshell/e2e-python:dev` from
`tests/workload/Dockerfile`; `testkit::python_image()` and the Rust Docker
harness select it for tests that need Python, Git, curl, openssl, or the
`sandbox` user. This Noble-based fixture also has a writable `/sandbox/.venv`.
Its Python version comes from `.python-version`. The production workload
default remains the unmodified NVIDIA Ubuntu image. The GPU workload images
in `tests/suites/features/gpu/` are separate; `mise run e2e:workloads:build`
builds them.

Explicit `--from` or `--template` arguments and the default-image tests retain
their own image selection. Docker sandbox and support-container fixtures use
the fixed image name; no workload-image override is needed. Podman, VM, and
Kubernetes retain their existing pinned, pullable fixture and image setup.

Core has no Python E2E suite. The Python SDK's own E2E suite lives in
[ai-openshell/sdk-python](https://github.com/ai-openshell/sdk-python) and runs
against published core gateways.

### Where a new test goes

| If the test needs… | Put it here |
|---|---|
| A public contract that applies to every driver | `tests/suites/conformance` |
| A service or fixed gateway setting | `tests/suites/features/<name>`; add a tmachine add-on if the setup is missing (see [Adding a feature suite](#adding-a-feature-suite)) |
| Driver-specific behavior | `tests/suites/drivers/<driver>` in `ai-openshell/desktop`. |
| State that must survive a restart or upgrade | [Continuity suites](#continuity-suites-testssuitescontinuity) if the runner can apply the disruption between test phases. |
| To change the gateway for every sandbox: global settings, scaling, restarts, upgrades | [Destructive suites](#destructive-suites-testssuitesdestructive) |

If your test needs an environment or suite that doesn't exist yet, ask a
maintainer where to add it.

### Rust CLI E2E (`e2e/rust/`)

Do not add new tests to `e2e/rust/`. You can edit or remove existing tests.
See [Where a new test goes](#where-a-new-test-goes) for alternatives.

Rust-based e2e tests that exercise the `openshell` CLI binary as a subprocess.
They live in the `openshell-e2e` crate and use a shared harness for sandbox
lifecycle management, output parsing, and cleanup.

Exposed service URLs use virtual hostnames for gateway routing. Host-side tests
must connect the TCP socket directly to a reachable gateway listener address,
normally loopback, and send the service URL authority in the HTTP `Host`
header. Do not resolve `*.openshell.localhost`; resolver support for arbitrary
`.localhost` subdomains varies across local and CI environments.

Treat the advertised service URL scheme as authoritative. For HTTPS, use the
virtual service hostname for TLS SNI and the configured gateway trust roots.
When the listener requires mTLS, present the active gateway client identity;
the local e2e wrappers register these materials under
`$XDG_CONFIG_HOME/openshell/gateways/$OPENSHELL_GATEWAY/mtls/`. Do not downgrade
an HTTPS service URL to plaintext when dialing loopback. Parse the URL and load
TLS material before entering a readiness loop so permanent configuration
errors fail immediately. Retry only transient connection failures and
documented readiness responses, and include the last observation in timeout
diagnostics.

When more than one test needs this behavior, put the transport in the shared
Rust e2e harness and require callers to use it instead of duplicating DNS,
HTTP `Host`, TLS SNI, and mTLS handling.

Suites:

- Common suite (`--features e2e`) - driver-neutral CLI behavior, sandbox lifecycle, sync, port forwarding, policy, and provider tests.
- Conformance (`tests/suites/conformance`) - the testkit `conformance` crate:
  lifecycle, the CLI, persistent workspaces, file transfer, the policy
  advisor, credential gating, policy validation and enforcement (Landlock and
  denied connections), and provider credential placement. Driver E2E runs it with
  `openshell-conformance` against the lane's gateway and writes a JUnit report
  under `results/`; set `OPENSHELL_CONFORMANCE_BIN` to use a prebuilt program,
  as Branch E2E does with the static build it makes once per architecture.
  The Kubernetes runner sets `OPENSHELL_TEST_PYTHON_IMAGE` to a pullable
  Python image unless it is already set. The
  installed-artifact conformance lanes run the same crate through
  `openshell-test-runner` (see above).
- Kubernetes suite (`--features e2e-kubernetes`) - conformance plus the common
  and Kubernetes-specific coverage. The Docker, Podman and VM suites live in
  `ai-openshell/desktop`.
- Kubernetes credential-driver suite (`--features e2e-kubernetes-credential-drivers`) - targeted Kubernetes Secrets and Vault provider credential storage coverage.

The Kubernetes runner executes conformance before its Rust tests; a run with
no conformance tests fails. Set `OPENSHELL_E2E_KUBERNETES_FEATURES` to
`e2e-conformance-only` to skip the Rust tests; the runner logs a notice when
it skips them. Unset or empty values select the driver's default Rust
features. The selector is handled by the runner; it is not a Cargo feature.
The wrappers use nextest, which runs one test per CPU by default. Set
`NEXTEST_TEST_THREADS` to change the worker count. For a standalone run without nextest,
invoke `openshell-conformance run` directly.

```shell
OPENSHELL_E2E_KUBERNETES_FEATURES=e2e-conformance-only mise run e2e:kubernetes
```

Run the conformance suite against the gateway selected in your OpenShell CLI
configuration:

```shell
cargo build --package openshell-cli
OPENSHELL_BIN="$PWD/target/debug/openshell" \
  cargo nextest run \
    --locked \
    --manifest-path tests/suites/conformance/Cargo.toml \
    --test-threads 1 \
    --no-fail-fast
```

The gateway must already be installed, reachable, and selected before the tests
start. The test suite does not provision a gateway or select a compute driver.
Set `OPENSHELL_BIN` to another executable to test a different prebuilt CLI.
[tests/testkit/README.md](tests/testkit/README.md) covers gateway selection and
cleanup.

The `nix run` commands below need the local Nix setup in
[CONTRIBUTING.md](CONTRIBUTING.md#nix-setup).

Driver suites live in `tests/suites/drivers/<driver>`, with the package named
after the driver. Each driver suite is its own workspace with its own lockfile,
so a change to one driver's tests or dependencies doesn't touch another's. Add
a new one to the `rust:format`, `rust:format:check` and `rust:lint` tasks, the
matching lines in `branch-checks.yml`, `ALIGNED_WORKSPACES`, and the bundle
builds in `branch-e2e.yml` and `rust-cache.yml`. The Docker, Podman and VM driver
suites live in `ai-openshell/desktop` (`tests/suites/drivers`), which runs them
on the tmachine environments defined here. The Kubernetes driver suite
(`tests/suites/drivers/kubernetes`) checks the objects the driver keeps for a
sandbox. Each of its packages needs one way of installing the chart: `runtime`
runs on the `k3s` and `k3s-ha` installers and on the Agent Sandbox v1 and
v1alpha1 installers (`k3s-agent-sandbox-v1`, `k3s-agent-sandbox-v1alpha1`),
`workspace-managed`, `workspace-operator` and `workspace-empty-dir` on
`k3s-workspace-managed`, `k3s-workspace-operator` and
`k3s-workspace-empty-dir`, `credential-drivers` on `k3s-credentials-secrets`
and `k3s-credentials-vault`, `spire` on `k3s-spire`, `shared-supervisor` on
`k3s-shared-supervisor`, `trace-export` on `k3s-otlp`, whose collector the
gateway exports its traces to, `additional-ca` on `k3s-additional-ca`,
`app-listener` on `k3s-app-listener` and `k3s-app-listener-push` (dedicated
supervisors with poll and push delivery) and `k3s-app-listener-shared` (a
shared supervisor pool), and `app-listener-disabled` on
`k3s-app-listener-disabled` and `k3s-app-listener-disabled-shared`.
Conformance runs on the `k3s`, `k3s-ha` and Agent Sandbox installers, not the
others, except `k3s-external-driver`, which runs conformance against the
standalone Kubernetes driver, run on the node as the gateway's external
compute driver. Its rows run only when the caller passes
`--kubernetes-driver`, as Branch E2E does, since other callers don't build the
driver. Every k3s installer publishes the cluster's kubeconfig and the release
namespace for `tests/support/kube`.

A k3s installer is a `k3sInstaller` in `tests/tmachine/config.nix`: fixture
playbooks (`ansible/playbooks/k3s-<fixture>.yaml`) that stage what the gateway
depends on, such as PostgreSQL or OpenBao, then Helm values files applied in
order, mTLS, and variables published to tests. Add a variant there rather than
a new playbook. CI rebuilds installer layers on every run but caches the
`ubuntu-k3s` setup layer, so `ansible/playbooks/k3s.yaml` stages the Agent
Sandbox manifests, the fixture charts and the images they use. An installer
picks a non-baseline Agent Sandbox release with `agentSandbox`. A fixture that
deploys a new image adds its manifest or chart there, so installers need no
network.

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s-workspace-managed \
  --family drivers/kubernetes --package workspace-managed
```

Each `fedora-podman-{rootful,rootless}-userns-<mode>` environment configures
the gateway with one user-namespace mode (`default`, `auto`, `keep-id` or
`private`) and works with every installer; the desktop `drivers/podman` suite
runs against them with `binaries`.

#### Gateway overrides in an environment

An environment overrides gateway settings with the `gateway_overrides` role,
which takes a name and the tables to change, such as `[openshell.gateway]` or
`[openshell.drivers.podman]`:

```yaml
- name: Push configuration to supervisors
  ansible.builtin.include_role:
    name: gateway_overrides
  vars:
    gateway_overrides_name: config-push
    gateway_overrides_content: |
      [openshell.gateway]
      config_delivery_mode = "push"
```

The role writes each name as its own file in
`/etc/openshell-test/gateway-overrides.d/<name>.toml`, so writers keep each
other's settings, and `gateway_overrides_state: absent` removes a name's file.
The role also writes the `[openshell] version = 2` header the gateway requires,
so callers leave it out. Don't write files directly. Each installer installs
them as drop-in configs `gateway.d/90-test-overrides-<name>.toml` next to the
gateway's own `gateway.toml`, and the gateway merges them over that file in
lexical order (including different keys within the same table). The base file
is never edited:

- `binaries` installs them beside the `/etc/openshell/gateway.toml` it generates.
- `k3s` installers ignore the directory.

A key in the drop-in config replaces the same key in the base file's table, or is
added to it, and a table the base lacks is added. Arrays replace the base
array. A drop-in config can't remove a key.

The `oci-image` feature suite (`tests/suites/features/oci-image`) checks OCI
image identity and working-directory behavior shared by the Docker and Podman
drivers against the installed gateway on Ubuntu and Fedora. It needs a Docker
or Podman driver, so core's CI has no row for it. Stage one first (see
[Docker and Podman environments](#docker-and-podman-environments)):

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful --installer binaries \
  --family features --package oci-image
```

The `gateway-session-migration` feature suite uses testkit and nextest to
validate gateway scale-out and draining active relays during a rollout. Its
exclusive `k3s-session-migration` installer provides PostgreSQL, one gateway,
and four shared supervisors. Run the same suite against a local Helm fixture
with `mise run e2e:kubernetes:gateway-session-migration`.

The `host-gateway` feature suite (`tests/suites/features/host-gateway`) checks
that a sandbox from the Python test image reaches a server the test runs on the
host through `host.openshell.internal`. CI runs it on the `k3s` and `k3s-ha`
installers. The tests run on
the K3s node, so the K3s installers set the chart's `server.hostGatewayIP` to
the node's address.

The `routable-host-ip` feature suite (`tests/suites/features/routable-host-ip`)
checks that a policy endpoint whose host is an IP literal reaches that address,
with or without `allowed_ips`. The test reaches a host server by
`host.openshell.internal`, then uses the address that request arrived at, or
the host's outbound address when it arrived on loopback from a host-network
supervisor. The address must be one the supervisor lets an IP literal reach.
Rootless Podman's is link-local and always blocked. CI runs the suite on the
`k3s` and `k3s-ha` installers.

The `policy-dns-ipv6` feature suite (`tests/suites/features/policy-dns-ipv6`)
checks that policy DNS answers AAAA queries with a synthetic address that
reaches only the policy endpoint's server. CI runs it on `ubuntu-k3s-ipv6`, an
IPv6-only cluster where sandboxes have no IPv4 route, so the default
`policy_dns_ipv6_egress = "auto"` turns on. The K3s installers set
`server.hostGatewayIP` to the node's IPv6 address there.

The `connect-ssh-supervision` feature suite
(`tests/suites/features/connect-ssh-supervision`) checks how `sandbox connect`
supervises its `ssh` process: it reconnects after losing the SSH transport and
forwards a SIGTERM to `ssh`. The tests find those processes in `/proc`, so they
need a Linux test host. Core's CI has no row for them.

The `gateway-mtls` feature suite (`tests/suites/features/gateway-mtls`) checks
an mTLS gateway's user boundary: a client certificate from the gateway's CA
authenticates a user, a CA-only client reaches only Health, and a foreign
certificate or plaintext connection is refused. It needs a gateway registered
with mTLS. No installer in core runs one, so run it against your own mTLS
gateway (see [Running against a gateway](tests/testkit/README.md#running-against-a-gateway)).

The `service-exposure` feature suite (`tests/suites/features/service-exposure`)
exposes a service in a sandbox and checks how the gateway forwards the client's
`Authorization` header. The test sends requests to the gateway's endpoint with
the service URL's host as the Host header, so the test machine doesn't resolve
service hosts. The Helm chart turns gateway service routing off, so the K3s
installers have no service URLs and core's CI has no row for it.

### Kubernetes E2E (`e2e/rust/e2e-kubernetes.sh`)

The `e2e-kubernetes` nextest profile temporarily excludes only
`canonical_main_connect_recovers_its_ssh_transport` while
[#4445](https://github.com/ai-openshell/openshell/issues/4445) investigates delayed SSH
input-owner release through port-forwarding. The test remains available to other
driver profiles; the remaining Kubernetes tests stay enabled.

Kubernetes e2e tests deploy an OpenShell gateway into a real Kubernetes cluster
via Helm and run the Rust e2e suite against it. On vanilla Kubernetes the harness
reaches the gateway through `kubectl port-forward`; on OpenShift it instead uses a
passthrough Route secured with mandatory mTLS (see the OpenShift note below).

Run with an ephemeral k3d cluster (macOS; created and torn down automatically):

```shell
mise run e2e:kubernetes
```

Target an existing cluster (kind, k3d, or OpenShift):

```shell
OPENSHELL_E2E_KUBE_CONTEXT=my-context mise run e2e:kubernetes
```

Scope to a single test for local debugging:

```shell
OPENSHELL_E2E_KUBE_TEST=smoke mise run e2e:kubernetes
```

**OpenShift**: when the target cluster exposes the `route.openshift.io` API
group, the harness automatically applies SCC-compatible Helm overrides and
drives the gateway through a passthrough Route with mandatory mTLS instead of
port-forward. No extra flags are needed, but `oc` must be installed and
authenticated against the target cluster; the harness exits early if `oc` is
missing. DB scenarios grant `anyuid` to the PostgreSQL fixture and require
permission to modify SCC bindings (`oc adm policy add-scc-to-user`). That grant
and extracted client mTLS material are removed during cleanup, including on
failure or interrupt.

Sandbox pods use the namespace-assigned UID/GID and run under `restricted-v2`
without a privileged SCC grant to `openshell-sandbox`. Earlier versions required
that grant for in-container isolation setup. [RFC 0012](https://github.com/ai-openshell/openshell/blob/main/rfc/0012-isolation-backend/README.md#motivation)
explains the isolation backend separation behind the capability-free runtime.

On a **remote** cluster, drop the `e2e-host-gateway` feature. Those tests rely
on the sandbox-side `host.openshell.internal` alias reaching the machine running
the tests, which is unreachable from pods on a remote cluster, so they fail.
The conformance suite's `credential_gating` tests need the alias to reach that
machine too, and the feature selection doesn't skip them, so they fail on a
remote cluster. [#5409](https://github.com/ai-openshell/openshell/issues/5409)
tracks handling that.
Left enabled, the tests it selects fail because
`host.openshell.internal` does not resolve inside the pod, so the gateway
SSRF-denies the request (`DNS resolution failed` / `ssrf_denied`) — a networking
property of remote pods, not a gateway or transport fault. Override
`OPENSHELL_E2E_KUBERNETES_FEATURES` to exclude it:

```shell
OPENSHELL_E2E_KUBE_CONTEXT=$(oc config current-context) \
  OPENSHELL_E2E_KUBERNETES_FEATURES="e2e,e2e-kubernetes" \
  mise run e2e:kubernetes
```

On an existing cluster the harness builds the CLI from your branch but pulls the
**published** gateway/supervisor image (default tag `latest`). The CLI and the
image can therefore be different versions. If tests fail because of this version
difference — for example, sandbox tests fail with `Pod exists with phase: Failed`
or connect-based tests stall because the deployed image predates a feature your
branch CLI needs — set `IMAGE_TAG` to an image that matches your branch.

The `latest` tag lags to the last semver release, so it is often older than
`main`. Two better choices:

- `IMAGE_TAG=dev` — a floating tag that tracks the latest `main` build. Good for
  an ad-hoc run when your branch is close to `main` HEAD. Because it floats, two
  runs on different days can pull different images, so it is not reproducible.
- **Pin the exact commit your branch is based on** — deterministic and immune to
  a floating tag moving. Published tags are the full 40-char git SHA (semver tags
  without a `v` prefix also exist but only for released versions):

```shell
OPENSHELL_E2E_KUBE_CONTEXT=$(oc config current-context) \
  OPENSHELL_E2E_KUBERNETES_FEATURES="e2e,e2e-kubernetes" \
  IMAGE_TAG=$(git rev-parse "$(git merge-base HEAD upstream/main)") \
  mise run e2e:kubernetes
```

To pin a specific released version, use its semver tag without a `v` prefix
(`0.0.115`, not `v0.0.115`):

```shell
OPENSHELL_E2E_KUBE_CONTEXT=$(oc config current-context) \
  OPENSHELL_E2E_KUBERNETES_FEATURES="e2e,e2e-kubernetes" \
  IMAGE_TAG=0.0.115 \
  mise run e2e:kubernetes
```

A semver tag matches a released commit, which may be behind `main`; if your
branch CLI needs a newer feature, pin the SHA of your branch's base instead.

Confirm a tag exists before relying on it (set `TAG` to the tag you plan to use):

```shell
TAG=0.1.10
skopeo inspect "docker://quay.io/ai-openshell/gateway:${TAG}"
```

`IMAGE_TAG` sets the default tag for the gateway/supervisor image pair; the CLI
under test is always built from your branch. To validate against images from
your exact commit instead, build and push them and point
`OPENSHELL_REGISTRY`/`IMAGE_TAG` at them.

Test wrappers accept independent image overrides:

```shell
GATEWAY_IMAGE=registry.example.com/custom/gateway:test \
SUPERVISOR_IMAGE=registry.example.com/custom/supervisor:test \
SANDBOX_IMAGE=registry.example.com/custom/sandbox:test \
mise run e2e:kubernetes
```

`GATEWAY_IMAGE` applies to the Kubernetes gateway container. `SUPERVISOR_IMAGE`
applies to the trusted supervisor image selected by the Kubernetes, Docker, and
Podman wrappers. `SANDBOX_IMAGE` applies to the trusted workload-side runtime
image that stages the `openshell-sandbox` binary. A repository-only value
inherits `IMAGE_TAG`; a value with an explicit tag or `@sha256:` digest is used
as-is. When these variables are unset, the existing `OPENSHELL_REGISTRY` plus
`IMAGE_TAG` behavior is retained.
The Docker and Podman wrappers continue to give
`OPENSHELL_DOCKER_SUPERVISOR_IMAGE` and `OPENSHELL_SUPERVISOR_IMAGE` precedence
over `SUPERVISOR_IMAGE`.

Digest-pinned Kubernetes overrides require disabling local image builds, because
Docker cannot tag a locally built image with a digest reference:

```shell
OPENSHELL_E2E_KUBE_BUILD_IMAGES=0 \
GATEWAY_IMAGE=registry.example.com/custom/gateway@sha256:<digest> \
SUPERVISOR_IMAGE=registry.example.com/custom/supervisor@sha256:<digest> \
mise run e2e:kubernetes
```

Available task variants:

| Task | Purpose |
|---|---|
| `e2e:kubernetes` | Default Rust e2e against Helm-deployed gateway |
| `e2e:kubernetes:db` | All database backend scenarios (SQLite + external PostgreSQL) |
| `e2e:kubernetes:sidecar` | Supervisor sidecar topology overlay |
| `e2e:kubernetes:v1alpha1` | Agent Sandbox v1alpha1 compatibility |

Kubernetes e2e environment variables:

| Variable | Purpose |
|---|---|
| `OPENSHELL_E2E_KUBE_CONTEXT` | kubectl context for an existing cluster (skips k3d creation) |
| `OPENSHELL_E2E_KUBE_TEST` | Scope to a single test (e.g. `smoke`) |
| `OPENSHELL_E2E_KUBE_EXTRA_VALUES` | Colon-separated additional Helm values files |
| `OPENSHELL_E2E_KUBE_CHART`, `OPENSHELL_E2E_KUBECONFIG` | Set by the harness for tests that upgrade the release, such as the supervisor pool scaling test: the chart it installed, and the kubeconfig passed as `--kubeconfig` to kubectl and helm. Set them yourself when running such a test directly against an existing release |
| `OPENSHELL_E2E_KUBE_CONFORMANCE` | `0` skips the conformance suites that otherwise run before the lane's Rust tests |
| `OPENSHELL_E2E_KUBE_TLS` | `1` reaches the gateway over mTLS through the port-forward; pair it with an overlay that keeps gateway TLS on, such as `ci/values-tls-port-forward.yaml` |
| `OPENSHELL_E2E_KUBERNETES_FEATURES` | Cargo feature flags (default: `e2e,e2e-host-gateway,e2e-kubernetes`) |
| `IMAGE_TAG` | Gateway/supervisor image tag (default: `latest` for existing clusters) |
| `OPENSHELL_REGISTRY` | Image registry prefix (default: `ghcr.io/ai-openshell/openshell`) |
| `GATEWAY_IMAGE` | Kubernetes gateway image repository or complete tagged/digest-pinned image reference; digests require `OPENSHELL_E2E_KUBE_BUILD_IMAGES=0` |
| `SUPERVISOR_IMAGE` | Gateway/supervisor image repository or complete tagged/digest-pinned image reference; Kubernetes digests require `OPENSHELL_E2E_KUBE_BUILD_IMAGES=0` |
| `SANDBOX_IMAGE` | Trusted sandbox runtime image repository or complete tagged/digest-pinned image reference |

Run a single test directly with cargo:

```shell
cargo test --manifest-path e2e/rust/Cargo.toml --features e2e --test sync
```

The harness (`e2e/rust/src/harness/`) provides:

| Module | Purpose |
|---|---|
| `binary` | Builds and resolves the `openshell` binary from the workspace |
| `container` | Container-engine selection and support containers for proxy tests |
| `sandbox` | `SandboxGuard` RAII type — creates sandboxes and deletes them on drop |
| `output` | ANSI stripping and field extraction from CLI output |
| `port` | `wait_for_port()` and `find_free_port()` for TCP testing |

## Environment Variables

| Variable | Purpose |
|---|---|
| `OPENSHELL_GATEWAY` | Override active gateway name for E2E tests |
| `OPENSHELL_GATEWAY_ENDPOINT` | Run E2E tests against an existing plaintext HTTP gateway endpoint |
| `OPENSHELL_E2E_DRIVER` | Driver name exported by the e2e gateway wrapper (`kubernetes`) |
| `OPENSHELL_E2E_KUBE_CONTEXT` | kubectl context for Kubernetes e2e (skips ephemeral k3d) |
| `OPENSHELL_E2E_KUBE_TEST` | Scope Kubernetes e2e to a single test by name |
