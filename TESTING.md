# Testing

## How E2E testing works

E2E tests run against a real OpenShell gateway. You can run them against your
own deployment or use the same environments as CI.

To test your compute driver,
follow the [conformance walkthrough](tests/suites/conformance/README.md#running-it).

- [testkit](tests/testkit/README.md) wraps a normal Rust test with
  `#[testkit::test]`. It injects a `Context` connected to a gateway and provides
  helpers for common operations like creating sandboxes, running commands,
  and cleaning up resources. These helpers wrap the Rust SDK and the `openshell` CLI.
- The environment provides a running gateway and any services a test needs.
  Tests learn about their environment through environment variables. For example,
  a test that checks OpenTelemetry traces expects the environment to deploy a
  collector and configure the gateway to export traces to it. The test uses a
  [support crate](tests/support/README.md) to read the collector's output.
  It doesn't deploy the collector itself.
- [tmachine](tests/tmachine/README.md) creates these environments. It provisions
  a virtual machine, sets up dependencies, installs OpenShell, and publishes
  the environment variables. It knows nothing about which tests will run.
- [openshell-test-runner](tests/runner/README.md) brings the two together.
  It uses tmachine to provision an environment, runs the selected testkit suite
  inside it with nextest, and collects the results.
- The [CI matrix](tests/suites/ci-matrix.yaml) defines which suites run in which
  environments. Each row pairs a suite with an environment and an installer.
  CI runs conformance with both dedicated supervisors (`k3s`) and a shared
  supervisor (`k3s-shared-supervisor`) using the same runner you can use locally.

The contract between a test and its environment is a set of environment
variables. Any environment that satisfies that contract can run the test,
regardless of how it was provisioned.

## Adding a test

| What do you need to check? | Where to add it |
|---|---|
| Behavior you can check without a live gateway | [Crate test](#rust-tests) |
| Public behavior every driver must support with default settings | [Conformance](tests/suites/conformance/README.md) |
| A capability, service or setting | [Feature package](tests/suites/features/README.md) named for that requirement |
| Kubernetes-specific behavior | [Kubernetes driver suite](tests/suites/drivers/README.md) |
| Docker, Podman or VM driver behavior | [Desktop driver suites](https://github.com/ai-openshell/desktop/tree/main/tests/suites/drivers) |
| State survives a disruption the runner applies between `seed` and `verify` | [Continuity](tests/suites/continuity/README.md) |
| The test itself changes shared settings or disrupts a service | [Destructive](tests/suites/destructive/README.md) |
| A real tool doing a realistic task, such as a build with `make` | [Workloads feature package](tests/suites/features/workloads/README.md) |

### Sharing a gateway

Conformance, driver and most feature tests share a gateway. Use `cx.name` for
unique names and limit assertions and cleanup to resources the test owns.
Continuity and destructive runs need exclusive access. So does
[gateway session migration](tests/suites/features/gateway-session-migration/README.md),
which scales and rolls the gateway. Running one worker
doesn't prevent another run from using the same gateway.

See [Writing a test](tests/testkit/README.md#writing-a-test) for a Rust example.

## Validating a new test

For this `host-gateway` test, make the [Python workload image](tests/workload/README.md)
available to your [local gateway](tests/testkit/README.md#running-against-a-gateway).
Sandboxes must be able to reach the machine running the test at
`host.openshell.internal`.

```shell
cargo nextest run --locked --manifest-path tests/suites/features/Cargo.toml \
  -p host-gateway -E 'test(python_sandbox_reaches_host_server)'
```

Then use [Nix](CONTRIBUTING.md#nix-setup) on Linux with KVM or macOS with
Hypervisor framework. Guests must match the host architecture. Build the
installer inputs, then run the same test in a VM. `--keep` leaves it running
until you press Enter.

```shell
nix run .#build-artifacts
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/host-gateway --environment ubuntu-k3s --installer k3s \
  --filter 'test(python_sandbox_reaches_host_server)' --keep
```

For a new package, environment or installer, [run without the matrix](tests/runner/README.md#run-without-the-matrix)
first. Then [check or add the CI row](tests/runner/README.md#adding-a-ci-row)
and request the `test:e2e` label on the PR. Core runs testkit suites on k3s and boot checks on Ubuntu, Fedora, Docker and Podman.

## Running Tests

```shell
mise run test          # Rust unit tests and Python script tests
mise run ci            # Everything: lint, compile checks, and tests
```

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

```shell
mise run test:rust     # cargo test --workspace
```

Rust validation checks tracked Cargo lockfiles; run `mise run rust:lockfiles:check` to check them directly. If one is stale, refresh it with Cargo using its adjacent manifest, review the diff, and commit the update.

Boundary-server tests whose fixtures use the test process's workload identity
print a skip reason when the UID, GID, or supplementary groups include zero.
Run them as an unprivileged user to exercise those fixtures. The dedicated warm
connection and listener lifetime tests always cover IPv4; their IPv6 cases print
a skip reason when IPv6 loopback is unavailable. Other bind failures still fail.
Use `cargo test -- --show-output` to see skip messages from passing tests.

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

Runtime validation against a real MXC host uses the tasks defined on the
[`windows` branch](https://github.com/ai-openshell/openshell/blob/windows/tasks/windows.toml).
Report passed, failed, and skipped/ignored executions separately, including why
any probe gated coverage. Passing that validation does not qualify the
[known Windows enforcement gaps](WINDOWS.md#runtime-and-current-limits).

Use `mise run --skip-tools pre-commit` with the existing Rust/MSVC toolchain.
Windows now checks tracked Cargo lockfiles through PowerShell rather than
skipping them.

Windows token-file tests explicitly skip POSIX
mode-bit assertions; those skips do not establish Windows ACL protection.
Use a checkout with LF text files when running Unix-shell fixture checks.

## Python Script Tests

Tests for the repository's Python scripts use the `*_test.py` suffix and live
next to the script they test. `mise run test:python-scripts` runs the release,
test-guest gateway config, and license header script tests; other script tests
have their own `test:*` tasks in `tasks/test.toml`.

## Logging tests

Logging compatibility runs in `drivers/kubernetes/logging` with the `k3s` and
`k3s-shared-supervisor` installers. The destructive
`destructive/kubernetes-logging` suite checks history and cursor retention
across gateway/supervisor restarts and mirror recovery after replacement.

For an existing disposable Helm fixture, set `OPENSHELL_TEST_KUBECONFIG`,
`OPENSHELL_TEST_KUBE_NAMESPACE`, `OPENSHELL_TEST_KUBE_RELEASE`, and
`OPENSHELL_TEST_DISPOSABLE_GATEWAY=1`. Run
`mise run e2e:kubernetes:logging-compatibility` or
`mise run e2e:kubernetes:logging`. These tasks do not provision a fixture.
Recovery requires shared supervisors and a gateway port-forward that reconnects
after replacement. The helper locates containers across the selected k3d/kind
nodes; other environments must supply `OPENSHELL_TEST_KILL_CONTAINER`.

## Testing exposed services

Exposed service URLs use virtual hostnames for gateway routing. Host-side tests
must connect the TCP socket directly to a reachable gateway listener address,
normally loopback, and send the service URL authority in the HTTP `Host`
header. Do not resolve `*.openshell.localhost`; resolver support for arbitrary
`.localhost` subdomains varies across local and CI environments.

Treat the advertised service URL scheme as authoritative. For HTTPS, use the
virtual service hostname for TLS SNI and the configured gateway trust roots.
When the listener requires mTLS, present the active gateway client identity
from `$XDG_CONFIG_HOME/openshell/gateways/$OPENSHELL_GATEWAY/mtls/`. Do not
downgrade an HTTPS service URL to plaintext when dialing loopback. Parse the
URL and load TLS material before entering a readiness loop so permanent
configuration errors fail immediately. Retry only transient connection failures
and documented readiness responses, and include the last observation in timeout
diagnostics.

When more than one test needs this behavior, put the transport in `testkit`
and require callers to use it instead of duplicating DNS, HTTP `Host`, TLS SNI,
and mTLS handling.
