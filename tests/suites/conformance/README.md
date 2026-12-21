# Conformance suites

Conformance checks the public contract every compute driver must meet.
Browse [the modules](src/) or use `list` below for current tests and descriptions.

## Running it

Make the [Python workload image](../../workload/README.md) available to the
gateway before running locally. If you use a different image reference, set
`OPENSHELL_TEST_PYTHON_IMAGE` on the test host.

Use a [named gateway](../../testkit/README.md#running-against-a-gateway) and
install `git`, `ssh` and `ssh-keygen` on the test host. Sandboxes must reach
that host as `host.openshell.internal`, which rules out a remote Kubernetes
cluster ([#5409](https://github.com/ai-openshell/openshell/issues/5409)).

### The `openshell-conformance` program

The standalone program runs the same tests as nextest without requiring Cargo
on the test host. From the repository root:

```shell
cargo build --locked --manifest-path tests/suites/conformance/Cargo.toml --bin openshell-conformance
tests/suites/conformance/target/debug/openshell-conformance list
tests/suites/conformance/target/debug/openshell-conformance ready
tests/suites/conformance/target/debug/openshell-conformance run --junit conformance.xml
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
