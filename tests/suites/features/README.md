# Adding a feature suite

Reuse a package with matching prerequisites. Otherwise:

1. Name the package for the
   requirement that excludes it from conformance, e.g. `policy-dns-ipv6`.
   The workspace discovers new directories automatically.
2. In [Cargo.toml](host-gateway/Cargo.toml), depend on `openshell-testkit` and
   declare each `[[test]]` with its `path` and `harness = false`. In the
   [test file](host-gateway/tests/response_eof.rs), call `testkit::main()` from
   `main` and mark each test with `#[testkit::test]`.
3. Refresh the workspace's `Cargo.lock` before running with `--locked`:
   `cargo metadata --manifest-path tests/suites/features/Cargo.toml`, then
   `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix` to align
   shared dependencies with the root workspace.
4. [Validate the package](../../../TESTING.md#validating-a-new-test) and add
   CI rows for `features/<name>`.

Configure startup dependencies in [tmachine](../../tmachine/README.md) and read
settings through [support crates](../../support/README.md). Tests can start
private servers on ephemeral ports when they supply the address themselves.
