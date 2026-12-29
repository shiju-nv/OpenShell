# Destructive tests

Use a disposable gateway exclusively. If the runner causes the disruption,
write a [continuity scenario](../continuity/README.md) instead.

1. Call `testkit::require_disposable_gateway()` first. It requires
   `OPENSHELL_TEST_DISPOSABLE_GATEWAY=1`, which tmachine sets.
2. Register `cx.on_cleanup` to restore shared settings even on failure.
3. Give each package a [CI suite](../ci-matrix.yaml) with `test_threads: 1`.

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite destructive/kubernetes-ha --environment ubuntu-k3s-postgres --installer k3s-ha
```
