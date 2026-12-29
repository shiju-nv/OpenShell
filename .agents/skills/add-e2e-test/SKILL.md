---
name: add-e2e-test
description: Add or extend an OpenShell testkit E2E test, suite, fixture or tmachine environment.
metadata:
  internal: true
---

# Add a testkit test

1. Use [Adding a test](../../../TESTING.md#adding-a-test) to choose the family
   and run mode. Follow its README and prefer an existing package.
2. Check the [matrix](../../../tests/suites/ci-matrix.yaml) for a suitable
   environment and installer. Reuse [support crates](../../../tests/support/README.md)
   or extend [tmachine](../../../tests/tmachine/README.md) if setup is missing.
   Register new sandbox [workload images](../../../tests/workload/README.md#add-a-suite-image) for publication and offline import.
3. Follow [Writing a test](../../../tests/testkit/README.md#writing-a-test).
   Check resource ownership, cleanup and concurrent access.
4. Follow [Validating a new test](../../../TESTING.md#validating-a-new-test).
   Report the tests run, the CI rows that cover them and any validation gaps.
