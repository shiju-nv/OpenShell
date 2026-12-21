# Adding a driver suite

Group [Kubernetes](kubernetes/Cargo.toml) tests by installer. Access the cluster
through [kube](../../support/kube/src/lib.rs) with `OPENSHELL_TEST_KUBECONFIG`,
`OPENSHELL_TEST_KUBE_NAMESPACE` and `OPENSHELL_TEST_KUBE_RELEASE`, never
ambient `KUBECONFIG`. Docker, Podman
and VM suites belong in [desktop](https://github.com/ai-openshell/desktop/tree/main/tests/suites/drivers).

For a new driver:

1. Give `tests/suites/drivers/<driver>` its own workspace and lockfile.
   Copy [runtime](kubernetes/runtime/Cargo.toml) for the test harness.
2. Add the workspace to `ALIGNED_WORKSPACES` in
   `tasks/scripts/check_cargo_lockfile_alignment.py`. Run
   `uv run tasks/scripts/check_cargo_lockfile_alignment.py --fix` and
   `mise run rust:lockfiles:check`.
3. Include it in `rust:format`, `rust:format:check`, `rust:lint` and
   `branch-checks.yml`. Wire its bundle into `branch-e2e.yml` and `rust-cache.yml`.
4. [Add rows](../../runner/README.md#adding-a-ci-row) for the `drivers/<driver>`
   family and each supported package and installer.
