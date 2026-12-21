# Test support crates

| To… | Use |
|---|---|
| Record requests from sandboxes on the test host | [host-server](host-server/src/lib.rs) |
| Run network probes inside a sandbox | [sandbox-clients](sandbox-clients/src/lib.rs) |
| Check egress through a corporate proxy | [corporate-proxy](corporate-proxy/src/lib.rs) |
| Read traces captured by the environment's collector | [otlp](otlp/src/lib.rs) |
| Use Keycloak as an OIDC issuer | [keycloak](keycloak/src/lib.rs) |
| Access SPIFFE Workload APIs | [spiffe](spiffe/src/lib.rs) |
| Verify gateway-managed identities against SPIRE | [spire](spire/src/lib.rs) |
| Inspect Kubernetes resources | [kube](kube/src/lib.rs) |
| Inspect a shared supervisor pool | [shared-supervisor](shared-supervisor/src/lib.rs) |
| Query the gateway's Docker or Podman engine | [container-engine](container-engine/src/lib.rs) |
| Compare Podman user namespace UID mappings | [podman](podman/src/lib.rs) |
| Inspect sandbox state inside the VM driver | [vm](vm/src/lib.rs) |

Keep test-specific code in its suite.
For a new reusable fixture, add
`<service>-support` under `tests/support/<service>` and follow
[keycloak](keycloak/src/lib.rs). The workspace discovers it automatically.
Read required variables when the test starts and check service readiness.
Scope observations to the test's own requests; never reset a shared service.

## Environment contract

[tmachine](../tmachine/README.md) publishes `OPENSHELL_TEST_*` variables in
`/etc/openshell-test/env.d/*.env` with `testEnvFile` or the install-time
`test-env.yaml` playbook. The runner forwards them. For a local deployment, set them yourself. Missing
required variables fail the test; never skip it.

Document service variables and their source in the consuming crate. For gateway
and CLI selection see [testkit](../testkit/README.md#running-against-a-gateway).
The following variables apply across suites or tasks:

| Variable | Set by | Read by | Meaning |
|---|---|---|---|
| `OPENSHELL_TEST_BASE_IMAGE` | Optional; you, for example to use a mirror | `testkit::base_image()` | The default sandbox image. Unset, it is `nvcr.io/nvidia/base/ubuntu:24.04`. |
| `OPENSHELL_TEST_PYTHON_IMAGE` | Optional; you, for a cluster that can't load the default image | `testkit::python_image()` | The workload image for tests that run `python3`, curl, git or openssl. Unset, it is `openshell/e2e-python:dev`, which the tmachine installers load. |
| `OPENSHELL_TEST_UNSUPPORTED` | CI derives it from `tests/suites/unsupported.yaml` with `tasks/scripts/suite-unsupported.sh` | testkit programs | Tests the environment can't pass yet, as `<test>=<issue>` entries. See [Unsupported tests](../testkit/README.md#unsupported-tests). |
| `OPENSHELL_TEST_POSTGRES_URL` | `tasks/scripts/run-postgres-tests.sh` (`mise run test:rust:postgres`), or you | `openshell-server`'s PostgreSQL tests | A disposable PostgreSQL database. Never point it at one a gateway uses. |

### Ports the environment chooses

If a service needs a fixed callback port, publish it as
`OPENSHELL_TEST_<SERVICE>_PORT`. Give concurrent tests distinct ports.
Bind with `HttpRecorder::builder().port(port)` and configure callers with the
test host's IPv4 address; the recorder doesn't listen on IPv6.
