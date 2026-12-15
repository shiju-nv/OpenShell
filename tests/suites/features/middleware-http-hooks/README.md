# Registered middleware HTTP hooks

The suite runs in `ubuntu-docker-rootful-middleware-http-hooks`, whose setup
starts the content-guard example and registers it with the gateway. Build the
inputs, including the guard binary, with `nix run .#build-artifacts`, and stage
the Docker driver (see
[Docker and Podman environments](../../../../TESTING.md#docker-and-podman-environments)),
then run:

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-docker-rootful-middleware-http-hooks --installer binaries \
  --family features --package middleware-http-hooks
```

The environment sets `OPENSHELL_TEST_CONTENT_GUARD_REGISTRATION` to the name
registered in the gateway (typically `content-guard-example`). The suite fails
if it is missing. The gateway and supervisor must be able to reach the guard,
and the sandbox must be able to reach an upstream hosted by the test process
at `host.openshell.internal`.
