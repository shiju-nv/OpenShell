# Continuity scenarios

Give each scenario a `seed` and a `verify` test. Both use `scenario::name`
with the same `CONTINUITY_RUN_ID`.

1. `seed` creates state through the CLI so testkit leaves it in place.
2. The runner applies the installer's disruption and waits for the gateway.
   For `gateway-restart` on k3s, it restarts the gateway workload.
3. `verify` adopts the resources, checks the saved state and performs a new operation.

```shell
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family continuity --disruption gateway-restart
```
