# Envoy service router

Routes application TLS through Envoy directly
to dedicated or shared supervisors. A Rust dynamic module watches `openshell.v1.ServiceDiscovery`
and maps exact SNI hostnames to advertised supervisor IPs and ports. Envoy's
`tls_inspector`, `ORIGINAL_DST` cluster, and `tcp_proxy` relay the application bytes;
application certificates and private keys remain on the supervisor.

## Discovery and route lifetime

Select a finite `workspaces` array (including a single entry), or
`all_workspaces: true`.
The finite array opens one watch per workspace and combines the views. Each
snapshot replaces only its workspace's routes; all-workspaces mode uses one watch.
These are consumer filters, independent of the certificate's installation-wide
discovery authority. Enable `openshell.gateway.mtls_auth.discovery_enabled` (the Helm chart sets this
automatically when `proxy.enabled=true` and rejects an explicit `false`) and
provision a trusted `OU=discovery` client certificate using the same external
issuance and renewal process as operator certificates.
Use HTTPS with `gateway_ca`, `discovery_client_cert`, and
`discovery_client_key`. Credential files are reread when
the watch reconnects. The watch begins with a complete snapshot, so initialization
does not perform a separate snapshot RPC.
Mount the certificate and key together in one Secret directory without `subPath`
so renewed files can be projected and read from the same generation.
The gateway bounds watches to one minute; after Kubernetes projects a renewed
Secret, the next reconnect presents its new certificate and key without an Envoy
restart. Existing TLS connections retain the identity used at their handshake.
The image runs as UID/GID 65532. Make bind-mounted credential files readable by
that identity. Kubernetes Secret volumes default to mode `0644` and are readable
without extra configuration; set an appropriate `fsGroup` if you tighten Secret
permissions (the Helm chart leaves `fsGroup` unset by default).
See the [gateway configuration guide](https://docs.nvidia.com/openshell/latest/how-it-works/gateways/configuration#supervisor-application-listener)
for listener setup and discovery authentication.
See the [service router guide](https://docs.nvidia.com/openshell/latest/how-it-works/gateways/service-router)
for Helm and standalone deployment, certificate provisioning, and operations.

Route withdrawal, installation-version changes, and endpoint changes close active
connections. Missing workspaces, authorization failures, and invalid discovery
data clear the affected subscription's view.
Timely lease renewals preserve existing connections. Deadlines use the gateway's
absolute expiry and a monotonic clock anchor; clock rollback cannot extend a lease.

By default, lease expiry also closes active connections. Set
`retain_stale_routes: true` to keep previously accepted installations during
transient discovery outages. Expired data cannot introduce a new installation.
Explicit withdrawals,
owner changes, and authorization failures still revoke routes.

## Configuration

The module receives JSON through `filter_config` in `envoy.yaml`.

| Field | Default | Purpose |
| --- | --- | --- |
| `gateway_endpoint` | required | HTTPS gateway origin |
| `workspaces` / `all_workspaces` | exactly one | Discovery workspace selection |
| `gateway_ca` | system trust | Gateway CA bundle path |
| `discovery_client_cert` / `discovery_client_key` | required for HTTPS | Discovery mTLS identity paths |
| `retain_stale_routes` | `false` | Retain previously accepted installations during outages |
| `max_connections_per_host` | `64` | Concurrent connections per hostname |
| `max_routes` | `4096` | Combined route limit across configured workspaces |
| `max_lease_secs` | `15` | Local upper bound on an accepted fresh lease |
| `readiness_address` | none | Optional HTTP endpoint reporting first valid view / hard error state |

Readiness waits for every subscription to return a valid view or a hard error,
and requires at least one valid view. A workspace with a hard error is withdrawn
while other healthy workspaces keep serving. All failed subscriptions make the
proxy unready. Normal reconnects and transient outages retain readiness after
initialization.
Keep this endpoint private. Envoy's admin listener is loopback-only.
Discovery watches live until their filter configuration and draining connections
are released. A replacement configuration using an occupied readiness address
is rejected; use a distinct address when both configurations must coexist.

Size the gateway's `openshell.gateway.auth.discovery.max_watches` and
`max_watches_per_principal` budgets for all proxy replicas and workspace watches.
For finite `workspaces` selections, each gateway process also caps watches at 16
per workspace regardless of those higher global or per-principal budgets.

Size Envoy's global downstream resource monitor, network connection limit, and
upstream circuit breaker along with the module's per-host limit. Operators can
mount a custom bootstrap file to configure listeners, limits, and deployment
settings independently of the image. The sample bootstrap limits TLS inspection
to five seconds and closes application TCP connections idle for five minutes.
Adjust `listener_filters_timeout` and the TCP proxy `idle_timeout` for workloads
that intentionally remain idle longer.

## Run

The release image `quay.io/ai-openshell/service-router-envoy:<version>` contains Envoy and
its matching discovery module for Linux amd64 and arm64. Use the gateway and
supervisor version matching the image. Mount a bootstrap and a directory holding
the gateway CA and discovery client certificate/key. Edit `gateway_endpoint`
and workspace selection in [envoy.yaml](envoy.yaml) for your installation.
Application TLS terminates at the supervisor.

```shell
docker run --rm -p 18443:18443 \
  -v "$PWD/crates/openshell-service-router-envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
  -v "$DISCOVERY_CERT_DIR:/etc/openshell/discovery:ro" \
  quay.io/ai-openshell/service-router-envoy:VERSION -c /etc/envoy/envoy.yaml
```

## Build and validate

The SDK revision in `Cargo.toml` and the Envoy digest in
`deploy/docker/Dockerfile.service-router-envoy` pin one module ABI. Update them together.
The build tasks compile the Linux module against glibc 2.28 for the selected
architecture and stage it in `deploy/docker/.build/prebuilt-binaries/<arch>/`.
The router is a separate Cargo workspace. Build and test it with `--manifest-path`.

```shell
cargo test --locked --manifest-path crates/openshell-service-router-envoy/Cargo.toml --lib
PREBUILT_ARCH=amd64 DOCKER_PLATFORM=linux/amd64 mise run build:docker:service-router-envoy
PREBUILT_ARCH=arm64 DOCKER_PLATFORM=linux/arm64 mise run build:docker:service-router-envoy
```

Set `OPENSHELL_AUDITABLE=1` to embed the Rust dependency inventory, as CI and
release builds do. Branch Checks builds and smoke-tests the actual image on
native amd64 and arm64 runners. The component test uses mock discovery and two
backends to verify unknown SNI rejection, verbatim ClientHello passthrough,
renewal past the original expiry, owner takeover, and withdrawal.

```shell
OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_IMAGE=openshell/service-router-envoy:dev \
  cargo test --locked --manifest-path crates/openshell-service-router-envoy/Cargo.toml --test envoy -- --ignored --nocapture
```

To test a prebuilt Linux module against the pinned upstream Envoy image, set
`OPENSHELL_SERVICE_ROUTER_ENVOY_TEST_MODULE` to its absolute path instead. The test needs
Docker host networking on Linux and a routable host interface. Network tests fail
immediately on other hosts; run them inside a Linux environment. The shipped
bootstrap validation test also runs on macOS. Each network test starts its own
Envoy instance and uses dynamically assigned listener ports.
