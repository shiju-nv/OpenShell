<!-- SPDX-License-Identifier: Apache-2.0 -->

# Envoy service routing tests

The suite deploys three sandboxes behind the chart-managed Envoy service router.
It checks distinct service URLs, HTTP responses from the correct sandbox,
WebSocket echo, and service withdrawal without disrupting other services.
It runs these assertions twice: directly through the router Service, then
through the chart-created application Gateway and TLSRoute. The second test
checks Helm ownership, current Gateway programming and route attachment, and
uses the Gateway's published IP rather than the router Service IP. Both paths
verify the supervisor's TLS certificate and preserve each service's SNI/Host.

The same suite runs against dedicated and shared supervisors:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/service-router-envoy --environment ubuntu-k3s-app-listener-tls \
  --installer k3s-service-router-envoy-dedicated

nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite features/service-router-envoy --environment ubuntu-k3s-app-listener-tls \
  --installer k3s-service-router-envoy
```

The two installers deploy pinned Envoy Gateway v1.7.2 from its upstream release
manifest. The cached K3s setup layer stages that manifest and the controller and
data-plane images; installation needs no image or manifest downloads. Its `eg`
GatewayClass uses a ClusterIP data-plane Service, so the test guest reaches it
without public DNS, a cloud load balancer, or K3s ServiceLB. OpenShell's Helm
chart creates the application Gateway and TLSRoute and allows the Gateway's
namespace to reach the router through NetworkPolicy. Gateway-based service
routing stays disabled.

For local Helm development, use
[`values-proxy-dedicated.yaml`](../../../../deploy/helm/openshell/ci/values-proxy-dedicated.yaml)
with matching local images and application/discovery TLS Secrets. Keep the
chart's default registry and repository names when tagging imported images.
To exercise Gateway API as well, install a GatewayClass supporting TLSRoute,
set `proxy.gateway.className`, and send requests through that Gateway's
data-plane Service. The Gateway test uses the `eg` GatewayClass from
[`envoy-gateway.yaml`](../../../support/kube/fixtures/envoy-gateway.yaml),
a chart-created Gateway named `<release>-apps`, and a TLSRoute named
`<release>-proxy`. Run from a client that can reach cluster IPs, such as the
tmachine guest. Preserve the advertised hostname as TLS SNI and HTTP Host.

Each test creates three sandboxes and four service URLs: named and unnamed
services on the first sandbox, and one service on each of the other two.
Responses identify the owning workload process. Withdrawing the named service
must close its WebSocket and reject new connections while all three other
services retain their process identities. Testkit removes the test sandboxes
after each scenario.
