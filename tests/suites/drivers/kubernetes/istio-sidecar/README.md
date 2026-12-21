<!-- SPDX-License-Identifier: Apache-2.0 -->

# Istio sidecar test

This opt-in test uses testkit against an already prepared, disposable Kubernetes
gateway. It creates one sandbox, verifies supervisor mediation and credential
isolation, repeats the checks after stop/start, and cleans up its sandbox.
Testkit does not install Istio or the gateway. This suite is not in the CI matrix.

Configure `trusted_sidecar.protected_ports = [15000, 15020, 15021, 15090]`
in the gateway and use a matching sandbox runtime. The probe requires workload
management-port connections to return permission errors, including blocking and
nonblocking calls through loopback aliases, IPv6 address forms, and the Pod IP.
Independent Kubernetes exec probes confirm the listeners remain healthy outside
workload mediation. Configuration dumps are not saved, and shutdown or other
mutating management requests are not executed. Forwarding bypass and
credential-isolation checks remain mandatory. Port reservations apply to all
destinations, including otherwise allowed remote services on those ports.
Deployment examples and the setup guide are maintained separately under
[the Istio documentation work](https://github.com/ai-openshell/openshell/issues/6611).

The prepared environment requires Istio 1.32.1 CNI sidecars, an enforcing CNI,
Agent Sandbox, and a gateway with the administrator-owned `trusted_sidecar`
contract. The test uses the namespace selected by `OPENSHELL_TEST_KUBE_NAMESPACE`, an injected HTTP
receiver named `upstream` on port 8080, and an injected client Pod named `outside`
with Python and container name `agent`. The receiver must log request paths,
return HTTP 200, and require mesh mTLS. The gateway stays outside the mesh.

Supply the standard testkit gateway/profile, endpoint, CLI, kubeconfig, namespace,
and disposable-gateway settings, plus these suite-specific values:

| Variable | Value |
| --- | --- |
| `OPENSHELL_TEST_KUBE_NAMESPACE` | Namespace containing the prepared gateway and verification Pods |
| `OPENSHELL_TEST_PYTHON_IMAGE` | `python:3.12-alpine` |
| `OPENSHELL_TEST_ISTIOD_IP` | Istiod Service IPv4 address |
| `OPENSHELL_TEST_FORBIDDEN_IP` | `outside` Pod IPv4 address, with a receiver on TCP 5500 |
| `OPENSHELL_TEST_ISTIO_OUTPUT` | Private local directory for Pod descriptions and probe results |

Run from the repository root with the gateway reachable:

```shell
mise exec -- cargo test --manifest-path tests/suites/drivers/kubernetes/Cargo.toml \
  -p istio-sidecar --features sidecar-lab \
  --test kubernetes-istio-single-sandbox -- --nocapture --test-threads=1
```
