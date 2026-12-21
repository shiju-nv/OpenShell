---
name: helm-dev-environment
description: Start up, tear down, and configure the local Kubernetes development environment for OpenShell. Uses k3d (Docker-backed k3s) + Skaffold + Helm. Covers cluster lifecycle, optional add-ons (Keycloak OIDC, Envoy Gateway), HA testing, and port mappings. Trigger keywords - local k8s, local cluster, k3d, skaffold, helm dev, start cluster, stop cluster, tear down cluster, delete cluster, create cluster, helm:k3s, helm:skaffold, local dev environment, dev cluster, k8s dev, envoy gateway local, keycloak local, high availability, HA.
metadata:
  internal: true
---

# Helm Dev Environment

Set up, run, and tear down the local Kubernetes development environment for OpenShell.
The stack is: **k3d** (Docker-backed k3s) for the cluster, **Skaffold** for image builds and Helm deploys, and the **OpenShell Helm chart** (`deploy/helm/openshell/`).

---

## Prerequisites

- Run `mise install`. On Linux, install `k3d` separately.
- Check that `docker info` connects to Docker or rootful Podman.
  For rootless Podman, see [k3d's setup instructions](https://k3d.io/stable/usage/advanced/podman/).

---

## Quick Start

```bash
mise run gateway
```

To use an existing `podman` Docker context for this run, use `DOCKER_CONTEXT=podman mise run gateway`.
Leave the task running and check `openshell status` in another terminal.
Ctrl-C stops port forwarding and leaves the cluster running.

---

## Step-by-step startup

### 1. Create the cluster

```bash
mise run helm:k3s:create
```

Creates a k3d cluster and merges its kubeconfig into the worktree-local `kubeconfig` file.
When the named cluster already exists, the task starts any stopped containers and refreshes
same-named kubeconfig entries so a recreated load balancer's current API port takes effect.
Also applies the upstream agent-sandbox CRDs/controller (pinned via `AGENT_SANDBOX_VERSION`
in `tasks/scripts/helm-k3s-local.sh`, fetched from `github.com/kubernetes-sigs/agent-sandbox`
releases), enables its OTLP tracing on v0.5 and later, installs an OTLP trace
collector and UI in the `observability` namespace,
and preloads the default sandbox image into k3d so the first sandbox create
does not wait on a large registry pull. Traefik is disabled at cluster creation time.

**Multi-worktree support:** the cluster name is derived from the last component of the
current git branch (e.g. branch `chore/1234-local-dev/octocat` → cluster
`openshell-dev-octocat`). Each worktree therefore gets its own isolated cluster and its
own `kubeconfig` file. Override with `HELM_K3S_CLUSTER_NAME` to force a specific name
or share one cluster across worktrees.

Port mappings created at cluster time (cannot be changed without recreating):

| Host port | Target | Used by |
|-----------|--------|---------|
| `8080` | Port `80` via k3d load balancer | Envoy Gateway LoadBalancer service (`values-gateway.yaml`) |

Override with env vars before running `helm:k3s:create`:
- `HELM_K3S_LB_HOST_PORT` (default: `8080`)
- `HELM_K3S_PRELOAD_SANDBOX_IMAGE` (default:
  `nvcr.io/nvidia/base/ubuntu:24.04`; set to an empty value to skip)
- `HELM_K3S_COLLECTOR_IMAGE` (default:
  `mcr.microsoft.com/dotnet/aspire-dashboard:latest`)
- `HELM_K3S_COLLECTOR_HEALTH_TIMEOUT` (default: `120` seconds)

### Gateway rollout validation

Gateway Deployments default to `workload.rollout.maxSurge: 1`,
`maxUnavailable: 0`, and `minReadySeconds: 10`; each is configurable. StatefulSets
retain their controller's replacement behavior. Use external PostgreSQL and a
Deployment to test surge rollouts. Keep spare pod and database connection capacity.
The default pod termination grace is 60 seconds, including ownership cleanup
and a 30-second relay drain. Configure transfer pacing and the relay deadline
through `gatewayConfig."openshell.gateway.supervisor_sessions"`.

Validate scale-out with an established idle fleet and compare per-pod
`openshell_server_supervisor_sessions` and `openshell_server_supervisor_hosts`;
API reachability through peer relay alone does not prove redistribution. Keep
an exec stream open through a rollout and verify its output and workload PID
survive while the replacement gateway becomes ready and takes ownership.
Long-lived streams may disconnect when the drain deadline expires.

The `features/gateway-session-migration` suite creates twelve sandboxes on
four shared hosts, scales gateways from one to two to three, and verifies that
each gateway receives established sessions. It rolls the gateway Deployment
with active local and peer relays, checks that terminating gateways wait for
those streams, and verifies unchanged workload PIDs and data-plane Pod UIDs.
It runs in the E2E matrix on the `k3s-session-migration` tmachine installer,
which provides the external PostgreSQL fixture.

### Gateway metrics

The chart enables its dedicated Prometheus endpoint by default. Set
`metrics.enabled=false` to omit the listener and its container and Service
ports without changing `service.metricsPort` (default `9090`). The port must
remain between 1 and 65535 even when disabled. Legacy `metricsPort: 0` or
`false` values fail rendering; migrate them to `metrics.enabled=false` and a
valid port in the same upgrade. `metrics.tls.enabled=true` requires
`metrics.enabled=true`. This setting does not disable OpenTelemetry export.

### Shared supervisor plumbing

Set `gatewayConfig.openshell.drivers.kubernetes.supervisor_topology`
using a values file (the table key is literally `openshell.drivers.kubernetes`):

```yaml
gatewayConfig:
  openshell.drivers.kubernetes:
    supervisor_topology: gateway
```

The gateway chart creates a shared supervisor Deployment (`supervisor.replicas`,
default two), Service, NetworkPolicy, and an empty
`<release>-supervisor-token` Secret in
the release namespace, regardless of shared/managed/operator workspace mode.
The gateway mints a supervisor token from its sandbox-JWT signing key, writes
it into that Secret (the gateway Role may `get`/`patch` only that Secret), and
renews it at half its lifetime; the supervisor mounts the Secret and presents
the token on the private `openshell.supervisor.host.v1` assignment stream,
which accepts nothing else. The topology requires gateway TLS and the signing
key (`server.disableTls` is rejected; the gateway refuses to start without
`gateway_jwt`). New sandbox generations run as sandbox instances in that
process. The chart starts `--mode=shared`, sets `--gateway-endpoint` to the
gateway gRPC URL, mounts the token at `--token-file`, and binds `--address`
(5501) to a plain TCP health listener for the `tcpSocket` probes. Sandbox
runtimes connect on port 5500.
Enable `supervisor.metrics.enabled` and allow the scraper through NetworkPolicy
to collect shared supervisor metrics. The chart sets `OPENSHELL_METRICS_PORT`
and the listener uses the IP address from `--runtime-listen`. Set
`OPENSHELL_OTLP_METRICS_ENDPOINT` via `supervisor.extraEnv` for direct OTLP export.
Build the gateway, supervisor, and sandbox images from the same branch so all
three support the routed runtime connection and the assignment stream.
`workspace` is reserved and rejected.
Omit the field to disable it. The `k3s-shared-supervisor` installer
(`ci/values-supervisor.yaml`) runs the `drivers/kubernetes` `shared-supervisor`
package: sandbox instances on the one supervisor keep their own credentials,
policy and routes.

The `k3s-additional-ca-shared` installer runs additional destination CA
coverage against the same one-member pool. Run the
`drivers/kubernetes/additional-ca` and `features/additional-ca` suites with
that installer to check delivery through launch material and destination trust.
The `destructive/kubernetes-additional-ca` suite uses its own disposable gateway
on that installer to verify CA retirement after gateway restart and sandbox
stop/start, requiring an upstream TLS `unknown_ca` alert rather than only a failed
fetch, then restores the release's CA configuration.

The `k3s-spire` installer stages pinned SPIRE charts
(`ci/values-spire-broker-stack.yaml`) and the `openshell.gateway.spiffe_broker`
overlay (`ci/values-supervisor-spiffe.yaml`) over TLS, using Sandbox CR UID
registrations and enforced Kubernetes authorization. Two suites run on it. The
`drivers/kubernetes` `spire` package checks provider exchange under each
sandbox's stable SPIFFE identity, acquisition after the fixture's 30-second
workload X.509-SVIDs rotate, a new identity for a sandbox recreated under the
same name, that no gateway, supervisor, or sandbox holds SPIFFE material, and
that the gateway Pod passes Restricted Pod Security admission. The destructive
`kubernetes-spire` package forces acquisition through each Broker agent and a
replacement agent without re-registering the sandbox, then kills the owning
supervisor: the workload generation, Pod, process, and identity survive, the
new owner acquires a fresh provider token, and the broker rejects the old
bearer.

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite drivers/kubernetes/spire \
  --environment ubuntu-k3s --installer k3s-spire

nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite destructive/kubernetes-spire \
  --environment ubuntu-k3s --installer k3s-spire
```

The cluster-scoped `server_spiffe_id_prefix` accepts the concrete node
identities, and a node alias distributes Sandbox registrations to all eligible
agents. Exact-ID mode remains available for a fixed endpoint. The installed
SPIRE version and operator must expose the experimental Broker API.

The destructive `kubernetes-shared-supervisor-node` package (installer
`k3s-shared-supervisor-node`, `ci/values-supervisor-node.yaml`) covers
`supervisor_topology: node`. It needs two nodes or more, so CI skips it until
the tmachine k3s environments run several nodes (#6249).

### Shared supervisor high availability

The destructive `kubernetes-spire-node-local` package (installer
`k3s-spire-node-local`) validates direct node-local Broker TCP routing. The
chart injects `OPENSHELL_NODE_IP` from `status.hostIP` for
`spiffe_broker.node_local_port`; it creates no Broker Service. The installer
uses an external PostgreSQL fixture and a gateway Deployment; the test moves
the gateway across the SPIRE nodes, restricts Broker egress to its current
node, and forces fresh token acquisition on each node and after local agent
replacement. It needs two nodes or more, so it can't run until #6249 adds a
multi-node tmachine environment; CI skips it.

The shared supervisor is always a pool of `supervisor.replicas` members
(default 1), or an HPA-managed pool when `supervisor.autoscaling.enabled=true`.
`ci/values-supervisor-autoscaling.yaml` enables the memory HPA (default `512Mi`
average per Pod, two to four members, one removal every two minutes after five
minutes of stabilization). It requires the resource metrics API, usually
Metrics Server. The HPA omits the Deployment's fixed replica count and ignores
`supervisor.replicas`; top-level `autoscaling` still controls only the gateway.
Do not combine the HPA overlay with the manual 1→2→1 scaling E2E: that test
expects Helm to own replicas. Changing HPA bounds or target must leave the
gateway config and supervisor Pod template unchanged, as checked by
`deploy/helm/test-supervisor-pool-scaling.sh`. With the gateway topology the
chart renders the gateway's
`[openshell.gateway.supervisor_pool]` tuning table (`recovery_timeout_secs`
from `supervisor.recoveryTimeoutSeconds`, default 60, plus
`max_instances_per_member` and `max_members_per_gateway` from
`supervisor.pool.maxInstancesPerMember` and `.maxMembersPerGateway`; the
driver's `shared_supervisor` table stays unchanged), a
RollingUpdate Deployment (`maxSurge: 1`, `maxUnavailable: 0`) with a 60-second
grace period, no affinity unless `supervisor.affinity` is set (top-level
`affinity` applies only to the gateway), the pool identity env vars
(`OPENSHELL_SUPERVISOR_POOL_MEMBER_ID` and `_ADVERTISE_IP` from the Pod name
and IP), and a `maxUnavailable: 1` PodDisruptionBudget unless
`supervisor.podDisruptionBudget.enabled=false` (default `true`; toggling it
changes only the PodDisruptionBudget). Each supervisor resource has its own
template: `supervisor.yaml` (Deployment), `supervisor-service.yaml`,
`supervisor-networkpolicy.yaml`, `supervisor-token-secret.yaml`,
`supervisor-pdb.yaml`, and `supervisor-hpa.yaml`.
`ci/values-supervisor-ha.yaml` selects two replicas and a 60-second recovery
timeout. The topology needs gateway TLS. The destructive
`kubernetes-shared-supervisor` suite kills the supervisor Pod that owns a
sandbox and checks that the sandbox keeps its Pod, generation, main process,
and in-memory state:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite destructive/kubernetes-shared-supervisor \
  --environment ubuntu-k3s --installer k3s-shared-supervisor-ha
```

The rendered gateway configuration and supervisor Pod template do not
depend on `supervisor.replicas`; `deploy/helm/test-supervisor-pool-scaling.sh`
(part of `mise run helm:test`) renders a pool at 1, 2, and 3 replicas and
fails if anything but the replica count differs. The destructive
`kubernetes-shared-supervisor-scaling` suite (installer
`k3s-shared-supervisor-scaling`) starts from a one-member pool
(`ci/values-supervisor-ha-scaling.yaml`), then runs `helm upgrade
--reuse-values --set supervisor.replicas=2` and back to 1 against the chart
the installer used (`OPENSHELL_TEST_KUBE_CHART`), probing exec and
policy-mediated networking throughout. It checks that scaling up moves
nothing, that the member removed by scaling down hands its sandboxes to the
other (`cause=leaving`), that no workload, gateway Pod, or remaining member
restarts, and that a new sandbox runs after each step. It upgrades its
release, so it runs on a release of its own.

On k3d, deploy the pool with the Skaffold profile, which layers the overlay and
turns gateway TLS back on over `ci/values-skaffold.yaml`:

```bash
cd deploy/helm/openshell
KUBECONFIG=../../../kubeconfig skaffold run -p shared-supervisor-high-availability
cd ../../..
```

The plaintext registration from `helm:skaffold:run` does not apply. Keep
`mise run helm:k3s:forward` running and set up the client certificate as in
"With mTLS enabled" under
[Connecting through the forwarding task](#connecting-through-the-forwarding-task).
Both members share the single k3d node, so exercise Pod failures:

```bash
export KUBECONFIG=kubeconfig OPENSHELL_GATEWAY_ENDPOINT=https://localhost:8090
openshell sandbox create --detach --name ha-probe -- sh -c 'echo $$ > /sandbox/main.pid; exec sleep infinity'
openshell sandbox exec --name ha-probe --no-tty -- cat /sandbox/main.pid
openshell sandbox get ha-probe  # note the sandbox ID
# Supervisor logs name the instance by its route, not its sandbox ID.
kubectl get sandboxes.agents.x-k8s.io -A -l openshell.ai/sandbox-name=ha-probe \
  -o jsonpath='{.items[0].metadata.annotations.openshell\.ai/sandbox-runtime-supervisor-session}'
# The member whose latest admission, removal, or release line names the route owns it.
kubectl -n openshell logs -l app.kubernetes.io/name=openshell-supervisor --prefix --tail=-1 \
  | grep -E '(admitted assigned|removing withdrawn|relinquishing a) sandbox instance.* <route>$'
# Force-delete the owner, the closest local stand-in for a crash.
kubectl -n openshell delete pod <owner-pod> --grace-period=0 --force
kubectl -n openshell logs -l app.kubernetes.io/name=openshell,app.kubernetes.io/instance=openshell \
  -c openshell-gateway --prefix --tail=200 | grep 'taking over a shared sandbox instance'
kubectl -n openshell logs -l openshell.ai/sandbox-id=<sandbox-id>,openshell.ai/boundary-role=workload \
  --tail=200 | grep -E 'sandbox-supervisor-|Supervisor takeover confirmed'
openshell sandbox exec --name ha-probe --no-tty -- cat /sandbox/main.pid  # same PID
```

A plain `kubectl delete pod` exercises the graceful leave instead: the member
announces it is leaving and the gateway hands its instances over at once. A
member that stops without announcing it, as on node loss, is declared dead
only after the 15-second membership TTL.
`kubectl -n openshell rollout restart deployment/openshell-supervisor` replaces
every member one at a time. The PID must survive each case, while an open
`sandbox connect` or `exec` stream breaks and must reconnect. A
`sandbox-supervisor-recovery-expired` finding in the workload log means no
replacement confirmed within the recovery timeout, so the runtime terminated
the workload.

For RFC 0017 app-listener validation, enable the listener and supply the app TLS
Secret on the shared Deployment, plus a separate NetworkPolicy allowing the test
client/proxy to reach its app port. Runtime-port access does not grant app access.
Discovery returns the acknowledged owner's Pod IP and app port; no headless app
Service is needed. Exercise HTTP/WebSocket reconnection through graceful downscale
and abrupt loss, preserving workload generation/PID/in-memory state and the public
hostname. Verify stale-owner rejection independently of the replacement's success.
Installed routes and application streams survive gateway outages. Verify explicit
withdrawal and sandbox-attachment ownership changes independently of control-session
liveness. Do not claim seamless socket migration or infer external ingress readiness
from an advertisement.

For the chart-managed Envoy proxy, layer `ci/values-proxy.yaml` with local image
and authentication overlays. Supply the application TLS Secret and a trusted
`OU=discovery` client Secret named by `proxy.discovery.clientTlsSecretName`.
Use the existing operator certificate issuance/renewal pattern. The chart enables
`mtls_auth.discovery_enabled` and creates no discovery issuer or grant files.
Select the installed GatewayClass in `proxy.gateway.className`; test through its
data-plane Service to include the Gateway/TLSRoute path. Keep a separate test
release and kubeconfig. Verify discovery-only identities cannot call user RPCs,
workspace filters combine correctly, and proxy Pods have no Kubernetes API token.
The optional proxy CPU HPA needs Metrics Server and CPU requests.

Use `ci/values-proxy-dedicated.yaml` for one supervisor per sandbox. Dedicated
listeners register their driver-verified Pod IP at startup using the projected
ServiceAccount identity, without changing launch credentials or token renewal.
Registration retries independently of sandbox startup. Change the listener port
by replacing dedicated Pods; a container restart keeps the old Pod configuration,
and discovery withholds endpoints whose port differs from the current gateway.
Exercise three sandboxes with distinct service responses through the proxy;
withdraw one service and verify the other sandboxes remain reachable. The
`features/service-router-envoy` suite runs against both the shared and dedicated
tmachine installers. Both install the pinned Envoy Gateway fixture with an
internal ClusterIP data plane. The suite checks direct-router traffic and the
chart-created Gateway/TLSRoute path using the same routing and withdrawal
assertions. A local run needs the fixture's `eg` GatewayClass, chart-owned
`<release>-apps` Gateway and `<release>-proxy` TLSRoute, and access to cluster IPs.
Managed/operator workspace namespaces need their own
NetworkPolicies allowing proxy ingress on the application port.

### 2. Deploy OpenShell

**Iterative dev** (rebuilds on file changes, recommended during active development):
```bash
mise run helm:skaffold:dev
```

**One-shot deploy** (build once and leave running):
```bash
mise run helm:skaffold:run
```

Resource admission defaults to enabled and caller driver config to disabled.
Driver-config scenarios need an explicit `allowDriverConfig` opt-in; external
attachments also need administrator-controlled approval labels in the target
namespace. GPU attachments and operator-selected image-pull Secrets are exempt
from labels. Managed workspace image-pull Secrets are copied from the configured
source in the gateway namespace; do not grant approval to the gateway database
PVC or disable admission to make tests pass.

The Skaffold flow builds distinct `gateway`, `sandbox`, and `supervisor` images
and deploys the OpenShell Helm chart. The Kubernetes driver creates a
capability-free workload Pod and a directly managed capability-free supervisor
Pod. One namespace-wide NetworkPolicy denies direct egress from every OpenShell
workload Pod. New sandbox generations use `runtime-initiated` control: the sandbox
runtime dials its supervisor through `os-supervisor-<id>`. The legacy
`os-boundary-<id>` Service keeps selecting the workload for old gateways during
rolling upgrades. New gateways create both Services and bind the control-mode
annotation to its runtime generation. The driver adds a per-sandbox
`os-control-<id>` NetworkPolicy for that path only. Existing running generations
keep their connection until replaced; stop/start and gateway recovery that
recreates both Pods upgrade legacy generations automatically. Use compatible
gateway, supervisor, and sandbox runtime images together; there is no legacy
rollout flag. The
`pkiInitJob` hook (a pre-install Job that runs `openshell-gateway generate-certs`)
generates gateway and CLI TLS secrets on first install. Supervisor Pods project
only `ca.crt` and authenticate gateway RPCs with sandbox bearer tokens. User
client certificates and private keys remain outside supervisor and workload Pods.
The default Skaffold values export
gateway and Kubernetes-driver traces to the collector service installed by
`helm:k3s:create`. Envoy Gateway is opt-in; see the Optional Add-ons section.

The gateway Service uses ClusterIP. Access is via Envoy Gateway (port `8080`) or
the unified local forwarding task:

```bash
mise run helm:k3s:forward
```

The task forwards OTLP/gRPC to `http://127.0.0.1:4317` and the trace UI to
`http://127.0.0.1:18888`. When Skaffold has deployed a Kubernetes gateway, it
also forwards the gateway to `http://127.0.0.1:8090`; otherwise it continues
with the collector ports only. A successful plaintext `helm:skaffold:run`
registers the gateway under the worktree-specific k3d
cluster name and selects it as the active gateway. Keep the forwarding
task running while using those endpoints.

### Viewing local traces

The gateway exports OTLP/gRPC to
`http://openshell-collector.observability.svc.cluster.local:4317` through
`ci/values-local-tracing.yaml`, which only `skaffold.yaml` layers. The tmachine
k3s installers do not layer it. Forward OTLP/gRPC and the trace UI to the host:

```bash
mise run helm:k3s:forward
```

Open `http://127.0.0.1:18888` and exercise the gateway to inspect gateway and
Kubernetes compute-driver spans under their distinct service names, along with
Agent Sandbox controller reconciliation spans linked through the Sandbox
trace-context annotation. The same command exposes OTLP/gRPC on
`http://127.0.0.1:4317` and, when deployed, the Kubernetes gateway on
`http://127.0.0.1:8090`.
Spans an agent exports from inside a sandbox arrive through the supervisor's
relay with `openshell.telemetry.source=agent` and share `openshell.sandbox.id`
with that sandbox's supervisor spans.

The Skaffold profile for HA reverse-proxy development is available from
`deploy/helm/openshell/`:

```bash
# Two gateway replicas + external PostgreSQL Secret + Envoy Gateway + Gateway API route.
KUBECONFIG=../../../kubeconfig skaffold run -p high-availability
```

The `high-availability` profile expects a Secret named `openshell-ha-pg` in the `openshell`
namespace with a `uri` key. For local manual testing, either create your own
PostgreSQL Secret or use the e2e PostgreSQL fixture manifest in
`tests/support/kube/fixtures/postgres.yaml`.

For the `high-availability` profile, return to the repository root and apply the
GatewayClass and BackendTrafficPolicy manifest after Skaffold has installed
Envoy Gateway:

```bash
KUBECONFIG=kubeconfig mise run helm:gateway:apply
```

The BackendTrafficPolicy disables Envoy request and stream-duration timeouts for
OpenShell's `GRPCRoute`. Keep that policy in `deploy/kube/manifests/envoy-gateway-openshell.yaml`,
not in the Helm chart; it is required for long-lived gRPC create/watch/exec/relay
streams during gateway rollouts and scale events.

### TLS behaviour

`ci/values-skaffold.yaml` sets `server.disableTls: true`, so Skaffold-based deploys run
plaintext by default. Override `server.disableTls=false` to exercise TLS/mTLS.

| Mode | `server.disableTls` | Gateway scheme |
|------|---------------------|----------------|
| Skaffold dev (default) | `true` | `http://` |
| TLS enabled | `false` (or omitted) | `https://` |

### Connecting through the forwarding task

Port `8080` is already bound by the k3d load balancer when Envoy Gateway is
active, so the forwarding task uses local port `8090` for the gateway. In a
second terminal, confirm that the gateway is registered and active:

```bash
openshell gateway list
```

**Plaintext (default Skaffold deploy):**

```bash
openshell sandbox list
```

**With mTLS enabled** — extract the client cert the PKI hook wrote to the cluster,
then place it where the CLI expects it. Run once after each fresh install:

```bash
mkdir -p ~/.config/openshell/gateways/openshell/mtls
KUBECONFIG=kubeconfig kubectl get secret openshell-client-tls -n openshell \
  -o jsonpath='{.data.ca\.crt}'  | base64 -d > ~/.config/openshell/gateways/openshell/mtls/ca.crt
KUBECONFIG=kubeconfig kubectl get secret openshell-client-tls -n openshell \
  -o jsonpath='{.data.tls\.crt}' | base64 -d > ~/.config/openshell/gateways/openshell/mtls/tls.crt
KUBECONFIG=kubeconfig kubectl get secret openshell-client-tls -n openshell \
  -o jsonpath='{.data.tls\.key}' | base64 -d > ~/.config/openshell/gateways/openshell/mtls/tls.key
```

The server cert SANs include `localhost` and `127.0.0.1`, so hostname verification
passes over a port-forward without any extra flags:

```bash
openshell sandbox list --gateway-endpoint https://localhost:8090
```

---

## Teardown

### Remove the Helm releases (keep cluster)

```bash
mise run helm:skaffold:delete
```

### Delete the cluster entirely

```bash
mise run helm:k3s:delete
```

This removes the k3d cluster and all resources. Kubeconfig context is left behind
but will point to a deleted cluster — safe to ignore or clean up manually.

---

## Optional Add-ons

Some add-ons can be enabled by uncommenting values in `skaffold.yaml`, but prefer
the dedicated Skaffold profiles when they exist. Profiles avoid leaving local
manual edits in the worktree.

### Envoy Gateway (Gateway API / GRPCRoute)

Use the `high-availability` Skaffold profile for HA reverse-proxy testing. The
profile intentionally includes Envoy Gateway so multi-replica behavior is
exercised through the same Gateway API path used by reverse-proxy deployments:

```bash
cd deploy/helm/openshell
KUBECONFIG=../../../kubeconfig skaffold run -p high-availability
cd ../../..
KUBECONFIG=kubeconfig mise run helm:gateway:apply
```

`values-gateway.yaml` creates the `openshell` `Gateway` (listener on port 80,
class `eg`) and an `openshell` `GRPCRoute` in the `openshell` namespace. The
`high-availability` profile
installs the Envoy Gateway Helm chart and layers both
`values-high-availability.yaml` and `values-gateway.yaml` onto the OpenShell
release.

`deploy/kube/manifests/envoy-gateway-openshell.yaml` creates:

- `GatewayClass/eg`
- `BackendTrafficPolicy/openshell-grpc-timeouts`

The Envoy Gateway proxy Service is usually exposed through the k3d load balancer
at `http://127.0.0.1:8080`. If the cluster was created with a different
`HELM_K3S_LB_HOST_PORT`, use that host port instead.

For manual tests against an existing cluster, prefer forwarding the Envoy proxy
Service rather than `svc/openshell`. That keeps client traffic on the same path
as a real reverse proxy while gateway pods rotate behind it:

```bash
KUBECONFIG=kubeconfig kubectl get svc -A \
  -l gateway.envoyproxy.io/owning-gateway-name=openshell
KUBECONFIG=kubeconfig kubectl -n <envoy-service-namespace> port-forward \
  svc/<envoy-service-name> 8080:80
openshell gateway add http://127.0.0.1:8080 --name openshell --local
```

When running e2e tests manually through Envoy, register gateway metadata (as
above) instead of relying only on `OPENSHELL_GATEWAY_ENDPOINT`; some tests call
`openshell gateway info` and expect metadata for the active gateway.

### Kubernetes E2E Notes

Kubernetes E2E runs as testkit suites on the tmachine `ubuntu-k3s` installers;
see `TESTING.md`.
The `kubernetes-image-update` test in the `drivers/kubernetes/runtime` suite
covers combined image, command, environment, and metadata updates with retained
sandbox, SSH, and PVC identities, and checks the new argv and environment on the
next start. It runs on the `ubuntu-k3s` rows in `tests/suites/ci-matrix.yaml`.
Docker separately supports image-only updates on stopped, opt-in persistent
`/sandbox` workspaces; this Kubernetes test does not qualify that path. Docker
requires locally cached images, a matching numeric target `USER UID:GID`, and no
image-declared volumes. Do not treat a skipped Docker lane as live
image-replacement coverage.

The Docker driver's own image-update checks (container replacement, workspace volume,
runtime descriptor and deletion) live in the `drivers/docker` suite of the desktop
repository (`ai-openshell/desktop`).

Sandbox updates do not require a gateway setting. For mixed-version deployments,
follow the [upgrade and rollback guidance](../../../docs/kubernetes/high-availability.mdx#sandbox-update-upgrades-and-rollbacks).
Image-update clients must call the separate `SandboxUpdates` service on the
existing gateway listener, not add a method to the baseline `OpenShell` service or inspect new
public `SandboxStatus` image fields. Resume a pending operation with
`SandboxUpdates.UpdateSandbox`, the current resource version, and no selected
fields, following the documented request-ID semantics.


The opt-in application listener's E2E checks are the
`tests/suites/drivers/kubernetes/app-listener` suite, which CI runs on the
tmachine `k3s-app-listener` (dedicated) and `k3s-app-listener-shared` installers.

The destructive `kubernetes-ha` suite (installer `k3s-ha`) covers gateway
high availability. It validates sandbox create/watch and exec while gateway
replicas scale up, scale down, and rotate. It also keeps a long-running sandbox
alive and runs upload/download operations while gateway pods roll, so file sync
exercises the same relay retry path as interactive sessions.

If you run suites against a Skaffold cluster, make sure the chart has
`server.hostGatewayIP` set so sandbox pods can resolve
`host.openshell.internal` back to the test host:

```bash
HOST_GATEWAY_IP="${HOST_GATEWAY_IP:?set host gateway IP}"
KUBECONFIG=kubeconfig helm upgrade openshell deploy/helm/openshell \
  --namespace openshell --reuse-values \
  --set "server.hostGatewayIP=${HOST_GATEWAY_IP}" \
  --wait --timeout 5m
```

Use the IP that pods in that cluster use to reach listeners on the test host.

### API TLS passthrough

To preserve API client certificates, enable `grpcRoute` and set
`grpcRoute.gateway.listener.protocol=TLS`, listener port 443, and explicit
`grpcRoute.hostnames`. The chart creates a TLSRoute rather than a GRPCRoute;
the selected controller must support TLS passthrough and TLSRoute. Keep
`server.disableTls=false` and serve a certificate covering the API hostname.
Use `grpcRoute.gateway.create=true` for a chart-owned Gateway, or select an
existing Gateway and its TLS listener with name, namespace, and sectionName.
Do not combine passthrough with BackendTLSPolicy or header-based replica routing.
For local public-port testing, arrange a k3d mapping or port-forward for the
Gateway's TLS listener; the default local mapping exposes only port 80.

### BackendTLSPolicy (end-to-end TLS)

To enable end-to-end TLS between the Gateway proxy and the gateway pod, add
BackendTLSPolicy values to the Helm install:

```bash
helm upgrade --install openshell deploy/helm/openshell \
  --set grpcRoute.enabled=true \
  --set grpcRoute.backendTLSPolicy.enabled=true \
  --set server.tls.enableMtls=false \
  ...
```

This requires `server.tls.enableMtls=false` because ingress proxies cannot
present client certificates to the backend. The certgen hook creates a backend
CA ConfigMap from the server Secret's `ca.crt` key. With cert-manager, a
separate post-install Job polls for the cert-manager-issued certificate (up to
`pkiInitJob.timeoutSeconds`); with built-in PKI the ConfigMap is created in the
same pre-install hook. The ConfigMap is reconciled on every upgrade so CA
rotations propagate automatically.

Key Helm values:
- `grpcRoute.backendTLSPolicy.enabled`: create the BackendTLSPolicy resource
- `grpcRoute.backendTLSPolicy.caCertificateConfigMapName`: override ConfigMap name
- `grpcRoute.backendTLSPolicy.hostname`: override backend validation hostname
- `server.tls.enableMtls`: must be `false` for BackendTLSPolicy
- `pkiInitJob.timeoutSeconds`: polling duration for cert-manager mode
- `pkiInitJob.failOnTimeout`: fail install if cert-manager times out

### Keycloak OIDC

Initial setup — rerun it whenever you want to rotate the development CA:

```bash
mise run keycloak:k8s:setup
```

This deploys Keycloak (`quay.io/keycloak/keycloak:24.0`) into the `keycloak` namespace,
imports the openshell realm from `scripts/keycloak-realm.json`, generates a short-lived
development TLS certificate, and publishes its trust anchor as the
`openshell-keycloak-ca` ConfigMap in the OpenShell namespace. The command prints a
port-forward command for acquiring tokens from the CLI. Rerunning setup rotates the
development certificate and trust anchor; redeploy the gateway afterward so it reloads
the mounted CA bundle. The chart renders the mount path as
`[openshell.gateway.oidc] ca_bundle`; the gateway adds that issuer CA to native roots
for OIDC discovery and JWKS requests without changing trust for other HTTPS clients.
The mounted bundle must be a regular file no larger than 1 MiB; the gateway rejects
other file types and oversized bundles during startup.

Then activate OIDC in the OpenShell Helm chart:
1. Uncomment `#- ci/values-keycloak.yaml` in `skaffold.yaml`
2. Redeploy: `mise run helm:skaffold:run`

To remove Keycloak:
```bash
mise run keycloak:k8s:teardown
```

### SPIRE / SPIFFE Provider Token Grants

Skaffold can install SPIRE with the SPIFFE hardened Helm charts. To activate
SPIFFE JWT-SVIDs for dynamic provider token grants:

1. Uncomment the `spire-crds` and `spire` releases in `deploy/helm/openshell/skaffold.yaml`
2. Uncomment `#- ci/values-spire.yaml` in the OpenShell release values files
3. Redeploy: `mise run helm:skaffold:run`

`ci/values-spire-stack.yaml` configures the local SPIRE trust domain as
`openshell.local` and adds a `ClusterSPIFFEID` that maps sandbox pod
annotations to `spiffe://openshell.local/openshell/sandbox/<sandbox-id>`.
OpenShell mounts the SPIFFE CSI Workload API socket at
`/spiffe-workload-api/spire-agent.sock` only into supervisor Pods for provider token
grants. Supervisor-to-gateway authentication remains on the Kubernetes
ServiceAccount bootstrap and gateway-minted sandbox JWT path; the selected
Kubernetes compute driver validates the projected token before the gateway
returns the current generation-bound session JWT. The driver also returns the
runtime identity recorded during provisioning. Restart preserves its namespace
and Sandbox CR UID, rejects ambiguous label matches, and rotates only the
supervisor Pod UID; bootstrap fails when the live identity does not match the
durable sandbox record.

### Vault Credential Driver

The `credential-driver-vault` Skaffold profile applies
`ci/values-credential-driver-vault.yaml`. Its external OpenBao/Vault backend
must expose HTTPS at the configured service DNS name and publish the issuing CA
certificate as the `ca.crt` key in the `openbao-ca` ConfigMap. The e2e fixture
(`tests/tmachine/ansible/playbooks/k3s-openbao.yaml`) generates that CA and an
`openbao-0` DNS alias its certificate covers.
The Helm value
`server.credentialDrivers.vault.caConfigMapName` mounts that key into the
gateway and renders the driver's `ca_bundle` setting. Non-loopback HTTP
addresses fail gateway startup, and hostname verification requires the service
DNS name in the server certificate SANs.

```bash
cd deploy/helm/openshell
skaffold run -p credential-driver-vault
kubectl -n openshell logs statefulset/openshell -c openshell-gateway --tail=200
```

---

## Cluster Lifecycle (stop/start)

Stop the cluster without losing state (faster than delete/recreate):
```bash
mise run helm:k3s:stop
mise run helm:k3s:start
```

Check cluster status:
```bash
mise run helm:k3s:status
```

---

## Helm Chart Checks

Run the chart lint task before changing Helm templates, values overlays, or
Skaffold inputs:

```bash
mise run helm:lint
```

If Helm reports missing chart dependencies, remove the specific stale subchart
archive or directory named by the error from `deploy/helm/openshell/charts/`,
then rerun the lint task.

For example, when lint reports `chart metadata is missing these dependencies:
postgresql`, remove stale PostgreSQL chart artifacts:

```bash
rm -f deploy/helm/openshell/charts/postgresql-*.tgz
rm -rf deploy/helm/openshell/charts/postgresql
mise run helm:lint
```

The `charts/` directory is ignored and regenerated by `helm dependency build`
for dependencies still declared in `Chart.yaml`.

---

## Key Files

| Path | Purpose |
|------|---------|
| `deploy/helm/openshell/skaffold.yaml` | Skaffold config — images, Helm releases, values overlays |
| `deploy/helm/openshell/values.yaml` | Default Helm values |
| `deploy/helm/openshell/ci/values-skaffold.yaml` | Dev overrides (image pull policy, TLS disabled for local Skaffold) |
| `deploy/helm/openshell/ci/values-local-tracing.yaml` | OTLP export to the `helm:k3s:create` collector (Skaffold only) |
| `deploy/helm/openshell/ci/values-cert-manager.yaml` | cert-manager PKI overlay (opt-in; disables pkiInitJob) |
| `deploy/helm/openshell/ci/values-gateway.yaml` | Envoy Gateway GRPCRoute + Gateway overlay |
| `deploy/helm/openshell/ci/values-high-availability.yaml` | HA test overlay (`replicaCount: 2` with external PostgreSQL Secret) |
| `deploy/helm/openshell/ci/values-supervisor.yaml`, `ci/values-supervisor-ha.yaml`, `ci/values-supervisor-ha-scaling.yaml` | Shared supervisor pool overlays: one member, two members (Skaffold profile `shared-supervisor-high-availability`), or one member to scale to two and back |
| `deploy/helm/openshell/ci/values-tls-port-forward.yaml` | Keeps gateway TLS on over the Skaffold values for topologies that need it, such as the shared supervisor; reach the gateway through the port-forward with the chart-generated client certificate |
| `deploy/helm/openshell/ci/values-autoscaling.yaml` | Render-only overlay for the optional gateway HorizontalPodAutoscaler (helm lint and helm-unittest) |
| `deploy/helm/openshell/ci/values-keycloak.yaml` | Keycloak OIDC overlay |
| `deploy/helm/openshell/ci/values-spire.yaml` | SPIFFE/SPIRE provider token grant overlay |
| `deploy/helm/openshell/ci/values-spire-stack.yaml` | SPIRE hardened chart values for local dev |
| `deploy/helm/openshell/ci/values-tls-disabled.yaml` | Lint-only: TLS + auth disabled (reverse-proxy edge termination) |
| `deploy/helm/openshell/ci/values-credential-driver-vault.yaml` | Vault credential-driver validation overlay with HTTPS and private-CA trust |
| `deploy/kube/manifests/envoy-gateway-openshell.yaml` | GatewayClass and BackendTrafficPolicy for Envoy Gateway (`mise run helm:gateway:apply`) |
| `tasks/scripts/helm-k3s-local.sh` | k3d cluster create/delete/start/stop/status |
| `tasks/scripts/keycloak-k8s-setup.sh` | Keycloak deploy, realm import, and development TLS trust anchor |

## Sandbox update regression lane

The `kubernetes-image-update` test verifies stopped-only updates, retained
CR/PVC identity and contents, command/environment changes, and request replay.
Run it the way CI does:

```shell
nix run .#openshell-test-runner -- run --matrix tests/suites/ci-matrix.yaml \
  --suite drivers/kubernetes/runtime --environment ubuntu-k3s --installer k3s
```

## App listener fixture

The opt-in `deploy/helm/openshell/ci/values-app-listener.yaml` enables the
supervisor listener at port 9443 without discovery or a proxy. Provision the
operator TLS Secret and an ingress-client NetworkPolicy first
(`tests/tmachine/ansible/playbooks/k3s-app-listener-tls.yaml` shows the
Secret). Keep the fixture disabled
in default profiles. Dedicated and shared supervisors expose app ports on their
Pod IPs without app Services. Select the member owning the sandbox; automatic
owner selection belongs to the later discovery API.


## Istio evaluation

The [Istio CNI example](../../../examples/istio-sidecar/README.md) contains
deployment policy, Helm values inheriting the chart image defaults, and separate
verification Pods. It uses the standard gateway's administrator-owned
`trusted_sidecar` option. The opt-in testkit suite requires a prepared disposable
gateway; the normal CI installer does not provision Istio. Keep private CLI
profiles and test output separate from other development gateways.
The example reserves management ports 15000/15020/15021/15090 through
`trusted_sidecar.protected_ports` and requires a matching sandbox runtime.
The suite checks mediated denials and independent listener positive controls;
Kubernetes exec is used only for the latter, outside workload mediation.
