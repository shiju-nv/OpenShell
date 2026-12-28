# OpenShell supervisor

The supervisor loads and reconciles policy, maintains provider credentials, applies network and MCP inspection, and drives the admitted isolation backend through attachment, confirmation, and workload start.

## Backend startup

The supervisor binary selects a backend setup and collects its launch inputs into a public `SandboxInstanceConfig`. Shared startup receives that config and the trusted backend setup separately. The `backend_setup` module owns that backend's launch-data decoder, workload policy discovery, and client construction. Descriptor contents cannot select an implementation.

Shared startup checks the admitted backend name before passing the opaque payload to its decoder. It then compares the decoded sandbox, session, and runtime generation with the trusted launch inputs before installing credentials or discovering workload policy. A mismatch stops startup.

The built-in decoder also carries the VM driver's fixed workload identity into shared policy validation. Startup and later policy updates must reject selectors that conflict with that identity. Other launch descriptors do not enable this VM-specific check.

The supervisor admits policy and prepares credentials before constructing and attaching the selected client. It uses the concrete RPC client handles `BoundBoundary` and `ConfirmedBoundary` from `openshell-sandbox-backend`: confirm the attached boundary, prepare network mediation, then start the workload. Backends supply native enforcement evidence through the Sandbox Protocol; the client validates it before exposing the confirmed handle.

The client receives the supervisor's live provider state, bearer-token slot, and CA-path slot. Provider refresh, token rotation, and later CA publication must remain visible through those shared handles. Startup does not create independent copies of their current values.

`backend_setup`, `SandboxInstanceConfig`, `SandboxInstanceBindings`, and `run_sandbox_with_backend` are public so the supervisor binary can select a registered backend. External backends should implement the `IsolationBackend` and `SandboxProtocol` services rather than link this crate.

The startup result separates the backend transport payload from optional
authenticated CONNECT listener settings. Shared networking starts the listener
only after boundary attachment and confirmation; the supervisor owns policy
evaluation, live credentials, and listener lifetime. These settings do not add
a proxy hook to the isolation interface or the shared Sandbox Protocol descriptor.

## Sandbox instance ownership

A sandbox instance is one running generation of a stable Sandbox resource.
Gateway connections, and the gateway supervisor sessions carried over them,
can reconnect within an instance without creating another one; the generation
remains the fencing identifier.

`run_sandbox_instance` supervises one sandbox instance from three inputs.
`SandboxInstanceConfig` is the single launch configuration: identity, command,
policy inputs, auth bundle, backend descriptor, and file locations.
`SandboxInstanceBindings` is the live state its owner prepares once: the
`GatewayCredentials` issued from the auth bundle, the OCSF context and JSON
settings, the log sink, and the denial history served by `policy.local`.
`SandboxInstanceControls` carries the owner's stop signal, suspension requests,
and readiness.
Dedicated Docker and Podman drivers pass the workload image reference and its
resolved immutable ID through `OPENSHELL_CONTAINER_IMAGE` and
`OPENSHELL_CONTAINER_IMAGE_UID`. The binary carries these into
`SandboxInstanceConfig` and the instance's `EventContext`; OCSF builders emit
`device.container.image` only when the ID is nonempty. Without an ID, known
workload image references are preserved in `unmapped.container_image`. Hosted
Kubernetes instances currently carry only the image reference and omit the image
object.
Everything else, including credential renewal, policy, provider credentials and
token grants, middleware credentials, the backend connection, and the access
plane, is created by the instance. Gateway clients receive a `GatewayEndpoint`,
which pairs the URL with that instance's `GatewayCredentials`; nothing is
installed process-wide.

The dedicated process wrapper keeps the existing process contract. The binary
loads the launch configuration from its arguments and environment and prepares
`SandboxInstanceBindings::dedicated`, sharing one `GatewayCredentials` with log
push and the OCSF JSON settings with its logging layers, so renewal by either
gateway client keeps both current. `run_sandbox_with_backend` sets the
process-wide OCSF context, binds the readiness socket and port to instance
readiness, and stops the instance on SIGTERM or SIGINT. Stopping gives the
workload 5 seconds to exit after TERM, and the instance stops, including its
exit report and trace flush, within 8 seconds. Telemetry exporters shut down
after that and are not covered by this bound. A boundary connection lost while
the process stops is not recovered; the workload's exit status is reported
when the boundary returned it, otherwise the workload is reported as
terminated.

`sandbox_instance_host::SandboxInstanceHost` runs several sandbox instances in
one process. Each instance gets its own Tokio runtime; every thread of that
runtime, and the thread driving it, is bound to the instance's
`SandboxInstanceBindings`: OCSF context, OCSF JSON settings, log sink, and
denial log. Spawned tasks, blocking work,
callbacks, reconnects, and renewal therefore inherit the instance's identity,
and threads outside an instance carry none and push no logs. The OCSF context
also supplies the sandbox identity in middleware requests.

The host is the one registry of its instances. `admit` validates that the key
is a single path component, then, under the registry lock, accepts the same
launch fingerprint for an occupied key again, rejects a different one, and
rejects any admission while the key is being removed. A new instance gets an
empty private directory under the host root, and `sandbox_instance_launch`
prepares its bindings and body there. A failed admission retains no entry;
its directory is deleted on a best-effort basis, and the next admission of the
key must delete any stale files before reusing it.

Removing an instance stops its workload, shuts down only its runtime, which
drops its runtime route, and revokes its gateway credentials; only then is its
private directory deleted and its key released, so a replacement can never
meet the old instance's resources. Removal runs on one detached task that
every remover joins, so a caller that disconnects cannot cancel it, and it
checks the entry's serial before releasing the key. If the directory cannot
be deleted, the key stays reserved and reports a failed phase, and the next
removal retries the deletion. An instance that panics reports a failure and
is revoked the same way. An instance that is still starting is cancelled at
once; the sandbox runtime then loses supervision and fails closed, as it does
when a dedicated supervisor exits. A hosted instance without an explicit proxy
trust directory uses its private directory. Hosted processes must install
`LogPushLayer::thread_bound` and an `OcsfShorthandLayer` writing to
`SandboxInstanceDenialWriter`.

## Suspend and resume

The dedicated process wrapper installs a `SIGUSR1` handler at startup and
maps it to that instance's suspension request stream. Hosted instances never
subscribe to process-wide suspension signals; `SandboxInstanceHost::request_suspend`
queues a request for one instance by key. Pending requests coalesce, and a
failed suspension can be retried with another request. After the workload
starts, requests suspend it when the backend advertises
`openshell.sandbox.suspend-resume`; otherwise the instance ignores them.

While suspending, the supervisor stops waiting on the workload so a fenced
generation's stream failure cannot race the request. The backend retains the
state and hands its handle to the compute driver through their native
integration. On success the instance ends with status 0 without writing a
reference file, calling `TerminateBoundary`, or reporting a main-process exit.
The dedicated wrapper exits; a shared host keeps its other instances running.
On failure it resumes waiting on the workload. Both outcomes emit OCSF events
without reference bytes.

Resume is provisioned by the driver and backend. The supervisor's ordinary
`OpenBoundary` call can prepare a restored boundary. The opening response selects
its launch path; actual restoration may wait until `StartAgent`, after policy
admission. A late restore failure fails startup. A successful resumed launch is
reported only after `StartAgent` succeeds. No retention state or policy is carried
in the shared supervisor bootstrap metadata.

## Console logging

Dedicated warm supervisors log the claim wait and registration retries to stderr and optional log files before assignment. Sandbox-local log capture and OTLP export start after the claim supplies the sandbox identity and credentials. Pre-claim diagnostics are not replayed into sandbox logs.

Diagnostics and OCSF shorthand share a bounded, nonblocking stderr writer. With `ocsf_json_enabled=true`, the same writer also receives timestamped `OCSF-JSON` records. Each formatter submits a complete line in one write so concurrent producers cannot interleave records in the queue. The 1,024-line queue drops new lines when full rather than waiting for stderr.

Console JSON is installed independently of optional file appenders and uses an INFO filter independent of the diagnostic filter. Its runtime enabled flag and target schema version are shared with the existing JSONL file layer. The supervisor retains the writer guards until shutdown. The supervisor-owned log history preserves shorthand for interactive reads and native OCSF JSON in its separate NDJSON envelope.

## OTLP agent trace relay

The `otlp_relay` module forwards the workload's OTLP trace exports, sent as HTTP/protobuf or gRPC, to the collector named by `OPENSHELL_OTLP_AGENT_ENDPOINT`, over the transport named by `OPENSHELL_OTLP_AGENT_PROTOCOL` (`grpc` when unset, or `http/protobuf`). Each export carries the collector headers from the launch bundle's `agent_otlp_headers` and, for an `https` collector, verifies it and authenticates with `agent_otlp_tls`; the supervisor's own span and OCSF exporters use the `traces_` and `ocsf_` fields the same way. The gateway sets those variables only when `[openshell.gateway.otlp.agent]` is enabled, so trace export alone leaves the relay inactive. Metrics and logs exports to the relay are acknowledged and discarded. The workload exports to the reserved address `192.0.0.8:4318`; the sandbox broker stages that connection to the supervisor, and the network proxy hands the stream to the relay's receiver through the generic reserved-destination hook instead of evaluating policy. The receiver detects HTTP/1.1 or HTTP/2 on each stream and serves `POST /v1/traces` and gRPC `TraceService/Export`; gRPC exports share the HTTP path's limits, enrichment, and buffer, and report refusals as gRPC statuses. The receiver replaces the `openshell.sandbox.id` and `openshell.telemetry.source=agent` resource attributes, pushes the re-encoded batch into a bounded buffer, and a single export task forwards the encoded batches to the collector with a lazy connection.

Limits are fixed: 2 MiB per request body, at most 512 `ResourceSpans` entries, 256 KiB of encoded `Resource` fields, and 8192 resource attributes per request (each of these answers 413), a 10 second header-read timeout, a 10 second idle timeout, 16 concurrent connections each serving one request at a time, 32 buffered batches, and a 5 second deadline per export attempt. Only the resources are decoded; spans are copied byte for byte, at most two requests at a time. Worst-case memory attributable to the agent is about 67 MiB of buffered batches, plus 32 MiB of bodies awaiting enrichment across the 16 connections, plus about 12 MiB for the two enrichments in progress, plus about 4 MiB for the batch being exported and its encoded copy. A full buffer answers 503 with `Retry-After`, or gRPC `UNAVAILABLE` with a one-second `RetryInfo`. Without an agent endpoint nothing starts and the proxy refuses the relay address. After the agent exits, `run_sandbox_with_backend` flushes buffered batches for up to 5 seconds before it reports the exit to the gateway, then logs a final summary of rejected and failed counts. Flushes skip the wait while the most recent export failed, and batches still pending when the relay is dropped without a flush count as failed. The supervisor tells the sandbox runtime through `AgentSpec::otlp_relay_active` whether the relay runs, and the runtime injects the generic `OTEL_EXPORTER_OTLP_*` defaults only then.

## Safe runtime and parent liveness

The supervisor drives the safe isolation-backend contract and network/policy
orchestration. Its library and executable forbid unsafe code.

For a VM host supervisor, the VM driver passes its parent-liveness pipe as stdin
and sets the private `--parent-liveness-stdin` flag. A dedicated reader terminates
the supervisor when the driver closes its write endpoint or exits. The driver
protects both original pipe endpoints with close-on-exec and lets `Stdio` transfer
the read endpoint to the child's stdin. The supervisor uses the standard stdin
reader and does not adopt a numeric raw descriptor. This mode reserves stdin for
liveness; sandbox workload input travels over the boundary protocol.

## Portable supervisor access

The supervisor consumes the shared isolation backend contract. Its gateway
session, canonical process attachment, and TCP readiness do not require SSH or
a Unix host.

TCP readiness opens only after the gateway accepts the authenticated session.
Session loss closes readiness; accepted reconnection restores it. Dropping the
readiness guard closes the listener. A requested Unix readiness endpoint fails
explicitly on unsupported hosts, even before session acceptance.

The optional Unix SSH adapter remains separate from boundary-based process I/O.
The process-access multiplexer consumes boundary-provided streams and delegates
terminal resizing and signals through the existing isolation contract. It does
not own local PIDs, PTYs, or process-group signaling; native process operations
belong to the sandbox or isolation backend. Signals use `BoundarySignal`.

These portable control-plane foundations do not qualify a platform isolation
backend or enable a Windows workload runtime.

## Shared supervisor host

`openshell-supervisor --mode=shared --gateway-endpoint <https-gateway-url> --token-file <file> --address <ip:port>`
hosts the sandbox instances of many sandboxes in one process for the
Kubernetes gateway supervisor topology. It is Unix-only. The host opens no
control listener: it dials the gateway and receives its assignments from it.

- **Gateway attachment.** The host dials `--gateway-endpoint` (which must be
  `https`), verifying the gateway with `OPENSHELL_TLS_CA` and
  `OPENSHELL_GATEWAY_TLS_SERVER_NAME` like every sandbox instance does, and
  opens the private `openshell.supervisor.host.v1/SupervisorHost.Attach`
  stream (`proto/supervisor_host.proto`) with the **supervisor token** in
  `--token-file` as its bearer. The gateway mints that token with its
  launch-signing key under a profile of its own (`typ`
  `openshell-supervisor+jwt`, subject `openshell-supervisor:<gateway_id>`,
  no sandbox, generation, or epoch claims) and keeps the file fresh through
  its deployment packaging (the Helm chart's `<release>-supervisor-token`
  Secret). The token authorizes nothing but this stream; sandbox, extension,
  user, operator, and peer credentials are refused on it. The host re-reads
  the file on every connection attempt and treats a missing, malformed, or
  expired token as a reason to retry later. The gateway ends a stream when
  the credentials last verified on it expire. When the gateway accepts with
  `credential_refresh`, the host checks its token files every 15 s and
  re-presents them on the open stream after either rotates; the gateway
  verifies them as on attach and extends the stream, or ends it when they
  fail. Otherwise the host reconnects with the renewed token. The host never
  acts with any other identity and has no
  Kubernetes API access. With `--identity-token-file`, the host also sends
  its Pod's projected `ServiceAccount` token, which the gateway verifies and
  which bounds the stream's lifetime the same way. `--node-supervisor` requires it: the
  host serves only its node's sandboxes, as the member named after the node.
  The stream starts with a hello carrying a per-process
  instance id and a connection epoch; the gateway supersedes an older stream
  of the same process and refuses a delayed older connection.
- **Assignments.** The gateway owns the desired set and sends it as complete
  `AssignmentSnapshot`s with session-scoped revisions. `shared_host::SharedHost::reconcile`
  validates the snapshot as a whole (at most 256 instances, no route twice),
  decodes each assignment's launch material (the JSON
  `SandboxInstanceRegistration` of `openshell-supervisor-control`), admits it into
  the `SandboxInstanceHost` registry keyed by route with its pool fingerprint
  (see **Pool members**), relinquishes every hosted route the snapshot omits,
  and stops the routes it lists for stopping. A snapshot that is not a pool's
  is refused. An identical assignment is a no-op; one that cannot be admitted
  (invalid material, or a different fingerprint for a live route) is reported
  as a failed instance and never touches the running one. Snapshots are
  reconciled one at a time by one worker that outlives connections, so
  heartbeats and status keep flowing while instances start or stop, and a
  lost connection is replaced without waiting for a slow reconciliation; only
  the newest unapplied snapshot is kept, and work queued by an older
  connection is dropped when a new one begins. On shutdown the worker drops
  queued work and finishes the reconciliation in flight before the host
  relinquishes its instances. Private files live under `--session-root` (proxy CA,
  trust directory, SSH socket); the registry owns removal and keeps the route
  reserved until the instance has ended and its files are deleted.
- **Status.** After each reconciliation and whenever an instance is admitted,
  changes phase or readiness, or is removed, the host sends a complete
  `HostStatus` naming the revision it has reconciled to; readiness is set only
  once the gateway has accepted the instance's own supervisor session.
- **Disconnects.** Losing the gateway stream never stops an instance. The
  host reconnects with backoff, reports what it runs, and applies the first
  snapshot of the new session; only a snapshot that lists an instance for
  stopping stops it. The host uses the timings of
  `openshell_supervisor_control::pool_timing`: it abandons a stream after 3 s
  without hearing from the gateway, bounds sends by the same silence, gives
  each early reconnect attempt one 1 s deadline across connecting, attaching,
  and being accepted, and backs off 100 to 400 ms with jitter, so it reaches a
  responsive gateway replica well before its membership record expires.
- **Runtime connections.** One routed listener (`--runtime-listen`) accepts every
  instance's runtime-initiated Sandbox Protocol connections; see
  `openshell-sandbox-backend` for the routing preface.
- **Health.** `--address` is a plain TCP listener that accepts and closes
  kubelet `tcpSocket` probe connections; it carries no control traffic and
  reports only that the process runs. On SIGTERM or SIGINT the member
  announces that it is leaving, waits for the gateway to move its instances,
  and relinquishes whatever it still hosts; their workloads keep running.
- **Pool members.** `--pool-member-id` and `--pool-advertise-ip` (or
  `OPENSHELL_SUPERVISOR_POOL_MEMBER_ID` and `_ADVERTISE_IP`) are required with
  `--mode=shared`: every shared supervisor is a member of the gateway's
  high-availability pool, and its hello names the member and its runtime
  address. The member ID is an opaque, stable logical ID served by one
  process at a time; the hello's `instance_id` and `connection_epoch` identify
  and order that process's streams. The advertised IP must be reachable from
  sandbox runtimes. The Helm chart fills them from the Pod's name and IP. Missing values fail startup with the flag
  and variable to set. A pool snapshot lists only
  the instances this process owns. An instance it omits moved to another
  member and is **relinquished**: the instance is cancelled without its stop
  path, so the runtime keeps the workload frozen until the new owner takes
  it over. Only `stop_routes` are stopped, and `keep_routes` are left as
  they are. A pool instance's admission fingerprint is its launch material
  and ownership term, not its credentials, so the same term re-minted by
  another gateway replica keeps the running instance. A takeover term
  replaces the launch credentials with the term's and attaches with its
  grant; the replacement adopts the running workload instead of starting it
  and keeps the launch material's proxy CA and SSH host key. A term that
  arrives without credentials, or whose route is still being released, is
  deferred, reported as starting, and retried at the heartbeat cadence. The
  host follows the gateway's heartbeat interval, offers each instance's
  runtime the recovery deadline of the latest snapshot
  (`recovery_timeout_secs`) when it attaches, redirects a runtime that reaches
  it for a route it does not own to the owner the gateway names
  (`RouteLookup`), and on SIGTERM announces that it is
  leaving, waits up to 40 seconds for the gateway to move its instances, and
  relinquishes what remains.

Sandbox instances get no upstream proxy or extra CA bundle: the Kubernetes driver
refuses the topology when an upstream proxy is configured, so a workload never
silently loses it. The process's own SPIFFE identity never stands in for a
sandbox. Shared sandbox instances obtain final provider access tokens through the gateway's
`GetSandboxProviderAccessToken` RPC. They hold no SPIRE socket, SVID, or
intermediate token. The gateway owns identity authorization, acquisition,
exchange, and caching. The host also initializes no OTLP trace or OCSF exporters, because one process
cannot export each instance's records with that instance's collector headers and
identity. Its console logs and each instance's local log capture remain, and the
Kubernetes driver warns at startup when the gateway configures supervisor
export.

## Application listener

The opt-in application TLS listener serves declared HTTP/1.1 and WebSocket
services through each sandbox instance's `BoundaryLoopbackConnector`. The host
binds one listener and dispatches accepted TLS streams by SNI to a bounded queue
on the owning instance's runtime. That runtime owns request handling, credentials,
policy state, limits, and OCSF context. Stopping an instance unregisters only its
routes and closes its streams; it does not stop another instance's ingress.

Gateway configuration snapshots carry the declared-service allowlist. Successful
poll and push application installs it; rejected configuration suspends it. Routes
remain installed while the sandbox attachment is owned, including during gateway
or configuration-channel outages. Polling keeps its configured interval. A route
edit, explicit stop/detach or ownership fence revokes affected streams; reconnect
alone does not. A missed control-plane revocation takes effect when the supervisor
receives the current configuration again.
Initial gateway connection failures retry with backoff capped at four seconds,
retaining the configuration-update receiver while the gateway recovers. Each
connection attempt is bounded to ten seconds; terminal gRPC errors are returned.

Rejected route installations emit an OCSF configuration-change failure with
the reason, configuration revision, and sandbox/workspace identity when available.
Identical rejections are logged once per configuration instance/revision and
reason until installation succeeds. Normal shutdown does not emit a rejection.

`OPENSHELL_APP_LISTENER_ENABLED=true` explicitly enables the process listener.
`OPENSHELL_APP_LISTEN_ADDRESS`, `OPENSHELL_APP_BASE_URL`,
`OPENSHELL_APP_TLS_CERT`, and `OPENSHELL_APP_TLS_KEY` are then required. The domain
is derived from the HTTPS base URL; its public port does not change the listen
address. Hosted
instances receive the process router explicitly and never read another
instance's configuration from process environment. TLS configuration uses
`openshell-crypto`; certificates are read at process startup. Restart the
supervisor to reload application certificates.

`OPENSHELL_APP_MAX_CONNECTIONS` bounds accepted connections for the process
listener (default 1024). `OPENSHELL_APP_MAX_CONNECTIONS_PER_SANDBOX` bounds each
sandbox's connections and backend relays (default 64). Both must be positive,
and the per-sandbox limit cannot exceed the process limit. The gateway's
`supervisor.app_listener` configuration and Kubernetes Helm templates propagate
these budgets; increase supervisor resources before raising them.

This path uses application or trusted-edge authentication independently from
gateway authentication. It validates Host against SNI, preserves public
Host/Origin and application cookies, strips gateway/edge identity material, and
retains service-specific bearer passthrough. Reserved gateway authentication cookies
are removed from both requests and responses. Hop-by-hop headers are removed from
requests and responses, preserving successful WebSocket upgrades. An application
closing its upstream HTTP connection does not close the client connection.
It has no discovery API or public
URL selection. Dedicated and shared supervisors expose the app listener on their
Pod IPs without app Services. Clients must select the member owning their
sandbox. HA takeover may preserve the workload generation; existing ingress streams
are not migrated. Runtime ownership fencing must reject stale connectors.

### Installed-route evidence

An enabled listener exposes its current installed allowlist and change
notifications to the authenticated sandbox session. The session reports on changes
and reconnects, and retries until the gateway acknowledges acceptance. Suspended,
stopped or not-yet-serving instances report no active routes. An acknowledgement
has no serving-expiry deadline; quiet sessions do not generate route renewals.

Reports contain declaration identities/revisions and configuration identity,
not backend addresses. The gateway resolves trusted endpoints through the compute
driver and checks attachment authority before storing a snapshot. Shared pools
publish the acknowledged owner's Pod IP and app port. Ownership epochs fence a
superseded attachment at the Sandbox Protocol boundary: confirming a takeover
closes the previous owner's connections. Takeover preserves the workload and
public hostname while replacing the endpoint; sockets are not migrated.

The gateway supplies a canonical `application_hostname` with each installed
service route. The listener dispatches exact hashed or readable SNI names to
the correct sandbox instance, validates HTTP Host against SNI, and fences old
streams when a hostname changes. Readable aliases remain accepted during
migration; an older gateway omitting the field retains readable routing.

## Sandbox logging metrics

These metrics use the `openshell_supervisor_` prefix. `kind` is `log` or `event`; `operation` is `history`, `watch`, `provisioning_events`, or `invalid`; `code` is the gRPC status name.

| Suffix | Type | Meaning |
| --- | --- | --- |
| `log_forward_received_total{kind}` | Counter | Gateway records received on the control stream, before validation and queue admission. |
| `log_written_records_total{kind}` | Counter | Successful live appends from supervisor capture, gateway forwarding, and internal diagnostics. Excludes recovered history and startup replay. |
| `log_written_bytes_total{kind}` | Counter | Encoded NDJSON bytes written for those appends, including envelope and newline. Successful writes do not guarantee fsync. |
| `log_write_failures_total{kind,reason}` | Counter | Append I/O errors by bounded error kind. Overlaps drop diagnostics. |
| `log_dropped_total{reason}` | Counter | Capture or storage failures, including `oversize`, `capture_queue_full`, `capture_queue_closed`, `storage_write`, `storage_access`, and `capture_or_storage`. |
| `log_append_duration_seconds{kind,outcome}` | Histogram | Append duration for `written` or `failed` attempts, including recovery replay attempts. |
| `log_storage_wait_seconds` | Histogram | Wait for a shared storage operation slot. |
| `log_requests_total{operation,code}` | Counter | Completed or cancelled requests. |
| `log_provisioning_import_total{outcome}` | Counter | Provisioning journal records appended or deduplicated. Successful completion of the `provisioning_events` operation confirms the batch was synced to disk. |
| `log_request_duration_seconds{operation,code}` | Histogram | Request lifetime; for a watch, the entire stream lifetime. |
| `log_active_requests{operation}` | Gauge | Requests currently running. |
| `log_reader_skipped_records_total` | Counter | Broadcast deliveries missed by lagging watchers. Counts across watchers, not unique records lost from storage. |
| `log_disk_bytes` | Gauge | Current accounted local log bytes. |
| `log_evicted_records_total` | Counter | Records evicted by retention. |
| `log_recovered_records_total` | Counter | Imported recovery records. |
| `log_recovery_total{outcome}` | Counter | Recovery failures classified as `missing_identity`, `rejected`, or `unavailable`. |
| `log_mirror_total{outcome}` | Counter | Mirror attempts classified as `written` or `failed`. |
| `log_directories_collected_total` | Counter | Expired log directories collected. |
| `log_collection_errors_total` | Counter | Log directory collection failures. |
| `log_startup_failures_total` | Counter | Journals that could not be opened; supervision continues without structured history and preserves the existing files. |

`log_records_total{origin="capture"}` counts successful native capture appends; `origin="forwarded"` counts successful gateway log/event appends. Received records can be rejected by the bounded queue (`forward_queue_full` or `forward_queue_closed`) or validation (`forward_invalid`), or fail during storage. No per-record acknowledgment is sent to the gateway. Use `log_written_records_total` to measure all live log and event volume. Do not add overlapping write, drop, and forwarding counters to estimate unique lost records.

Measure aggregate records per second per managed sandbox:

```promql
sum(rate(openshell_supervisor_log_written_records_total[5m]))
  / clamp_min(sum(openshell_supervisor_sandboxes_managed), 1)
```

Sum `sandboxes_managed` across scrape targets for the fleet count. During handoff, two replicas can temporarily count the same sandbox. The gauge measures admitted ownership, not readiness.

Calculate fleet append p95 from combined histogram buckets:

```promql
histogram_quantile(0.95,
  sum by (le) (rate(openshell_supervisor_log_append_duration_seconds_bucket[5m]))
)
```
