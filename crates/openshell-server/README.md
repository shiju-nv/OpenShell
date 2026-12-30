<!--
SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# OpenShell gateway server

The server owns control-plane RPCs, authentication, provider credential delivery,
and sandbox lifecycle orchestration. The `openshell-gateway` crate composes the
server with selected compute drivers.

Sandbox log forwarding uses live local supervisor sessions and the existing
three-second peer owner cache. Cache misses read persistence; peer delivery
uses the receiving gateway's local session without another owner read. A peer
failure evicts the route for the next record without retrying a potentially
delivered record. This is best-effort routing; authorization and readiness
reports continue to validate durable ownership.

Pre-session driver platform events use a separate database outbox, keyed by
immutable sandbox ID. Each sandbox retains at most 50 events of at most 8 KiB
each for one hour. Native-event fingerprints deduplicate observations from
different gateway replicas. Driver watches persist these events directly,
without competing with tracing in the best-effort forwarding queue. Ordinary
gateway OCSF/tracing records still use direct forwarding.

Any gateway can serve pending startup progress. An opaque watch cursor carries
both the database position and the original supervisor cursor. The authenticated
log relay imports events idempotently into supervisor disk history and syncs
before acknowledging them. Database copies expire one minute after handoff;
unacknowledged entries remain eligible for retry until retention expires. A
bounded, paginated sweep retries unattended outboxes. Deleting the sandbox
cascades to its journal in the database, including bulk/workspace deletion;
late events cannot recreate entries for a deleted or deleting sandbox.

## Sandbox launch identity

A new start, including an automatic restart, commits a fresh runtime generation
and an incremented authorization epoch before invoking the compute driver.
The launch session ID is derived from the durable sandbox ID and generation.
Retries reuse that generation and session, including after gateway restart.
Credential renewal retains both; credentials for an older launch cannot
authorize the new one.

A successful warm claim adopts the prepared physical generation and TLS session
instead. Its resource claims are persisted with the Sandbox identity and included
in Sandbox Protocol tokens, including refresh replays and takeover credentials.
The gateway-facing token keeps its ordinary logical identity claims, with a new
lineage that revokes the proposed launch's token. A fresh start clears the prepared
identity and resumes the ordinary session derivation.

## Gateway session transfers

`supervisor_spread` uses durable member placement and capacity charges to pace
idle shared-host transfers after gateway membership stabilizes. Hosts keep their
physical supervisor and sandbox ownership terms. Dedicated sessions instead
follow the gateway ring. Both paths use the session registry's idle handoff
barrier, which fences relay/configuration admission before queuing redirects.
Session cleanup retains the old owner record while the replacement publishes.

`supervisor_drain` tracks relay setup and both transport halves with one shared
lease, including relays opened through another gateway. Moving a control session
does not cancel those transports. Gateway shutdown closes ownership admission,
leaves placement, hands off control sessions, then waits for relay leases within
the configured deadline before ending the runtime.

## Shared supervisor pool

The autoscaling membership guard requires an unchanged gateway or supervisor
membership view for `openshell.gateway.membership_settle_secs`
(default 30 seconds). Both membership trackers use this setting; observation
failures clear their state without changing the configured delay. Zero skips
the timed wait, while ownership and capacity checks still gate scale-in.
Membership expiry is independent. HPA stabilization also applies after guard
holds, so lowering the settling delay alone may not produce faster removals.

The `SharedSupervision` the gateway hands a compute driver that asks for it
always coordinates a pool of shared supervisor hosts, at any member count; the
driver itself is unchanged. `[openshell.gateway.supervisor_pool]` only tunes it
(`recovery_timeout_secs`), and the gateway refuses the table when no in-process
driver uses the shared supervisor. `supervisor_pool` keeps the
pool's durable state and reconciles it every two seconds on every gateway
replica, independent of which replica runs the compute driver's watch:

Successful passes also publish the pool-wide membership, charged slot count,
configured per-member limits, ownership stability, and snapshot timestamp as
`openshell_server_supervisor_pool_*` gauges. Counts reuse the pass's membership
and capacity rows, including prepared runtime reservations; scrapes do not
query the store. Each gateway exports the replicated view, so capacity queries
deduplicate fresh snapshots instead of adding them. Failed passes leave the
last snapshot timestamp unchanged.

The durable records cover the following state.

- **Membership.** The replica serving a member's host stream refreshes its
  `supervisor_pool_member` record from a task of its own, every two seconds and
  at once when a member attaches, leaves, or detaches, each write bounded, so a
  slow reconciliation pass never lets a served member expire. Only the member's
  newest stream (by accept time) writes the record, so a replica still holding
  a stale stream of the same process cannot overwrite it. A record older than 15
  seconds is dead; a member that announces it is leaving drops out at once; a
  member whose process changed lost every instance its previous process owned.
  The timings members and replicas share, and the reconnect budget that keeps a
  member reconnecting past an unresponsive replica well inside the TTL, are in
  `openshell_supervisor_control::pool_timing`.
- **Listings.** A pass reads each record type page by page after an immutable
  key (`list_by_type_after`), so a row removed meanwhile shifts nothing out of
  the listing. A listing is still not a snapshot, so before a pass drops an
  owner its previous view had, or an instance that view or an owner names, it
  reads the record by key; a failed read fails the pass, which then publishes
  nothing.
- **Desired set.** A launch records the instance (`supervisor_instance_assignment`)
  before anything else. The record holds only the handle of the launch
  material, which the configured credential store keeps, as it keeps sandbox SSH
  host keys. Every replica derives the desired set from these records and loads
  the material of instances owned by members it serves. Recording takes single
  atomic store writes and holds no lock: it reserves the route with a row named
  by the route and identified by a fresh writer token, stores the material, has
  a `supervisor_instance_material_candidate` row own the handle, and publishes
  by advancing exactly its reservation's version. A launch publishes its
  record as `Admitting`, which is not desired (nothing places, charges, or
  grants it) and keeps its candidate; a driver recovery's backfill publishes
  directly. Collection deletes a candidate's material only once its recording
  no longer holds its reserved or admitting row, after which that recording
  can never publish or be admitted; a reservation or admitting record older
  than two minutes (a stalled, failed, or crashed launch) is fenced by
  removing it at its version, and its material is then collected. A
  withdrawal atomically removes the record and records its material for cleanup,
  or fences a reserved or
  admitting row; an ended generation
  (sandbox gone, replaced, stopped, or deleting) is withdrawn by the sweep; and
  the compute driver's recovery backfills instances it runs without a record and
  withdraws records published before its listing that it no longer lists.
- **Placement and ownership.** A launch admits its instance on the live member
  the consistent-hash ring prefers (`gateway_ring`): one transaction creates
  the owner record, charges the member's capacity, and publishes the
  `Admitting` record, conditioned on that record's version, so an owner always
  has its published instance and a removed record never gains one. A member at
  its 256-instance capacity is skipped. With no live member, or none with
  room, the launch is refused with that reason: it removes the admitting
  record it created, only at the version it created (a concurrent launch of the same
  generation that admitted it first wins), and then that record's candidate
  and material; a removal that fails is left to fencing. One
  `supervisor_instance_owner` record per instance names the member, its
  process, and the ownership term (the sandbox's credential epoch). Records
  change only by compare-and-swap, and a live owner keeps its instances.
- **Capacity.** One `supervisor_pool_capacity` record per member lists the
  routes whose owner record, in any phase, names the member. Every owner
  create, move, or removal is one `Store::write_atomically` transaction with
  the capacity records it changes, conditioned on all of their versions, and a
  full member is refused before anything is written. Two replicas admitting
  the last slot of a member, by launch or takeover, therefore admit one, and a
  stalled admission whose slot was taken meanwhile fails. A takeover prefers
  the route's previous member, whose record already lists it, so a member
  whose process restarted re-adopts its instances even when every member is
  full.
- **Autoscaling observations.** Gateway discovery publishes its live member
  count, freshness, and membership stability during existing refreshes. Pool
  reconciliation publishes charged slots and marks scale-in unsafe until member
  identities (including process and serving gateway) settle for 30 seconds and
  ownership resolves. Neither path performs extra store reads for metrics.
  The chart combines an absolute capacity recommendation with a separate HPA
  `Value` guard: one holds the HPA's current count and zero permits scale-in.
  The guard requires enough live capacity to remove any one member. One-Pod
  removal policies leave time for membership expiry and cached observations
  before another removal, without reading Kubernetes Deployment state.
- **Takeover.** Only an instance whose owner failed or left moves. A replica
  records the intent (new owner, next term, the process the runtime will pin,
  a new token lineage), advances the sandbox's persisted epoch with
  `advance_identity_for_takeover`, which revokes the previous owner's
  credentials on every replica, and then grants it. Any replica completes an
  interrupted intent; a stopping, stopped, or deleted sandbox, a replaced
  generation, or a term another lineage holds cancels it. A replica that just
  started waits 30 seconds before taking over, so members reconnect after a
  gateway restart first. The takeover log names its `cause`: `expired`,
  `leaving`, or `restarted`.
- **Prepared runtimes.** `SharedSupervision::prepare` reserves an unassigned
  physical runtime on a live member using the same atomic capacity admission.
  The assignment records its workspace and bootstrap epoch without requiring a
  Sandbox. Recovery loads the prepared assignment and preserves its owner;
  sandbox-generation pruning and takeover exclude preparations. Activation
  validates the exact physical descriptor and the claiming Sandbox's workspace,
  expected launch generation, and epoch. Only a Provisioning or Starting Sandbox
  may claim. Activation mints bound credentials and atomically adopts the prepared
  generation, epoch, and TLS session, replacing the material and logical identity
  under the assignment, owner, and Sandbox record versions. The member,
  process, and capacity slot remain unchanged. A material staging row also fences
  activation, so collection of a stalled attempt cannot race its publication.
  The gateway writes each claim or activation once to the credential backend,
  encrypted with a fresh AES-GCM key. The versioned staging row holds its
  handle, key and nonce. Collection fences publication and deletes the backend
  object. A crash before journaling can leave undecryptable ciphertext.
  The old material becomes collectible in the same transaction. A losing claim
  leaves the reservation intact; an exact retry of the winner is idempotent.
  A lost or leaving prepared owner requires withdrawal and replacement by the
  warm-pool controller, rather than an unfenced takeover. Workspace-scoped
  preparation inventory supplies physical coordinates, original-owner
  availability, and an exact reservation revision. Conditional release fences
  claims before retiring material and retaining a physical-route
  fence; it never enqueues an unconditional route withdrawal. Retirement can
  also fence an absent or not-yet-admitted preparation, preventing delayed
  retries from recreating it. The fence has no credentials or capacity charge.
  Retirement moves the row out of live assignment inventory in the same transaction.
  A shared unique index reserves the route across both object types. Claim recovery
  checks fences for observed physical resources. Reconciliation reads up to 64
  expired retirement rows per pass by timestamp and ID after 24 hours,
  once no warm-pool journal references their physical session. Missing session
  identity or unreadable journals defer collection. Preparation reserves its route
  atomically with a version check of its live journal entry and bootstrap epoch,
  so delayed requests cannot recreate a collected route. Existing preparations
  remain recoverable without a new admission.
  The Kubernetes driver's warm-pool reconciler derives capacity from templates
  with startup tuning and acts only while the compute runtime holds the
  reconciler lease. It stores bounded creation intents in `warm_pool_journal`,
  scoped by workspace and immutable template ID. Template deletion leaves
  draining journals for restart-safe cleanup that never revert; sandbox creates are
  restricted to their original template ID, recorded in a gateway-owned annotation.
  Compare-and-swap updates prevent overfill when the lease moves. Public runtime
  trust comes from the session authority without minting tenant credentials.
  These journals do not authorize claims; the existing assignment/owner
  transaction remains authoritative. Kubernetes creation journals its claim
  before activation and persists the returned canonical registration for recovery.
  The activation transaction records the proposed generation it replaced, so the
  owning create operation can settle across this specific identity transition.
  Unrelated restart and takeover changes still invalidate that result.
- **Credentials.** Each replica mints a takeover term's grant and session
  credentials only for members it serves, from the granted record and the
  persisted identity, and mints them again after half the grant's lifetime.
  Other replicas send the term without credentials; a host that already runs
  it keeps it.

- **Dedicated warm capacity.** A separate in-process coordinator uses the same
  preparation, credential storage, retirement fences, and atomic claim transaction.
  Dedicated records are excluded from shared placement and takeover. There is no
  shared owner or capacity row: the Kubernetes driver binds and checks the original
  dedicated supervisor Pod UID. Its deferred `RegisterSupervisor` stream returns
  the committed launch material after rechecking that physical binding and the
  current sandbox identity and credentials. Bootstrap principals may only register;
  they cannot call sandbox or shared-host APIs. One observer per replica checks
  row IDs and versions for subscribed routes in batches of 256, normally once per
  second, backing off to ten seconds on store errors. Local commits notify only
  the affected route. Unchanged preparations require no further credential reads.
  Each replica admits up to 4096 registrations; a reconnect replaces the old
  local stream for its route, and disconnect removes the subscription. Excess
  registrations retry with backoff. Notifications only trigger revalidation;
  physical authentication and durable claim checks still precede delivery.
  Cleanup retires ended generations without
  running shared membership reconciliation.

- **Observations.** The replica serving an owner records what the owner reports
  of its instances (`supervisor_instance_report`; no error text), one record per
  instance and ownership term, and every replica judges an instance whose owner
  streams elsewhere from the record of the current owner term, so launch
  readiness and bootstrap completion do not depend on which replica a member
  reached. A report counts for a term only once the member's stream
  acknowledged the snapshot that installed the term, and only if the pass's
  owner record shows that term, so a status from an earlier term is never
  recorded as a later one. A record is rewritten whenever it differs from the
  report, so one another writer replaced is repaired. Reports are listed before
  owners, and only records of terms older than the listed owner, or of
  instances without one, are removed.

  Cached launch material remains available across host-stream reconnects while
  its generation is desired. A reconnect can acknowledge all cached assignments
  immediately, without waiting for material-loading batches. Retaining material
  grants no authority: snapshots and observations still require the current
  owning process and term. Withdrawals and generation changes remove it.

Owner records of withdrawn instances are removed once their generation ended,
or two minutes after the withdrawal, after their owner was told to stop them.
Pool members still authenticate with the one shared supervisor token, so a
member identity is asserted by its hello rather than bound to its Pod.

## Optional in-process sandbox updates

`SharedComputeDriver` retains the generated baseline compute-driver trait, and
`ComputeDriverInstance` retains its existing variants. Existing compiled drivers
and factories need no new trait implementation or registration method.

A supporting factory overrides `ComputeDriverFactory::build_with_configuration_updates`
to return its ordinary instance plus a separately registered updater. The default
calls `build` and returns no updater. External drivers serve
`ComputeDriverConfigurationUpdates` on their existing endpoint. Workload updates
require `openshell.compute.update-sandbox-configuration` for image, command, or
environment changes. Metadata-only replacements use one database CAS and update
the label index without invoking a driver.

New workload updates require compatible gateway membership on PostgreSQL;
metadata-only updates skip that check. Accepted updates recover from private
durable intent at startup and in periodic reconciliation. Recovery
pages through a partial database index of pending private update records instead
of scanning sandboxes or completed receipts. Acceptance and completion maintain
the indexed status in the same transaction as the intent and lifecycle interlock.
Each gateway keeps automatic recovery backoff in memory. Failed attempts wait
1, 2, 4, 8, then 15 minutes; each failure log includes the attempt and retry delay.
Replicas retry independently, and a gateway restart resets its backoff. A new
operation starts without delay. Completed or deleted updates are removed from
the backoff map as recovery observes them.
An authorized `UpdateSandbox` with no selected fields and the current resource
version resumes immediately, bypassing backoff without reconstructing its selections. Completion retains the
exact operation receipt for idempotent completion across replicas; a newer update
invalidates it. Ambiguous results retain the baseline provisioning interlock.
Explicit deletion can supersede a pending update: the driver only patches the
original immutable resource and never creates a replacement. The Deleting CAS
prevents delayed completion. Cleanup bypasses the pending-driver guard only when
the pending operation ID matches the persisted update intent. Final removal
deletes the sandbox and private intent atomically, retaining that evidence if
cleanup fails or loses a resource-version race.

Metadata replacement preserves gateway-owned keys, including retention, while
other user keys under OpenShell domains remain editable. Completion preserves
later annotation merges accepted through `UpdateConfig`.

A provisioning timeout can be repaired by Stop after its original driver work
settles and cleanup completes. Stop exposes Stopped without discarding the timeout
diagnosis or storage.

## Static credential delivery

Existing polling and configuration-push environments keep their original wire
shape, delivery behavior, identities, and stable-handle derivation. The gateway
adds placement-only `ProviderProfileCredential` entries to the existing runtime
credential map under `static-env:<ENV_KEY>`, for actually delivered static keys.
Entries are matched to their owning provider binding and contain no token grant,
refresh configuration, or credential values. The supervisor infers enforcement
from the auth metadata; the gateway does not enforce placement.

Older supervisors ignore entries without token grants. An older gateway omits
these entries, so newer supervisors permit static substitution only in
`Authorization` or explicitly enabled body/WebSocket rewrite contexts. Custom
placements require a supporting gateway; upgrade it before the supervisor.
Explicit authored placement is forwarded even when invalid so the supervisor
can reject it rather than silently apply the default. Metadata travels in the
same captured environment snapshot; no separate service, capability gate, or
additional lookup is needed.

## Operator credential export

`GetProviderCredentials` exports selected profile-declared runtime environment
keys from one provider in an explicitly named workspace. It requires the distinct
`Principal::Operator`, established only from a verified TLS leaf certificate with
`OU=operator` when `mtls_auth.operator_enabled` is enabled. The TLS listener supplies
its certificate fingerprint separately from user identity; the ordinary
identity-only serving path cannot establish an operator.

Operators explicitly inherit user/platform-admin permissions, but not sandbox or
peer identities. Descriptor authorization and a handler guard both protect the
export RPC. Operator mutation admission uses a separate caller namespace from
ordinary mTLS users with the same certificate subject. Credential responses never
enter durable mutation replay or generic interceptor routing.

The export resolver validates the entire selection before minting, resolves only
selected credential handles, and fences provider revisions, refresh epochs, and
profile declarations before delivery. Driver expiration and provider expiration
combine using the earlier timestamp. OAuth minting inputs, broker-only keys, and
supervisor-bound dynamic grants are not exportable. A failed response can still
have committed refresh effects. Missing refresh-owned stored outputs trigger
refresh-on-read; missing static outputs and other credential-backend errors fail
closed without falling back to inline values.

## Refresh coordination

Explicit rotation, background refresh, and operator refresh-on-read share the
same refresh coordination in `openshell-credential-issuer::refresh`. The server's
`provider_refresh` facade retains public status/configuration adaptation and
worker startup. `refresh_store` translates the unchanged private durable record
and leases; `refresh_commit` retains workspace/attachment/provider CAS integration.
The gateway publishes worker/manual changes at the existing orchestration points;
export-triggered refresh does not publish. The issuer is still embedded: stable
reference/version migration must remove the temporary provider commit port before
remote refresh.

Gateway configuration, status, deletion, export revalidation, and snapshot reads
use the shared `CredentialRefresh` interface. Deletion does not construct a local
runtime. The temporary provider-commit adapter uses the same injected
`RefreshStateStore` for attachment-validation reads, avoiding a runtime ownership
cycle; neither path calls gateway refresh-persistence helpers directly.

The shared runtime preserves these guarantees:

- A process-local weak keyed mutex coalesces waiters without retaining deleted
  providers indefinitely.
- A bounded admission queue and executor pool limit detached refresh work.
- PostgreSQL deployments also take a dedicated per-provider/per-credential
  advisory lock; SQLite uses the local mutex. Worker secret cleanup takes the
  same locks and reloads state before changing its resource version.
- A durable `refresh_in_progress` marker precedes upstream minting. A
  `refresh_committing` marker protects the interval between grant persistence
  and provider-handle persistence. Only a completed provider commit publishes
  `refreshed` state, with a unique completed-mint identity in metadata
  annotations. Waiters coalesce against that identity, not bookkeeping changes
  to the resource version.
- Automatic callers recheck live recovery and retry deadlines under both locks.
  A failed mint blocks queued automatic exchanges without disabling scheduled
  worker retries or a separately requested manual rotation.
- Detached refresh tasks complete despite request cancellation, preserving
  replacement refresh tokens returned by the issuer.
- Existing generation/CAS fencing remains active for deletion and
  reconfiguration. An ambiguous rotating-token exchange is parked for recovery
  rather than automatically consuming the grant again.

A crash or lost database-lock session can leave a parked marker. Reconfigure or
reauthorize the refresh grant after investigating its issuer state. Changing a
marker directly is not a supported recovery workflow.

## Focused verification

```shell
cargo test -p openshell-server --features test-support,prebuilt-z3
cargo clippy -p openshell-server --all-targets --features test-support,prebuilt-z3 -- -D warnings
```

The ignored `postgres_refresh_locks_coordinate_independent_replica_sessions` test
runs under `mise run test:rust:postgres` (see `TESTING.md`) and still accepts
`OPENSHELL_REFRESH_TEST_DATABASE_URL` pointing to a disposable PostgreSQL database.
It exercises independent sessions without the local mutex. Do not point this
fixture at an existing deployment database.

### Partial gRPC test services

With `test-support`, import mock server traits and servers from
`openshell_server::test_support::grpc::open_shell_server`. These are generated
from the public protobuf schema with the production message types and RPC paths.
Omitted methods return `UNIMPLEMENTED`, so new RPCs need no edits to unrelated
mocks. The production traits in `openshell_core::proto` still require every
handler.

The [mTLS fixture](../openshell-cli/tests/mtls_integration.rs) implements its
successful responses, and the [streaming fixture](../openshell-cli/tests/sandbox_exec_streaming_integration.rs)
implements only its three exercised RPCs. Streaming overrides return
`tonic::codegen::BoxStream<T>` rather than declaring associated stream types.

## Sandbox identity broker

`openshell.gateway.spiffe_broker` enables gateway-owned SPIFFE Broker API
acquisition over mTLS for shared Kubernetes supervisors and dedicated supervisors
that select `provider_spiffe_identity_source = "gateway"`. The gateway obtains
its own X.509-SVID through the CSI Workload API socket. `GetSandboxProviderAccessToken` accepts an
endpoint-bound configured credential key; sandbox identity comes from the
verified, currently authorized session JWT. The key must equal one of the
gateway's configured keys, including its endpoint owner, once the supervisor's
revision and installation are removed. Provider attachment and profile
configuration determine the endpoint, audience, and scopes. The gateway performs
RFC 7523 or both RFC 8693 exchanges and returns only the final access token.
Its bounded cache is isolated by sandbox generation, credential epoch, provider
revision, the matched configured key and grant, and the subject token, which is
resolved before every lookup so its revocation or rotation also applies to
cached tokens. Concurrent misses for one cache key wait for a single
acquisition, then use its cached token. A token is served until the usual skew
before the earliest of its `expires_in`, its JWT `exp`, and the session,
identity assertion, and subject expiries, and no longer than the default cache lifetime; a
configured cache TTL can only shorten that. The response reports the remaining
lifetime. The session is authorized again around each SPIRE and
token-service call. A cache hit and a fresh token then pass the same final
check: the grant configuration still matches and the session is still
authorized. A fresh token is cached only after that check. Startup validates
the Broker API settings, and gateway state construction builds the
[`openshell-spire`](../openshell-spire/README.md) adapter once and returns a
configuration error when they are invalid. The broker depends only on
[`openshell-core`](../openshell-core/README.md)'s `SandboxIdentityProvider`,
which returns an identity assertion
verified for the requested gateway, sandbox, and audience. With the SPIRE
adapter the assertion is a JWT-SVID; each cache miss
fetches a new SVID and the agent's current JWT bundle. SPIRE attests the referenced Sandbox resource UID and enforces the gateway's
`impersonate-via-spire` authorization for that object.

`openshell_core::token_grant_failure` defines the time limits: SPIRE and
Workload API calls, token-service requests, the gateway's deadline for one
request (including waiting for a concurrent acquisition), and the longer
supervisor deadline that covers connecting to the gateway.

Deployments must enable the SPIFFE Broker endpoint, authorize the gateway
SPIFFE ID and Kubernetes object-reference type, and set the Kubernetes workload
attestor's `access_policy` to `enforced`. The gateway's persisted driver runtime
identity supplies the Sandbox CR UID. SPIRE resolves that reference and matches
its attested selectors against registrations distributed to each selected agent.
The adapter fetches current gateway X.509 credentials and bundles on every
acquisition, allowing rotation without restarting the gateway.

## Application route installation records

Supervisors send complete installed-route snapshots on their authenticated sandbox
session when the attachment/configuration changes and after reconnecting. They
retry an unacknowledged report; acknowledged installations need no periodic
renewal. The gateway checks declarations, configuration-instance and runtime
identity, current session ownership, and the registered app endpoint
under the sandbox mutation guard before acknowledging durable acceptance.

The gateway registers supervisor application endpoints through the authenticated
host assignment stream in the shared topology. It derives the endpoint from the IP
in the host's advertised runtime address and its configured application-listener
port. Runtime and
application listeners must share a reachable IP. The host confirms its bound app
port in its hello. The gateway persists that confirmation with the member's process
identity and listener endpoint. Reconnects of the same process reuse confirmation
for the same configured port, without matching control-connection timestamps.
Changing the process or port requires a new confirmation; assignment delivery
continues while confirmation is unavailable. Acknowledged
installations survive control-stream interruptions. Loopback and link-local backend
IPs, including IPv4-mapped IPv6 forms, are rejected. Supervisor credentials authorize
this address claim; no compute-driver RPC or Kubernetes Pod/Service lookup is
involved. Keep supervisor credentials outside workloads and restrict connectivity
to the intended supervisor network.

The gateway persists the address with the member's process identity and reuses it
on reconnects from that process. A process cannot change its runtime address.
Replacement processes register again. Expired membership records retain their
registration while assignments still charge that member; unused records remain
eligible for normal pool cleanup.

The gateway resolves the assignment from the authenticated sandbox's immutable
ID and runtime generation. A durable `supervisor_application_assignment` lookup
is published and withdrawn atomically with the assignment, including warm
activation. Installation reports contain installed configuration without an
assignment handle. The gateway joins the derived assignment, its ownership term,
the host's acknowledged attachment, and the registered listener. Workload compute
drivers do not participate in supervisor application endpoint registration.

```mermaid
flowchart TB
    subgraph Control[Control plane]
        Host[Shared supervisor host]
        Gateway[Gateway]
        Store[(Gateway DB: registrations, generation-scoped assignments and installations)]
        Consumer[Discovery consumer]
        Host -->|Authenticated host attach, runtime IP and installation reports| Gateway
        Gateway -->|Desired assignments and service configuration| Host
        Gateway <-->|Resolve sandbox ID and generation and validate attachment evidence| Store
        Gateway -->|ServiceDiscovery snapshots and watch| Consumer
    end
    subgraph Data[Data plane]
        Client[Application client]
        Proxy[Ingress proxy]
        Listener[Supervisor app listener]
        Service[Sandbox service]
        Client -->|Application HTTPS| Proxy
        Proxy -->|TLS with service hostname as SNI| Listener
        Listener -->|Sandbox Protocol loopback connector| Service
    end
    Consumer -.->|Configure hostname to registered listener mapping| Proxy
    Host -.->|Same supervisor process| Listener
```

Discovery can rebuild its materialized view from persisted installation and
assignment evidence. Direct Kubernetes resource deletion continues through the
driver's normal lifecycle reconciliation; it does not independently revoke a
supervisor's routes. A full supervisor snapshot resync after lost installation
evidence is not implemented by endpoint registration.

Records use the generic `service-installation:` key without changing sandbox
protobufs. Their lifetime follows the sandbox attachment and ownership generation,
not a serving deadline. A lost control session or stale heartbeat does not revoke
an acknowledged attachment. Explicit stop/deletion, an ownership transition or a
replacement runtime does. Shared publication requires a matching desired
assignment, ownership epoch, and acknowledged ready report. New admission still
requires live member authority. Conditional, bounded cleanup removes obsolete
records without deleting a newer installation.

Owner publication updates the supervisor process identity on the sandbox only
when it changes. The update commits atomically with ownership. A reconnect
checks the sandbox version in that same transaction and leaves it unchanged.
The persisted identity fences the previous process's installation after the
session ends, even if replacement setup fails.

Cleanup retains installation evidence during reversible stop, suspend, and delete
transitions. Those routes remain unpublished until rollback restores the attachment;
a completed transition makes the evidence eligible for collection. A fence write
counter lets recovery skip over versions written solely to record supervisor
identity changes while preserving the latest identity.
Committed lifecycle transitions and rollbacks invalidate discovery for the affected
workspace locally and through authenticated peer notifications, even when the
request disconnects while its lifecycle worker completes.

These records establish neither application health nor external ingress readiness.

PostgreSQL indexes sandbox-label selectors by object type, workspace, sandbox
name and pagination order. The explicit sandbox-key predicate lets prepared
configuration queries select matching endpoints without scanning all service
declarations in the workspace.

## Workspace service discovery

Application ingress, discovery, and supervisor installation reports are
Experimental. The installation-report protocol replaces serving leases and the
persisted installation format. Upgrade gateways, supervisors, and discovery
consumers together; mixed lease/report versions and rollback to lease-based
installations are unsupported. JWT/session authentication is unchanged. See the
[RFC 0017 revision history](../../rfc/0017-sandbox-service-exposure/README.md#revision-history).

Both discovery RPCs require `supervisor_app_listener.enabled = true`. When the
listener is disabled, they return `FAILED_PRECONDITION` without collecting routes
or starting a watch.

`openshell.v1.ServiceDiscovery.GetServiceRouteSnapshot` and `WatchServiceRoutes` expose accepted installations
for one explicit active workspace. They require `sandbox:read` and workspace
user access. Omitted selectors and sandbox principals are rejected. Dedicated
reader grants and cross-workspace scopes are described below.

Each successful response replaces the complete view. Consumers preserve the
returned hostname as TLS SNI and HTTP authority, and remove absent routes.
`expires_at` is a consumer refresh hint, not serving permission. Consumers choose
how long to retain a cached view during discovery errors; an error is not an
empty replacement. Snapshot revisions include freshness hints. Installation
versions change on attachment/backend/declaration replacement and remain stable
across control-session reconnects and unrelated configuration edits.

A per-workspace materialized index compares batched durable version headers and
fetches changed declaration/attachment records across replicas. Publication joins
the installed allowlist with current declarations and authoritative attachment
identity. Editing or deleting one service does not withdraw unrelated services.
Each workspace caches only the global owners, assignments, and reports referenced
by its installations; empty workspaces do not hydrate fleet-wide authority state.
This path does not rebuild policy, provider or settings configuration. Authority
records omit duplicate workload configuration. Storage/synchronization errors
remain errors rather than empty replacements.

The index bounds retained workspaces by a target budget of `16 * auth.discovery.max_workspace_cache_bytes` (including 4 KiB per-slot overhead plus workspace key length), evicting stopped unreferenced slots first, allowing temporary overshoot while all candidates are actively referenced (retrying eviction on refresh, reader release, and idle worker exit), and allowing four concurrent refreshes.
Committed declarations, installation reports, and session changes invalidate
the affected workspace's local index and send coalesced, authenticated workspace
notifications to peer gateways, independently of configuration-push mode.
Policy/provider-only configuration pushes do not invalidate discovery indexes.
Notifications never refanout. A
30-second durable synchronization recovers missed notifications and changes made
outside these publication paths; failures remain errors until synchronization
recovers. Transient errors retain synchronized inputs for an incremental retry;
capacity overflow clears them to release memory. Errors never publish a partial
view. Routine owner heartbeats do not trigger scans. Refresh hints are renewed
from the indexed routes in memory. Watch authorization continues to be checked
separately every second.
Unused workers stop after five seconds and restart on demand. Initial hydration
survives an individual caller's timeout. Requests wait at most ten seconds for a
frame reflecting known invalidations, returning `UNAVAILABLE` until ready.
`gateway.auth.discovery.max_workspace_cache_bytes` defaults to 64 MiB. This
accounts for payloads, labels, version/name indexes, and map overhead across both
workspace records and referenced global authority, including declarations without
installations. Inventory and payload reads enforce the budget while streaming;
overflow fails with `RESOURCE_EXHAUSTED` without publishing a partial snapshot.
The 16-workspace bound limits retained object indexes to 1 GiB at this default;
refreshes use additional bounded temporary storage. The separate 4-MiB limits for
installation payloads and combined snapshots remain in place, without a fixed
installation or route count ceiling.
At most 16 unary requests run concurrently, with four per principal and eight
per explicitly selected workspace. Overflow returns `RESOURCE_EXHAUSTED`;
storage failure, concurrent configuration invalidation, or index readiness
failure returns `UNAVAILABLE`; malformed installation records return `INTERNAL`.
Watches recheck bearer authentication and workspace authorization each second,
use a one-message buffer, and end after one minute or a five-second blocked send.
Each gateway defaults to 128 watches, at most 64 per principal. The eight-snapshot /
16-watch per-workspace limits apply only to explicit single-workspace requests;
finite and all-workspace consumers use caller/global limits independently.
Reconnect and relist on stream termination; revisions are opaque
equality tokens, not resumable cursors or an ordering across gateway replicas.

## Gateway application authentication

Gateway service authentication defaults to disabled, independently of the app
listener. Disabled mode preserves application routing, reserved-looking paths,
and the pre-existing header/cookie policy. CLI `--enable-gateway-service-auth` and
`OPENSHELL_ENABLE_GATEWAY_SERVICE_AUTH` override the TOML setting.

With `[openshell.gateway].enable_gateway_service_auth = true`, gateway-mediated
application HTTP requests and WebSocket upgrades authenticate
through the gateway chain or verified TLS client identity before endpoint lookup,
independently of app-listener enablement. User access requires TCP-forwarding
role/scope policy (`sandbox:write` when enforced) and current workspace membership;
operators retain their platform grant. Internal principals are rejected. Only
explicit local-development unauthenticated access bypasses this gate.

`/auth/services` hosts browser login on an exact control-plane origin allowed by
`[openshell.gateway].service_auth_login_origins`. The empty default disables
browser login without affecting bearer or mTLS application access. The application
origin receives a single-use bootstrap code bound to a browser login nonce, then
a distinct host-only, Secure/HttpOnly session cookie. Shared metadata contains
only credential-driver handles and hashes; the configured credential driver
stores the access token. Login codes expire after two minutes, sessions after
at most ten minutes or token expiry. Every request revalidates the token and
workspace authorization. Session deletion, credential revocation, and redemption
CAS use the shared database. Redemption atomically replaces the pending record
without consuming another session slot. Admission is per authenticated principal:
1,024 sessions and 12 login attempts per rolling minute, enforced in the shared
store. A paginated background reaper retires expired sessions, credential secrets,
and revocations on a ten-second cadence. WebSockets close at session/credential
expiry and check shared revocation state every five seconds with a two-second
check timeout.
The application path consumes standard gateway bearer headers, or authenticates
through a separate `X-OpenShell-Authorization`, browser session, or mTLS identity
while preserving application bearer passthrough and cookies. Gateway headers and
reserved cookies never reach the workload, and workloads cannot set reserved
browser auth cookies. Browser ambient credentials require origin checks for
unsafe methods and WebSocket upgrades. Direct supervisor ingress delegates
application authentication to its ingress provider.

The optional real-Chrome login test uses an isolated profile and local test
credentials. Run it with `OPENSHELL_BROWSER_E2E_CHROME` pointing to Chrome:

```shell
OPENSHELL_BROWSER_E2E_CHROME='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' \
  mise run test:gateway-service-auth:browser
```

## Child sandboxes and `/mcp`

Experimental, behind `experimental_enable_child_sandboxes`. With the setting
off the gateway routes no `/mcp`, builds no MCP connection state, runs no child
sync, refuses a list by parent, and a delete or a provider detach takes no
extra lock and reads nothing extra.

A list by parent names that parent in its reply (`ListSandboxesResponse.parent`),
which a gateway without child sandboxes cannot do, so the CLI uses it to
tell a filtered list from an unfiltered one.

A child records its parent's name and id, copies its parent's latest policy
when it is created, and may use only providers its parent has. Creating a
child, or attaching a provider to one, takes the parent's sandbox key with the
child's (`MutationScope::ChildSandbox`), so the per-parent child limit holds
across replicas. A parent's delete takes the same key and is refused while a
child exists or is still being deleted. A parent's policy commit copies the new
revision into every child; the same pass runs at startup and every 30 seconds.
Detaching a provider from a parent removes it from its children in the same
store write, under the workspace key, so a later attach does not return it to
them and a refused detach changes none of them. Each record is written at the
version that was read, so a child whose delete has started is left alone.
Configuration, readiness and provider token requests all treat a child's
provider as attached only while its parent has it.

`/mcp` (`mcp.rs`) is plain HTTP JSON-RPC. Each tool call is rebuilt as a gRPC
request and sent through the connection's own gRPC stack, so authentication,
authorization, rate limits and interceptors apply as for any caller. A sandbox
caller reaches six methods (create, list, list templates, exec, delete, logs),
only on requests that carry the in-process `McpOrigin` marker, and only for its
own children. A user's request names its workspace in the
`x-openshell-workspace` header, which `openshell mcp serve` sends. Every `/mcp`
request that passes the Origin and protocol-version checks takes one unit of a
counter of its own, with the gRPC rate limit's count and window, before it is
authenticated, and answers 429 when that is used up; each RPC a tool call makes
takes one unit of the gRPC rate limit. A request body must arrive within 30
seconds or the request answers 408. Each tool call the endpoint runs emits one
API Activity event, besides any record of the RPC it invokes; an exec's
arguments are recorded only with `capture_exec_command`.

## Application URL publication

See [Supervisor application listener](../../docs/how-it-works/gateways/configuration.mdx#supervisor-application-listener)
for public URL configuration, response fields, and replay behavior.

Application hostname mode follows `service_hostname_format` for both access
paths. The gateway sends each canonical app hostname in `SandboxServiceRoute`;
URL responses and discovery agree with that installed name. A mode or gateway
name change changes configuration identity, withdrawing old discovery evidence
until the supervisor acknowledges the replacement. Hash inputs and encoding are
shared with gateway-mediated routing in `openshell-core::app_listener`.

Discovery accepts an explicit workspace or the existing all-workspaces selector;
omission fails. Consumers may combine separate workspace watches as query filters.
Workspace users retain role/scope/membership authorization; all-workspaces access
requires platform administration or a dedicated discovery identity.
`gateway.mtls_auth.discovery_enabled` defaults to false. When enabled, verified
client certificates with `OU=discovery` may read snapshots and watches across
all workspaces, using the configured TLS client CA. They never become user/operator
principals, even when discovery authentication is disabled. Active watches recheck
certificate expiry. Certificate issuance and renewal use the same external
management process as operator certificates.

`gateway.auth.discovery.max_watches` (128) and `max_watches_per_principal` (64)
bound concurrent watches per gateway process. Size these for the number of
consumer replicas times their workspace subscriptions. Unary and per-workspace
admission budgets remain independent.

All-workspaces collection includes future active workspaces and omits terminating
ones, without a fixed workspace-count ceiling. Active workspace metadata is
bounded to 4 MiB within the collection deadline. Selected-workspace collection
does not scan unrelated workspaces. Combined snapshots retain the 4-MiB output bound
and ten-second deadline covering setup, collection, and final reauthorization.
Caller/global capacity is reserved before workspace lookups. Watches retain
caller capacity, with tenant-local permits only for single-workspace requests.
Each refresh has the same ten-second deadline. Each workspace scan retains its
4-MiB installation payload bound. Overflow and storage failures are errors, never
partial successful views. A workspace-set change during collection requires a
retry; this is not a cross-resource transactional snapshot.

## Legacy sandbox logging compatibility

`PushSandboxLogs` is deprecated but retains its original wire contract. Authenticated pushes or an accepted legacy supervisor allocate bounded gateway history; ordinary forwarding does not create buffers. An accepted legacy session starts with empty history so watches can subscribe before its first push, including after gateway restart or rollback. Gateway-origin records can join that history immediately. `GetSandboxLogs` and `WatchSandbox` prefer that history before routing to the owning dedicated or shared supervisor. Filtering happens after source selection. An accepted supervisor supporting log retrieval retires existing gateway history and fences late legacy writes; an accepted legacy supervisor reopens ingestion on rollback. Gateway history and supervisor history have separate cursor spaces and are not merged.

The compatibility bus retains up to 2,000 log lines and 50 platform events per sandbox, limited to 1 MiB of encoded records per sandbox and 64 MiB per gateway. It shares records between replay and broadcast, limits concurrent stream readers to 64, rejects records over 32 KiB and reconciles deleted idle histories. Gateway-origin records join existing compatibility histories. Peer gateways route legacy ingestion and reads through the supervisor owner when one is available. With no owner, history remains on the receiving replica; it is not replicated or durable.

Upgrade gateways before supervisors and roll back in reverse order. New supervisors do not use the deprecated ingestion RPC. Follow the [Windows migration](https://github.com/ai-openshell/windows/issues/1) before retiring compatibility support.

## Sandbox logging metrics

Gateway-origin sandbox logs and driver/platform events are forwarded to the owning
supervisor. Supervisor-generated logs stay local to the supervisor. These metrics
describe the bounded forwarding transport, which holds no sandbox history.

| Metric | Type | Meaning |
| --- | --- | --- |
| `openshell_log_forward_submitted_total{kind}` | Counter | Records offered, including enqueue rejections. |
| `openshell_log_forward_submitted_bytes_total{kind}` | Counter | Encoded protobuf event bytes offered. |
| `openshell_log_forward_records_total{kind,outcome,stage,code}` | Counter | Control-stream handoff or forwarding failure outcomes. |
| `openshell_log_forward_sent_bytes_total{kind}` | Counter | Encoded event bytes handed to the supervisor control stream; not a receipt or storage guarantee. |
| `openshell_log_forward_queue_wait_seconds{kind}` | Histogram | Queue wait for dequeued records. |
| `openshell_log_forward_duration_seconds{kind,outcome}` | Histogram | Enqueue-to-terminal duration for attempted deliveries, including queue wait. |
| `openshell_log_forward_queue_depth` | Gauge | Queued records across all sandboxes. |
| `openshell_log_forward_in_flight` | Gauge | Active forwarding attempts. |
| `openshell_log_forward_queue_capacity` | Gauge | Queue capacity, currently 64 records per gateway process. |
| `openshell_log_forward_concurrency_limit` | Gauge | Forwarding concurrency limit, currently 8 per gateway process. |
| `openshell_log_forward_dropped_total{reason}` | Counter | Compatibility counter for rejected or unconfirmed outcomes. Overlaps terminal outcomes. |

`kind` is `log`, `event`, or `other`. `code` is the gRPC status name.
`outcome="sent"` means the owning gateway accepted the record into its supervisor
control-stream queue, its deprecated gateway history, or the provisioning journal. Local compatibility writes use `stage="legacy_buffer"`; remote owner handoffs use `stage="peer"`. It does not confirm supervisor receipt or storage. Records
use the existing authenticated stream without a per-record acknowledgment or
reverse relay. A remote owner is reached through an authenticated gateway-peer
request; its response confirms queue admission only.

`outcome="rejected"` covers validation, unavailable owners, full/closed queues,
and shutdown. `outcome="unconfirmed"` covers peer transport failures, forwarding
timeouts, or cancellation where queue admission may already have happened.
The compatibility drop counter overlaps these failure outcomes. Compare sender
handoffs with supervisor receipt, stored-record, and drop counters; do not add
these overlapping counters as unique lost records.

`stage` identifies `invalid_record`, `owner_lookup`, `peer`, `control_stream`,
`legacy_buffer`, `provisioning_journal`, `journal`, `sandbox_deleted`, `no_owner`, `shutdown`, `oversize`, `not_started`, `queue_full`, `queue_closed`,
`forward_timeout`, or `cancelled`. The compatibility drop counter's `reason`
uses the same stage value for rejected and unconfirmed outcomes.

Pre-session driver events are persisted directly to the provisioning journal.
Database operation metrics classify its calls as
`object_type="sandbox_provisioning_event"`, with operations `journal_append`,
`journal_read`, `journal_pending`, and `journal_ack`.
`openshell_provisioning_journal_events_total{outcome}` counts `retained` and
`duplicate` observations; `openshell_provisioning_journal_trimmed_total` counts
entries removed by append-time retention enforcement.
`openshell_provisioning_journal_handoffs_total{outcome}` counts `synced`, `retry`,
and `database_error` handoff outcomes. A `synced` handoff confirms supervisor
disk persistence, unlike ordinary control-stream forwarding. A platform event
which races with session loss can also reach the journal through the forwarding
pipeline, using `stage="provisioning_journal"`; it is not counted as sent bytes
to a supervisor.

A forwarding failure fraction is:

```promql
sum(rate(openshell_log_forward_records_total{outcome!="sent"}[5m]))
  / clamp_min(sum(rate(openshell_log_forward_records_total[5m])), 0.000001)
```

### Deprecated gateway history

Only `PushSandboxLogs` ingestion creates compatibility buffers. `openshell_gateway_legacy_log_sandboxes` counts retained sandbox histories and `openshell_gateway_legacy_log_buffer_bytes` reports their encoded record bytes, excluding container and broadcast overhead. `openshell_gateway_legacy_log_records_total{kind}` counts retained log/event appends, and `openshell_gateway_legacy_log_reads_total{operation}` counts history/watch reads. `openshell_gateway_legacy_log_push_streams_total` counts opened ingestion streams. `openshell_gateway_legacy_log_dropped_total{reason}` counts oversize records and batch truncation; `openshell_gateway_legacy_log_evictions_total{reason}` counts whole histories evicted for `capacity` or retired on `upgrade`. These counters have no sandbox labels. Gateway buffers are memory-only; supervisor logging metrics describe the separate supervisor-owned path.
