<!--
SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Protobuf API conventions

This directory defines OpenShell's gRPC contracts. These conventions are the
source of truth for public protobuf API design. Apply them to new APIs and when
changing existing APIs; generated SDK naming follows from these definitions.

## Entity references

- Use `name` for the primary resource targeted by an RPC.
- Use the resource's role for a related resource reference, such as `sandbox`,
  `provider`, `service`, or `rule`.
- Do not append `_name` to a canonical entity reference. Its value is already
  the canonical name. Descriptive values, local map keys, implementation
  labels, and configured registration names that are not entity references may
  retain the suffix. Examples include `display_name`, `file_name`,
  `driver_name`, `runtime_class_name`, `rule_name`, and `middleware_name`.
- Public callers reference entities by canonical name. Keep immutable IDs at
  authentication, persistence, compute-driver, and other internal boundaries.
  The experimental `SandboxParent.id` accompanies the parent's name because
  a name can be reused after a delete. The optional `expected_sandbox_id`
  precondition on delete and exec verifies the authorized, named sandbox.
  It cannot select a target by ID or replace the workspace and name.

For example:

```proto
message GetSandboxRequest {
  openshell.datamodel.v1.WorkspaceSelector workspace_scope = 2;
  string name = 1;
}

message ExposeServiceRequest {
  openshell.datamodel.v1.WorkspaceSelector workspace_scope = 5;
  string sandbox = 1;
  string name = 2;
}
```

`GetSandboxRequest.name` identifies the RPC's primary resource.
`ExposeServiceRequest.sandbox` identifies a related sandbox while `name`
identifies the service being exposed.

## Workspace scope

- Public workspace-scoped requests declare `workspace_scope` before every
  other field. Existing wire field numbers do not need to follow declaration
  order.
- Type `workspace_scope` as
  `openshell.datamodel.v1.WorkspaceSelector`.
- Requests operating in one workspace require a non-empty canonical
  `WorkspaceSelector.workspace`. The `default` workspace is an explicit name,
  not an omitted-value fallback.
- Accept `WorkspaceSelector.all_workspaces` only on collection-list RPCs that
  explicitly document and authorize cross-workspace access. The supported
  public collections are sandboxes, sandbox templates, providers, and
  services. Service-route snapshot/watch discovery also accepts this selector
  with explicit platform discovery authorization.
- Requests whose primary resource is a workspace use `name`, not
  `workspace_scope`.
- Document every request that permits an omitted selector. Current exceptions
  are platform provider-profile scope, authenticated sandbox bootstrap, and
  the experimental requests a sandbox makes for its own children through the
  gateway's `/mcp` endpoint, which act in the sandbox's own workspace.

## Field and message design

- Prefer a dedicated request and response message for each RPC, including
  requests that are currently empty.
- Use `google.protobuf.Timestamp` for absolute time and
  `google.protobuf.Duration` for elapsed time.
- Use optional presence when omitted and explicitly empty values have different
  meanings. Do not infer presence from a protobuf scalar's default value.
- Keep public request fields in semantic reading order. Field numbers preserve
  wire identity and may therefore differ from declaration order.
- Document authorization-sensitive selector variants and omission semantics on
  the containing request.
- Give an RPC that changes gateway state a `*:write` scope and an `audit`
  activity (`create`, `update`, `delete`, or `other`) in its authorization
  option. The gateway refuses to start without one.

## Schema evolution

- Treat field numbers and fully qualified message names as durable wire
  identities.
- When removing or renaming a field, reserve its old number and source name. Do
  not reuse either for a different meaning.
- Review changes against both the public descriptor closure and durable stored
  protobuf closure. The `public_and_durable_schema_inventories_are_complete`
  test in `openshell-server` owns both inventories.
- Regenerate Rust, Python, Go, and TypeScript bindings after contract changes.
  Run `mise run pre-commit`, the affected SDK checks, and relevant server tests
  before submitting the change.

## Supervisor application endpoints

Supervisor application endpoints identify the host and port of an application
listener on a supervisor process. In the shared topology, registration uses the
authenticated `SupervisorHost.Attach` session, independently of the workload
compute driver. The gateway combines the IP in `PoolMember.runtime_address` with
its configured application-listener port. Both listeners must be reachable on
the same IP.
The host hello also confirms the successfully bound application-listener port.
The gateway persists confirmation with the member/process identity and listener
endpoint. The same process may reuse it across control-stream reconnects for the
same configured port. A different process or port needs fresh confirmation. Sandbox
assignment delivery continues while confirmation is unavailable.
Loopback and link-local addresses are rejected, including IPv4-mapped IPv6
forms. Private network addresses remain supported.
The supervisor credential authorizes this address claim; registration does not
resolve Kubernetes Pods or Services. Keep these credentials outside workloads
and restrict supervisor and ingress connectivity to the intended network.

The gateway persists the listener with the member's process identity. A process
cannot change its runtime address on reconnect; replacement processes register
again. Sandbox identity, runtime generation, assignment ownership and installed
declarations determine which services a registered supervisor may advertise.
Dedicated Kubernetes supervisors register after binding their listener using
the existing driver-authenticated bootstrap exchange. `AuthenticateSandboxResponse`
may return an application endpoint observed on the authenticated supervisor Pod.
The gateway binds it to the sandbox's recorded runtime identity, generation and
credential epoch; installation reports still cannot select an address. This
observation happens at registration, never on discovery or routing requests.
Registration retries independently of startup. `IssueSandboxToken` still returns
a token when the optional endpoint write fails; its response metadata includes
`x-openshell-application-endpoint-registered: true` only after registration succeeds.
Dedicated endpoints must match both the Pod's startup listener port and the
current gateway port. Old-port installations are withheld until replacement Pods
register and report their routes.

## Supervisor host protocol

[`supervisor_host.proto`](supervisor_host.proto) is the private stream between
a gateway and the supervisor process it shares among its sandboxes: the
supervisor attaches, the gateway sends complete assignment snapshots, and the
supervisor reports what it hosts. It is a version-locked deployment protocol
served on the gateway listener but authorized only for the gateway-minted
supervisor token (`auth_mode: "supervisor"`). It is not imported by
`openshell.proto`, so SDK generation and
gRPC reflection exclude it; the server's schema inventory test classifies it
explicitly. `RegisterSupervisor` on the same private service is the deferred dedicated warm
supervisor exchange. It accepts only a driver-authenticated physical supervisor
(`auth_mode: "supervisor_registration"`), keeps the response stream pending until
a claim commits, and returns its canonical launch material once. This bootstrap
identity is separate from both sandbox credentials and shared-host tokens.
`SandboxInstanceAssignment.launch_material` carries the existing
JSON sandbox instance registration of `openshell-supervisor-control` and is
marked secret.

## Isolation backend protocol

[`isolation_backend.proto`](isolation_backend.proto) defines backend discovery,
boundary binding, and optional suspend/resume RPCs.
[`sandbox_protocol.proto`](sandbox_protocol.proto) defines typed workload
control, process I/O, and network mediation over the bound boundary. Both are
supervisor-to-backend contracts, not gateway RPCs. Backend authors can generate bindings independently
from these definitions. The negotiated Sandbox Protocol version covers the gRPC
services, typed messages, streaming, and lifecycle semantics.
