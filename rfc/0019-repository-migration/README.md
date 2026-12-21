---
authors:
  - "@drew"
  - "@SDAChess"
state: draft
links:
  - https://github.com/NVIDIA/OpenShell/issues/4425
---

# RFC 0019 - A Smaller Core and a Wider Tent

## Summary

Let's split OpenShell into a smaller core repository and a set of focused
repositories for platforms, packaging, SDKs, and provider integrations. The goal
is to make it easier for new maintainers to own a useful part of OpenShell while
keeping the core small enough to maintain well.

## Motivation

OpenShell covers a lot of ground. Someone who wants to maintain a Kubernetes
integration, a package, or an SDK shouldn't need to take on the whole project.
We want to widen the tent: give those contributors a clear home, ownership, and
room to move.

A smaller core lets its maintainers focus on the runtime and the contracts that
hold the ecosystem together. The surrounding repositories can build communities
with their own expertise, test infrastructure, and release responsibilities.

## Migration status

As of December 17, 2026, this migration is partially implemented:

- Go, Python, and TypeScript SDKs have moved to their own repositories.
- `desktop` contains the Docker, Podman, and VM drivers and shared runtime helpers.
- Native macOS isolation lives in `driver-macos-appsandbox`.
- `packages` contains an installer and Debian and RPM packaging.
- `console` contains the React UI, Go backend, container packaging, and Helm chart.
- `windows` exists as a repository.
- No `providers-<provider>` or `awesome-list` repositories have been created.

Repository creation alone does not mean a component has migrated. The remaining
plan below describes intended ownership and unfinished work.

## Proposal

Organize OpenShell around a core repository and focused ecosystem repositories.
The `openshell` core owns the runtime, CLI, Rust SDK, shared interfaces, and
Kubernetes integration. Go, Python, and TypeScript each get an SDK repository.
The packages repository owns installation and distribution; Windows and desktop
repositories own their platform integrations, with native macOS isolation in
`driver-macos-appsandbox`. Each provider gets a repository for its integration
and tests. A `console` repository holds the web UI and its backend.

The core repository keeps the name `openshell`. All other repository names omit
the `openshell-` prefix.

The proposed repository structure is:

```text
OpenShell repositories
├── openshell             Gateway, supervisor, sandbox, CLI, Rust SDK, shared Rust interfaces, Kubernetes
├── sdk-go                Go SDK
├── sdk-python            Python SDK
├── sdk-typescript        TypeScript SDK
├── packages              install.sh, RPM, DEB, snap, Homebrew tap and formula
├── windows               MSI installer and MXC driver
├── desktop               Docker, Podman, VM, and shared runtime helpers
├── driver-macos-appsandbox Native macOS App Sandbox driver
├── sandbox-kernels       Shared guest kernels for desktop and Kubernetes microVMs
├── console               Web UI and Go backend
├── website               Website build, theme, navigation, and docs assembly
├── providers-<provider>  One repository per provider integration
└── awesome-list          Curated OpenShell resources and examples
```

This gives maintainers a focused area to own while keeping the shared contracts
in core. Each repository is responsible for its releases and compatibility with
the core versions it supports.

### Core: `openshell`

- CLI, built for Linux, Windows, and macOS.
- Gateway, built for Linux, Windows, and macOS.
- Supervisor, built for Linux, Windows, and macOS.
- Linux sandbox runtime, with support for Linux isolation, gVisor, Kata, and
  Firecracker.
- Prover.
- Rust SDK, kept alongside the CLI as the reference client.
- Shared Rust interfaces used by components across repositories.
- Kubernetes compute driver, with support for gVisor, Kata, Firecracker, and runc.
- Helm chart and its publication.
- A compute driver that assembles these components as processes on the host.
  On Linux, use `systemd-nspawn` for launch and isolation.
- Publication of binaries.

The Helm chart and Kubernetes compute driver stay in core. The Kubernetes
operator will live in a separate repository; it is new work outside this
migration.

### SDK repositories

Each other language SDK gets its own repository:

| Repository | Owns and publishes |
| --- | --- |
| `sdk-go` | Go SDK, with its own maintainers, tests, and releases. |
| `sdk-python` | Python SDK, with its own maintainers, tests, and releases. |
| `sdk-typescript` | TypeScript SDK, with its own maintainers, tests, and releases. |

The Rust SDK stays in core as the reference client used by the CLI. Keeping them
together lets changes to the gateway, SDK, and CLI be developed and tested in one
repository. Each other language SDK gets its own repository so maintainers can
own its language-specific tooling and release process.

Core remains the source of truth for the public protobuf definitions. SDK
repositories should generate bindings from a pinned, published version of those
definitions, document which core releases they support, and test against those
releases. Automation should propose updates when core publishes new definitions
so separate repositories do not depend on manual copying to stay in sync.

### Packaging and installation

| Repository | Owns and publishes |
| --- | --- |
| `packages` | The one-line `install.sh` installation path and Homebrew tap; publishes RPM, DEB, and snap packages and the `openshell.rb` formula. |

### Windows: `windows`

- MSI installer and its publication.
- MXC driver and its publication.

### Desktop: `desktop`

- Podman integration.
- Docker integration.
- VM driver and shared container runtime helpers.

Native macOS isolation is maintained separately in `driver-macos-appsandbox`.
Shared guest kernel builds live in `sandbox-kernels`, which serves desktop and
Kubernetes microVMs.

### Console: `console`

The `console` repository holds the React web UI and Go backend, with its own
tests, releases, container image, and Helm chart. It uses the Go SDK to reach
the gateway and documents which core releases it supports.

### Website: `website`

The `website` repository owns the site build, theme, navigation, and documentation
assembly. Documentation content stays with the code in its source repository.

### Provider repositories and ownership

Each provider gets its own `providers-<provider>` repository, such as
`providers-aws`, `providers-google`, `providers-oci`, or `providers-github`.
Each owns its provider integration and test infrastructure suited to that
integration.

Each repository should have named maintainers and own its tests and published
artifacts. Shared Rust interfaces live in core alongside the Rust SDK. Core
maintainers own these shared contracts; integration maintainers own how their
implementation uses them. We need clear compatibility expectations
so users can assemble a working OpenShell without guessing which versions fit.

## Implementation plan

Complete the remaining work in the following areas, preserving history where
practical. The SDK and desktop extractions have already happened; this list is
not a record of the order in which repositories were created:

1. **SDKs.** Keep the extracted Go, Python, and TypeScript SDKs in their existing
   repositories and the Rust SDK and shared Rust interfaces in core. Verify
   pinned protobuf inputs, release automation, compatibility tests, and migration
   guidance against the expectations above.
2. **Packages.** Keep installation and distribution in `packages`, including
   `install.sh`, RPM, DEB, snap, and the Homebrew tap and formula. Validate
   installation and removal against pinned core and desktop inputs before
   retiring any existing installation path.
3. **Core.** Consolidate `openshell` around the CLI, gateway, supervisor, Linux
   sandbox runtime, prover, Rust SDK, shared Rust interfaces, host compute driver,
   and Kubernetes integration. Keep the Helm chart, Kubernetes driver,
   chart publication, and deployment tests in core. Update core builds and
   releases to consume the extracted components where needed, and validate that
   the released pieces work together. Provider integrations remain in place
   until the next phase.
4. **Providers.** Break out provider integrations one at a time into
   `providers-<provider>`, with maintainers, releases, and test
   infrastructure appropriate to each integration.

Before each move, name the maintainers and identify dependencies on the shared
checkout. Each new repository owns its tests, release automation, contribution
guidance, and documented compatibility relationship with core. Update
installation paths, documentation, and contributor skills with each move, and
validate the replacement before retiring its old paths. Keep the extracted
desktop drivers and native macOS driver in their existing repositories.

Continue development of the existing `console`, including its backend, tests,
release automation, and documented compatibility with core.

## Risks

More repositories mean more release and CI coordination. Changes that cross a
boundary may take longer, and an integration can fall behind core. Explicit
ownership, compatibility checks, and a gradual migration should help, but this
only works if the new repositories attract maintainers.

## Alternatives

We could keep the monorepo and delegate ownership through CODEOWNERS and focused
CI. That reduces migration work, but leaves everyone sharing the same repository
and release machinery. We could also split only packaging and integrations
first, then decide whether SDKs and platform drivers benefit from moving.

## Prior art

[RFC 0012](../0012-isolation-backend/README.md) separates compute orchestration,
supervision, and isolation behind contracts. Those boundaries give us a starting
point for deciding what can live outside core.

## Open questions

None
