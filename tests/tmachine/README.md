# tmachine

`tmachine` runs OpenShell end-to-end tests inside real Ubuntu 24.04 and Fedora 44 QEMU virtual machines on both `x86_64-linux` (KVM) and `aarch64-darwin` (Apple Silicon HVF). Guests boot real distro kernels with `systemd`, `dpkg`/`rpm`, user namespaces, Landlock, seccomp, IPv6, and Fedora SELinux in `Enforcing` mode.

## How it works

A test VM uses a read-only distro disk and up to two writable qcow2 overlays:

| Disk | What's on it | Built by | Cached where |
|---|---|---|---|
| **Base** | Native distro filesystem and first-boot script | Nix, once per distro | Cachix |
| **Install** | Boot, package, runtime and feature layers plus OpenShell | First boot and Ansible | `~/.cache/tmachine/disks/install/` |
| **Session** | Whatever the tests write | The test run | Nowhere: discarded after each run |

### 1. The pieces: Nix-built, mostly shared through Cachix

- **Distro bases (`images.nix`).** A Nix build boots each pinned Ubuntu 24.04 or Fedora 44 cloud image once to provision the test user and first-boot script. After shutdown, `qemu-img convert` flattens the writable overlay into a standalone compressed qcow2. The original partitions, filesystem metadata and package database stay intact. Direct boots use the distro kernel and initrd with the root UUID and, on Fedora, the Btrfs root subvolume.
- **Pinned inputs.** Everything is pinned by hash. `guest-inputs.nix` holds what core's boot and k3s layers use (`cargo-nextest`, k3s and its images, Helm, Agent Sandbox); the Docker debs and Fedora RPMs are in `packages.nix`, and each feature's images are in its own file.
- **File layers (`layers.nix`, `boot.nix`, `runtimes/`, `features/`).** Small `.tar.zst` archives of files written by `scripts/build-layer.py`: one boot layer per distro, one per container runtime's configuration (Docker, k3s, rootful or rootless Podman), and one per feature (Keycloak, OTLP, ...). Every file layer adds a `tmpfiles.d` rule so Fedora relabels its files for SELinux at boot, and each runtime layer writes `/etc/ansible/facts.d/tmachine.fact` naming the container runtime and its socket for the installers.
- **Package-manager layers (`mkPackageLayer` in `packages.nix`).** Pinned packages installed by the distro's own package manager, so their scripts run and the package database lists them: `ubuntuDocker` (Docker's debs) and `fedora` (`git-core`). A Nix build (`run-in-vm.nix`, shared with base extraction) boots the base and boot layers in QEMU; a oneshot unit (`scripts/package-layer.sh`) chroots into an overlay of the root, runs `dpkg -i` or `rpm -U` offline (with `policy-rc.d` on Ubuntu, so services don't start), and saves the overlay's upper directory, the files the install wrote, as the layer. Package databases don't stack, so an environment has at most one, directly after its boot layers. The build fails if the install deletes a file from below, which layers can't express. It reruns only when the base or the packages change.
- **Inputs disks.** Large container images (k3s airgap images, Keycloak, OTLP) ship on a small read-only ext4 disk rather than in the root filesystem: each environment gets one built from its base's images and its layers' `images`. `tmachine-inputs.service` finds the disk by its `tmachine-inputs` virtio serial and mounts it at `/mnt/tmachine-inputs`. The k3s runtime requires a bind mount of `k3s-airgap-images/` where k3s imports images at startup. Inputs disks and the images on them aren't pushed to Cachix: each image is pinned by digest and pulled from its registry, and the disk is built from them in about 13 s, where storing it would add up to a gigabyte to the cache whenever any image changes.

### 2. One environment, one Nix derivation

An environment is a base plus a list of layers, such as `ubuntu-k3s-keycloak`. The plain `ubuntu` and `fedora` environments are the stock distro and the boot layers only, with no runtime or other packages, for testing that installing OpenShell's packages pulls in their dependencies (the stock Fedora image ships Podman). `config.nix` makes each one a derivation, `tmachine-envs.<name>`, which:

1. links the cached distro disk, kernel, initrd, root arguments and optional inputs disk;
2. combines the selected file layers in order into `layers.tar` using `bsdtar`, then adds missing directories and SELinux relabel rules;
3. records SHA-256 digests of these files in `identity`, reusing the distro digests.

`--environment-dir` requires the same files and manifest. Only `inputs.ext4` is optional, and it must be present when listed. Outside `/nix/store`, tmachine also hashes the files themselves before reusing an install disk. Keep the directory stable while a VM uses it.

The derivation doesn't depend on tmachine itself, so editing tmachine doesn't rebuild disks or invalidate install disks. Building it fetches only that environment's base and layers, and its inputs disk's images. The combined archive stays local. Changing a feature never rebuilds the distro disk.

### 3. Running an environment

`nix run .#tmachine -- test <environment> <installer> <testsuite>`:

1. **Setup.** tmachine boots the directory given as `--environment-dir`, or else runs the program named by `TMACHINE_RESOLVE_ENVIRONMENT` with the environment's name and uses the directory it prints; the binary makes no git or Nix calls. The `nix run .#tmachine` and `.#openshell-test-runner` wrappers set it to a script that runs `nix build <repository root>#tmachine-envs.<environment>` (a no-op once built). `nix run .#tmachine -- setup <environment>` prints the directory.
2. **Install.** Boot a writable overlay of the distro disk. Before systemd starts, `scripts/layer-init.sh` verifies the read-only archive against the digest on the kernel command line, extracts it with numeric owners and xattrs, and writes the digest to `/etc/tmachine-layers`. The host checks that marker over SSH before accepting `tmachine-ready.target`. Ansible installs OpenShell, then tmachine powers off and caches the overlay by environment identity, backing path, playbooks, inputs and variables.
3. **Session.** Boot a disposable overlay of the install disk without attaching the archive. With installer `none`, the session boots directly over the distro disk and applies the archive itself. After the marker and readiness checks, run the testsuite or open a shell.

`openshell-test-runner run` does the same through the `Session` API, then copies in a test bundle and runs it.

Ansible `inputs` and `vars` must have distinct names; `ansible_port` is reserved for the SSH forward. The wrappers set `ANSIBLE_CONFIG` to the Ansible tree in the Nix store, whose `ansible.cfg` finds the inventory and roles next to itself; playbooks are store paths. Installers, testsuites and install hooks pass the playbooks two maps of extra-vars: `inputs`, files given as store paths or as paths relative to `TMACHINE_ARTIFACTS` (default `<repository root>/artifacts`), and `vars`, literal values. tmachine resolves every input before booting and fails if one is missing. The wrappers need to run inside the checkout, but not in any particular directory of it.

### 4. Readiness inside the guest

After SSH comes up, tmachine runs `sudo systemctl start tmachine-ready.target`. The guest allows five minutes by default and 30 minutes on k3s for startup, workload rollouts and fixture setup. The host waits up to 30 minutes and 30 seconds for this command. The target is active only once every fixture the environment needs is usable; if it fails, tmachine prints the failed units and their journals.

| Fixture | How it reports ready |
|---|---|
| Docker, rootful Podman | Ordered after `docker.service` / `podman.socket` |
| Rootless Podman | After `user@1000.service`, whose user manager starts `podman.socket` first |
| Keycloak, OTLP on Podman | Podman Quadlet `.image` + `.container` units, with `curl --retry` in `ExecStartPost` |
| Keycloak on Docker | A oneshot service: load, run, `curl --retry` |
| k3s | A unit that waits for the node to report Ready |
| SELinux (Fedora) | `tmachine-selinux-check.service` (`bootFedora`) fails unless SELinux is `Enforcing` with no AVC denials since boot |

### 5. CI

When CI has a Cachix write token, `Build tmachine` compiles `tmachine` and `openshell-test-runner-prebuilt` (the runner without the Rust toolchains) once and pushes them to Cachix. Otherwise jobs build missing tools themselves. Each matrix job then runs `nix build .#openshell-test-runner-prebuilt`, `nix build .#tmachine-envs.<environment>` (only that environment's pieces, plus a local archive) and `openshell-test-runner run --bundle ...`. `setup-nix` pushes everything a job builds to Cachix except the `tmachine-env-` directories, the package-manager layers' builder disks, and container images, the k3s airgap bundle and the inputs disks built from them. Boot smoke rows (`tmachine-boot-smoke` in `branch-e2e.yml`) boot each base the k3s rows don't use (`ubuntu`, `fedora`, `ubuntu-docker-rootful`, `fedora-podman-rootful`, `fedora-podman-rootless`) with installer `none` and the `boot` testsuite, which checks readiness and, on Fedora, SELinux again. Building them pushes their distro bases and package-manager layers to Cachix for `ai-openshell/desktop`, which reads the cache without a token. tmachine uses nixpkgs' headless `qemu_test`, about half the download of the default QEMU.

## Design notes

- **Packages go in package-manager layers, everything else in file layers.** Distro packages are always installed by `dpkg`/`rpm`, never unpacked into a file layer, so their scripts run and the package database is accurate. Package managers rewrite whole shared files (the package database, `/etc/group`), so a package-manager layer is valid only on the exact base and boot layers it was built on, and an environment can have only one; a feature that needs a package adds it to its distro's package-manager layer. File layers must not replace those shared files.
- **Two ways to build a layer.** File layers don't depend on the distro or other layers, so `build-layer.py` writes each tar with Python's `tarfile`: rootless, deterministic, the same on Linux and macOS, never unpacking onto macOS's case-insensitive filesystem. `dockerTools` and nix2container only package Nix store paths, not files on top of a foreign distro root. Package-manager layers need the real tools and the real parent root, so they are built the way Docker and buildah build a layer: run the step in an overlay on the parent and keep the upper directory, here in a VM inside the Nix build.
- **Directories.** `scripts/finish-layers.py` reads the combined tar headers and the distro directory list. It adds root-owned `0755` metadata only for parents missing from both. Adding a child preserves the parent’s permissions and ownership. Declare a directory in `dirs` to set or override its metadata, for example with `homeDirs` under `/home/tmachine`.
- **SELinux labels and other xattrs.** First boot mounts any separate `/home` and `/var` subvolumes before extracting the archive with GNU tar, preserving numeric owners, file capabilities and extended attributes. Upper-layer files get labels at boot from `etc/tmpfiles.d/90-tmachine-layers.conf` (`z` rules), except paths a layer labels itself, such as `container_file_t` fixture files (`layers.containerFile`).

## Reproducibility

Every input is pinned by hash and every build runs offline, so the same commit always builds environments from the same packages, images and files. That doesn't make every output byte-identical: Nix computes store paths from a derivation's inputs, not its output bytes, so two builds of one derivation can differ in bookkeeping such as timestamps without Nix noticing.

| Piece | Byte-identical on rebuild? |
|---|---|
| Fetched inputs (cloud images, debs, RPMs, container images, binaries) | Yes: fixed-output derivations, checked against their pinned hash |
| File layers (`build-layer.py`) | Yes, except layers that generate keys at build time (the additional-CA feature's CA) |
| Inputs disks | Yes: fixed ext4 UUID, hash seed and time |
| Distro bases (`images.nix`) | No: the initial cloud boot writes timestamps and machine-specific state |
| Package-manager layers (`packages.nix`) | No: the package databases record install times, and the layer tar records the build's file times |

The differences are bookkeeping, not contents: two builds of the Fedora package-manager layer differ only in file times and `rpmdb.sqlite`. CI downloads one copy of each piece from Cachix, so every job sees the same bytes; a local rebuild can differ from it.

Nothing relies on byte-identical outputs: an environment records a digest of its boot files in `identity`, and tmachine keys install disks on that digest rather than the store path. Making the distro bases and package-manager layers reproducible too (a fixed clock in their build VMs, normalised tar metadata, dracut's reproducible mode) would let anyone verify Cachix's copies by rebuilding them; it isn't needed for correctness.

## Directory layout

| Path | Purpose |
|---|---|
| `images.nix` | One-time upstream Ubuntu 24.04 / Fedora 44 Cloud initialization into `{vmlinuz, initrd, root-args, rootfs.qcow2, dirs, identity}` |
| `guest-inputs.nix` | Pinned guest artifacts for core's boot and k3s layers (`cargo-nextest`, `k3s`, `helm`, Agent Sandbox) |
| `packages.nix` | `mkPackageLayer`, and the Docker and Fedora package-manager layers with their pinned packages |
| `run-in-vm.nix` | Runs a VM inside a Nix build and collects its output (base extraction, package-manager layers) |
| `layers.nix` | File-layer primitives (`mkLayer`, `unit`, `gatewayOverrideFile`, `testEnvFile`, `homeDirs`, `containerFile`), inputs disks (`mkInputsDisk`), and the wiring of the files below |
| `boot.nix` | Shared boot configuration combined with Ubuntu or Fedora settings, including `tmachine-ready.target` and the inputs disk mount |
| `runtimes/` | One file per container runtime: its base layer (`baseDocker`, `basePodmanRootful`/`basePodmanRootless`, `baseK3s`), and Podman's Quadlet fixture helper and k3s's images; `k3s-fixture.nix` renders a k3s implementation's `kubernetes` block |
| `apply-feature.nix` | `applyFeature`: validates a feature's fields and turns it into layers and images for a base's runtime |
| `features/` | Features, `<feature>.nix` or `<feature>/default.nix` with its config files and scripts beside it: each a declarative attrset built only with `tmachineLib`, saying nothing about which environments use it |
| `lib.nix` | The library the flake exports as `lib.<system>.tmachine`: `mkEnvironment` (applies features to a base, merges their images and install hooks) and `mkTmachine` |
| `flake-module.nix` | The flake-parts module the flake exports as `flakeModules.tmachine`: environments, installers and testsuites as options, over `lib.nix` |
| `config.nix` | Core's use of the library: bases, k3s feature environments, testsuites, and core's `tmachine` / `openshell-test-runner` wrappers |
| `installers.nix` | Core's installers: `none`, `binaries`, and the `k3s*` variants (`k3sInstaller`) |
| `checks.nix` | The `tmachine-layers` and `tmachine-flake-module` flake checks |
| `assemble.nix` | Packages the selected layers with links to the distro and inputs disks |
| `artifacts.nix` | `nix run .#build-artifacts`: builds the installers' inputs into `artifacts/` |
| `scripts/` | `build-layer.py` (PAX tar layer builder), `finish-layers.py` (missing parents and relabel rules), `layer-init.sh` (first-boot extraction), `package-layer.sh` and `check-no-deletions.py` (package-manager layers) |
| `fixtures/` | Guest helper script (`operator-client-cert.sh`) |
| `src/` | Rust `tmachine` crate: QEMU lifecycle, `Session` API, and the installer and testsuite Ansible runner |
| `ansible/` | Installers (`openshell*.yaml`, `gateway.yaml`, `k3s-*.yaml`, `content-guard.yaml`) and the `boot.yaml` and `shell.yaml` testsuites |

## Using tmachine from another repository

Core runs its suites on k3s. Desktop defines its own container environments and features, including `podman-userns`. It runs its driver suites on the Docker and Podman environments using the `binaries` installer.

A repository on [flake-parts](https://flake.parts) imports core's module and lists its environments:

```nix
{
  inputs.openshell.url = "github:ai-openshell/openshell";

  outputs = inputs: inputs.flake-parts.lib.mkFlake { inherit inputs; } {
    systems = [ "x86_64-linux" "aarch64-darwin" ];
    imports = [ inputs.openshell.flakeModules.tmachine ];
    perSystem = { system, ... }: {
      tmachine = {
        environments = {
          ubuntu-docker-rootful-additional-ca = {
            base = "ubuntu-docker-rootful";          # one of core's bases, or a base attrset
            features = [ "additional-ca" ];          # core's features by name, or your own attrsets
          };
          fedora-podman-rootless-otlp = {
            base = "fedora-podman-rootless";
            features = [ "otlp" ];
          };
        };
        installers = [ "binaries" ];             # core's by name, or your own attrsets
        # testsuites default to core's (boot, shell).
        runner.runtimeInputs = [ ];                  # e.g. toolchains, for runs that build test bundles
      };
    };
  };
}
```

The module sets `legacyPackages.tmachine-envs` (which the wrappers build on demand) and `packages.tmachine`, `openshell-test-runner`, `openshell-test-runner-prebuilt` and `openshell-test-matrix`, built with core's nixpkgs. Desktop pulls base layers from core's Cachix and builds its feature layers locally. A feature that can't run on its base, or a misspelled name, fails at evaluation with a message naming it.

For `openshell-test-runner build`, select `guest = inputs.openshell.lib.${system}.tmachine.toolchains."${pkgs.stdenv.hostPlatform.parsed.cpu.name}-musl"` in `perSystem`. Set `tmachine.runner.runtimeEnv = guest.env;` and `tmachine.runner.runtimeInputs = [ (rustToolchain.override { targets = [ guest.target ]; }) ];` using your repository's Rust toolchain.

The module wraps `lib.<system>.tmachine`, which you can also use directly:

| Name | What it is |
|---|---|
| `pkgs` | The nixpkgs core builds with |
| `toolchains` | Core's `x86_64-gnu`, `x86_64-musl`, `aarch64-gnu` and `aarch64-musl` toolchains, plus `aarch64-darwin` on Darwin. Each provides a Rust `target` and `env` for the runner or a `mkShell` dev shell. |
| `bases` | Core's base environments (`ubuntu`, `fedora`, `ubuntu-docker-rootful`, `ubuntu-k3s`, `fedora-podman-rootful`, `fedora-podman-rootless`) |
| `features` | Core's features, by name |
| `tmachineLib` | The helpers features use for their files and images (see "Adding a feature") |
| `mkEnvironment { name, base, features ? [], images ? [], install ? null }` | An environment: a base, features, images and an optional install hook |
| `mkTmachine { environments, installers, testsuites, envsAttr ? "tmachine-envs" }` | The config and the wrappers: `tmachine`, `testRunner` (without toolchains), `mkTestRunner`, and `environments`, the disks by name |
| `installers`, `testsuites` | Core's installers (such as `binaries`, `none`, the k3s ones) and testsuites (`shell`, `boot`), by name |
| `ansible` | Core's Ansible tree, for playbooks: `"${ansible}/playbooks/<playbook>.yaml"` |

Expose its environments as `legacyPackages.<system>.tmachine-envs` (or the `envsAttr` you pass): the wrappers build `<repository root>#tmachine-envs.<environment>` on demand.

- **Use core's features directly** rather than copying them; a combination a feature doesn't support fails when the environment is evaluated, naming the feature and the runtime.
- **Build your own features with core's `tmachineLib`,** so their layers are built with core's nixpkgs like everything else in the environment.
- **Inputs:** stage the installers' inputs (OpenShell's binaries and images) under `<repository root>/artifacts`, or point `TMACHINE_ARTIFACTS` elsewhere; a missing one fails the run. Your own installers are `{ name; playbooks; inputs; vars; }`: playbooks are store paths, `inputs` files (store paths or artifacts-relative paths) and `vars` literal values.
- **One package-manager layer per environment:** a base that has one (`ubuntu-docker-rootful`, the Fedora Podman bases) can't take another. Building one with `mkPackageLayer` boots a VM inside the Nix build, so it needs KVM (or HVF on macOS) in the builder.
- **Caching:** core's CI pushes core's bases and layers (for `x86_64-linux`) to the shared Cachix; inputs disks and container images aren't cached and come from their registries. To use the same exclusions, re-export `lib.cachixPushFilter = inputs.openshell.lib.cachixPushFilter;` and pass the output of `nix eval --raw .#lib.cachixPushFilter` to `cachix-action` as `pushFilter`.

The wrapper keeps a temporary Nix GC root for the selected environment through installation and the session. If you supply `--environment-dir`, keep its files available yourself.

Environment and feature install hooks may share an input or variable name only when they declare the same value.

The Docker, Podman and K3s bases include `e2e-python`. Environments and
features can add [sandbox workloads](../workload/README.md) through `images`:

```nix
images = [ (tmachineLib.workload "e2e-mcp-conformance") ];
```

The installer loads the host-built archives into Docker, the gateway user's
Podman store, or K3s containerd and sets the test image overrides. Files with
`path` and `src` still go on the inputs disk.
An installer with playbooks receives the declared archives and overrides.
The `none` installer runs fixture hooks without resolving workload archives.

## Add a base

For a different machine or cluster setup, follow `ubuntu-k3s` under `bases` in
[config.nix](config.nix). Set `machine` to the distro name, list its boot,
optional package and runtime layers in order, and declare any image inputs.
For a new distro, pin its cloud image in [images.nix](images.nix) and define
its boot layer in [boot.nix](boot.nix). To extend an existing base, add a feature instead.

## Adding a feature

A feature declares what it adds to an environment; the base's runtime decides how. It says nothing about which environments use it: whoever lists environments (core's `config.nix`, or another repository) picks the combinations.

Choose one of two forms. A **universal feature** works on every base, including plain Ubuntu and Fedora:

```nix
{
  name = "timezone";
  files = [ { path = "etc/timezone"; content = "UTC\n"; } ];
}
```

A **runtime-specific feature** provides a complete implementation for each supported runtime (`docker`, `podman`, or `k3s`). Share identical implementations with a Nix binding, as in [Keycloak](features/keycloak/default.nix):

```nix
let
  local = { driverSettings.allow_driver_config = true; };
in
{
  name = "allow-driver-config";
  docker = local;
  podman = local;
}
```

tmachine selects exactly one implementation. This example fails on k3s and plain bases. Only `name` and runtime keys may appear at the top level in this form. There is no inheritance or merging between implementations. See [OTLP](features/otlp/default.nix) for a fixture with Podman and k3s implementations.

Implementation fields go beside `name` for universal features or inside the selected runtime for runtime-specific features. `container` and `driverSettings` are only valid inside `docker` and `podman`. The cluster fields (`namespace` through `helmValues` below) are only valid inside `k3s`, and rely on k3s itself, not just Kubernetes.

| Field | What it adds |
|---|---|
| `files`, `dirs`, `symlinks`, `units`, `nativeBuildInputs`, `extraBuild` | A file layer on any runtime. Each file needs exactly one of `src` or `content` (use `content = "";` for an empty file). `extraBuild` generates files at build time. |
| `images` | A list of `tmachineLib.workload "name"` entries and/or `{ path; src; zstd ? false; }` files for the inputs disk. Use relative destinations without empty, `.` or `..` components. |
| `container` | `{ name; image; ready; ports; env; volumes; args; }`: a Podman Quadlet container (rootful or rootless) or a Docker unit running `docker run`. `image` comes from `tmachineLib.image` and goes on the inputs disk; `ready` is a host command that succeeds once it's usable, which `tmachine-ready.target` waits for |
| `driverSettings` | Requires a feature name matching `^[a-z0-9][a-z0-9-]*$`. Gateway settings for the environment's compute driver, written under `[openshell.drivers.<docker\|podman>]` |
| `namespace`, `manifests` | k3s only. `manifests` go in k3s's auto-apply directory, after a Namespace object for `namespace` if given; fill in values such as the image with `pkgs.replaceVars` (see Keycloak) |
| `helmChart` | k3s only, instead of `manifests`: `{ src; releaseName?; valuesFile?; values?; }`. The Helm controller installs the chart in `namespace`. `values` override `valuesFile`. |
| `ready`, `setup` | k3s only. `ready` lists workloads (`deployment/x`) in `namespace` whose rollout `tmachine-ready.target` waits for; `setup` is a script run once per disk after them (`kubectl` works), which may write `env.d` files |
| `airgapImages` | k3s only. Images from `tmachineLib.image` in the inputs disk's `k3s-airgap-images/`, which k3s imports |
| `helmValues` | k3s only. Values for OpenShell's chart, including gateway settings as `gatewayConfig` (`"openshell.gateway.otlp".endpoint = ...`), in `helm-values.d/<name>.yaml`, which the k3s installer applies before its own values. Helm keeps only the last value at a path, so an environment fails to evaluate when two features set the same path |
| `install` | `{ playbooks; inputs; vars; }`, run at install time, for things built from the commit under test |

1. Add `tests/tmachine/features/<feature>.nix`, or `features/<feature>/default.nix` with its config files and scripts beside it (read them with `builtins.readFile ./<file>`). It's a function of `{ pkgs, tmachineLib, muslTarget, ... }` returning the attrset (or a list of them, as `oidc` adds `keycloak`).
   - Spec helpers for `files` and `units`: `testEnvFile "<name>" { ... }` (publishes `OPENSHELL_TEST_*` variables to tests), `gatewayOverrideFile "<name>" ''<toml>''` (gateway settings that aren't driver settings), `unit { ... }` (systemd units; add `requiredBy = [ "tmachine-ready.target" ]` and make the unit active only once usable), `homeDirs`, `containerFile` (an SELinux label containers can read).
   - Use only `tmachineLib`, so the feature works from another repository as is. Run `git add` on new files so Nix flakes can see them.
2. Core builds `ubuntu-k3s-<feature>` for each feature automatically. Reference the environment in `tests/suites/ci-matrix.yaml`.

### k3s installer prerequisites

Use the environment selected in `tests/suites/ci-matrix.yaml`. Each environment waits for its fixtures before Ansible installs OpenShell.

| Environment | Fixtures | Installers |
|---|---|---|
| `ubuntu-k3s-postgres` | PostgreSQL | `k3s-ha`, `k3s-shared-supervisor-ha`, `k3s-session-migration` |
| `ubuntu-k3s-ipv6-postgres` | IPv6 and PostgreSQL | `k3s-ha` |
| `ubuntu-k3s-regcred` | Image pull Secret | Managed workspaces and naming upgrades |
| `ubuntu-k3s-app-listener-tls` | Wildcard TLS Secret and test CA | App listeners |
| `ubuntu-k3s-envoy` | Listener TLS, Envoy Gateway and GatewayClass | Both `k3s-service-router-envoy` variants |
| `ubuntu-k3s-corporate-proxy` | Node proxy, cluster DNS, credentials and CA | `k3s-corporate-proxy` |
| `ubuntu-k3s-openbao` | OpenBao with persistent storage, static unseal and Kubernetes auth | `k3s-credentials-vault` |
| `ubuntu-k3s-spire` | SPIRE server, agents, CSI driver and Broker Service | `k3s-spire`, `k3s-spire-dedicated` |
| `ubuntu-k3s-spire-additional-ca` | SPIRE and the test CA for HTTPS token refresh at `host.openshell.internal` | `k3s-spire` for `features/provider-token-exchange` |
| `ubuntu-k3s-spire-node-local` | SPIRE without the Broker Service, plus PostgreSQL | `k3s-spire-node-local` |
| `ubuntu-k3s-autoscaling` | PostgreSQL, KEDA, Prometheus and scrape policy | `k3s-autoscaling` |

Anyone with access to cached layers can read the disposable listener, proxy and OpenBao keys. OpenBao generates the root token in the guest on first boot. The service router image and its discovery credentials stay with the installer.

## When a layer isn't enough

Distro packages belong in the distro's package-manager layer (`packages.nix`): add the pinned package and the dependencies the base lacks there. If a feature needs something else to run, use one of:

1. **Boot-time unit in a layer.** Ship the package or script as a file and run it from a oneshot unit with `requiredBy = [ "tmachine-ready.target" ]`. It runs on every boot (session disks are discarded), so keep it fast and idempotent.
2. **Environment `install` hook.** Give a feature an `install = { playbooks = [ ... ]; inputs = { ... }; vars = { ... }; }` (`vars` optional). The playbooks run in a booted VM during the install step and can use `apt`, `dnf` or anything else. The result is cached in the install disk, which is rebuilt whenever the artifacts under test change. There is no cached equivalent for setup layers: work that must run in a VM is redone for each new build under test.

## Add an installer

Follow `binaries` or a `k3sInstaller` variant in [installers.nix](installers.nix).
For k3s, list Helm values in application order and exported variables. Keep
playbooks for build artifacts and steps that depend on install order. Put
pre-install fixtures and their pinned inputs in [features/](features/). Check that
[openshell-k3s.yaml](ansible/playbooks/openshell-k3s.yaml) registers `openshell`.
Publish [service settings](../support/README.md#environment-contract) under
`/etc/openshell-test/env.d/`, one literal `OPENSHELL_TEST_<NAME>=<value>` per line.
Try the combination [without the matrix](../runner/README.md#run-without-the-matrix).

## Docker and Podman environments

For `binaries`, stage a gateway with the Docker and Podman drivers compiled in,
such as `openshelld` from [desktop](https://github.com/ai-openshell/desktop),
at `artifacts/binaries/<gnu target>/openshell-gateway`. The CLI and sandbox
binary go under `artifacts/binaries/<musl target>/`. Use `gatewayOverrideFile`
for gateway drop-ins.
k3s uses Helm values instead.

## Common commands

```shell
# Prepare an environment and print its directory (VMs boot only to build missing distro bases or package-manager layers)
nix run .#tmachine -- setup ubuntu-docker-rootful

# Boot an environment and open an interactive SSH shell (no OpenShell installed)
nix run .#tmachine -- test fedora-podman-rootless none shell

# Run a second VM at the same time on another SSH port (default 2222)
TMACHINE_SSH_PORT=2223 nix run .#tmachine -- test ubuntu-k3s none shell

# Run a testkit suite in a tmachine environment
nix run .#openshell-test-runner -- run \
  --environment ubuntu-k3s --installer k3s \
  --family conformance --package smoke
```
