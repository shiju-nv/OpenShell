<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# E2E workload images

All workloads share one GHCR package. Always include a tag; there is no
bare `latest`. Standalone runs and tmachine's `none` installer default to:

- `ghcr.io/ai-openshell/openshell/e2e-workloads:python-latest`
- `ghcr.io/ai-openshell/openshell/e2e-workloads:mcp-conformance-latest`

The [workload publisher](../../.github/workflows/publish-workloads.yml) updates
`<name>-latest` from `main` after checking both Linux amd64 and arm64. To pin
a build, replace `latest` with the full 40-character commit SHA.

On standalone Kubernetes, including tmachine's `none` installer, set
`image_pull_policy = "always"` under `[openshell.drivers.kubernetes]` for
both rolling tags. Kubernetes otherwise defaults these tags to `IfNotPresent`
and can reuse an older image on the node. Keep the preloaded image policy
for offline installers.

Set `OPENSHELL_TEST_PYTHON_IMAGE` or `OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE`
to a complete image reference to override the default. Offline tmachine
installers use these overrides to select preloaded `openshell/<name>:dev`
images. For MCP, use the sandbox image and
[host runner](../suites/features/mcp-conformance/README.md#running) from the same build.

In GitHub Actions, `workload-images archive` first tries the immutable
`<name>-inputs-<hash>` tag for each Docker context and its build arguments. The
publisher keeps the first build for those inputs. If the pull fails (including
on a new input hash), CI builds that image from the checkout. Local runs
always build. Both paths save the same `:dev` archives and extract the MCP
host runner from the selected image before the guest starts.

To refresh Node, update the multi-platform digest in the MCP Dockerfile.
Check that `docker.io/library/node:22-bookworm-slim` includes both Linux
amd64 and arm64 with `docker buildx imagetools inspect`.

## Add a suite image

1. Add the image to [images.nix](images.nix) as `e2e-<name>`:

   ```nix
   e2e-sample = {
     context = "tests/suites/features/sample/image";
     override = "OPENSHELL_TEST_SAMPLE_IMAGE";
   };
   ```

   Set `buildArgs` for Docker build arguments.
   `nix run .#workload-images -- archive` saves `images/openshell-e2e-sample-dev.tar`
   under `artifacts/`. The publisher builds both architectures natively.
2. Use `testkit::image_from_env` with `OPENSHELL_TEST_SAMPLE_IMAGE` and
   `ghcr.io/ai-openshell/openshell/e2e-workloads:sample-latest` as the default. Add a
   `checkWorkload` assertion in [checks.nix](../tmachine/checks.nix) to keep
   the Rust constants in sync with Nix. For offline runs,
   add `images = [ (tmachineLib.workload "e2e-sample") ];` to the tmachine environment or feature.
   Docker, Podman and K3s load the selected archives and publish the overrides.
   Their bases already include `e2e-python`. See the
   [MCP feature](../tmachine/features/mcp-conformance.nix) for extra fixtures.

A package admin must make `openshell/e2e-workloads` public once after the
first push and rerun the failed publisher. New workloads share that visibility.

## Python image

`Dockerfile` builds `openshell/e2e-python:dev`, the image E2E tests create
sandboxes from when they need `python3`, curl, git, openssl, or the `sandbox`
user. Build it with `tasks/scripts/e2e-build-workload.sh` and select it with
`export OPENSHELL_TEST_PYTHON_IMAGE=openshell/e2e-python:dev`.

This is not a GPU workload image. Those live in
[`tests/suites/features/gpu/`](../suites/features/gpu/README.md) and
`mise run e2e:workloads:build` builds them.

The venv has `requests` for the `otlp-relay` feature suite; other probe
scripts use only the Python standard library. Test policies allow `python3`
from `/usr/bin`, the uv interpreter under `/sandbox/.uv/python/`, and the
`/sandbox/.venv` in front of it, so keep those paths when changing the image.
