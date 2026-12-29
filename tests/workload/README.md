<!-- SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# E2E workload images

The Python and MCP suites use `ghcr.io/ai-openshell/openshell/e2e-python`
and `ghcr.io/ai-openshell/openshell/e2e-mcp-conformance`, respectively.
For standalone runs and tmachine's `none` installer, Docker and Kubernetes
resolve the defaults to `latest` from `main`. If your branch changes a
Dockerfile, override the image to test your branch's build.
The [workload publisher](../../.github/workflows/publish-workloads.yml) updates
`latest` from `main` after checking both Linux amd64 and arm64. For a
specific build, append `:<full-commit-sha>` to the repository name.

Set `OPENSHELL_TEST_PYTHON_IMAGE` or `OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE`
to a complete image reference to override the default. Offline tmachine
installers use these overrides to select preloaded `openshell/<name>:dev`
images built from the checkout. For MCP, use the sandbox image and
[host runner](../suites/features/mcp-conformance/README.md#running) from the same build.

## Add a suite image

1. Add the image to [images.nix](images.nix) using its exact repository name:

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
   `ghcr.io/ai-openshell/openshell/e2e-sample` as the default. Add a
   `checkWorkload` assertion in [checks.nix](../tmachine/checks.nix) to keep
   the Rust constants in sync with Nix. For offline runs,
   add `images = [ (tmachineLib.workload "e2e-sample") ];` to the tmachine environment or feature.
   Docker, Podman and K3s load the selected archives and publish the overrides.
   Their bases already include `e2e-python`. See the
   [MCP feature](../tmachine/features/mcp-conformance.nix) for extra fixtures.
3. On first publication, a package owner must make the new GHCR package
   public if it starts private. Publication checks both architectures without
   credentials; rerun the failed job after changing visibility.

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
