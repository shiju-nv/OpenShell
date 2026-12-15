<!-- SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# GPU features suite

`tests/workloads.rs` runs each GPU workload in a manifest with
`openshell sandbox create --gpu --from <image> -- <command>` and checks that it
ends as the manifest expects. It needs a gateway whose compute driver can give
a sandbox a GPU. No CI row runs it yet: core's environments have no GPU.

Select such a gateway with `OPENSHELL_GATEWAY` (or make it active), build the
workload images and manifest, and run the suite:

```shell
mise run e2e:workloads:build
source tests/suites/features/gpu/images/.build/latest.env
cargo nextest run --locked --manifest-path tests/suites/features/Cargo.toml \
  --package gpu --no-fail-fast
```

On Kubernetes, the images must be pullable by the cluster: push them to a
registry and point the manifest at those references.

## Workload image contract

Each workload image in `images/` must:

- Use the standard OpenShell sandbox base image as its final-stage base or
  ensure that the requirements for a sandbox image are met.
- Provide a manifest command that runs the workload inside the sandbox image.
- Run the same workload as the image default entrypoint for direct
  container-engine validation.
- Require no network access after the image is pulled.
- Print `OPENSHELL_GPU_WORKLOAD_SUCCESS` only when validation succeeds.
- Print `OPENSHELL_GPU_WORKLOAD_FAILURE` and exit non-zero when validation
  fails.
- Be usable as an OpenShell sandbox image when OpenShell invokes the manifest
  command explicitly.

OpenShell sandbox creation replaces the image entrypoint with the supervisor and
does not run the OCI image `CMD`. E2e tests that use these images through
OpenShell run the command from each manifest entry explicitly.

The test harness is manifest-driven. Each workload entry carries:

- `name`
- `image`
- `command`
- `expect`
- `requirements`

## Images

| Source directory | Image name | Purpose |
| --- | --- | --- |
| `smoke-pass` | `gpu-workload-smoke-pass` | Always succeeds and prints the success marker. |
| `smoke-fail` | `gpu-workload-smoke-fail` | Always fails and prints the failure marker. |
| `cuda-basic` | `gpu-workload-cuda-basic` | Runs CUDA `deviceQuery` and `vectorAdd` validation. |

## Build

Build all workload images:

```shell
mise run e2e:workloads:build
```

Build a subset by source directory name:

```shell
OPENSHELL_GPU_WORKLOAD_IMAGES=smoke-pass,smoke-fail \
mise run e2e:workloads:build
```

The build task uses `tasks/scripts/container-engine.sh`. Set
`CONTAINER_ENGINE=docker` or `CONTAINER_ENGINE=podman` to choose an engine
explicitly. When unset, the helper uses its existing auto-detection behavior.

Local tags use a short SHA-256 fingerprint of the selected workload contexts
and external build inputs. Set `OPENSHELL_GPU_WORKLOAD_IMAGE_TAG=<tag>` to
override the tag.

The task writes the latest build refs to:

```text
tests/suites/features/gpu/images/.build/latest.env
```

The task also writes the local workload manifest that the suite reads:

```text
tests/suites/features/gpu/images/.build/workloads.yaml
```

That local manifest is created by `mise run e2e:workloads:build`. It contains
the full image reference, command, expected outcome, and requirements for each
selected workload. It also records the external build inputs used to produce
the workload images.

Use the env file in later commands:

```shell
source tests/suites/features/gpu/images/.build/latest.env
```

That env file exports `OPENSHELL_TEST_GPU_WORKLOAD_MANIFEST` pointing at the local
manifest. The per-image refs remain available as a convenience for direct
container-engine validation.

## Direct Validation

Validate smoke pass:

```shell
docker run --rm "${OPENSHELL_E2E_GPU_SMOKE_PASS_IMAGE}"
```

Validate smoke fail:

```shell
docker run --rm "${OPENSHELL_E2E_GPU_SMOKE_FAIL_IMAGE}"
```

The smoke fail command should exit non-zero and print
`OPENSHELL_GPU_WORKLOAD_FAILURE`.

Validate CUDA with Docker CDI:

```shell
docker run --rm --device nvidia.com/gpu=all \
  "${OPENSHELL_E2E_GPU_CUDA_WORKLOAD_IMAGE}"
```

Use `podman run` with the same `--device nvidia.com/gpu=all` option on hosts
where Podman CDI is configured.

Direct container-engine validation catches image, CDI, CUDA, and host GPU setup
issues before OpenShell sandbox behavior is involved.

## Manifest-Driven Validation

Build the workload images and manifest with `mise run e2e:workloads:build`
(`CONTAINER_ENGINE=podman` selects Podman). The suite reads the manifest from
`OPENSHELL_TEST_GPU_WORKLOAD_MANIFEST` and fails if it is unset or unreadable.

Each manifest entry supplies the sandbox image and command. The test iterates
all GPU-tagged workload entries, one at a time, and enforces each entry's
declared expectation:

- `expect: pass` requires exit code 0, the Completed phase, and
  `OPENSHELL_GPU_WORKLOAD_SUCCESS`
- `expect: fail` requires a non-zero exit code, the Error phase with that exit
  code, and `OPENSHELL_GPU_WORKLOAD_FAILURE`

The current local manifest includes three workloads:

- `smoke-pass` expected to pass
- `smoke-fail` expected to fail
- `cuda-basic` expected to pass

## External Manifests

External workload catalogs can use the same schema. Point the suite at one
with:

```shell
export OPENSHELL_TEST_GPU_WORKLOAD_MANIFEST=/abs/path/to/workloads.yaml
```

That lets alternate workload manifests use the same suite without
introducing per-workload env vars.
