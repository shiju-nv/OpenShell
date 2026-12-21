#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0

# Skaffold custom build command for the local k3s images. Skaffold runs it from
# the repository root and sets IMAGE to the reference it wants, such as
# localhost/openshell/gateway:<tag>; the last path component names the target.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

name="${IMAGE%:*}"
export IMAGE_TAG="${IMAGE##*:}"
export CONTAINER_ENGINE_TARGET=local-k8s-cluster
# Rebuild a one-line change in seconds instead of minutes.
export CARGO_PROFILE_RELEASE_INCREMENTAL=true
# Keep Skaffold's changing IMAGE_TAG out of the binaries; the chart sets the
# supervisor and sandbox images.
export OPENSHELL_IMAGE_TAG=dev

if [[ "$name" == */* ]]; then
  export IMAGE_REGISTRY="${name%/*}"
else
  # Direct Skaffold runs without a default repository use bare names.
  set -- -t "$IMAGE"
fi
exec "${SCRIPT_DIR}/docker-build-image.sh" "${name##*/}" "$@"
