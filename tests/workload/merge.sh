#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
empty_config=$(mktemp -d)
trap 'rm -rf "$empty_config"' EXIT

for ref in "$@"; do
  # Preserve the published image for this commit on reruns.
  if error=$(docker buildx imagetools inspect --raw "$ref" 2>&1 >/dev/null); then
    echo "Keeping published $ref"
  elif [[ "$error" == *"$ref: not found"* || "$error" == *"manifest unknown"* ]]; then
    docker buildx imagetools create -t "$ref" "$ref-amd64" "$ref-arm64"
  else
    echo "$error" >&2
    exit 1
  fi
  # New GHCR packages may need an owner to set visibility to public.
  docker --config "$empty_config" buildx imagetools inspect --raw "$ref" |
    jq -e '[.manifests[].platform | select(.os == "linux").architecture] |
      contains(["amd64", "arm64"])'
done

# A rerun of an older commit must not move latest backwards.
if [[ ${GITHUB_REF:-} == refs/heads/main ]]; then
  head=$(git ls-remote --exit-code origin refs/heads/main | cut -f1)
  if [[ "$head" == "$GITHUB_SHA" ]]; then
    for ref in "$@"; do
      docker buildx imagetools create -t "${ref%:*}:latest" "$ref"
    done
  fi
fi
