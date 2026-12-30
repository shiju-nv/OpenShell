#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
empty_config=$(mktemp -d)
trap 'rm -rf "$empty_config"' EXIT

publish_once() {
  local ref=$1 error
  shift
  if error=$(docker buildx imagetools inspect --raw "$ref" 2>&1 >/dev/null); then
    echo "Keeping published $ref"
  elif [[ "$error" == *"$ref: not found"* || "$error" == *"manifest unknown"* ]]; then
    docker buildx imagetools create -t "$ref" "$@"
  else
    echo "$error" >&2
    exit 1
  fi
}

# Publish every index even if the shared package is still private.
sha=$1
shift
failed=0
for input in "$@"; do
  commit="${input%-inputs-*}-$sha"
  publish_once "$commit" "$commit-amd64" "$commit-arm64"
  publish_once "$input" "$commit"
  for ref in "$commit" "$input"; do
    if ! docker --config "$empty_config" buildx imagetools inspect --raw "$ref" |
      jq -e '[.manifests[].platform | select(.os == "linux").architecture] |
        contains(["amd64", "arm64"])'; then
      echo "::error::Cannot read both Linux platforms anonymously at $ref. Check GHCR package visibility is public." >&2
      failed=1
    fi
  done
done
(( failed == 0 )) || exit 1

# A rerun of an older commit must not move latest backwards.
if [[ ${GITHUB_REF:-} == refs/heads/main ]]; then
  head=$(git ls-remote --exit-code origin refs/heads/main | cut -f1)
  if [[ "$head" == "$GITHUB_SHA" ]]; then
    for input in "$@"; do
      prefix=${input%-inputs-*}
      docker buildx imagetools create -t "$prefix-latest" "$prefix-$sha"
    done
  fi
fi
