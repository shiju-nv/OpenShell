#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Keyless-sign the images and charts this run built, then require a valid
# signature on each image at IMAGE_TAG and each chart at CHART_VERSIONS. Image
# digests come from the build archives and chart digests from helm push
# (PUSHED_CHARTS). A tag is verified and never signed, so an artifact this run
# did not build cannot obtain a signature.

REGISTRY="quay.io/ai-openshell"
WORKFLOWS="https://github.com/ai-openshell/openshell/.github/workflows"

# The certificate identity names the workflow file, and any repository can call
# the reusable release-publish.yml. Also require the repository that ran it and,
# for a stable release, the main branch. Consumers verify with the same flags
# from docs/security/verify-image-contents.mdx: change both together.
policy=(--certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-repository ai-openshell/openshell)
case "${RELEASE_CHANNEL}" in
  dev) policy+=(--certificate-identity "${WORKFLOWS}/release-dev.yml@refs/heads/main") ;;
  stable) policy+=(--certificate-identity "${WORKFLOWS}/release-publish.yml@refs/heads/main" --certificate-github-workflow-ref refs/heads/main) ;;
  # cosign matches the regexp unanchored, hence ^...$ and the escaped dots.
  prerelease) policy+=(--certificate-identity-regexp '^https://github\.com/ai-openshell/openshell/\.github/workflows/release-publish\.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+-pre\.[1-9][0-9]*)$') ;;
  *) echo "::error::Unknown RELEASE_CHANNEL '${RELEASE_CHANNEL}'."; exit 1 ;;
esac

# Quay can briefly return 404 for a manifest or signature it just accepted.
retry() { "$@" || { sleep 15; "$@"; } || { sleep 45; "$@"; }; }

read -ra digests <<<"${PUSHED_CHARTS}"
tags=()
for image in ${IMAGE_COMPONENTS:-gateway sandbox supervisor service-router-envoy}; do
  digest="$(tar -xOf "artifacts/images/${image}.tar" index.json | jq -er '.manifests[0].digest')"
  digests+=("${REGISTRY}/${image}@${digest}")
  tags+=("${REGISTRY}/${image}:${IMAGE_TAG}")
done
for version in ${CHART_VERSIONS}; do
  tags+=("${REGISTRY}/charts/openshell:${version}" "${REGISTRY}/charts/openshell-workspace:${version}")
done

for ref in "${digests[@]}"; do
  if [[ ! "${ref}" =~ ^quay\.io/ai-openshell/(gateway|sandbox|supervisor|service-router-envoy|charts/openshell(-workspace)?)@sha256:[0-9a-f]{64}$ ]]; then
    echo "::error::Refusing to sign '${ref}': not a digest in a published repository."
    exit 1
  fi
  # A kept image is another run's build, and a later dev run moves the
  # 0.0.0-dev charts. This run's digest is then not in the registry and stays
  # unsigned; the tag check requires the signature of the run that owns the tag.
  # Only "not found" on the last attempt means missing; any other lookup error
  # fails the run rather than skip a signature.
  if lookup_error="$(retry docker buildx imagetools inspect "${ref}" 2>&1 >/dev/null)"; then
    retry cosign sign --yes "${ref}"
  elif [[ "${lookup_error}" == *"${ref}: not found" ]]; then
    echo "Not signing ${ref}: it is not in the registry."
  else
    echo "::error::Could not check whether ${ref} is in the registry: ${lookup_error##*$'\n'}"
    exit 1
  fi
done

for tag in "${tags[@]}"; do
  if ! retry cosign verify "${policy[@]}" "${tag}" >/dev/null; then
    echo "::error::${tag} has no valid ${RELEASE_CHANNEL} signature. Re-run the failed jobs of the run that published it; another run cannot sign it."
    exit 1
  fi
done
