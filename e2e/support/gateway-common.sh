#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Shared helpers for local gateway-backed e2e wrappers. Driver-specific setup,
# cleanup, and runtime behavior stay in the Docker/Podman wrapper scripts.

# E2E traffic is synthetic and must not contribute to product usage metrics.
# Keep an explicit override so telemetry-specific tests can opt back in.
export OPENSHELL_TELEMETRY_ENABLED="${OPENSHELL_TELEMETRY_ENABLED:-false}"

# Resolve a test image override. Repository-only values inherit the caller's
# tag, while tagged and digest-pinned references are already complete.
e2e_image_reference_is_complete() {
  local image=$1
  local last_component="${image##*/}"

  [[ "${image}" == *@* || "${last_component}" == *:* ]]
}

e2e_image_reference_has_digest() {
  [[ "$1" == *@* ]]
}

e2e_resolve_image_reference() {
  local image=$1
  local tag=$2

  if e2e_image_reference_is_complete "${image}"; then
    printf '%s\n' "${image}"
  else
    printf '%s:%s\n' "${image%/}" "${tag}"
  fi
}

e2e_image_reference_repository() {
  local image=$1
  local repository="${image%%@*}"
  local last_component="${repository##*/}"

  if [[ "${last_component}" == *:* ]]; then
    repository="${repository%:*}"
  fi
  printf '%s\n' "${repository}"
}

# Return the registry portion of an image repository. Docker treats the first
# path component as a registry when it contains a dot or colon, or is
# `localhost`; otherwise the image uses the configured/default registry.
e2e_image_reference_registry() {
  local repository
  local first_component

  repository="$(e2e_image_reference_repository "$1")"
  first_component="${repository%%/*}"
  if [[ "${repository}" == */* ]] \
    && { [[ "${first_component}" == *.* ]] || [[ "${first_component}" == *:* ]] || [[ "${first_component}" == "localhost" ]]; }; then
    printf '%s\n' "${first_component}"
  fi
}

# Return the repository path without its registry, suitable for Helm's
# <component>.image.repository values.
e2e_image_reference_repository_path() {
  local repository
  local registry

  repository="$(e2e_image_reference_repository "$1")"
  registry="$(e2e_image_reference_registry "$1")"
  if [ -n "${registry}" ]; then
    printf '%s\n' "${repository#"${registry}"/}"
  else
    printf '%s\n' "${repository}"
  fi
}

e2e_image_reference_tag() {
  local image=$1
  local repository="${image%%@*}"
  local last_component="${repository##*/}"

  if [[ "${image}" == *@* || "${last_component}" != *:* ]]; then
    return 0
  fi
  printf '%s\n' "${last_component##*:}"
}

e2e_image_reference_digest() {
  if [[ "$1" == *@* ]]; then
    printf '%s\n' "${1#*@}"
  fi
}

e2e_endpoint_port() {
  python3 - "$1" <<'PY'
import sys
from urllib.parse import urlparse

parsed = urlparse(sys.argv[1])
print(parsed.port or (443 if parsed.scheme == "https" else 80))
PY
}

e2e_pick_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("",0)); print(s.getsockname()[1]); s.close()'
}

e2e_preserve_mise_dirs() {
  if ! command -v mise >/dev/null 2>&1; then
    return 0
  fi

  if [ -z "${MISE_DATA_DIR:-}" ]; then
    export MISE_DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/mise"
  fi

  if [ -z "${MISE_CACHE_DIR:-}" ]; then
    case "$(uname -s)" in
      Darwin) export MISE_CACHE_DIR="${HOME}/Library/Caches/mise" ;;
      *) export MISE_CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/mise" ;;
    esac
  fi

  if [ -z "${MISE_STATE_DIR:-}" ]; then
    export MISE_STATE_DIR="${XDG_STATE_HOME:-${HOME}/.local/state}/mise"
  fi
}

e2e_align_docker_host_with_cli_context() {
  if [ -n "${DOCKER_HOST:-}" ] || ! command -v docker >/dev/null 2>&1; then
    return 0
  fi

  local endpoint
  endpoint="$(docker context inspect --format '{{ .Endpoints.docker.Host }}' 2>/dev/null || true)"
  if [ -z "${endpoint}" ] || [ "${endpoint}" = "<no value>" ]; then
    return 0
  fi

  export DOCKER_HOST="${endpoint}"
  echo "Using Docker endpoint from active context: ${DOCKER_HOST}"
}

e2e_register_plaintext_gateway() {
  local config_home=$1
  local name=$2
  local endpoint=$3
  local port=$4
  local gateway_config_dir="${config_home}/openshell/gateways/${name}"

  mkdir -p "${gateway_config_dir}"
  cat >"${gateway_config_dir}/metadata.json" <<EOF
{
  "name": "${name}",
  "gateway_endpoint": "${endpoint}",
  "is_remote": false,
  "gateway_port": ${port},
  "auth_mode": "plaintext"
}
EOF
  printf '%s' "${name}" >"${config_home}/openshell/active_gateway"
}

e2e_register_mtls_gateway() {
  local config_home=$1
  local name=$2
  local endpoint=$3
  local port=$4
  local pki_dir=$5
  local oidc_issuer="${6:-}"
  local gateway_config_dir="${config_home}/openshell/gateways/${name}"

  mkdir -p "${gateway_config_dir}/mtls"
  cp "${pki_dir}/ca.crt"         "${gateway_config_dir}/mtls/ca.crt"
  cp "${pki_dir}/client/tls.crt" "${gateway_config_dir}/mtls/tls.crt"
  cp "${pki_dir}/client/tls.key" "${gateway_config_dir}/mtls/tls.key"

  local oidc_line=""
  if [ -n "${oidc_issuer}" ]; then
    oidc_line="$(printf ',\n  "oidc_issuer": "%s"' "${oidc_issuer}")"
  fi

  cat >"${gateway_config_dir}/metadata.json" <<EOF
{
  "name": "${name}",
  "gateway_endpoint": "${endpoint}",
  "is_remote": false,
  "gateway_port": ${port}${oidc_line}
}
EOF
  printf '%s' "${name}" >"${config_home}/openshell/active_gateway"
}

# Import the example provider profiles at platform scope.
#
# OpenShell compiles no provider profile into a binary, so a freshly started
# gateway serves an empty catalog. The e2e suites exercise providers built from
# github, openai, nvidia and the rest, which means the lane has to import them
# first — the same step the upgrade notes give operators.
e2e_import_example_provider_profiles() {
  local cli_bin=$1
  local root=$2

  echo "Importing example provider profiles from ${root}/providers..."
  if ! "${cli_bin}" provider profile import --from "${root}/providers" --global; then
    echo "ERROR: failed to import example provider profiles" >&2
    return 1
  fi
}

e2e_stop_process() {
  local process_pid=$1
  local process_label=$2
  if [ -n "${process_pid}" ] && kill -0 "${process_pid}" 2>/dev/null; then
    echo "Stopping ${process_label} (pid ${process_pid})..."
    kill "${process_pid}" 2>/dev/null || true
    wait "${process_pid}" 2>/dev/null || true
  fi
}
