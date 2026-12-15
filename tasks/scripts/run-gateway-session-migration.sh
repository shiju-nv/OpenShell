#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Adapt the local Helm fixture to the testkit Kubernetes environment contract.
set -euo pipefail

migration_kubeconfig="$(mktemp)"
trap 'rm -f "$migration_kubeconfig"' EXIT
kubectl --kubeconfig "${OPENSHELL_E2E_KUBECONFIG:-${KUBECONFIG:?}}" \
  --context "${OPENSHELL_E2E_KUBE_CONTEXT:?}" config view --minify --flatten --raw \
  > "$migration_kubeconfig"

export OPENSHELL_TEST_KUBECONFIG="$migration_kubeconfig"
export OPENSHELL_TEST_KUBE_NAMESPACE="${OPENSHELL_E2E_KUBE_NAMESPACE:?}"
export OPENSHELL_TEST_KUBE_RELEASE="${OPENSHELL_E2E_KUBE_RELEASE:?}"
cargo nextest run --locked --manifest-path tests/suites/features/Cargo.toml \
  --package gateway-session-migration --test-threads 1
