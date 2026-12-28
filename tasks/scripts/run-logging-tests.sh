#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run against an operator-selected disposable Helm fixture, using testkit's
# current environment contract rather than the removed e2e/rust launcher.
set -euo pipefail

: "${OPENSHELL_TEST_KUBECONFIG:?set the kubeconfig for the test cluster}"
: "${OPENSHELL_TEST_KUBE_NAMESPACE:?set the test release namespace}"
: "${OPENSHELL_TEST_KUBE_RELEASE:?set the test Helm release}"
if [[ "${OPENSHELL_TEST_DISPOSABLE_GATEWAY:-}" != "1" ]]; then
  echo "Logging qualification requires OPENSHELL_TEST_DISPOSABLE_GATEWAY=1" >&2
  exit 2
fi

logging_kill=""
trap '[[ -z "$logging_kill" ]] || rm -f "$logging_kill"' EXIT
case "${1:-}" in
  compatibility)
    cargo nextest run --locked --manifest-path tests/suites/drivers/kubernetes/Cargo.toml \
      --package kubernetes-logging --test-threads 1
    ;;
  recovery)
    if [[ -z "${OPENSHELL_TEST_KILL_CONTAINER:-}" ]]; then
      # A recovery target can be on either node of a local k3d/kind fixture.
      logging_nodes="$(kubectl --kubeconfig "$OPENSHELL_TEST_KUBECONFIG" get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')"
      while IFS= read -r node; do
        case "$node" in k3d-*|kind-*) ;; *) echo "Set OPENSHELL_TEST_KILL_CONTAINER for non-local recovery" >&2; exit 2 ;; esac
      done <<< "$logging_nodes"
      export OPENSHELL_TEST_LOGGING_NODES="$logging_nodes"
      logging_kill="$(mktemp)"
      cat > "$logging_kill" <<'HOOK'
#!/usr/bin/env bash
set -euo pipefail
while IFS= read -r node; do
  if docker exec "$node" ctr -n k8s.io containers info "$1" >/dev/null 2>&1; then
    exec docker exec "$node" ctr -n k8s.io tasks kill --signal SIGKILL "$1"
  fi
done <<< "${OPENSHELL_TEST_LOGGING_NODES:?}"
echo "Container was not found in the selected local cluster" >&2
exit 1
HOOK
      chmod 700 "$logging_kill"
      export OPENSHELL_TEST_KILL_CONTAINER="$logging_kill"
    fi
    cargo nextest run --locked --manifest-path tests/suites/destructive/Cargo.toml \
      --package kubernetes-logging-recovery --test-threads 1
    ;;
  *) echo "usage: $0 compatibility|recovery" >&2; exit 2 ;;
esac
