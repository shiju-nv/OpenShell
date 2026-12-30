#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
env_file=/etc/openshell-test/env.d/vault.env
server=(kubectl -n openbao exec -i openbao-0 --)
# The StatefulSet cannot roll out until we initialize the running server.
kubectl -n openbao wait --for=create pod/openbao-0 --timeout=180s
while true; do
  status=0
  "${server[@]}" bao operator init -status || status=$?
  case $status in
    0) break ;;
    2)
      "${server[@]}" bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json |
        python3 -c 'import json,sys; print("OPENSHELL_TEST_VAULT_TOKEN=" + json.load(sys.stdin)["root_token"])' > "$env_file"
      chown tmachine:tmachine "$env_file"
      break ;;
    *) sleep 2 ;;
  esac
done
kubectl -n openbao wait --for=condition=Ready pod/openbao-0 --timeout=300s
token=$(sed -n 's/^OPENSHELL_TEST_VAULT_TOKEN=//p' "$env_file")
test -n "$token"
bao() { "${server[@]}" env BAO_TOKEN="$token" bao "$@"; }
bao secrets list | grep -q '^secret/' || bao secrets enable -path=secret kv-v2
bao auth list | grep -q '^kubernetes/' || bao auth enable kubernetes
bao write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc \
  kubernetes_ca_cert=@/var/run/secrets/kubernetes.io/serviceaccount/ca.crt
bao policy write openshell-provider-storage - <<'EOF'
path "secret/data/openshell/provider-credentials/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "secret/metadata/openshell/provider-credentials/*" {
  capabilities = ["read", "delete", "list"]
}
EOF
bao write auth/kubernetes/role/openshell-gateway \
  bound_service_account_names=openshell bound_service_account_namespaces=openshell \
  policies=openshell-provider-storage ttl=1h
