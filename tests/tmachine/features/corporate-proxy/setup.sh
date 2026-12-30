#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd /etc/openshell-test/corporate-proxy
kubectl create namespace openshell --dry-run=client -o yaml | kubectl apply -f -
kubectl -n openshell create secret generic openshell-test-proxy-auth \
  --from-file=proxy-auth=auth --dry-run=client -o yaml | kubectl apply -f -
kubectl -n openshell create configmap openshell-test-proxy-ca \
  --from-file=ca.crt=ca.pem --dry-run=client -o yaml | kubectl apply -f -

# Supervisors use cluster DNS to reach the node by its certificate name.
read -r ip _ <<< "$(kubectl get nodes -o 'jsonpath={.items[0].status.addresses[?(@.type=="InternalIP")].address}')"
test -n "$ip"
kubectl apply -f - <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: coredns-custom
  namespace: kube-system
data:
  openshell-corporate-proxy.server: |
    host.openshell.internal:53 {
        hosts {
            $ip host.openshell.internal
        }
    }
EOF
kubectl -n kube-system rollout restart deployment/coredns
kubectl -n kube-system rollout status deployment/coredns --timeout=180s
