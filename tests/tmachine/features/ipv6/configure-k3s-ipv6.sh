#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
mkdir -p /etc/rancher/k3s
if [ -f /etc/rancher/k3s/config.yaml ]; then
  exit 0
fi
for _ in $(seq 1 60); do
  addr=$(ip -6 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4, a, "/"); print a[1]}')
  if [ -n "$addr" ]; then
    cat > /etc/rancher/k3s/config.yaml <<EOF
node-ip: $addr
cluster-cidr: fd00:42::/56
service-cidr: fd00:43::/112
flannel-ipv6-masq: true
EOF
    exit 0
  fi
  sleep 0.5
done
echo "timed out waiting for global IPv6 address" >&2
exit 1
