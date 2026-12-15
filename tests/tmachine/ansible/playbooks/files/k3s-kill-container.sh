#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# SIGKILLs the container whose ID is the only argument through the node's
# containerd, so its process can't run any shutdown path. The k3s installers
# stage this as /var/lib/openshell-qualification/disruptions/kill-container
# and publish it to tests as OPENSHELL_TEST_KILL_CONTAINER
# (tests/support/kube/src/shared_supervisor.rs).
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: kill-container CONTAINER_ID" >&2
  exit 2
fi
sudo -n /usr/local/bin/k3s ctr --namespace k8s.io tasks kill --signal SIGKILL "$1"
