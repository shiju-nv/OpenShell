# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# An IPv6-only k3s cluster, for the conformance and policy-dns-ipv6 suites.
{ ... }:
{
  bases = [ "ubuntu-k3s" ];
  setup.playbooks = [ "ansible/playbooks/k3s-ipv6.yaml" ];
}
