# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Caller driver config with volume and bind mounts, for the driver-config
# suite.
{ dockerBases, podmanBases, ... }:
{
  bases = dockerBases ++ podmanBases;
  setup.playbooks = [ "ansible/playbooks/driver-config.yaml" ];
}
