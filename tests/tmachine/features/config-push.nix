# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# A gateway that pushes configuration to supervisors
# (`config_delivery_mode = "push"`), for the conformance family.
{ dockerBases, ... }:
{
  bases = dockerBases;
  setup.playbooks = [ "ansible/playbooks/config-push.yaml" ];
}
