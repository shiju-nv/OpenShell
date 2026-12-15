# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{ dockerBases, podmanBases, ... }:
{
  bases = dockerBases ++ podmanBases;
  setup = {
    playbooks = [ "ansible/playbooks/keycloak.yaml" ];
    inputs.keycloak_realm_file = "../../scripts/keycloak-realm.json";
  };
}
