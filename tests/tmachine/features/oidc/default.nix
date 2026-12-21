# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak plus a gateway that signs users in with it, for the oidc-auth
# suite. The gateway's systemd user unit runs mTLS, which no installer in core
# runs, so no core row uses this environment.
args@{ tmachineLib, ... }:
[
  (import ../keycloak.nix args)
  {
    name = "oidc";
    # Only built and used on Docker so far.
    docker = {
      dirs = tmachineLib.homeDirs "home/tmachine/.config/systemd/user/openshell-gateway.service.d";
      files = [
        {
          path = "usr/local/libexec/openshell-test/operator-client-cert";
          src = "${../../fixtures/operator-client-cert.sh}";
          mode = "0755";
        }
        {
          path = "home/tmachine/.config/systemd/user/openshell-gateway.service.d/oidc-operator.conf";
          content = "[Service]\nExecStartPre=/usr/local/libexec/openshell-test/operator-client-cert\n";
          uid = 1000;
          gid = 1000;
        }
        (tmachineLib.gatewayOverrideFile "oidc" (builtins.readFile ./gateway.toml))
        (tmachineLib.testEnvFile "oidc" {
          OPENSHELL_TEST_KEYCLOAK_USER_USERNAME = "user@test";
          OPENSHELL_TEST_KEYCLOAK_USER_PASSWORD = "user";
          OPENSHELL_TEST_KEYCLOAK_USER_B_USERNAME = "user-b@test";
          OPENSHELL_TEST_KEYCLOAK_USER_B_PASSWORD = "user-b";
        })
      ];
    };
  }
]
