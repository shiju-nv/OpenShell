# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{ tmachineLib, ... }:
let
  realm = "/etc/openshell-test/keycloak/realm.json";
  local = {
    container = {
      name = "openshell-keycloak";
      image = tmachineLib.image {
        name = "quay.io/keycloak/keycloak";
        tag = "24.0";
        digest = "sha256:f8ade94c1d0ad2f2fa7734a455fee5392764f402c43ca35e9af6bf63a2541dc9";
        hash = {
          aarch64 = "sha256-Fmkj/HYrubOTvavja3zoUWx1qkNO/XPJhK6Rcy74b5Q=";
          x86_64 = "sha256-dUWtdXUREfz3Jf88TplNH8hvoxJ4eJbxjhcJ9yJhg/A=";
        };
      };
      ports = [ "127.0.0.1:8180:8080" ];
      env = {
        KEYCLOAK_ADMIN = "admin";
        KEYCLOAK_ADMIN_PASSWORD = "admin";
      };
      volumes = [ "${realm}:/opt/keycloak/data/import/realm.json:ro" ];
      args = [
        "start-dev"
        "--import-realm"
      ];
      # Succeeds once Keycloak has imported the realm.
      ready = "curl -fsS -o /dev/null --retry 120 --retry-delay 1 --retry-all-errors http://127.0.0.1:8180/realms/openshell/.well-known/openid-configuration";
    };
    files = [
      (
        {
          path = "etc/openshell-test/keycloak/realm.json";
          src = "${../../../scripts/keycloak-realm.json}";
        }
        // tmachineLib.containerFile
      )
      (tmachineLib.testEnvFile "keycloak" {
        OPENSHELL_TEST_KEYCLOAK_ISSUER = "http://127.0.0.1:8180/realms/openshell";
        OPENSHELL_TEST_KEYCLOAK_CLIENT_ID = "openshell-cli";
        OPENSHELL_TEST_KEYCLOAK_USERNAME = "admin@test";
        OPENSHELL_TEST_KEYCLOAK_PASSWORD = "admin";
      })
    ];
  };
in
{
  name = "keycloak";
  docker = local;
  podman = local;
}
