# SPDX-License-Identifier: Apache-2.0

# A gateway trusting an additional destination CA whose key the tests read,
# for the additional-ca suite and the Docker driver suite in ai-openshell/desktop.
{ pkgs, tmachineLib, ... }:
{
  name = "additional-ca";
  nativeBuildInputs = [ pkgs.openssl ];
  extraBuild = builtins.readFile ./generate-ca.sh;
  files = [
    {
      path = "etc/openshell-test/additional-ca/ca.pem";
      src = "ca.pem";
    }
    {
      path = "etc/openshell-test/additional-ca/ca-key.pem";
      src = "ca-key.pem";
      mode = "0600";
      uid = 1000;
      gid = 1000;
    }
    (tmachineLib.gatewayOverrideFile "additional-ca" ''
      [openshell.supervisor.network]
      additional_ca_bundle = "/etc/openshell-test/additional-ca/ca.pem"
    '')
    (tmachineLib.testEnvFile "additional-ca" {
      OPENSHELL_TEST_ADDITIONAL_CA_CERT = "/etc/openshell-test/additional-ca/ca.pem";
      OPENSHELL_TEST_ADDITIONAL_CA_KEY = "/etc/openshell-test/additional-ca/ca-key.pem";
    })
  ];
}
