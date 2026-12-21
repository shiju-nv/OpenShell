# SPDX-License-Identifier: Apache-2.0

# A gateway that pushes configuration to supervisors
# (`config_delivery_mode = "push"`), for the conformance family.
{ tmachineLib, ... }:
{
  name = "config-push";
  docker.files = [
    (tmachineLib.gatewayOverrideFile "config-push" ''
      [openshell.gateway]
      config_delivery_mode = "push"
    '')
    (tmachineLib.testEnvFile "config-push" {
      OPENSHELL_TEST_CONFIG_DELIVERY_MODE = "push";
    })
  ];
}
