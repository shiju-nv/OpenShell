# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }:
let
  path = "var/lib/openshell-test/ocsf";
in
{
  name = "gateway-ocsf";
  k3s = {
    # values-child-sandboxes.yaml mounts this hostPath for the gateway user.
    dirs = [
      {
        inherit path;
        uid = 1000;
        gid = 1000;
        mode = "0755";
      }
    ];
    files = [
      (tmachineLib.testEnvFile "gateway-ocsf" { OPENSHELL_TEST_GATEWAY_OCSF_DIR = "/${path}"; })
    ];
  };
}
