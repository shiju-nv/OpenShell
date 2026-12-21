# SPDX-License-Identifier: Apache-2.0

# Caller driver config with volume and bind mounts, for the driver-config
# suite.
_:
let
  local = {
    driverSettings = {
      allow_driver_config = true;
      enable_bind_mounts = true;
      resource_admission.enabled = false;
    };
  };
in
{
  name = "driver-config";
  docker = local;
  podman = local;
}
