# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# SPIFFE Workload APIs for the gateway and supervisors, for the
# provider-token-exchange suite. Supervisors reach theirs over loopback,
# which needs Podman's host-network supervisors. The Workload API's Python
# libraries come from the Fedora package-manager layer (packages.nix), which
# the Podman bases have.
{ tmachineLib, ... }:
{
  name = "spiffe";
  podman = {
    # Supervisors reach the Workload API over loopback TCP, which only the
    # Podman driver accepts.
    driverSettings.provider_spiffe_workload_api_socket = "tcp:127.0.0.1:17690";
    dirs = [
      {
        path = "var/lib/openshell-test/spiffe";
        uid = 1000;
        gid = 1000;
      }
    ];
    files = [
      {
        path = "usr/local/libexec/openshell-test/spiffe-workload-api";
        src = "${../../fixtures/spiffe-workload-api.py}";
        mode = "0755";
      }
      {
        path = "etc/systemd/system/openshell-gateway.service.d/spiffe.conf";
        content = "[Service]\nEnvironment=OPENSHELL_GATEWAY_SPIFFE_WORKLOAD_API_SOCKET=/var/lib/openshell-test/spiffe/gateway.sock\n";
      }
      (tmachineLib.testEnvFile "spiffe" {
        OPENSHELL_TEST_SPIFFE_JWKS = "/var/lib/openshell-test/spiffe/jwks.json";
      })
    ];
    units = [
      (tmachineLib.unit {
        name = "openshell-test-spiffe.service";
        wantedBy = [ "multi-user.target" ];
        requiredBy = [ "tmachine-ready.target" ];
        text = builtins.readFile ./openshell-test-spiffe.service;
      })
    ];
  };
}
