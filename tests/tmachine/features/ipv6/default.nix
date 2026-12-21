# SPDX-License-Identifier: Apache-2.0

# An IPv6-only k3s cluster, for the conformance and policy-dns-ipv6 suites.
{ tmachineLib, ... }:
{
  name = "ipv6";
  k3s = {
    files = [
      {
        path = "usr/local/libexec/openshell-test/configure-k3s-ipv6.sh";
        content = builtins.readFile ./configure-k3s-ipv6.sh;
        mode = "0755";
      }
    ];
    units = [
      (tmachineLib.unit {
        name = "tmachine-k3s-ipv6-config.service";
        requiredBy = [ "k3s.service" ];
        text = builtins.readFile ./tmachine-k3s-ipv6-config.service;
      })
    ];
  };
}
