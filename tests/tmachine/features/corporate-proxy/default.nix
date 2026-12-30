# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# A TLS-intercepting corporate proxy with Basic auth that the gateway's
# driver sends sandbox egress through, for the corporate-proxy suite.
{ pkgs, tmachineLib, ... }:
let
  common = {
    nativeBuildInputs = [ pkgs.openssl ];
    extraBuild = builtins.readFile ./generate-certs.sh;
    dirs = [
      {
        path = "etc/openshell-test/corporate-proxy/private";
        mode = "0700";
      }
    ];
    files = [
      {
        path = "etc/openshell-test/corporate-proxy/ca.pem";
        src = "ca.pem";
      }
      {
        path = "etc/openshell-test/corporate-proxy/proxy-chain.pem";
        src = "proxy-chain.pem";
      }
      {
        path = "etc/openshell-test/corporate-proxy/private/proxy-key.pem";
        src = "proxy-key.pem";
        mode = "0600";
      }
      {
        path = "etc/openshell-test/corporate-proxy/auth";
        content = "proxyuser:proxypass";
      }
      {
        path = "usr/local/libexec/openshell-test/corporate-proxy.py";
        src = "${../../fixtures/corporate-proxy.py}";
        mode = "0755";
      }
      {
        path = "var/log/openshell-test/corporate-proxy.jsonl";
        content = "";
      }
      (tmachineLib.testEnvFile "corporate-proxy" {
        OPENSHELL_TEST_CORPORATE_PROXY_URL = "https://host.openshell.internal:3128";
        OPENSHELL_TEST_CORPORATE_PROXY_CA_CERT = "/etc/openshell-test/corporate-proxy/ca.pem";
        OPENSHELL_TEST_CORPORATE_PROXY_BYPASS_PORT = "39443";
        OPENSHELL_TEST_CORPORATE_PROXY_LOG = "/var/log/openshell-test/corporate-proxy.jsonl";
      })
    ];
    units = [
      (tmachineLib.unit {
        name = "openshell-corporate-proxy.service";
        wantedBy = [ "multi-user.target" ];
        requiredBy = [ "tmachine-ready.target" ];
        text = builtins.readFile ./openshell-corporate-proxy.service;
      })
    ];
  };
  local = common // {
    driverSettings = {
      https_proxy = "https://host.openshell.internal:3128";
      proxy_auth_file = "/etc/openshell-test/corporate-proxy/auth";
      proxy_ca_bundle = "/etc/openshell-test/corporate-proxy/ca.pem";
      no_proxy = "host.openshell.internal:39443";
    };
  };
in
{
  name = "corporate-proxy";
  docker = local;
  podman = local;
  k3s = common // {
    namespace = "kube-system";
    ready = [ "deployment/coredns" ];
    setup = ./setup.sh;
  };
}
