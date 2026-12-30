# SPDX-License-Identifier: Apache-2.0

{ pkgs, tmachineLib, ... }:
let
  inherit (tmachineLib) image;
  openbaoChart = pkgs.fetchurl {
    url = "https://github.com/openbao/openbao-helm/releases/download/openbao-0.28.3/openbao-0.28.3.tgz";
    sha256 = "8612ab52ca1383b61dbf54c0a40691aaeba2bb9f4e542134c9ad06fce15a907c";
  };

  openbaoImage = image {
    name = "quay.io/openbao/openbao";
    tag = "2.5.4";
    digest = "sha256:436eaf9778cad75507ff70ea26ace30dcbe15606e619ac3823495663d7f7c115";
    hash = {
      aarch64 = "sha256-lkwzrvC/lcsDp0KmUThcSS2oLZX0gWjW12fllDr+rHk=";
      x86_64 = "sha256-ukhQFnnfwtscjpVfxJy3VEVQFPhSLCOaPqZDHOJogas=";
    };
  };

  secrets = pkgs.runCommand "openbao-secrets.yaml" {
    nativeBuildInputs = [
      pkgs.openssl
      pkgs.jq
    ];
  } (builtins.readFile ./generate.sh);
in
[
  {
    name = "openbao-pki";
    k3s = {
      namespace = "openbao";
      manifests = [ secrets ];
      dirs = [
        {
          path = "var/lib/openshell/openbao";
          uid = 100;
          gid = 1000;
          mode = "0700";
        }
      ];
    };
  }
  {
    name = "openbao";
    k3s = {
      airgapImages = [ openbaoImage ];
      namespace = "openbao";
      helmChart = {
        src = openbaoChart;
        releaseName = "openbao";
        valuesFile = ../../../support/kube/fixtures/openbao-values.yaml;
      };
      setup = ./setup.sh;
      files = [
        (tmachineLib.testEnvFile "openbao" {
          OPENSHELL_TEST_VAULT_NAMESPACE = "openbao";
          OPENSHELL_TEST_VAULT_POD = "openbao-0";
        })
      ];
      units = [
        (tmachineLib.unit {
          name = "tmachine-openbao-ready.service";
          requiredBy = [ "tmachine-ready.target" ];
          text = ''
            [Unit]
            Description=Wait for OpenBao to unseal on every boot
            Requires=tmachine-k3s-openbao-setup.service
            After=tmachine-k3s-openbao-setup.service
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            TimeoutStartSec=300
            ExecStart=/usr/local/bin/kubectl -n openbao wait --for=condition=Ready pod/openbao-0 --timeout=300s
          '';
        })
      ];
    };
  }
]
