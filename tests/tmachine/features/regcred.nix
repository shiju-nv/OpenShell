# SPDX-License-Identifier: Apache-2.0

# Managed workspace tests check where the driver copies this Secret. They
# never contact the registry.
{ pkgs, ... }:
{
  name = "regcred";
  k3s = {
    namespace = "openshell";
    manifests = [
      (pkgs.writeText "regcred.yaml" ''
        apiVersion: v1
        kind: Secret
        metadata:
          name: e2e-regcred
          namespace: openshell
          labels:
            openshell.ai/sandbox-attachable: "true"
        type: kubernetes.io/dockerconfigjson
        stringData:
          .dockerconfigjson: '{"auths":{"registry.example.test":{"username":"e2e-user","password":"e2e-password","auth":"ZTJlLXVzZXI6ZTJlLXBhc3N3b3Jk"}}}'
      '')
    ];
    setup = pkgs.writeText "wait-regcred" ''
      #!/bin/sh
      exec k3s kubectl -n openshell wait --for=create secret/e2e-regcred --timeout=60s
    '';
  };
}
