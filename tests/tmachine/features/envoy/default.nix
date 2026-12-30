# SPDX-License-Identifier: Apache-2.0

{ pkgs, tmachineLib, ... }:
let
  inherit (tmachineLib) image;
  envoyGatewayManifest = pkgs.fetchurl {
    url = "https://github.com/envoyproxy/gateway/releases/download/v1.7.2/install.yaml";
    sha256 = "6627713e21afc966d8d1101c190b43864697e21964c20a0258f7b7c614e5b9c1";
  };
  envoyGatewayImages = map image [
    {
      name = "docker.io/envoyproxy/gateway";
      from = "mirror.gcr.io/envoyproxy/gateway";
      tag = "v1.7.2";
      digest = "sha256:62b7313374dde9e3db69896a37b424593a1b70210cfcd04e3535761684308a19";
      hash = {
        aarch64 = "sha256-xwtljqj9MJY3VYI/S0hMH7ezvOQP+ba2fxwnXacO1k4=";
        x86_64 = "sha256-Ocimjmfl5rmuSBc4uEPfWuP4BxTCRi/YbRJU9SiHArU=";
      };
    }
    {
      name = "docker.io/envoyproxy/envoy";
      from = "mirror.gcr.io/envoyproxy/envoy";
      tag = "distroless-v1.37.2";
      digest = "sha256:83e4482fc0519fb53e0b2b98a3d0fa2defbb7e204b7f8824516b9025a589fc4a";
      hash = {
        aarch64 = "sha256-AfKkUabvVF35jieC5Kcf1fUzEiGClzjmfK0GVXsC+h0=";
        x86_64 = "sha256-D69P6L2d2J1tnM5StHBT8Rjh90GkQ9BwDodMlJcQea8=";
      };
    }
  ];

in
{
  name = "envoy";
  k3s = {
    airgapImages = envoyGatewayImages;
    manifests = [ envoyGatewayManifest ];
    namespace = "envoy-gateway-system";
    ready = [ "deployment/envoy-gateway" ];
    files = [
      {
        path = "var/lib/openshell/k3s/envoy-gateway.yaml";
        src = "${../../../support/kube/fixtures/envoy-gateway.yaml}";
      }
    ];
    setup = pkgs.writeText "configure-envoy" ''
      #!/bin/sh
      set -eu
      kubectl wait --for=condition=Established --timeout=120s \
        crd/gatewayclasses.gateway.networking.k8s.io crd/gateways.gateway.networking.k8s.io \
        crd/tlsroutes.gateway.networking.k8s.io crd/envoyproxies.gateway.envoyproxy.io
      kubectl apply -f /var/lib/openshell/k3s/envoy-gateway.yaml
      kubectl wait --for=condition=Accepted gatewayclass/eg --timeout=120s
    '';
  };
}
