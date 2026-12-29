# SPDX-License-Identifier: Apache-2.0

{ pkgs, tmachineLib, ... }:
let
  image = tmachineLib.image {
    name = "mirror.gcr.io/library/postgres";
    tag = "17.10-alpine3.23";
    digest = "sha256:979c4379dd698aba0b890599a6104e082035f98ef31d9b9291ec22f2b13059ca";
    hash = {
      aarch64 = "sha256-XejmDmR6Hd3UGpm6X/irGeUI+roZxcpFSxo4zhhpTWc=";
      x86_64 = "sha256-kyFVyq2gB49RV2UTdujoXhrbMMq0PY7NaYeFv0j5OdM=";
    };
  };
  # k3s applies manifests without kubectl's --namespace. Its offline image
  # archive has the tag but lacks the multi-architecture index digest.
  manifest = pkgs.runCommand "postgres.yaml" { nativeBuildInputs = [ pkgs.yq-go ]; } ''
    yq '.metadata.namespace = "openshell" |
        (select(.kind == "Deployment") | .spec.template.spec.containers[].image) |= sub("@sha256:.*$", "")' \
      ${../../support/kube/fixtures/postgres.yaml} > "$out"
  '';
in
{
  name = "postgres";
  k3s = {
    namespace = "openshell";
    manifests = [ manifest ];
    airgapImages = [ image ];
    ready = [ "deployment/openshell-e2e-postgres" ];
  };
}
