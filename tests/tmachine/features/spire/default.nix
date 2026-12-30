# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  tmachineLib,
  nodeLocal ? false,
  ...
}:
let
  inherit (tmachineLib) image;
  spireChart = pkgs.fetchurl {
    url = "https://github.com/spiffe/helm-charts-hardened/releases/download/spire-0.30.3/spire-0.30.3.tgz";
    sha256 = "9e52f523dfb755b0d64b245be04d4085b0cff893aa939270a89b78e56ac62f6f";
  };
  spireCrdsChart = pkgs.fetchurl {
    url = "https://github.com/spiffe/helm-charts-hardened/releases/download/spire-crds-0.6.1/spire-crds-0.6.1.tgz";
    sha256 = "ce982e63fc375e392b014fc99e621a55442ab886052413e9bb052f72d66580a8";
  };
  spireImages = map image [
    {
      name = "ghcr.io/spiffe/spire-server";
      tag = "1.15.3";
      digest = "sha256:4082f30d3e0ddc4000a171392c4ea174345ee44d161ee917c70b97b2ecfba141";
      hash = {
        aarch64 = "sha256-yieuIgXDcCKxXmZHbve9mmB5JgCu1tKgAmUpnUhukCU=";
        x86_64 = "sha256-GPKhAfLAemPnvrA/v2VZMFpeZ7Y0farjFhgNWKR7lVk=";
      };
    }
    {
      name = "ghcr.io/spiffe/spire-agent";
      tag = "1.15.3";
      digest = "sha256:41b0dcd8b258a69db9e2768292a060766fb76fd866e4bc925849981ea1b825ff";
      hash = {
        aarch64 = "sha256-YXnzCngrutQhi5x652MOyn5mon3u2qA9Ppl7hI/2Q/o=";
        x86_64 = "sha256-nf6YLQjFtZAvOCvXl00m9u2uWthhuGKcYF1epxXTV64=";
      };
    }
    {
      name = "ghcr.io/spiffe/spire-controller-manager";
      tag = "0.8.0";
      digest = "sha256:19e418e9d7f23fe82cbabccdc3e71861590f69a1fa8451bfdb267d7371b2b73e";
      hash = {
        aarch64 = "sha256-2EtobokPmfILd+biN9KGaaPIQke6u1V4gelbZEMB3Ng=";
        x86_64 = "sha256-fEprF41OElu8TvMaos15ltEywFzgzQ7OwgYugfbyDd8=";
      };
    }
    {
      name = "ghcr.io/spiffe/spiffe-csi-driver";
      tag = "0.2.7";
      digest = "sha256:9dfe4f0caff096164fd921aa7f15319804df2fc0325f1d90bc793ef3256ab1cd";
      hash = {
        aarch64 = "sha256-2H4AjisxKAM8BC25uDGi5T4+PAx7bcNNH2qOnSDNtKs=";
        x86_64 = "sha256-xWVWCA8+4knh1Me1PjGa6qU9dcIADTDG0GpQWJQvStU=";
      };
    }
    {
      name = "registry.k8s.io/sig-storage/csi-node-driver-registrar";
      tag = "v2.15.0";
      digest = "sha256:11f199f6bec47403b03cb49c79a41f445884b213b382582a60710b8c6fdc316a";
      hash = {
        aarch64 = "sha256-C6ncHbAxpHnrZ98Jwz6cV4//nSLCxfvhbq+J2OvpuMM=";
        x86_64 = "sha256-6zCaqVyPAmS1V9E9KoiuKp+9v6oDMj41wve0KzbY1dI=";
      };
    }
    # The post-install hook runs kubectl at the cluster's version (k3s).
    {
      name = "registry.k8s.io/kubectl";
      tag = "v1.33.13";
      digest = "sha256:a179e6c6f0b87263426fe2a793412c422999d55ffb06d7bc069635468aba3324";
      hash = {
        aarch64 = "sha256-PuvyO165Dzm5UNDlNjlqSCvhfiaMAJEUvE8mBsRL9bg=";
        x86_64 = "sha256-fVjOyxum6fyxJkju2XKXdTWYyTxA4S5x71Ify0tuwYM=";
      };
    }
    {
      name = "docker.io/library/busybox";
      from = "mirror.gcr.io/library/busybox";
      tag = "1.37.0-uclibc";
      digest = "sha256:7aa3d3c53cc1ed823c6a5967ebaac87700a5b0766af45ff599dbca3506c8b072";
      hash = {
        aarch64 = "sha256-L2QKZpM0fqjrG4WSV3i8zG7+RRtH9Bkvhqr6ByoBRJU=";
        x86_64 = "sha256-VpQE5Ho3YRLzQqfqGd7Dx2YaorVTBJ+cNlPwG1BBhUw=";
      };
    }
    {
      name = "cgr.dev/chainguard/bash";
      tag = "latest";
      digest = "sha256:90041f375e30f41aa7e0390075d8a69dc61900771d52fa98d63ee5d03d866a58";
      hash = {
        aarch64 = "sha256-FhUEP/lubu3iXfeYtHUpnWa8NGvN0Tso2Gujjl63+No=";
        x86_64 = "sha256-onW+/sIzVDt4iMNdwkAlIBVadiIQOLskLP21kWJ+5CI=";
      };
    }
  ];
  crds = pkgs.runCommand "spire-crds.yaml" { nativeBuildInputs = [ pkgs.kubernetes-helm ]; } ''
    helm template spire-crds ${spireCrdsChart} -n spire --include-crds > "$out"
  '';
in
[
  {
    name = "spire-crds";
    k3s = {
      namespace = "openshell";
      manifests = [
        crds
        ./rbac.yaml
      ];
    };
  }
  {
    name = "spire";
    k3s = {
      airgapImages = spireImages;
      namespace = "spire";
      helmChart = {
        src = spireChart;
        releaseName = "spire";
        valuesFile = ../../../../deploy/helm/openshell/ci/values-spire-broker-stack.yaml;
        # The offline archive provides the pinned bash image under :latest.
        values.spire-agent = {
          fsGroupFix.image.tag = "latest";
          socketAlternate.image.tag = "latest";
        };
      };
      ready = [
        "statefulset/spire-server"
        "daemonset/spire-agent"
        "daemonset/spire-spiffe-csi-driver"
      ];
      files = [
        (tmachineLib.testEnvFile "spire" {
          OPENSHELL_TEST_SPIRE_NAMESPACE = "spire";
          OPENSHELL_TEST_SPIRE_MIN_AGENTS = "1";
        })
        {
          path = "var/lib/openshell/k3s/entry.yaml";
          src = "${./entry.yaml}";
        }
      ];
      setup = pkgs.writeText "register-spire-agents" ''
        #!/bin/sh
        exec kubectl apply -f /var/lib/openshell/k3s/entry.yaml
      '';
    };
  }
]
++ pkgs.lib.optional (!nodeLocal) {
  name = "spire-broker";
  k3s = {
    namespace = "spire";
    manifests = [ ./broker.yaml ];
    setup = pkgs.writeText "wait-spire-broker" ''
      #!/bin/sh
      exec kubectl -n spire wait --for=create service/spire-broker --timeout=60s
    '';
  };
}
