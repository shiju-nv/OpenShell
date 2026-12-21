# SPDX-License-Identifier: Apache-2.0

# Pinned guest release binaries, manifests, and container images for core's
# tmachine layers (boot, k3s) and the k3s inputs disk; desktop-only pins live
# next to their users (packages.nix, features/*.nix). All inputs are fetched by
# hash so layer assembly and VM boots require no network access. The guest's
# architecture matches the host's.
{ pkgs, isAarch64 }:

let
  pick = choices: if isAarch64 then choices.aarch64 else choices.x86_64;

  # cargo-nextest for the guest, matching the host's version.
  nextestVersion =
    let
      version = "0.9.143";
    in
    assert pkgs.lib.assertMsg (
      pkgs.cargo-nextest.version == version
    ) "the guest cargo-nextest (${version}) must match the host's (${pkgs.cargo-nextest.version})";
    version;
  nextestAsset = pick {
    aarch64 = {
      name = "cargo-nextest-${nextestVersion}-aarch64-unknown-linux-musl.tar.gz";
      sha256 = "0560ce0ce017f368c54b5db86588370fc03b470985490fa81200e62a657dda05";
    };
    x86_64 = {
      name = "cargo-nextest-${nextestVersion}-x86_64-unknown-linux-musl.tar.gz";
      sha256 = "6d891c18105ec2d33f6e441a4f92b7ccab47ba263e22055c8bb66884243f3389";
    };
  };
  cargoNextestArchive = pkgs.fetchurl {
    url = "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${nextestVersion}/${nextestAsset.name}";
    inherit (nextestAsset) sha256;
  };

  dockerArch = pick {
    aarch64 = "arm64";
    x86_64 = "amd64";
  };

  k3sVersion = "1.33.13+k3s2";
  k3sRelease = "https://github.com/k3s-io/k3s/releases/download/v${pkgs.lib.escapeURL k3sVersion}";
  k3sAsset = pick {
    aarch64 = {
      name = "k3s-arm64";
      sha256 = "cf6afb3944f9ecf120fa2837b542479018c08f9ea1d1d181d4a68445e7717a8d";
    };
    x86_64 = {
      name = "k3s";
      sha256 = "1572f0f23bd5a844bd405b71875877aacacc7ab79e279d3d73735654c37c7735";
    };
  };
  k3sAirgapImages = pkgs.fetchurl {
    url = "${k3sRelease}/k3s-airgap-images-${dockerArch}.tar.zst";
    sha256 = pick {
      aarch64 = "47bc05eb1b21f0f76530a927ec5e1c5c2dec457f0190bf423e7be1d49348b5e6";
      x86_64 = "7e59087b6a72e00db45a3bcb4f144114b13eb72dc8947c2b7908a0e1482b42b3";
    };
  };
  k3sBinary = pkgs.fetchurl {
    url = "${k3sRelease}/${k3sAsset.name}";
    inherit (k3sAsset) sha256;
  };

  helmVersion = "4.2.0";
  helmArchive = pkgs.fetchurl {
    url = "https://get.helm.sh/helm-v${helmVersion}-linux-${dockerArch}.tar.gz";
    sha256 = pick {
      aarch64 = "1f8de130dfbd04de64978e7b852a7a547be1404956a366608276d2520b678670";
      x86_64 = "97dbeb971be4ac4b27e3839976d9564c0fb35c6f3b1da89dd1e292d236af4096";
    };
  };

  agentSandboxVersion = "0.5.0";
  agentSandboxManifest = pkgs.fetchurl {
    name = "agent-sandbox-v${agentSandboxVersion}-manifest.yaml";
    url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v${agentSandboxVersion}/manifest.yaml";
    sha256 = "ccfe3649de8b33f0ee0ec635e2c7b40e1c468ad9fde6aac7c7379501327d9c4c";
  };

  # Agent Sandbox releases a k3s installer can pick instead of the v0.5.0
  # baseline (k3sInstaller's `agentSandbox`), staged as
  # agent-sandbox-<name>.yaml with their controller images.
  agentSandboxReleases = {
    # The last release that serves only v1alpha1, for the driver's fallback.
    v1alpha1 = {
      manifest = pkgs.fetchurl {
        name = "agent-sandbox-v0.4.6-manifest.yaml";
        url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v0.4.6/manifest.yaml";
        sha256 = "db8424b2901cef57f71757b5ae5499eda0b6ef0dfd71a50dffeeb44326517967";
      };
      image = image {
        name = "registry.k8s.io/agent-sandbox/agent-sandbox-controller";
        tag = "v0.4.6";
        digest = "sha256:93c28f724f34845fcfbd58818959958fd877f9953698c920add3081f61a54429";
        hash = {
          aarch64 = "sha256-NpCyo8OLLNWJdrK6YVI0HCY1yhcC6Ix5VT1xySYlbLs=";
          x86_64 = "sha256-3n7kyZwjzScLJ3VarPjsf0WiwXTApsyjLfQGhataO4w=";
        };
      };
    };
    # The newest v1 release, also the local development default
    # (tasks/scripts/install-agent-sandbox.sh).
    v1 = {
      manifest = pkgs.fetchurl {
        name = "agent-sandbox-v1.0.3-sandbox.yaml";
        url = "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.3/sandbox.yaml";
        sha256 = "725fafdabe6aac202a89dc57f1cfe0e2e92f3164c8c2bd343fffca52f7039d96";
      };
      image = image {
        name = "registry.k8s.io/agent-sandbox/agent-sandbox-controller";
        tag = "v1.0.3";
        digest = "sha256:8c8f5814c16bd68631af0496a5fa4eb9bedce4d032de88b956130a041d9f438e";
        hash = {
          aarch64 = "sha256-s4vg3NYFzkj2bDw/ntmEwj8BZ4FawhDuNGZhFrQ6DZ0=";
          x86_64 = "sha256-c7XaaOzjCOPC3OM0jrM7Lj8bSwYcBAGYRfijVbPFBeI=";
        };
      };
    };
  };

  openbaoChart = pkgs.fetchurl {
    url = "https://github.com/openbao/openbao-helm/releases/download/openbao-0.28.3/openbao-0.28.3.tgz";
    sha256 = "8612ab52ca1383b61dbf54c0a40691aaeba2bb9f4e542134c9ad06fce15a907c";
  };

  spireChart = pkgs.fetchurl {
    url = "https://github.com/spiffe/helm-charts-hardened/releases/download/spire-0.30.3/spire-0.30.3.tgz";
    sha256 = "9e52f523dfb755b0d64b245be04d4085b0cff893aa939270a89b78e56ac62f6f";
  };
  spireCrdsChart = pkgs.fetchurl {
    url = "https://github.com/spiffe/helm-charts-hardened/releases/download/spire-crds-0.6.1/spire-crds-0.6.1.tgz";
    sha256 = "ce982e63fc375e392b014fc99e621a55442ab886052413e9bb052f72d66580a8";
  };

  # Container images, saved with the reference the guest units and playbooks
  # run them by. `from` pulls the same digest from a mirror instead, such as
  # mirror.gcr.io for Docker Hub images, whose anonymous pulls are throttled.
  image =
    {
      name,
      tag,
      digest,
      hash,
      from ? name,
    }:
    pkgs.dockerTools.pullImage {
      imageName = from;
      imageDigest = digest;
      finalImageName = name;
      finalImageTag = tag;
      os = "linux";
      arch = dockerArch;
      hash = pick hash;
    }
    # The reference the archive is tagged with, which units run it by.
    // {
      ref = "${name}:${tag}";
    };
in
{
  inherit
    agentSandboxManifest
    agentSandboxReleases
    cargoNextestArchive
    helmArchive
    k3sAirgapImages
    k3sBinary
    openbaoChart
    spireChart
    spireCrdsChart
    # For pins kept next to their users (packages.nix, features/*.nix).
    pick
    image
    ;
  helmArchiveMember = "linux-${dockerArch}/helm";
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
  agentSandboxImage = image {
    name = "registry.k8s.io/agent-sandbox/agent-sandbox-controller";
    tag = "v${agentSandboxVersion}";
    digest = "sha256:e99cac42f10cac69cab09a91e59f982c9d525b2933a5f5b7dfd52dae09340aa2";
    hash = {
      aarch64 = "sha256-nj/igp8S+jAsBc3dWUPmnBBn8WRCPXosQXS5vkW0dLk=";
      x86_64 = "sha256-YLdH8IbXWnxqCwpzUmIbRpMioB3Zu9nOKvZUOZjBroM=";
    };
  };
  postgresImage = image {
    name = "mirror.gcr.io/library/postgres";
    tag = "17.10-alpine3.23";
    digest = "sha256:979c4379dd698aba0b890599a6104e082035f98ef31d9b9291ec22f2b13059ca";
    hash = {
      aarch64 = "sha256-XejmDmR6Hd3UGpm6X/irGeUI+roZxcpFSxo4zhhpTWc=";
      x86_64 = "sha256-kyFVyq2gB49RV2UTdujoXhrbMMq0PY7NaYeFv0j5OdM=";
    };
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
  # The OTLP collector the k3s-otlp installer deploys
  # (tests/support/kube/fixtures/otlp-collector.yaml).
  otlpCollectorImage = image {
    name = "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector";
    tag = "0.166.0";
    digest = "sha256:5dfb40297a8da893e4e9b6b98d3ddbdd9082f73611170d6381e355e08b235334";
    hash = {
      aarch64 = "sha256-AoS5RRFoUdwI2f4y5c1M6qcFBzrbx2c7edeaIobbm1k=";
      x86_64 = "sha256-glZA3nfwajR7MmoAqkKTPV+K50BNIdYNHPir7j2kKBg=";
    };
  };
  # The images `helm install` of spireChart runs on the k3s cluster, with the
  # k3s-spire values. The chart refers to chainguard/bash by
  # digest, which a pre-imported image can't satisfy; layers.baseK3s stages
  # values that refer to it by the tag saved here.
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
}
