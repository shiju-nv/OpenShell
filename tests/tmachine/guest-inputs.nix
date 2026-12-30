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
    # For pins kept next to their users (packages.nix, features/*.nix).
    pick
    image
    ;
  helmArchiveMember = "linux-${dockerArch}/helm";
  agentSandboxImage = image {
    name = "registry.k8s.io/agent-sandbox/agent-sandbox-controller";
    tag = "v${agentSandboxVersion}";
    digest = "sha256:e99cac42f10cac69cab09a91e59f982c9d525b2933a5f5b7dfd52dae09340aa2";
    hash = {
      aarch64 = "sha256-nj/igp8S+jAsBc3dWUPmnBBn8WRCPXosQXS5vkW0dLk=";
      x86_64 = "sha256-YLdH8IbXWnxqCwpzUmIbRpMioB3Zu9nOKvZUOZjBroM=";
    };
  };
}
