# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  guestInputs,
  mkLayer,
  unit,
}:
let
  lib = pkgs.lib;
  # The k3s base's images, on its inputs disk; k3s imports them from
  # agent/images/ at startup.
  k3sImages = [
    {
      path = "k3s-airgap-images/k3s-airgap-images.tar.zst";
      src = guestInputs.k3sAirgapImages;
    }
  ]
  ++
    map
      (image: {
        path = "k3s-airgap-images/${image.name}.zst";
        src = image;
        zstd = true;
      })
      (
        [
          guestInputs.agentSandboxImage
          guestInputs.postgresImage
          guestInputs.openbaoImage
          guestInputs.otlpCollectorImage
        ]
        ++ guestInputs.spireImages
        ++ guestInputs.envoyGatewayImages
        ++ map (release: release.image) (builtins.attrValues guestInputs.agentSandboxReleases)
      );

  baseK3s = mkLayer {
    name = "base-k3s";
    nativeBuildInputs = [
      pkgs.gnutar
      pkgs.gzip
      pkgs.yq-go
    ];
    extraBuild = ''
      mkdir -p extracted
      tar -xzf "${guestInputs.helmArchive}" -C extracted "${guestInputs.helmArchiveMember}"
      # dockerTools.pullImage produces a docker-archive tagged by name:tag without
      # the multi-arch manifest-list index digest; strip the index digest here so
      # kubelet resolves the pre-imported image offline.
      sed -E 's/@sha256:[0-9a-f]+//g' "${../../support/kube/fixtures/postgres.yaml}" > postgres.yaml
      # The same for the SPIRE chart's chainguard/bash, which guest-inputs.nix
      # (spireImages) saves as :latest.
      yq '."spire-agent".fsGroupFix.image.tag = "latest" | ."spire-agent".socketAlternate.image.tag = "latest"' \
        "${../../../deploy/helm/openshell/ci/values-spire-broker-stack.yaml}" > spire-values.yaml
    '';
    dirs = map (path: { inherit path; }) [
      "etc/rancher/k3s"
      "var/lib/rancher/k3s/agent/images"
    ];
    files = [
      {
        path = "usr/local/bin/k3s";
        src = "${guestInputs.k3sBinary}";
        mode = "0755";
      }
      {
        path = "usr/local/bin/helm";
        src = "extracted/${guestInputs.helmArchiveMember}";
        mode = "0755";
      }
      {
        path = "var/lib/openshell/k3s/agent-sandbox.yaml";
        src = "${guestInputs.agentSandboxManifest}";
      }
    ]
    ++ lib.mapAttrsToList (name: release: {
      path = "var/lib/openshell/k3s/agent-sandbox-${name}.yaml";
      src = "${release.manifest}";
    }) guestInputs.agentSandboxReleases
    ++ [
      {
        path = "var/lib/openshell/k3s/openbao.tgz";
        src = "${guestInputs.openbaoChart}";
      }
      {
        path = "var/lib/openshell/k3s/openbao-values.yaml";
        src = "${../../support/kube/fixtures/openbao-values.yaml}";
      }
      {
        path = "var/lib/openshell/k3s/postgres.yaml";
        src = "postgres.yaml";
      }
      {
        path = "var/lib/openshell/k3s/otlp-collector.yaml";
        src = "${../../support/kube/fixtures/otlp-collector.yaml}";
      }
      {
        path = "var/lib/openshell/k3s/envoy-gateway-install.yaml";
        src = "${guestInputs.envoyGatewayManifest}";
      }
      {
        path = "var/lib/openshell/k3s/envoy-gateway.yaml";
        src = "${../../support/kube/fixtures/envoy-gateway.yaml}";
      }
      {
        path = "var/lib/openshell/k3s/spire.tgz";
        src = "${guestInputs.spireChart}";
      }
      {
        path = "var/lib/openshell/k3s/spire-crds.tgz";
        src = "${guestInputs.spireCrdsChart}";
      }
      {
        path = "var/lib/openshell/k3s/spire-values.yaml";
        src = "spire-values.yaml";
      }
    ];
    symlinks = [
      {
        path = "usr/local/bin/kubectl";
        target = "k3s";
      }
      {
        path = "usr/local/bin/crictl";
        target = "k3s";
      }
      {
        path = "usr/local/bin/ctr";
        target = "k3s";
      }
    ];
    units = [
      (unit {
        name = "k3s.service";
        wantedBy = [ "multi-user.target" ];
        text = ''
          [Unit]
          Description=Lightweight Kubernetes
          Documentation=https://k3s.io
          Wants=network-online.target
          Requires=tmachine-inputs.service
          After=network-online.target tmachine-inputs.service
          AssertPathIsMountPoint=/var/lib/rancher/k3s/agent/images
          AssertFileNotEmpty=/var/lib/rancher/k3s/agent/images/k3s-airgap-images.tar.zst

          [Service]
          Type=notify
          KillMode=process
          Delegate=yes
          LimitNOFILE=1048576
          LimitNPROC=infinity
          LimitCORE=infinity
          TasksMax=infinity
          TimeoutStartSec=0
          Restart=always
          RestartSec=5s
          ExecStartPre=-/sbin/modprobe br_netfilter
          ExecStartPre=-/sbin/modprobe overlay
          ExecStart=/usr/local/bin/k3s server --disable=servicelb --disable=traefik

          [Install]
          WantedBy=multi-user.target
        '';
      })
      (unit {
        name = "tmachine-ready-k3s.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Wait for K3s node readiness
          After=k3s.service
          Requires=k3s.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          TimeoutStartSec=180
          ExecStart=/bin/sh -c 'for _ in $(seq 1 60); do /usr/local/bin/k3s kubectl wait --for=condition=Ready node --all --timeout=10s >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1'
        '';
      })
    ];
  };
in
{
  inherit k3sImages baseK3s;
}
