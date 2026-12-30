# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  guestInputs,
  mkLayer,
  unit,
  testEnvFile,
}:
let
  lib = pkgs.lib;
  # A pinned image on the inputs disk for k3s to import.
  airgapImage = image: {
    path = "k3s-airgap-images/${image.name}.zst";
    src = image;
    zstd = true;
  };

  # The k3s base's images, on its inputs disk; k3s imports them from
  # agent/images/ at startup.
  k3sImages = [
    {
      path = "k3s-airgap-images/k3s-airgap-images.tar.zst";
      src = guestInputs.k3sAirgapImages;
    }
  ]
  ++ map airgapImage (
    [
      guestInputs.agentSandboxImage
    ]
    ++ map (release: release.image) (builtins.attrValues guestInputs.agentSandboxReleases)
  );

  baseK3s = mkLayer {
    name = "base-k3s";
    nativeBuildInputs = [
      pkgs.gnutar
      pkgs.gzip
    ];
    extraBuild = ''
      mkdir -p extracted
      tar -xzf "${guestInputs.helmArchive}" -C extracted "${guestInputs.helmArchiveMember}"
    '';
    dirs = map (path: { inherit path; }) [
      "etc/rancher/k3s"
      "var/lib/rancher/k3s/agent/images"
    ];
    files = [
      {
        # Allow 5m for k3s startup, 3m for node readiness, 11m for
        # concurrent rollouts and 10m for setup, plus 1m of slack.
        # Keep the host's GUEST_READY_TIMEOUT above this limit.
        path = "etc/systemd/system/tmachine-ready.target.d/k3s.conf";
        content = "[Unit]\nJobTimeoutSec=30min\n";
      }
      # The gateway runs in a pod, so it reaches test servers on the node by
      # the name sandboxes use (provider-refresh). Pods reach the node at the
      # cni0 bridge address too, k3s's default IPv4 pod network
      # (provider-rotation's wrong-host checks).
      (testEnvFile "k3s" {
        OPENSHELL_TEST_GATEWAY_REMOTE = "1";
        OPENSHELL_TEST_SECOND_HOST_ADDRESS = "10.42.0.1";
      })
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
    }) guestInputs.agentSandboxReleases;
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
        name = "var-lib-rancher-k3s-agent-images.mount";
        text = ''
          [Unit]
          Description=Bind the offline k3s images
          DefaultDependencies=no
          Requires=tmachine-inputs.service
          After=tmachine-inputs.service
          Before=umount.target
          Conflicts=umount.target

          [Mount]
          What=/mnt/tmachine-inputs/k3s-airgap-images
          Where=/var/lib/rancher/k3s/agent/images
          Options=bind,ro
        '';
      })
      (unit {
        name = "k3s.service";
        wantedBy = [ "multi-user.target" ];
        text = ''
          [Unit]
          Description=Lightweight Kubernetes
          Documentation=https://k3s.io
          Wants=network-online.target
          RequiresMountsFor=/var/lib/rancher/k3s/agent/images
          After=network-online.target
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
  inherit
    k3sImages
    baseK3s
    airgapImage
    ;
  # A k3s implementation's cluster fields (apply-feature.nix).
  fixture = import ./k3s-fixture.nix {
    inherit
      pkgs
      unit
      airgapImage
      ;
  };
}
