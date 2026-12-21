# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  guestInputs,
  mkLayer,
  unit,
  testEnvFile,
}:
let
  inputsMountScript = ''
    #!/bin/sh
    set -eu
    if [ "$(cat /sys/block/vdb/serial)" = tmachine-layers ]; then exit 0; fi
    mkdir -p /mnt/tmachine-inputs
    if ! mountpoint -q /mnt/tmachine-inputs; then
      if [ -d /sys/fs/selinux ]; then
        mount -t ext4 -o ro,context=system_u:object_r:usr_t:s0 /dev/vdb /mnt/tmachine-inputs
      else
        mount -t ext4 -o ro /dev/vdb /mnt/tmachine-inputs
      fi
    fi
    if [ -d /mnt/tmachine-inputs/k3s-airgap-images ]; then
      mkdir -p /var/lib/rancher/k3s/agent/images
      if ! mountpoint -q /var/lib/rancher/k3s/agent/images; then
        mount --bind /mnt/tmachine-inputs/k3s-airgap-images /var/lib/rancher/k3s/agent/images
      fi
    fi
  '';

  common = {
    nativeBuildInputs = [
      pkgs.gnutar
      pkgs.gzip
    ];
    extraBuild = ''
      mkdir -p extracted
      tar -xzf "${guestInputs.cargoNextestArchive}" -C extracted cargo-nextest
    '';
    # Empty directories upper layers and installers write into.
    dirs = map (path: { inherit path; }) [
      "etc/openshell-test"
      "etc/openshell-test/env.d"
      "etc/openshell-test/gateway-overrides.d"
      "etc/systemd/system/systemd-sysusers.service.d"
      "etc/systemd/system/tmachine-ready.target.d"
      "etc/systemd/system/tmachine-ready.target.requires"
      "mnt/tmachine-inputs"
      "usr/local/libexec"
      "usr/local/libexec/openshell-test"
    ];
    files = [
      {
        path = "etc/cloud/cloud-init.disabled";
        content = "";
      }
      {
        path = "etc/hostname";
        content = "tmachine\n";
      }
      {
        path = "etc/systemd/system/systemd-sysusers.service.d/always.conf";
        content = "[Unit]\nConditionNeedsUpdate=\n";
      }
      {
        path = "usr/local/libexec/openshell-test/mount-inputs.sh";
        content = inputsMountScript;
        mode = "0755";
      }
      {
        path = "usr/local/bin/cargo-nextest";
        src = "extracted/cargo-nextest";
        mode = "0755";
      }
      # Every guest is thrown away after its run, so destructive tests may
      # change its gateway; see testkit::require_disposable_gateway.
      (testEnvFile "disposable" {
        OPENSHELL_TEST_DISPOSABLE_GATEWAY = "1";
      })
    ];
    units = [
      (unit {
        name = "tmachine-inputs.service";
        text = ''
          [Unit]
          Description=Mount OpenShell tmachine read-only inputs disk
          ConditionPathExists=/dev/vdb
          After=local-fs.target
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/usr/local/libexec/openshell-test/mount-inputs.sh
        '';
      })
      (unit {
        name = "tmachine-ready.target";
        wantedBy = [ "multi-user.target" ];
        text = ''
          [Unit]
          Description=OpenShell tmachine guest readiness target
          After=network-online.target tmachine-inputs.service
          Wants=tmachine-inputs.service
          JobTimeoutSec=300
        '';
      })
    ];
  };

  ubuntu = {
    files = [
      {
        path = "etc/netplan/50-cloud-init.yaml";
        content = ''
          network:
            version: 2
            ethernets:
              all-en:
                match:
                  name: "en*"
                dhcp4: true
                dhcp6: true
        '';
        mode = "0600";
      }
    ];
    symlinks = [
      {
        path = "etc/systemd/system/apt-daily.timer";
        target = "/dev/null";
      }
      {
        path = "etc/systemd/system/apt-daily-upgrade.timer";
        target = "/dev/null";
      }
      {
        path = "etc/systemd/system/unattended-upgrades.service";
        target = "/dev/null";
      }
    ];
  };

  # Fedora must boot with SELinux enforcing and nothing denied: the machine
  # isn't ready otherwise, so a labelling regression fails every Fedora run.
  fedora = {
    # tmachine forwards SSH over TCP. The generated vsock listener also
    # runs systemd-ssh-issue, which triggers an AVC writing to journald.
    symlinks = [
      {
        path = "etc/systemd/system/sshd-vsock.socket";
        target = "/dev/null";
      }
    ];
    files = [
      {
        path = "usr/local/libexec/openshell-test/selinux-check.sh";
        mode = "0755";
        content = ''
          #!/bin/sh
          set -u
          mode=$(getenforce)
          if [ "$mode" != Enforcing ]; then
            echo "SELinux is $mode, not Enforcing" >&2
            exit 1
          fi
          if ! systemctl is-active --quiet auditd.service || ! test -r /var/log/audit/audit.log; then
            echo "Cannot check SELinux denials: auditd or its log is unavailable" >&2
            exit 1
          fi
          # ausearch also returns 1 on errors. Accept only its explicit no-match result.
          result=$(LC_ALL=C ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts boot 2>&1)
          status=$?
          if [ "$status" = 0 ]; then
            echo "SELinux denied access since boot: $result" >&2
            exit 1
          elif [ "$status" != 1 ] || [ "$result" != "<no matches>" ]; then
            echo "ausearch failed ($status): $result" >&2
            exit 1
          fi
          echo "SELinux is Enforcing with no denials since boot"
        '';
      }
    ];
    units = [
      (unit {
        name = "tmachine-selinux-check.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Check SELinux is Enforcing with no denials since boot
          # Not after multi-user.target, which is ordered after
          # tmachine-ready.target (it wants it). Fixtures may still be
          # starting; the boot testsuite checks for denials again once
          # everything is up.
          After=auditd.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/usr/local/libexec/openshell-test/selinux-check.sh
        '';
      })
    ];
  };

  bootLayer =
    distro: extra:
    mkLayer {
      name = "boot-${distro}";
      inherit (common) nativeBuildInputs extraBuild dirs;
      files = common.files ++ extra.files;
      units = common.units ++ extra.units or [ ];
      symlinks = extra.symlinks or [ ];
    };
in
{
  ubuntu = bootLayer "ubuntu" ubuntu;
  fedora = bootLayer "fedora" fedora;
}
