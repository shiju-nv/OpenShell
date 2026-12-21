# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  qemuPkgs ? pkgs,
  firmwarePkgs ? pkgs,
}:

let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  architecture = if isAarch64 then "aarch64" else "x86_64";
  ubuntuArchitecture = if isAarch64 then "arm64" else "amd64";
  runInVm = import ./run-in-vm.nix {
    inherit pkgs;
    qemu = qemuPkgs.qemu.override { hostCpuOnly = true; };
  };

  # Initialize the upstream disk once. Export only what direct kernel boot
  # and the file-layer builder need, leaving the native filesystem intact.
  extractUserData = pkgs.writeText "tmachine-extract-user-data" ''
    #cloud-config
    users:
      - name: tmachine
        plain_text_passwd: tmachine
        lock_passwd: false
        shell: /bin/bash
        sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_pwauth: true
    write_files:
      - path: /usr/local/sbin/tmachine-init
        permissions: '0755'
        content: |
          ${builtins.replaceStrings [ "\n" ] [ "\n          " ] (
            builtins.readFile ./scripts/layer-init.sh
          )}
    power_state:
      mode: poweroff
      delay: now
    runcmd:
      - |
        set -eu
        mkdir -p /mnt/out
        mount /dev/vdb /mnt/out
        kver=$(uname -r)
        cp "/boot/vmlinuz-$kver" /mnt/out/vmlinuz
        if [ -f /etc/fedora-release ]; then
          cp "/boot/initramfs-$kver.img" /mnt/out/initrd
        else
          cp "/boot/initrd.img-$kver" /mnt/out/initrd
        fi
        # Fedora uses a Btrfs subvolume and partition numbers vary by arch.
        root="root=UUID=$(findmnt -no UUID /)"
        if [ "$(findmnt -no FSTYPE /)" = btrfs ]; then
          root="$root rootflags=subvol=$(findmnt -no FSROOT /)"
        fi
        echo "$root" > /mnt/out/root-args
        find / /home /var -xdev \( -type d -o -type l \) -printf '%p\n' | sed 's,^/,,' | LC_ALL=C sort -u > /mnt/out/dirs
        rm -f /etc/NetworkManager/system-connections/*
        echo ok > /mnt/out/DONE
        umount /mnt/out
  '';

  extractMetaData = pkgs.writeText "tmachine-extract-meta-data" ''
    instance-id: tmachine-extract
    local-hostname: tmachine
  '';

  mkExtractedDistro =
    { name, baseImage }:
    runInVm {
      inherit name;
      disk = baseImage;
      outLabel = "EXTRACT_OUT";
      failure = "distro extraction did not produce /DONE marker";
      prepare = ''
        mkdir -p seed "$out"
        cp ${extractUserData} seed/user-data
        cp ${extractMetaData} seed/meta-data
      '';
      # The cloud image boots through UEFI on aarch64 (BIOS on x86_64), with
      # cloud-init's seed and a restricted network.
      firmware = if isAarch64 then firmwarePkgs.OVMF else null;
      extraDevices = [
        "-device"
        "virtio-rng-pci"
        "-blockdev"
        "driver=vvfat,node-name=seed,dir=seed,label=cidata,read-only=on"
        "-device"
        "virtio-blk-pci,drive=seed"
        "-netdev"
        "user,id=net0,restrict=on"
        "-device"
        "virtio-net-pci,netdev=net0"
      ];
      collect = ''
        for file in vmlinuz initrd root-args dirs; do
          debugfs -R "dump /$file $out/$file" out.ext4
          test -s "$out/$file"
        done
        qemu-img convert -O qcow2 -c -o compression_type=zstd work.qcow2 "$out/rootfs.qcow2"
        (cd "$out" && sha256sum rootfs.qcow2 vmlinuz initrd root-args > identity)
      '';
    };

  ubuntuCloudImage = pkgs.fetchurl {
    name = "ubuntu-24.04-server-cloudimg-${ubuntuArchitecture}.img";
    url = "https://cloud-images.ubuntu.com/releases/noble/release-20260826/ubuntu-24.04-server-cloudimg-${ubuntuArchitecture}.img";
    sha256 =
      if isAarch64 then
        "sha256-r6E5usbyYpweHy+PNCFfOprZd5gBvLlFUhuhpFAWdD8="
      else
        "0c0f7yvcjr9f7y9i31py7i610c3g20n8xqkbz8jk91c0byxq9znh";
  };

  fedoraCloudImage = pkgs.fetchurl {
    name = "Fedora-Cloud-Base-Generic-44-1.7.${architecture}.qcow2";
    url = "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/${architecture}/images/Fedora-Cloud-Base-Generic-44-1.7.${architecture}.qcow2";
    hash =
      if isAarch64 then
        "sha256-VcYKO4DTYWoIcFr9BFnnX+nwPFSrp6RuQAKkGnL6DVs="
      else
        "sha256-KGgP5bNxpaguv0OjGSbghqFo5ZlJ0DlpxQk+cHH5C38=";
  };

  ubuntu = mkExtractedDistro {
    name = "ubuntu-24.04-${ubuntuArchitecture}-distro-base";
    baseImage = ubuntuCloudImage;
  };

  fedora = mkExtractedDistro {
    name = "fedora-44-${architecture}-distro-base";
    baseImage = fedoraCloudImage;
  };
in
{
  inherit ubuntu fedora;
}
