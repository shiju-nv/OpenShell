# SPDX-License-Identifier: Apache-2.0

# Run a VM inside a Nix build and collect what it wrote. It boots a qcow2
# overlay of `disk` with an empty ext4 output disk (labelled `outLabel`)
# attached as the second drive; the guest writes its results there, then `ok`
# to /DONE, and powers off. `collect` then reads them from out.ext4 with
# debugfs. Base extraction (images.nix) and package-manager layers
# (packages.nix) use it. This owns the platform: the QEMU binary, machine,
# accelerator, console and the build's required system feature.
{ pkgs, qemu }:
let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
  qemuBinary =
    if isAarch64 then "${qemu}/bin/qemu-system-aarch64" else "${qemu}/bin/qemu-system-x86_64";
  console = if isAarch64 then "ttyAMA0" else "ttyS0";
in
{
  name,
  disk,
  outLabel,
  # Shown when the guest didn't write /DONE.
  failure,
  collect,
  # Shell run before the VM starts, in the build directory.
  prepare ? "",
  # QEMU devices after the drives.
  extraDevices ? [ ],
  # How to boot: an OVMF package to boot through UEFI, or a directory with
  # `vmlinuz` and `initrd` to boot that kernel straight from the drive.
  # Neither boots through the default (BIOS) firmware.
  firmware ? null,
  kernelBoot ? null,
  # Seconds before the VM is killed; null waits for it.
  timeout ? null,
}:
assert pkgs.lib.assertMsg (
  firmware == null || kernelBoot == null
) "runInVm ${name}: set firmware or kernelBoot, not both";
let
  args = [
    "-machine"
    "${if isAarch64 then "virt" else "q35"},accel=${if isDarwin then "hvf" else "kvm"}"
    "-cpu"
    "host"
    "-m"
    "2G"
    "-smp"
    "2"
    "-nodefaults"
    "-no-user-config"
    "-no-reboot"
    "-display"
    "none"
    "-serial"
    "stdio"
    "-monitor"
    "none"
  ]
  ++ pkgs.lib.optionals (firmware != null) [
    "-drive"
    "if=pflash,format=raw,readonly=on,file=${firmware.firmware}"
    "-drive"
    "if=pflash,format=raw,file=firmware-vars.fd"
  ]
  ++ pkgs.lib.optionals (kernelBoot != null) [
    "-kernel"
    "${kernelBoot}/vmlinuz"
    "-initrd"
    "${kernelBoot}/initrd"
  ]
  ++ [
    "-drive"
    "id=rootfs,file=work.qcow2,format=qcow2,if=none"
    "-device"
    "virtio-blk-pci,drive=rootfs,bootindex=1"
    "-drive"
    "id=outdisk,file=out.ext4,format=raw,if=none"
    "-device"
    "virtio-blk-pci,drive=outdisk"
  ]
  ++ pkgs.lib.optionals (kernelBoot != null) [
    "-drive"
    "id=layers,file=${kernelBoot}/layers.tar,format=raw,readonly=on,if=none"
    "-device"
    "virtio-blk-pci,drive=layers,serial=tmachine-layers"
  ]
  ++ extraDevices;
in
pkgs.runCommand name
  {
    nativeBuildInputs = [
      qemu
      pkgs.e2fsprogs
      pkgs.zstd
    ];
    requiredSystemFeatures = [ (if isDarwin then "apple-virt" else "kvm") ];
  }
  ''
    ${prepare}
    qemu-img create \
      -f qcow2 \
      -F qcow2 \
      -b "${disk}" \
      work.qcow2 \
      16G

    mkfs.ext4 -q -F -L ${outLabel} out.ext4 4G

    ${pkgs.lib.optionalString (firmware != null) ''
      cp ${firmware.variables} firmware-vars.fd
      chmod 0600 firmware-vars.fd
    ''}

    ${pkgs.lib.optionalString (kernelBoot != null) ''
      digest=$(awk '$2 == "layers.tar" { print $1 }' ${kernelBoot}/identity)
    ''}
    ${
      pkgs.lib.optionalString (timeout != null) "timeout ${toString timeout} "
    }${qemuBinary} ${pkgs.lib.escapeShellArgs args} \
      ${pkgs.lib.optionalString (kernelBoot != null)
        ''-append "$(cat ${kernelBoot}/root-args) rw console=${console} init=/usr/local/sbin/tmachine-init tmachine.layers=$digest"''
      }

    debugfs -R "dump /DONE DONE" out.ext4
    if [ ! -f DONE ] || [ "$(cat DONE)" != "ok" ]; then
      echo "ERROR: ${failure}" >&2
      exit 1
    fi

    ${collect}''
