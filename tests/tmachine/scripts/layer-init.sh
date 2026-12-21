#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# First boot only. The initramfs has mounted the writable root, but systemd
# hasn't discovered units or started anything from the installed packages.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
trap 'echo "tmachine: layer extraction failed" >&2; sync; poweroff -f' EXIT
[ -e /proc/cmdline ] || mount -t proc proc /proc
# A guest reboot reuses QEMU's original kernel command line and drives.
if [ -f /etc/tmachine-layers ]; then
    case " $(cat /proc/cmdline) " in
        *" tmachine.layers=$(cat /etc/tmachine-layers) "*) exec /sbin/init ;;
        *) echo "tmachine: unexpected layer marker" >&2; exit 1 ;;
    esac
fi
[ -d /sys/block ] || mount -t sysfs sysfs /sys
[ -b /dev/vda ] || mount -t devtmpfs devtmpfs /dev

# The inputs disk is optional; the package builder has an output disk instead.
for serial in /sys/block/vd*/serial; do
    [ -r "$serial" ] || continue
    if [ "$(cat "$serial")" = tmachine-layers ]; then
        disk=${serial%/serial}
        device=/dev/${disk##*/}
        break
    fi
done
: "${device:?missing tmachine layer drive}"
digest=$(sha256sum "$device")
digest=${digest%% *}
case " $(cat /proc/cmdline) " in
    *" tmachine.layers=$digest "*) ;;
    *) echo "tmachine: wrong layer digest $digest" >&2; exit 1 ;;
esac
# Populate Fedora's /home and /var subvolumes before systemd mounts them.
for path in /home /var; do
    if findmnt --fstab --mountpoint "$path" >/dev/null; then
        mount "$path"
    fi
done
tar --numeric-owner --xattrs --xattrs-include='*' -xpf "$device" -C /
printf '%s\n' "$digest" > /etc/tmachine-layers
trap - EXIT
exec /sbin/init
