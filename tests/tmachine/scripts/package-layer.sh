#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Build a package-manager layer (layers.mkPackageLayer), as a oneshot unit in
# a VM booted from the distro base and boot layers. Installs the packages in
# /var/tmp/tmachine-packages with the distro's package manager, in a chroot
# over an overlay of the root, and writes the overlay's upper directory as
# layer.tar to the output disk (/dev/vdb), then `ok` to its /DONE.
set -eux
out=/mnt/package-layer
work=/run/package-layer
mkdir -p "$out"
mount /dev/vdb "$out"
trap 'sync; umount -R -l "$work/target" 2>/dev/null || true; umount "$out" || true; poweroff -f' EXIT
mkdir -p "$work/lower" "$work/target" "$out/upper" "$out/work"
mount --bind / "$work/lower"
mount -o remount,bind,ro "$work/lower"
mount -t overlay overlay \
  -o "lowerdir=$work/lower,upperdir=$out/upper,workdir=$out/work" \
  "$work/target"
# OverlayFS doesn't cross mount points. Capture Fedora's separate /var too.
if mountpoint -q /var; then
  mkdir -p "$out/var-upper" "$out/var-work"
  mount --bind /var "$work/lower/var"
  mount -t overlay overlay \
    -o "lowerdir=$work/lower/var,upperdir=$out/var-upper,workdir=$out/var-work" \
    "$work/target/var"
fi
for d in proc sys dev; do
  mount --rbind "/$d" "$work/target/$d"
done

# shellcheck source=/dev/null
. /etc/os-release
case "$ID" in
ubuntu)
  # policy-rc.d tells the packages' scripts not to start services.
  chroot "$work/target" /bin/sh -eux <<'INSTALL'
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
DEBIAN_FRONTEND=noninteractive dpkg -i /var/tmp/tmachine-packages/*.deb
rm -f /usr/sbin/policy-rc.d
INSTALL
  ;;
fedora)
  chroot "$work/target" rpm -Uvh /var/tmp/tmachine-packages/*.rpm
  ;;
*)
  echo "no package manager for $ID" >&2
  exit 1
  ;;
esac

# Lazily: SELinux keeps the chroot's /sys/fs/selinux busy.
umount -R -l "$work/target"
if [ -d "$out/var-upper" ]; then
  # Never replace /var's label with the scratch directory's label.
  chcon --reference=/var "$out/var-upper"
  mv "$out/var-upper" "$out/upper/var"
fi
python3 /usr/local/libexec/tmachine-check-no-deletions.py "$out/upper" "$work/lower"

# Archive what's in the upper directory, not the directory itself, whose mode
# and SELinux label are the scratch disk's, not the root's.
(cd "$out/upper" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | LC_ALL=C sort) > "$work/top"
tar --format=pax --xattrs --xattrs-include='*' --xattrs-exclude='trusted.*' \
  --numeric-owner --sort=name \
  --anchored --exclude=tmp --exclude=var/tmp --exclude=var/log --exclude=var/cache --exclude=run \
  -C "$out/upper" -T "$work/top" -cf "$out/layer.tar"
echo ok > "$out/DONE"
