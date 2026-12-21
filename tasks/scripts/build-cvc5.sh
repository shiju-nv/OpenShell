#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Builds the cvc5 SMT solver the gateway image ships for Cedar policy
# analysis, and packs it into one tarball for the image build.
#
# Usage: build-cvc5.sh <amd64|arm64> <output.tar>
#
# The build runs in a pinned Debian 13 container, the release the gateway's
# distroless base is built on, so the solver links against the same glibc and
# C++ runtime it runs with. It is the non-GPL configuration without LibPoly or
# editline: cvc5 (BSD) with CaDiCaL (MIT) and SymFPU (BSD) compiled in, and
# GMP (LGPL-3.0) linked dynamically and shipped unmodified beside it. The
# solver is a standalone program the gateway runs as a subprocess.
#
# The tarball holds:
#   cvc5              the solver, finding its libraries through $ORIGIN
#   cvc5-lib/         libcvc5, libcvc5parser, and libgmp
#   licenses/         the license texts of everything above
# The build fails if the solver links any other library, so a dependency
# cannot slip in unnoticed.

set -euo pipefail

# Keep in step with EXPECTED_SOLVER_VERSION in
# crates/openshell-server/src/policy_analysis.rs.
CVC5_VERSION=1.3.1
# The source archive of the cvc5-1.3.1 tag (commit ea1b484fa54b).
CVC5_SHA256=ce1dce7b1ba8ade0ba7937b8ad7aa6ffa1df0dd9586963ead082baa299ef32d5
BUILDER_IMAGE=debian:trixie-20261104-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

usage() {
  echo "Usage: build-cvc5.sh <amd64|arm64> <output.tar>" >&2
}

if [[ $# -ne 2 ]]; then
  usage
  exit 2
fi
arch=$1
case "$arch" in
  amd64 | arm64) ;;
  *)
    usage
    exit 2
    ;;
esac
out_dir="$(cd "$(dirname "$2")" && pwd)"
out_name="$(basename "$2")"

# Everything below runs inside the builder container.
read -r -d '' INNER <<'EOF' || true
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl build-essential cmake python3 python3-pyparsing libgmp-dev \
  patchelf >/dev/null

curl -fsSL --retry 3 -o /tmp/cvc5.tar.gz \
  "https://codeload.github.com/cvc5/cvc5/tar.gz/refs/tags/cvc5-${CVC5_VERSION}"
echo "${CVC5_SHA256}  /tmp/cvc5.tar.gz" | sha256sum -c --quiet
mkdir /src
tar -xzf /tmp/cvc5.tar.gz -C /src --strip-components=1

cd /src
# --auto-download fetches CaDiCaL and SymFPU at the versions and checksums
# cvc5 pins. GPL code (CLN, GLPK, CoCoA) stays off by default. Debian's
# Python and its pyparsing package cover the build's generators, so no Python
# packages are downloaded.
run_logged() {
  local log="/tmp/$1.log"
  shift
  if ! "$@" >"$log" 2>&1; then
    tail -n 60 "$log" >&2
    exit 1
  fi
}
run_logged configure ./configure.sh production --no-poly --no-pyvenv --auto-download \
  --prefix=/opt/cvc5
run_logged build make -C build -j"$(nproc)" install

stage=/stage
install -d "$stage/cvc5-lib" "$stage/licenses"
install -m0755 /opt/cvc5/bin/cvc5 "$stage/cvc5"
for lib in libcvc5.so.1 libcvc5parser.so.1; do
  install -m0644 "$(readlink -f "/opt/cvc5/lib/$lib")" "$stage/cvc5-lib/$lib"
done
gmp="$(dpkg -L libgmp10 | grep '/libgmp\.so\.10$')"
install -m0644 "$(readlink -f "$gmp")" "$stage/cvc5-lib/libgmp.so.10"
patchelf --set-rpath '$ORIGIN/cvc5-lib' "$stage/cvc5"
for lib in libcvc5.so.1 libcvc5parser.so.1; do
  patchelf --set-rpath '$ORIGIN' "$stage/cvc5-lib/$lib"
done

# The solver may link only its own libraries, GMP, and the C and C++
# runtime the distroless base provides.
allowed='^(linux-vdso\.so\.1|libcvc5\.so\.1|libcvc5parser\.so\.1|libgmp\.so\.10|libstdc\+\+\.so\.6|libm\.so\.6|libgcc_s\.so\.1|libc\.so\.6|ld-linux-(x86-64|aarch64)\.so\.[12])$'
for binary in "$stage/cvc5" "$stage"/cvc5-lib/*; do
  ldd "$binary" | awk '{print $1}' | sed 's#.*/##' | while read -r needed; do
    if [[ -n "$needed" && ! "$needed" =~ $allowed ]]; then
      echo "$(basename "$binary") links $needed, which the build does not allow" >&2
      exit 1
    fi
  done
done
# Captured first: under pipefail, `grep -q` closing the pipe early could fail
# the check on a match.
version="$("$stage/cvc5" --version)"
if [[ "$version" != *"cvc5 version ${CVC5_VERSION}"* ]]; then
  echo "built solver reports: ${version%%$'\n'*}" >&2
  exit 1
fi

install -m0644 /src/COPYING "$stage/licenses/cvc5-COPYING"
for dep in CaDiCaL SymFPU; do
  license="$(find /src/build/deps/src -maxdepth 2 -path "*${dep}*" -name LICENSE -print -quit)"
  if [[ -z "$license" ]]; then
    echo "no license file found for ${dep}" >&2
    exit 1
  fi
  install -m0644 "$license" "$stage/licenses/${dep}-LICENSE"
done
install -m0644 /usr/share/doc/libgmp10/copyright "$stage/licenses/gmp-copyright"
install -m0644 /usr/share/common-licenses/LGPL-3 "$stage/licenses/LGPL-3"
install -m0644 /usr/share/common-licenses/GPL-3 "$stage/licenses/GPL-3"

tar -C "$stage" --owner=0 --group=0 --numeric-owner --sort=name --mtime=@0 \
  -cf "/out/${OUT_NAME}" .
EOF

docker run --rm --platform "linux/${arch}" \
  -e CVC5_VERSION="$CVC5_VERSION" \
  -e CVC5_SHA256="$CVC5_SHA256" \
  -e OUT_NAME="$out_name" \
  -v "${out_dir}:/out" \
  "$BUILDER_IMAGE" bash -c "$INNER"

echo "Built cvc5 ${CVC5_VERSION} for linux/${arch}: ${out_dir}/${out_name}"
