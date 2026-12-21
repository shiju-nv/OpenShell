#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a canonical, deterministic PAX .tar.zst layer without root."""

import argparse
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path


def norm_path(raw: str) -> str:
    p = raw.lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    p = p.rstrip("/")
    return "" if p in ("", ".") else p


def parse_mode(val, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    return int(str(val), 8)


def metadata(item: dict, kind: bytes, mode: int) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(norm_path(item["path"]))
    ti.type = kind
    ti.mode = parse_mode(item.get("mode"), mode) if kind != tarfile.SYMTYPE else mode
    ti.uid = int(item.get("uid", 0))
    ti.gid = int(item.get("gid", 0))
    if kind != tarfile.SYMTYPE:
        ti.pax_headers = {f"SCHILY.xattr.{k}": v for k, v in item.get("xattrs", {}).items()}
    return ti


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    spec = json.loads(Path(args.spec).read_text())
    entries: dict[str, tuple[tarfile.TarInfo, bytes]] = {}

    # Only explicit directories belong in a layer. The combined archive
    # supplies missing parents once it knows all the selected paths.
    for d in spec.get("dirs", []):
        ti = metadata(d, tarfile.DIRTYPE, 0o755)
        entries[ti.name] = (ti, b"")

    for f in spec.get("files", []):
        ti = metadata(f, tarfile.REGTYPE, 0o644)
        data = Path(f["src"]).read_bytes() if "src" in f else f.get("content", "").encode("utf-8")
        ti.size = len(data)
        entries[ti.name] = (ti, data)

    for link in spec.get("symlinks", []):
        ti = metadata(link, tarfile.SYMTYPE, 0o777)
        ti.linkname = link["target"]
        entries[ti.name] = (ti, b"")

    # Stream canonical sorted PAX tar directly into zstd
    zstd = subprocess.Popen(
        ["zstd", "-T0", "-3", "-q", "-f", "-o", args.output],
        stdin=subprocess.PIPE,
    )
    assert zstd.stdin is not None
    with tarfile.open(fileobj=zstd.stdin, mode="w|", format=tarfile.PAX_FORMAT) as out_tf:
        for name in sorted(entries.keys()):
            ti, data = entries[name]
            if ti.isfile():
                out_tf.addfile(ti, io.BytesIO(data))
            else:
                out_tf.addfile(ti)
    zstd.stdin.close()
    rc = zstd.wait()
    if rc != 0:
        sys.exit(rc)


if __name__ == "__main__":
    main()
