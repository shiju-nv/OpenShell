#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Finish the combined archive using its headers, without unpacking file data."""

import io
import posixpath
import sys
import tarfile
from pathlib import Path


def escape_tmpfiles_path(path: str) -> str:
    # Escape systemd specifier '%' and backslash/whitespace for tmpfiles.d(5).
    out = []
    for ch in path:
        if ch == "%":
            out.append("%%")
        elif ch == "\\":
            out.append("\\\\")
        elif ch.isspace():
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


# GNU tar -p creates implicit parents as 0777. Supply 0755 metadata only
# for parents absent from both the distro and every selected layer. Never
# replace a distro symlink or reset an explicitly declared directory.
with tarfile.open("layers.tar", "a", format=tarfile.PAX_FORMAT) as archive:
    entries = {m.name: m for m in archive.getmembers()}
    existing = set(Path(sys.argv[1]).read_text().splitlines())
    conf = "etc/tmpfiles.d/90-tmachine-layers.conf"
    for path in [*entries, conf]:
        if path.startswith("/") or ".." in path.split("/"):
            sys.exit(f"invalid layer path: {path}")
        parent = posixpath.dirname(path)
        while parent and parent not in entries and parent not in existing:
            directory = tarfile.TarInfo(parent)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            archive.addfile(directory)
            entries[parent] = directory
            parent = posixpath.dirname(parent)

    # Only the winning entry decides whether tmpfiles should restore the
    # policy label. In particular, keep explicit container_file_t labels.
    paths = {
        name
        for name, item in entries.items()
        if "SCHILY.xattr.security.selinux" not in item.pax_headers
    }
    paths.add(conf)
    data = "".join(f"z /{escape_tmpfiles_path(p)} - - - -\n" for p in sorted(paths)).encode()
    rules = tarfile.TarInfo(conf)
    rules.size = len(data)
    archive.addfile(rules, io.BytesIO(data))
