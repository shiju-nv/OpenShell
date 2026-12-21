#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail if an overlay upper directory deletes anything from below it.

Usage: check-no-deletions.py UPPER LOWER

Deletions show up as whiteouts (0:0 character devices) and opaque
directories, which the layer assembler can't express. They only delete
something if the path exists in LOWER: overlayfs also marks some new
directories opaque.
"""

import os
import stat
import sys
from pathlib import Path


def is_opaque(path: Path) -> bool:
    return any(
        a.endswith("overlay.opaque") for a in os.listxattr(path, follow_symlinks=False)
    )


def main() -> None:
    upper, lower = Path(sys.argv[1]), Path(sys.argv[2])
    bad = []
    for root, dirs, files in upper.walk():
        for name in dirs + files:
            path = root / name
            below = lower / path.relative_to(upper)
            mode = path.lstat()
            if stat.S_ISCHR(mode.st_mode) and mode.st_rdev == 0:
                if below.exists(follow_symlinks=False):
                    bad.append(f"deleted {below}")
            elif (
                stat.S_ISDIR(mode.st_mode)
                and is_opaque(path)
                and below.is_dir()
                and any(below.iterdir())
            ):
                bad.append(f"replaced directory {below}")
    if bad:
        sys.exit(
            "the install deleted files, which layers can't express:\n" + "\n".join(bad)
        )


if __name__ == "__main__":
    main()
