#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fail when a change adds or modifies a path frozen for the desktop driver move.

Deletions and renames out of a frozen path are allowed. The freezes live in
.github/frozen-paths.toml.

Input is either a GitHub "list pull request files" JSON document (--files-json,
or "-" for stdin) or a local git range (--base/--head).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
from pathlib import Path

DEFAULT_LIST = Path(__file__).resolve().parents[2] / ".github" / "frozen-paths.toml"


def load_freezes(text: str) -> list[dict]:
    """Parse the freeze config; each freeze has name, message and paths."""
    freezes = tomllib.loads(text)["freeze"]
    for f in freezes:
        f["paths"] = [p.strip("/") for p in f["paths"]]
    return freezes


def is_frozen(path: str, frozen: list[str]) -> bool:
    return any(path == f or path.startswith(f + "/") for f in frozen)


def violations(changes: list[dict], frozen: list[str]) -> list[str]:
    """Return changed files that land in a frozen path.

    Each change has ``filename`` (the new path) and ``status``. Removed files
    are exempt. A rename is judged by its destination, so moving a file out of
    a frozen path passes and moving one in fails.
    """
    return sorted(
        c["filename"]
        for c in changes
        if c.get("status") != "removed" and is_frozen(c["filename"], frozen)
    )


def git_changes(base: str, head: str) -> list[dict]:
    out = subprocess.run(
        ["git", "diff", "--name-status", "-M", "-z", f"{base}...{head}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split("\0")
    changes, i = [], 0
    while i < len(out) and out[i]:
        code = out[i][0]
        if code in "RC":
            changes.append({"filename": out[i + 2], "status": "renamed"})
            i += 3
        else:
            changes.append(
                {
                    "filename": out[i + 1],
                    "status": "removed" if code == "D" else "modified",
                }
            )
            i += 2
    return changes


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=DEFAULT_LIST)
    p.add_argument("--group", action="append", help="freeze name; default: all")
    p.add_argument("--files-json", help="PR files JSON, or - for stdin")
    p.add_argument("--base")
    p.add_argument("--head", default="HEAD")
    args = p.parse_args(argv)

    freezes = load_freezes(args.config.read_text())
    if args.group:
        known = {f["name"] for f in freezes}
        if unknown := set(args.group) - known:
            p.error(f"unknown group(s): {', '.join(sorted(unknown))}")
        freezes = [f for f in freezes if f["name"] in args.group]
    if args.files_json:
        raw = (
            sys.stdin.read()
            if args.files_json == "-"
            else Path(args.files_json).read_text()
        )
        changes = json.loads(raw)
    elif args.base:
        changes = git_changes(args.base, args.head)
    else:
        p.error("pass --files-json or --base")

    failed = False
    for f in freezes:
        bad = violations(changes, f["paths"])
        if not bad:
            continue
        failed = True
        print(f"::error title=Frozen paths ({f['name']})::{f['message']}")
        print(f"Changed files frozen by '{f['name']}':")
        for name in bad:
            print(f"  {name}")
    if not failed:
        print("No changes to frozen paths.")
        return 0
    print("\nDeletions are allowed.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
