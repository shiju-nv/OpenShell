# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import subprocess

import check_frozen_paths as c

FREEZES = {f["name"]: f["paths"] for f in c.load_freezes(c.DEFAULT_LIST.read_text())}
FROZEN = FREEZES["desktop-drivers"]


def v(*changes):
    return c.violations([{"filename": f, "status": s} for f, s in changes], FROZEN)


def test_modified_frozen_file_fails():
    assert v(("crates/openshell-driver-docker/src/lib.rs", "modified")) == [
        "crates/openshell-driver-docker/src/lib.rs"
    ]


def test_added_under_frozen_dir_fails():
    assert v(("tasks/scripts/vm/new.sh", "added"))
    assert v(("tasks/vm.toml", "modified"))


def test_deletion_passes():
    assert v(("crates/openshell-driver-vm/src/lib.rs", "removed")) == []


def test_rename_out_passes_and_in_fails():
    assert v(("docs/x.rs", "renamed")) == []
    assert v(("crates/openshell-container-runtime/x.rs", "renamed"))


def test_driver_suite_sources_are_frozen_but_lockfiles_are_not():
    assert v(("tests/suites/drivers/podman/tests/userns.rs", "modified"))
    assert v(("tests/suites/drivers/docker/tests/new.rs", "added"))
    assert v(("tests/suites/drivers/podman/Cargo.toml", "modified"))
    assert v(("tests/suites/drivers/docker/Cargo.lock", "modified")) == []
    assert v(("tests/suites/drivers/podman/Cargo.lock", "modified")) == []
    assert v(("tests/suites/drivers/kubernetes/tests/x.rs", "added")) == []


def test_outside_and_prefix_lookalikes_pass():
    assert v(("crates/openshell-driver-docker-extra/lib.rs", "modified")) == []
    assert v(("crates/openshell-core/src/lib.rs", "modified")) == []
    assert v(("tasks/vm.toml.bak", "modified")) == []
    assert v(("crates/openshell-gateway/src/docker.rs", "modified")) == []


def test_group_selection(tmp_path):
    config = tmp_path / "frozen-paths.toml"
    config.write_text(
        '[[freeze]]\nname = "a"\nmessage = "a moved"\npaths = ["a"]\n'
        '[[freeze]]\nname = "b"\nmessage = "b moved"\npaths = ["b"]\n'
    )
    f = tmp_path / "f.json"
    f.write_text(json.dumps([{"filename": "b/x.py", "status": "added"}]))
    args = ["--config", str(config), "--files-json", str(f)]
    assert c.main([*args, "--group", "a"]) == 0
    assert c.main([*args, "--group", "b"]) == 1
    assert c.main(args) == 1


def test_cli_exit_codes(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps(
            [{"filename": "e2e/configs/gateway/podman.toml", "status": "modified"}]
        )
    )
    ok = tmp_path / "ok.json"
    ok.write_text(
        json.dumps(
            [{"filename": "e2e/configs/gateway/podman.toml", "status": "removed"}]
        )
    )
    assert c.main(["--files-json", str(bad)]) == 1
    assert c.main(["--files-json", str(ok)]) == 0


def test_git_range(tmp_path, monkeypatch):
    def git(*a):
        subprocess.run(
            ["git", "-C", str(tmp_path), *a], check=True, capture_output=True
        )

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "tasks/scripts/vm").mkdir(parents=True)
    (tmp_path / "tasks/scripts/vm/a.sh").write_text("a\n")
    (tmp_path / "keep.txt").write_text("k\n")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "pr")
    git("rm", "-q", "tasks/scripts/vm/a.sh")
    (tmp_path / "other.txt").write_text("o\n")
    git("add", "-A")
    git("commit", "-qm", "delete")
    monkeypatch.chdir(tmp_path)
    assert c.violations(c.git_changes("main", "pr"), FROZEN) == []
