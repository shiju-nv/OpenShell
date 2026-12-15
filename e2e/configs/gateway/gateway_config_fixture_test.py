# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Schema-only checks for gateway configuration producers; these do not start a runtime."""

from __future__ import annotations

import tomllib
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
TEST_GUEST_ROLE_PATH = (
    REPO_ROOT
    / "nix/test-guest/provisioners/roles/gateway-podman/tasks/development-gateway.yml"
)


def test_podman_test_guest_producer_uses_schema_v2() -> None:
    tasks = yaml.safe_load(TEST_GUEST_ROLE_PATH.read_text(encoding="utf-8"))
    producer = next(
        task
        for task in tasks
        if task.get("name") == "Write development Podman gateway configuration"
    )
    content = producer["ansible.builtin.copy"]["content"]
    config = tomllib.loads(content)
    gateway = config["openshell"]["gateway"]

    assert config["openshell"]["version"] == 2
    assert gateway["compute_driver"] == "podman"
    assert "compute_drivers" not in gateway
    assert "ttl_secs" not in gateway["gateway_jwt"]
    assert "podman" in config["openshell"]["drivers"]
