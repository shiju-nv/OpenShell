# SPDX-License-Identifier: Apache-2.0

"""Tests for scripts/update_license_headers.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "update_license_headers", Path(__file__).with_name("update_license_headers.py")
)
assert _SPEC is not None and _SPEC.loader is not None
headers = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = headers
_SPEC.loader.exec_module(headers)

NVIDIA_COPYRIGHT = (
    "# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & "
    "AFFILIATES. All rights reserved."
)


def test_license_identifier_alone_is_compliant() -> None:
    assert headers.has_header(["# SPDX-License-Identifier: Apache-2.0", "x = 1"])


def test_existing_copyright_header_stays_compliant() -> None:
    assert headers.has_header(
        [NVIDIA_COPYRIGHT, "# SPDX-License-Identifier: Apache-2.0"]
    )


def test_missing_license_identifier_is_not_compliant() -> None:
    assert not headers.has_header([NVIDIA_COPYRIGHT, "x = 1"])


def test_inserted_header_has_no_copyright() -> None:
    result = headers.insert_header("x = 1\n", "#", Path("a.py"))
    assert result == "# SPDX-License-Identifier: Apache-2.0\n\nx = 1\n"


def test_inserted_block_comment_header_has_no_copyright() -> None:
    result = headers.insert_header("a {}\n", "/*", Path("a.css"))
    assert result == "/*\n * SPDX-License-Identifier: Apache-2.0\n */\n\na {}\n"


def test_written_sidecar_has_no_copyright(tmp_path: Path) -> None:
    target = tmp_path / "data.json"
    target.write_text("{}\n", encoding="utf-8")
    headers.SIDECAR_LICENSE_FILES.add("data.json")
    try:
        assert headers.process_file(target, tmp_path, check=False, verbose=False)
    finally:
        headers.SIDECAR_LICENSE_FILES.discard("data.json")
    sidecar = tmp_path / "data.json.license"
    assert (
        sidecar.read_text(encoding="utf-8") == "SPDX-License-Identifier: Apache-2.0\n"
    )
