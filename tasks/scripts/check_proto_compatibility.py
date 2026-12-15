# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check protobuf compatibility under the current, tag-defined release train."""

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from release import _parse_prerelease_tag, _parse_semver_tag

# Accepted migration and retirement of the experimental, version-locked
# application-endpoint extension (#6363). The baseline driver contract and all
# other services, messages, fields and wire-type changes remain checked.
# TODO(#6363): Remove this allowlist and its JSON-diagnostic fallback once the
# release-train compatibility baseline includes this contract migration.
APP_ENDPOINT_REMOVALS = {
    ("ResolveSupervisorAppEndpointRequest", 1, "sandbox_id"),
    ("ResolveSupervisorAppEndpointRequest", 2, "name"),
    ("ResolveSupervisorAppEndpointResponse", 1, "sandbox_id"),
    ("ResolveSupervisorAppEndpointResponse", 2, "supervisor_app_endpoint"),
    ("SupervisorAppEndpoint", 3, "runtime_identity"),
    ("SupervisorAppEndpoint", 4, "pool_route"),
    ("SupervisorAppEndpoint", 5, "ownership_epoch"),
}


def accepted_app_endpoint_removal(diagnostic: dict) -> bool:
    if diagnostic.get("path") != "proto/compute_driver.proto":
        return False
    retired = {
        "MESSAGE_NO_DELETE": {
            f'Previously present message "{name}" was deleted from file.'
            for name in (
                "ResolveSupervisorAppEndpointRequest",
                "ResolveSupervisorAppEndpointResponse",
                "SupervisorAppEndpoint",
            )
        },
        "SERVICE_NO_DELETE": {
            'Previously present service "ComputeDriverAppEndpoints" was deleted from file.'
        },
    }
    if diagnostic.get("message") in retired.get(diagnostic.get("type"), set()):
        return True
    return diagnostic.get("type") == "FIELD_NO_DELETE" and diagnostic.get(
        "message"
    ) in {
        f'Previously present field "{number}" with name "{name}" '
        f'on message "{message}" was deleted.'
        for message, number, name in APP_ENDPOINT_REMOVALS
    }


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def train_policy(ref: str, release: str | None) -> tuple[str, str, bool]:
    tags = git("tag", "--merged", ref, "--list", "v*").splitlines()
    stable = sorted(
        (version, tag)
        for tag in tags
        if tag != release and (version := _parse_semver_tag(tag))
    )
    if release is None:
        prereleases = sorted(
            (version, tag) for tag in tags if (version := _parse_prerelease_tag(tag))
        )
        if not prereleases or (stable and prereleases[-1][0][:3] <= stable[-1][0]):
            return "", "none", False
        release = prereleases[-1][1]

    if not stable:
        raise ValueError("No previous stable release baseline is available.")
    previous, baseline = stable[-1]
    prerelease = _parse_prerelease_tag(release)
    version = prerelease[:3] if prerelease else _parse_semver_tag(release)
    if version is None or not release.startswith("v"):
        raise ValueError(f"Invalid release tag: {release}")
    if version <= previous:
        raise ValueError(f"Release {release} must be newer than stable {baseline}.")
    train = "v" + ".".join(map(str, version))
    allows_breaks = version[:2] > previous[:2]
    return baseline, f"{train} (latest stable: {baseline})", allows_breaks


def export_proto(ref: str, destination: Path) -> None:
    archive = subprocess.check_output(
        ["git", "archive", ref, "--", "buf.yaml", "proto"]
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as snapshot:
        snapshot.extractall(destination, filter="data")


def compare(candidate: str, baseline: str, allows_breaks: bool) -> int:
    with tempfile.TemporaryDirectory(prefix="openshell-proto-") as directory:
        root = Path(directory)
        export_proto(baseline, root / "before")
        export_proto(candidate, root / "after")
        error_format = (
            "github-actions" if os.environ.get("GITHUB_ACTIONS") == "true" else "text"
        )
        # Buf also returns 100 for compiler diagnostics. Validate both snapshots
        # before treating that status from `breaking` as an allowed API change.
        for snapshot in ("before", "after"):
            subprocess.run(
                [
                    "buf",
                    "build",
                    "proto",
                    "--error-format",
                    error_format,
                    "-o",
                    os.devnull,
                ],
                cwd=root / snapshot,
                check=True,
            )
        result = subprocess.run(
            [
                "buf",
                "breaking",
                "proto",
                "--against",
                str(root / "before" / "proto"),
                "--config",
                "buf.yaml",
                "--error-format",
                error_format,
            ],
            cwd=root / "after",
            capture_output=True,
            text=True,
            check=False,
        )
        diagnostics = result.stdout + result.stderr
        if result.returncode == 100 and allows_breaks:
            print(diagnostics.replace("::error ", "::warning "), end="")
            print(
                "Breaking changes allowed by the version increment; review migration guidance."
            )
            return 0
        if result.returncode == 100:
            # Ask Buf for structured findings only after compilation succeeded.
            # Unrecognized diagnostics and tool errors continue to fail closed.
            structured = subprocess.run(
                [*result.args[:-1], "json"],
                cwd=root / "after",
                capture_output=True,
                text=True,
                check=False,
            )
            if structured.returncode == 100 and not structured.stderr:
                try:
                    findings = [
                        json.loads(line) for line in structured.stdout.splitlines()
                    ]
                except json.JSONDecodeError:
                    findings = []
                if findings and all(accepted_app_endpoint_removal(f) for f in findings):
                    print(
                        "Accepted experimental application-endpoint migration (#6363); "
                        "gateway and driver must be upgraded together."
                    )
                    print(diagnostics.replace("::error ", "::warning "), end="")
                    return 0
        print(diagnostics, end="")
        return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ref", help="Target branch/commit, or release tag to qualify")
    args = parser.parse_args()
    ref = git(
        "rev-parse", "--symbolic-full-name", "--verify", "--end-of-options", args.ref
    )
    candidate = git(
        "rev-parse", "--verify", "--end-of-options", f"{args.ref}^{{commit}}"
    )
    release = ref.removeprefix("refs/tags/") if ref.startswith("refs/tags/") else None
    stable, train, allows_breaks = train_policy(candidate, release)
    baseline = f"refs/tags/{stable}" if release else candidate
    if not release:
        # merge-tree writes only Git objects, leaving HEAD and the worktree
        # intact. Target-only additions are therefore not mistaken for deletions.
        candidate = git("merge-tree", "--write-tree", baseline, "HEAD").splitlines()[0]
    print(
        f"Train: {train}; breaking changes {'allowed' if allows_breaks else 'forbidden'}"
    )
    print(f"Comparing {candidate} against {baseline}", flush=True)
    return compare(candidate, baseline, allows_breaks)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        print(error.stderr or error.stdout or str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, tarfile.TarError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
