#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Require a maintainer approval or current-head Gator approval of a maintainer PR.

Runs as bare `python3` on the Actions runner, so it must stay stdlib-only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

# Only a login that appears as a link to a GitHub profile counts. A bare
# "[@someone]" in prose must never widen the approver set. Keep this in step
# with tasks/scripts/alert_maintainer_change.py, which reports the deltas this
# gate enforces.
MAINTAINER_RE = re.compile(
    r"\[@([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)\]\(https://github\.com/"
)

# States that express a standing position. COMMENTED and PENDING leave a
# reviewer's earlier approval intact, which is how GitHub itself treats them.
DECISIVE_STATES = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})
# GitHub's numeric ID for gator-review-bot[bot], independent of review text.
GATOR_BOT_ID = 363243726
WEB_FLOW_ID = 19864447


def parse_maintainers(markdown: str) -> set[str]:
    """Return the lowercased GitHub logins listed in a MAINTAINERS.md table."""
    return {match.group(1).lower() for match in MAINTAINER_RE.finditer(markdown)}


def latest_decisive_reviews(reviews: list[dict]) -> dict[str, dict]:
    """Index the latest decisive review for each login by GitHub review ID."""
    positions: dict[str, dict] = {}
    for entry in sorted(reviews, key=lambda review: review.get("id") or 0):
        state = str(entry.get("state") or "").upper()
        login = str((entry.get("user") or {}).get("login") or "").lower()
        if state in DECISIVE_STATES and login:
            positions[login] = entry
    return positions


def parse_reviews_to_approvers(reviews: list[dict]) -> set[str]:
    """Return the lowercased logins whose current review state is an approval.

    A reviewer's latest decisive review supersedes their earlier ones, ordered
    by review id rather than by the order the caller assembled the pages in.
    """
    return {
        login
        for login, entry in latest_decisive_reviews(reviews).items()
        if entry["state"].upper() == "APPROVED"
    }


def verify_maintainer_commits(
    pages: list[dict], maintainers: set[str], head_sha: str
) -> bool:
    """Require a complete current-head commit list and verified maintainers."""
    commits: dict[str, dict] = {}
    snapshot = None
    for page in pages:
        pr = (page.get("data") or {}).get("repository", {}).get("pullRequest")
        if page.get("errors") or not pr or pr.get("headRefOid") != head_sha:
            print("Could not verify PR commits for the approved head")
            return False
        connection = pr["commits"]
        current = (pr["baseRefOid"], connection["totalCount"])
        if snapshot is not None and snapshot != current:
            print("PR commit list changed while verifying Gator approval")
            return False
        snapshot = current
        for node in connection["nodes"]:
            commit = node["commit"]
            oid = commit["oid"]
            if oid in commits:
                print("Duplicate commit while verifying Gator approval")
                return False
            commits[oid] = commit
    if snapshot is None or len(commits) != snapshot[1] or head_sha not in commits:
        print("Could not verify the complete PR commit list for Gator approval")
        return False

    for oid, commit in commits.items():
        author = ((commit.get("author") or {}).get("user") or {}).get("login", "")
        committer = (commit.get("committer") or {}).get("user") or {}
        signature = commit.get("signature") or {}
        signer = (signature.get("signer") or {}).get("databaseId")
        # GitHub-signed web commits can have no mapped committer. Verify the
        # web-flow signer explicitly instead of trusting a raw committer email.
        web_commit = (
            commit.get("committedViaWeb") is True
            and signature.get("wasSignedByGitHub") is True
            and signer == WEB_FLOW_ID
        )
        maintainer_committer = (
            committer.get("login", "").lower() in maintainers
            and signer is not None
            and signer == committer.get("databaseId")
        )
        if (
            author.lower() not in maintainers
            or signature.get("isValid") is not True
            or not (web_commit or maintainer_committer)
        ):
            print(f"Commit {oid[:12]} is not a verified maintainer commit")
            return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--maintainers",
        required=True,
        type=Path,
        help="MAINTAINERS.md read from the default branch",
    )
    parser.add_argument(
        "--reviews",
        required=True,
        type=Path,
        help="JSON array returned by the list-reviews API",
    )
    args = parser.parse_args(argv)
    # Keep the CLI compatible with the workflow and helper on different
    # revisions. Older helpers on main can ignore the App-only metadata.
    pr_author = os.environ.get("OPENSHELL_PR_AUTHOR", "").lower()
    head_sha = os.environ.get("OPENSHELL_PR_HEAD_SHA", "")
    commit_pages_path = os.environ.get("OPENSHELL_PR_COMMIT_PAGES", "")

    maintainers = parse_maintainers(args.maintainers.read_text(encoding="utf-8"))
    if not maintainers:
        # Fail closed: an unparseable list must never satisfy the gate.
        print("Could not parse any maintainers from MAINTAINERS.md")
        return 1

    reviews = json.loads(args.reviews.read_text(encoding="utf-8"))
    approvers = sorted(parse_reviews_to_approvers(reviews) & maintainers)
    if approvers:
        print("Approved by " + ", ".join(f"@{login}" for login in approvers))
        return 0

    gator_review = latest_decisive_reviews(reviews).get("gator-review-bot[bot]", {})
    if (
        pr_author in maintainers
        and re.fullmatch(r"[0-9a-f]{40}", head_sha)
        and (gator_review.get("user") or {}).get("id") == GATOR_BOT_ID
        and gator_review.get("state", "").upper() == "APPROVED"
        and gator_review.get("commit_id") == head_sha
        and commit_pages_path
        and verify_maintainer_commits(
            json.loads(Path(commit_pages_path).read_text(encoding="utf-8")),
            maintainers,
            head_sha,
        )
    ):
        print(
            "Approved by Gator on the current head of a PR with verified maintainer commits"
        )
        return 0

    print(
        "Needs maintainer approval or current-head Gator approval of a maintainer-authored PR with verified maintainer commits"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
