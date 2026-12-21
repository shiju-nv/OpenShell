#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

GATOR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="$GATOR_DIR/bin"
ROOT_DIR="$(cd "$GATOR_DIR/../../.." && pwd)"
LEDGER="$SCRIPT_DIR/review-feedback-ledger"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/review-threads.json" <<'JSON'
{
  "data": {
    "repository": {
      "pullRequest": {
        "author": {
          "login": "drew"
        },
        "headRefOid": "2222222222222222222222222222222222222222",
        "baseRefOid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "reviewThreads": {
          "nodes": [
            {
              "id": "resolved-gator-thread",
              "isResolved": true,
              "isOutdated": false,
              "path": "tasks/scripts/release.py",
              "line": 170,
              "resolvedBy": {
                "login": "drew"
              },
              "comments": {
                "nodes": [
                  {
                    "databaseId": 3668742319,
                    "author": {
                      "login": "gator-review-bot",
                      "databaseId": 363243726
                    },
                    "authorAssociation": "MEMBER",
                    "body": "> **gator-agent**\n\n**Warning:** Keep the package smoke test.",
                    "createdAt": "2026-07-28T19:53:23Z",
                    "updatedAt": "2026-07-28T19:53:23Z",
                    "url": "https://example.test/discussion/3668742319",
                    "commit": {
                      "oid": "old-head"
                    },
                    "pullRequestReview": {
                      "id": "review-node-1"
                    },
                    "replyTo": null
                  },
                  {
                    "databaseId": 3668793967,
                    "author": {
                      "login": "drew"
                    },
                    "authorAssociation": "MEMBER",
                    "body": "This is fine, already have release canaries.",
                    "createdAt": "2026-07-28T20:02:11Z",
                    "updatedAt": "2026-07-28T20:02:12Z",
                    "url": "https://example.test/discussion/3668793967",
                    "commit": {
                      "oid": "old-head"
                    },
                    "pullRequestReview": {
                      "id": "review-node-1"
                    },
                    "replyTo": {
                      "databaseId": 3668742319
                    }
                  }
                ]
              }
            },
            {
              "id": "open-gator-thread",
              "isResolved": false,
              "isOutdated": false,
              "path": "nix/test-guest/README.md",
              "line": 66,
              "resolvedBy": null,
              "comments": {
                "nodes": [
                  {
                    "databaseId": 3669570338,
                    "author": {
                      "login": "drew",
                      "databaseId": 42
                    },
                    "authorAssociation": "MEMBER",
                    "body": "> **gator-agent**\n\n**Warning — GATOR-11111111-03:** Document only paths present in this PR.",
                    "createdAt": "2026-07-28T22:18:17Z",
                    "updatedAt": "2026-07-28T22:18:17Z",
                    "url": "https://example.test/discussion/3669570338",
                    "commit": {
                      "oid": "new-head"
                    },
                    "pullRequestReview": {
                      "id": "review-node-1"
                    },
                    "replyTo": null
                  }
                ]
              }
            },
            {
              "id": "human-only-thread",
              "isResolved": false,
              "isOutdated": false,
              "path": "README.md",
              "line": 1,
              "resolvedBy": {
                "login": "drew"
              },
              "comments": {
                "nodes": [
                  {
                    "databaseId": 1,
                    "author": {
                      "login": "reviewer",
                      "databaseId": 43
                    },
                    "authorAssociation": "MEMBER",
                    "body": "> **gator-agent**\n\nGATOR-11111111-04 — An unrelated review with a copied marker.",
                    "createdAt": "2026-07-28T18:00:00Z",
                    "updatedAt": "2026-07-28T18:00:00Z",
                    "url": "https://example.test/discussion/1",
                    "commit": {
                      "oid": "old-head"
                    },
                    "pullRequestReview": null,
                    "replyTo": null
                  }
                ]
              }
            }
          ],
          "pageInfo": {
            "hasNextPage": false,
            "endCursor": null
          }
        }
      }
    }
  }
}
JSON

cat > "$tmp/reviews.json" <<'JSON'
[
  {
    "id": 4801295794,
    "user": {
      "id": 42,
      "login": "drew"
    },
    "author_association": "MEMBER",
    "body": "> **gator-agent**\n\n## PR Review Status\n\nGeneral findings:\n- Finding ID: GATOR-11111111-01 — Keep package verification.\n\n<details>\n<summary>Gator metadata</summary>\n\n- Head SHA: `1111111111111111111111111111111111111111`\n- Base SHA: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`\n- Merge base SHA: `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`\n- Patch ID: `cccccccccccccccccccccccccccccccccccccccc`\n- Gator payload: `2`\n\n</details>",
    "state": "COMMENTED",
    "submitted_at": "2026-07-28T19:53:23Z",
    "commit_id": "1111111111111111111111111111111111111111"
  },
  {
    "id": 4801295795,
    "user": {
      "login": "reviewer"
    },
    "author_association": "MEMBER",
    "body": "Ordinary human review",
    "state": "COMMENTED",
    "submitted_at": "2026-07-28T19:54:23Z",
    "commit_id": "1111111111111111111111111111111111111111"
  }
]
JSON

cat > "$tmp/issue-comments.json" <<'JSON'
[
  {
    "id": 9001,
    "user": {
      "id": 42,
      "login": "drew"
    },
    "author_association": "MEMBER",
    "body": "> **gator-agent**\n\n## Re-check After Maintainer Update\n\nHead SHA: `1111111111111111111111111111111111111111`\nBase SHA: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`\nMerge base SHA: `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`\nPatch ID: `cccccccccccccccccccccccccccccccccccccccc`\nGator payload: `2`\n\nCarried finding: GATOR-11111111-02",
    "created_at": "2026-07-28T20:00:00Z",
    "updated_at": "2026-07-28T20:00:00Z",
    "html_url": "https://example.test/comment/9001"
  },
  {
    "id": 9002,
    "user": {
      "login": "reviewer"
    },
    "author_association": "MEMBER",
    "body": "Ordinary human issue comment",
    "created_at": "2026-07-28T20:01:00Z",
    "updated_at": "2026-07-28T20:01:00Z",
    "html_url": "https://example.test/comment/9002"
  }
]
JSON

jq -n \
  --slurpfile thread_pages "$tmp/review-threads.json" \
  --slurpfile review_pages "$tmp/reviews.json" \
  --slurpfile issue_comment_pages "$tmp/issue-comments.json" \
  '{
    operator_id: 42,
    thread_pages: $thread_pages,
    review_pages: $review_pages,
    issue_comment_pages: $issue_comment_pages,
    current_tree: {
      head_sha: "2222222222222222222222222222222222222222",
      base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      merge_base_sha: "dddddddddddddddddddddddddddddddddddddddd",
      patch_id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    }
  }' > "$tmp/raw-ledger-input.json"

"$LEDGER" --input "$tmp/raw-ledger-input.json" > "$tmp/ledger.json"
jq '
  .review_pages[0][0].body += "\n- Specialist consults: review-networking, review-security\n" |
  .issue_comment_pages[0][0].body += "\n- Specialist consults: none\n" |
  .thread_pages[0].data.repository.pullRequest.reviewThreads.nodes[1].viewerCanResolve = false
' "$tmp/raw-ledger-input.json" > "$tmp/consult-input.json"
"$LEDGER" --input "$tmp/consult-input.json" > "$tmp/consult-ledger.json"
jq -e '
    any(.reviews[]; .specialist_consults == ["review-networking", "review-security"]) and
    any(.issue_comments[]; .specialist_consults == []) and
    any(.threads[]; .viewer_can_resolve == false)
' "$tmp/consult-ledger.json" >/dev/null
jq -e 'all(.dispositions[]; .specialist_consults == null)' "$tmp/ledger.json" >/dev/null

jq -e '
    .schema_version == 5 and
    .pr_author == "drew" and
    .current_head_sha == "2222222222222222222222222222222222222222" and
    .current_base_sha == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" and
    .current_merge_base_sha == "dddddddddddddddddddddddddddddddddddddddd" and
    .current_patch_id == "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" and
    .last_reviewed_sha == "1111111111111111111111111111111111111111" and
    .last_reviewed_patch_id == "cccccccccccccccccccccccccccccccccccccccc" and
    .review_scope.mode == "follow_up" and
    .review_scope.previous_reviewed_sha == "1111111111111111111111111111111111111111" and
    (.reviews | length) == 1 and
    (.issue_comments | length) == 1 and
    (.dispositions | length) == 2 and
    .reviews[0].finding_ids == ["GATOR-11111111-01"] and
    .reviews[0].payload_version == 2 and
    .issue_comments[0].finding_ids == ["GATOR-11111111-02"] and
    (.reviews[0].summary_body | contains("Keep package verification")) and
    (.threads | length) == 1 and
    (
        .threads[]
        | select(.thread_id == "open-gator-thread")
        | .is_resolved == false and
          .finding_id == "GATOR-11111111-03"
    ) and
    (all(.threads[]; .thread_id != "human-only-thread"))
    and .review_telemetry.review_rounds == 1
    and .review_telemetry.finding_bearing_rounds == 1
    and .review_telemetry.review_budget_exhausted == false
    and (
      .finding_history[]
      | select(.finding_id == "GATOR-11111111-01")
      | .first_seen_head_sha ==
        "1111111111111111111111111111111111111111"
    )
 ' "$tmp/ledger.json" >/dev/null

cat > "$tmp/follow-up.json" <<'JSON'
{
  "schema_version": 1,
  "reviewed_head_sha": "2222222222222222222222222222222222222222",
  "review_mode": "follow_up",
  "findings": [],
  "fix_checks": [
    {"finding_id": "GATOR-11111111-03", "verdict": "fixed", "checked_at": ["README.md:1"]}
  ]
}
JSON
"$SCRIPT_DIR/validate-review-findings" "$tmp/follow-up.json" "$tmp/ledger.json" >/dev/null

jq '
  .thread_pages[0].data.repository.pullRequest.headRefOid = .review_pages[0][0].commit_id |
  del(.operator_id)
' "$tmp/raw-ledger-input.json" > "$tmp/app-input.json"
"$LEDGER" --input "$tmp/app-input.json" > "$tmp/app-ledger.json"
jq -e '
  .review_scope.mode == "initial" and
  .review_telemetry.finding_bearing_rounds == 0 and
  (.dispositions | length) == 0 and
  (.threads | length) == 1 and
  (.threads[0] |
    .thread_id == "resolved-gator-thread" and
    .is_resolved == true and
    .resolved_by == "drew" and
    .finding_id == "gator-inline-3668742319" and
    .comments[1].body == "This is fine, already have release canaries." and
    .comments[1].reply_to == 3668742319)
' "$tmp/app-ledger.json" >/dev/null
jq '.operator_id = 44' "$tmp/app-input.json" > "$tmp/other-operator-input.json"
"$LEDGER" --input "$tmp/other-operator-input.json" > "$tmp/other-operator-ledger.json"
jq -e '
  .review_scope.mode == "initial" and
  (.dispositions | length) == 0 and
  (.threads | length) == 0
' "$tmp/other-operator-ledger.json" >/dev/null

jq '
  .review_pages = [] |
  .issue_comment_pages = []
' "$tmp/raw-ledger-input.json" > "$tmp/initial-input.json"
"$LEDGER" --input "$tmp/initial-input.json" > "$tmp/initial-ledger.json"
jq -e '
  .review_scope.mode == "initial" and
  .last_reviewed_sha == null and
  (.dispositions | length) == 0
' "$tmp/initial-ledger.json" >/dev/null

jq '
  .thread_pages[0].data.repository.pullRequest.headRefOid =
    "3333333333333333333333333333333333333333" |
  .current_tree.head_sha = "3333333333333333333333333333333333333333" |
  .current_tree.patch_id = "cccccccccccccccccccccccccccccccccccccccc"
' "$tmp/raw-ledger-input.json" > "$tmp/rebase-equivalent-input.json"
"$LEDGER" --input "$tmp/rebase-equivalent-input.json" \
  > "$tmp/rebase-equivalent-ledger.json"
jq -e '
  .review_scope.mode == "already_reviewed" and
  .review_scope.rebase_equivalent == true and
  .review_telemetry.current_patch_matches_last_review == true
' "$tmp/rebase-equivalent-ledger.json" >/dev/null

jq '
  .review_pages[0] += [
    {
      "id": 4801295796,
       "user": {"id": 42, "login": "drew"},
      "author_association": "MEMBER",
      "body": "> **gator-agent**\n\n## PR Review Status\n\nHead SHA: `1211111111111111111111111111111111111111`\n\nGATOR-12111111-01",
      "state": "COMMENTED",
      "submitted_at": "2026-07-28T20:53:23Z",
      "commit_id": "1211111111111111111111111111111111111111"
    },
    {
      "id": 4801295797,
       "user": {"id": 42, "login": "drew"},
      "author_association": "MEMBER",
      "body": "> **gator-agent**\n\n## PR Review Status\n\nHead SHA: `1311111111111111111111111111111111111111`\n\nGATOR-13111111-01",
      "state": "COMMENTED",
      "submitted_at": "2026-07-28T21:53:23Z",
      "commit_id": "1311111111111111111111111111111111111111"
    }
  ]
' "$tmp/raw-ledger-input.json" > "$tmp/budget-exhausted-input.json"
"$LEDGER" --input "$tmp/budget-exhausted-input.json" \
  > "$tmp/budget-exhausted-ledger.json"
jq -e '
  .review_scope.mode == "critical_only" and
  .review_scope.review_budget_exhausted == true and
  .review_telemetry.finding_bearing_rounds == 3
' "$tmp/budget-exhausted-ledger.json" >/dev/null

jq '
  .thread_pages[0].data.repository.pullRequest.headRefOid =
    "1111111111111111111111111111111111111111"
' "$tmp/raw-ledger-input.json" > "$tmp/already-reviewed-input.json"
"$LEDGER" --input "$tmp/already-reviewed-input.json" \
  > "$tmp/already-reviewed-ledger.json"
jq -e '
  .review_scope.mode == "already_reviewed" and
  .review_scope.current_head_sha ==
    "1111111111111111111111111111111111111111" and
  .review_scope.previous_reviewed_sha ==
    "1111111111111111111111111111111111111111"
' "$tmp/already-reviewed-ledger.json" >/dev/null

printf '{"data":{"repository":{"pullRequest":null}}}\n' > "$tmp/missing-pr.json"
if "$LEDGER" --input "$tmp/missing-pr.json" >/dev/null 2>&1; then
    echo "FAIL: missing PR response produced a valid ledger" >&2
    exit 1
fi

# Exercise live collection against real local Git trees, including a diff
# larger than GitHub's full-diff limit. No PR code is checked out by the helper.
mkdir -p "$tmp/mock-bin" "$tmp/source"
git -C "$tmp/source" init --quiet
git -C "$tmp/source" -c user.name=Test -c user.email=test@example.test \
    commit --quiet --allow-empty -m base
base="$(git -C "$tmp/source" rev-parse HEAD)"
seq 1 30000 > "$tmp/source/schema.json"
git -C "$tmp/source" add schema.json
git -C "$tmp/source" -c user.name=Test -c user.email=test@example.test \
    commit --quiet -m schema
head="$(git -C "$tmp/source" rev-parse HEAD)"
expected_patch="$(git -C "$tmp/source" diff "$base" "$head" | git patch-id --stable | awk '{print $1}')"
jq --arg head "$head" --arg base "$base" '
  .data.repository.pullRequest.headRefOid = $head |
  .data.repository.pullRequest.baseRefOid = $base
' "$tmp/review-threads.json" > "$tmp/live-threads.json"
export LEDGER_TEST_TMP="$tmp" LEDGER_TEST_BASE="$base"
export LEDGER_TEST_REAL_GIT="$(command -v git)"
cat > "$tmp/mock-bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  'api user') printf '{"id":42}\n' ;;
  *'mutation ResolveGatorReviewThread'*) touch "$LEDGER_TEST_TMP/unexpected-write"; exit 1 ;;
  *graphql*) cat "$LEDGER_TEST_TMP/live-threads.json" ;;
  *compare/*) echo "$LEDGER_TEST_BASE" ;;
  *reviews\?*) cat "$LEDGER_TEST_TMP/reviews.json" ;;
  *comments\?*) cat "$LEDGER_TEST_TMP/issue-comments.json" ;;
  *collaborators/*/permission*)
    actor="${2%/permission}"
    actor="${actor##*/}"
    echo "$actor" >> "$LEDGER_TEST_TMP/permission-queries"
    [[ "${LEDGER_TEST_PERMISSION_FAIL:-0}" != 1 ]] || exit 1
    case "$actor" in
      drew) echo "${LEDGER_TEST_AUTHOR_PERMISSION:-write}" ;;
      outsider) echo read ;;
      *) exit 1 ;;
    esac ;;
  *) echo 'unexpected GitHub request (full diffs unavailable)' >&2; exit 1 ;;
esac
SH
cat > "$tmp/mock-bin/git" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
args=()
for arg in "$@"; do
  if [[ "$arg" == https://github.com/* ]]; then
    [[ "${LEDGER_TEST_FETCH_FAIL:-0}" != 1 ]] || exit 1
    arg="$LEDGER_TEST_TMP/source"
  fi
  args+=("$arg")
done
exec "$LEDGER_TEST_REAL_GIT" "${args[@]}"
SH
chmod +x "$tmp/mock-bin/gh" "$tmp/mock-bin/git"
OPENSHELL_AGENT_OPTION_GITHUB=user PATH="$tmp/mock-bin:$PATH" \
    "$LEDGER" ai-openshell openshell 4288 > "$tmp/live-ledger.json"
jq -e --arg patch "$expected_patch" --arg head "$head" '
  .current_patch_id == $patch and .review_scope.current_head_sha == $head and
   [.threads[].thread_id] == ["open-gator-thread"]
' "$tmp/live-ledger.json" >/dev/null
if PATH="$tmp/mock-bin:$PATH" "$SCRIPT_DIR/resolve-gator-review-threads" \
    "$tmp/live-ledger.json" GATOR-11111111-04 >/dev/null 2>&1; then
    echo "expected the unrelated thread with a copied marker to be refused" >&2
    exit 1
fi
[[ ! -e "$tmp/unexpected-write" ]]
PATH="$tmp/mock-bin:$PATH" LEDGER_TEST_FETCH_FAIL=1 \
    "$LEDGER" ai-openshell openshell 4288 > "$tmp/no-patch-ledger.json"
jq -e '
  .current_patch_id == null and
  .review_scope.rebase_equivalent == false and
  .review_scope.mode != "already_reviewed" and
  (.threads | length) > 0
' "$tmp/no-patch-ledger.json" >/dev/null

# Maintainer-authors retain repository authority on unresolved threads.
# Keep the reply verbatim: authority is verified mechanically, but acceptance
# must be interpreted in context rather than by a waiver keyword regex.
jq '
  .data.repository.pullRequest.reviewThreads.nodes[0] |= (
    .isResolved = false |
    .comments.nodes[1].body = "\"First result wins\" is intentional in the simplified design." |
    .comments.nodes += [.comments.nodes[1] | .author.login = "outsider"]
  )
' "$tmp/live-threads.json" > "$tmp/waiver-threads.json"
mv "$tmp/waiver-threads.json" "$tmp/live-threads.json"
for permission in write maintain admin; do
  : > "$tmp/permission-queries"
  OPENSHELL_AGENT_OPTION_GITHUB=app LEDGER_TEST_AUTHOR_PERMISSION="$permission" \
    PATH="$tmp/mock-bin:$PATH" "$LEDGER" --skip-patch-identity \
    ai-openshell openshell 4288 > "$tmp/waiver-ledger.json"
  jq -e --arg permission "$permission" '
    .pr_author == "drew" and
    .actor_permissions.drew == $permission and
    .actor_permissions.outsider == "read" and
    (.threads[] | select(.thread_id == "resolved-gator-thread") |
      .is_resolved == false and
      .comments[1].author == "drew" and
      .comments[1].body == "\"First result wins\" is intentional in the simplified design." and
      .comments[2].author == "outsider")
  ' "$tmp/waiver-ledger.json" >/dev/null
  [[ "$(grep -cx drew "$tmp/permission-queries")" == 1 ]]
done
# The same author reply grants no authority when permission is read-only.
OPENSHELL_AGENT_OPTION_GITHUB=app LEDGER_TEST_AUTHOR_PERMISSION=read \
  PATH="$tmp/mock-bin:$PATH" "$LEDGER" --skip-patch-identity \
  ai-openshell openshell 4288 > "$tmp/nonmaintainer-ledger.json"
jq -e '.actor_permissions.drew == "read"' "$tmp/nonmaintainer-ledger.json" >/dev/null
# Failed verification is unknown, not authority inferred from MEMBER or author.
OPENSHELL_AGENT_OPTION_GITHUB=app LEDGER_TEST_PERMISSION_FAIL=1 \
  PATH="$tmp/mock-bin:$PATH" "$LEDGER" --skip-patch-identity \
  ai-openshell openshell 4288 > "$tmp/unknown-authority-ledger.json" 2>"$tmp/authority-errors"
jq -e '.actor_permissions | has("drew") and .drew == null' \
  "$tmp/unknown-authority-ledger.json" >/dev/null
grep -q 'waiver authority needs verification' "$tmp/authority-errors"

jq '
  .review_pages = [] |
  .thread_pages[0].data.repository.pullRequest.reviewThreads.nodes = [] |
  .issue_comment_pages = [[{
     id: 9900,
     user: {id: 42},
    body: "> **gator-agent**\n\n## Blocked\n\nHead SHA: `2222222222222222222222222222222222222222`\nReview mode: `initial; reviewer deferred for process blockers`\nBlocked reason: `test_dispatch_required`",
    created_at: "2026-07-28T20:00:00Z"
  }]]
' "$tmp/raw-ledger-input.json" > "$tmp/process-input.json"
"$LEDGER" --input "$tmp/process-input.json" > "$tmp/process-ledger.json"
jq -e '
  (.dispositions | length) == 1 and
  .dispositions[0].is_code_review == false and
  .review_rounds == 0 and .last_reviewed_sha == null and
  .review_scope.mode == "initial"
' "$tmp/process-ledger.json" >/dev/null

# Status acknowledgements preserve history but are not new review rounds or
# repeated findings, even when they mention the original finding ID.
jq '
  .issue_comment_pages[0] += [{
    id: 9901, user: {id: 42},
    body: "> **gator-agent**\n\n## Gator Status Update\n\nResolved GATOR-11111111-01.\nHead SHA: `2222222222222222222222222222222222222222`\nGator payload: `31`",
    created_at: "2026-12-11T00:00:00Z"
  }]
' "$tmp/raw-ledger-input.json" > "$tmp/status-input.json"
"$LEDGER" --input "$tmp/status-input.json" > "$tmp/status-ledger.json"
jq -e --slurpfile before "$tmp/ledger.json" '
  any(.issue_comments[]; .is_status_update == true and .is_code_review == false) and
  .last_reviewed_sha == $before[0].last_reviewed_sha and
  .review_telemetry == $before[0].review_telemetry and
  .review_scope == $before[0].review_scope and
  .finding_history == $before[0].finding_history
' "$tmp/status-ledger.json" >/dev/null

rg -q 'COPY bin/review-feedback-ledger /usr/local/bin/review-feedback-ledger' \
  "$GATOR_DIR/Dockerfile"
rg -q 'COPY bin/resolve-gator-review-threads /usr/local/bin/resolve-gator-review-threads' \
  "$GATOR_DIR/Dockerfile"
rg -q 'COPY bin/validate-review-findings /usr/local/bin/validate-review-findings' \
  "$GATOR_DIR/Dockerfile"
rg -q 'COPY bin/review-team /usr/local/bin/review-team' \
  "$GATOR_DIR/Dockerfile"
ruby -ryaml -e '
  manifest = YAML.load_file(ARGV.fetch(0))
  abort unless manifest.fetch("payload_version") == 35
  resource = manifest.fetch("resources").find {
    |entry| entry.fetch("id") == "gator-review-findings-schema"
  }
  abort unless resource.fetch("destination") ==
    "skills/gator-gate/references/review-findings-schema.md"
' "$GATOR_DIR/agent.yaml"
rg -Fq 'manifest.fetch("resources", [])' "$ROOT_DIR/scripts/agents/run.sh"
rg -Fq 'Gator payload version: {{PAYLOAD_VERSION}}' \
    "$GATOR_DIR/prompts/gator.md"
rg -Fq 'Do not compare its' "$GATOR_DIR/prompts/gator.md"
rg -Fq 'Payload upgrades require an operator restart.' "$GATOR_DIR/prompts/gator.md"
if rg -q 'stale_gator_payload|If the published integer is greater' \
    "$GATOR_DIR/prompts/gator.md"; then
    echo "FAIL: Gator must not self-exit when a newer payload is published" >&2
    exit 1
fi
for profile in github-gator github-app-gator; do
    if rg -Fq '/repos/ai-openshell/openshell/contents/.agents/agents/gator/agent.yaml' \
        "$GATOR_DIR/providers/$profile.yaml"; then
        echo "FAIL: obsolete cross-repository payload lookup rule" >&2
        exit 1
    fi
done
rg -Fq 'review-feedback-ledger "${REPO%/*}" "${REPO#*/}" <pr-number>' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'Keep the same GitHub identity for the life of a watcher' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'review feedback ledger' "$GATOR_DIR/prompts/gator.md"
rg -Fq 'Reconcile maintainer waivers before requesting a convergence decision' \
    "$GATOR_DIR/prompts/gator.md"
rg -Fq 'even when the commenter is the PR author' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'including replies on an already-reviewed head' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'saying a fix is intentional, quoting someone else' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'gh pr checks <pr-number> --required' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Non-required' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'checks, including advisory compatibility review, never block review' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'or approval-blocked required workflows do not defer initial or follow-up review.' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Do not defer reviewing new commits until workflow approval clears.' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Pending test dispatch or workflow approval need not clear for this first review.' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Gator approval means code review is clear; GitHub enforces CI merge requirements.' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'never describe skipped suites as passing test coverage or a code approval as' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Gator approves code; GitHub enforces CI and merge requirements.' \
    "$GATOR_DIR/prompts/gator.md"
# Keep security routing consistent across the gate, top-level prompt, and
# independent reviewer; PR-owned regressions must remain actionable reviews.
rg -Fq 'PR in that PR' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'private_security_review_required' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Do not initiate external disclosure' "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'not a generic private-security blocker' "$GATOR_DIR/prompts/gator.md"
rg -Fq 'Security classification alone is not a private-triage gate' \
    "$ROOT_DIR/.agents/agents/principal-engineer-reviewer/prompts/principal-engineer-reviewer.md"
rg -q '### Pragmatic review calibration' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'A new commit permits a delta review' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'Suggestions alone do not require' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'available evidence demonstrates a Critical' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'Keep reviews pragmatic and convergent' \
    "$GATOR_DIR/prompts/gator.md"
rg -q '### Pragmatic review calibration' \
    "$ROOT_DIR/.agents/agents/principal-engineer-reviewer/prompts/principal-engineer-reviewer.md"
rg -q 'Do not mine unchanged code for new findings' \
    "$ROOT_DIR/.agents/agents/principal-engineer-reviewer/prompts/principal-engineer-reviewer.md"
rg -q 'three finding-bearing rounds' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'alone is not a process blocker' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q '`test_dispatch_required`' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'Apply `test:windows` whenever a PR affects Windows support' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -q 'require the `test:windows` label' \
    "$ROOT_DIR/.agents/agents/principal-engineer-reviewer/prompts/principal-engineer-reviewer.md"
rg -q 'attacker_or_operator_prerequisite' \
    "$GATOR_DIR/skills/gator-gate/references/review-findings-schema.md"
rg -Fq 'Write `Summary` as natural prose that can be read aloud' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq '<summary>Agent context</summary>' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq '<summary>Gator metadata</summary>' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"
rg -Fq 'Those fields validate the finding;' \
    "$GATOR_DIR/skills/gator-gate/SKILL.md"

printf 'PASS: gator review feedback ledger tests\n'
