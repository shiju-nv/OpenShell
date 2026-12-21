#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

GATOR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="$GATOR_DIR/bin"
WRAPPER="$SCRIPT_DIR/gh"
export OPENSHELL_AGENT_OPTION_REPO=ai-openshell/openshell

assert_status() {
    local expected="$1"
    local actual="$2"
    local name="$3"

    if [[ "$actual" -ne "$expected" ]]; then
        printf 'FAIL: %s: expected status %s, got %s\n' "$name" "$expected" "$actual" >&2
        exit 1
    fi
}

make_mock_gh() {
    local dir="$1"
    local existing_body="$2"
    local current_is_draft="${3:-false}"
    local lookup_failure="${4:-}"
    export MOCK_EXISTING_BODY="$existing_body"
    export MOCK_CURRENT_IS_DRAFT="$current_is_draft"
    export MOCK_LOOKUP_FAILURE="$lookup_failure"

    cat > "$dir/mock-gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' "$*" >> "$MOCK_GH_LOG"

if [[ "$1" == "api" && "$2" == "user" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "user" ]] || exit 1
    printf '{"id":42}\n'
    exit 0
fi

if [[ "$1" == "api" && "$2" == "repos/ai-openshell/openshell/pulls/1865" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "pull" ]] || exit 1
    jq -n --arg sha '0e4d7af7722fbedce2307d571b0c937a1eb3250f' --argjson draft "$MOCK_CURRENT_IS_DRAFT" '{head:{sha:$sha},draft:$draft}'
    exit 0
fi

if [[ "$1" == "api" && "$2" == "repos/ai-openshell/openshell/issues/1865/comments" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "comments" ]] || exit 1
    jq -n --argjson id "${MOCK_EXISTING_AUTHOR_ID:-42}" \
        --arg body "$MOCK_EXISTING_BODY" --arg extra "${MOCK_EXTRA_EXISTING_BODY:-}" \
        --arg time "${MOCK_COMMENT_TIMESTAMP:-2026-12-01T00:00:00Z}" \
        --arg extra_time "${MOCK_EXTRA_TIMESTAMP:-2026-12-02T00:00:00Z}" '
        [{user:{id:$id},body:$body,created_at:$time},
         {user:{id:$id},body:$extra,created_at:$extra_time}] |
        map(select(.body | length > 0))' |
        jq -r "${!#}"
    exit 0
fi

if [[ "$1" == "api" && "$2" == "repos/ai-openshell/openshell/pulls/1865/reviews" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "reviews" ]] || exit 1
    jq -n --argjson id "${MOCK_EXISTING_AUTHOR_ID:-42}" --arg body "${MOCK_EXISTING_REVIEW_BODY:-}" \
        --arg time "${MOCK_REVIEW_TIMESTAMP:-2026-11-30T00:00:00Z}" \
        --arg state "${MOCK_REVIEW_STATE:-COMMENTED}" '
        [$body | select(length > 0) |
         {user:{id:$id},body:.,submitted_at:$time,state:$state}]' |
        jq -r "${!#}"
    exit 0
fi

if [[ "$1" == "api" && "$*" == *"repos/ai-openshell/openshell/pulls/1865/reviews"* ]]; then
    printf '%s\n' 'review posted'
    exit 0
fi

if [[ "$1" == "api" && "$*" == *"repos/ai-openshell/openshell/issues/1865/comments"* ]]; then
    printf '%s\n' 'posted'
    exit 0
fi

printf '%s\n' 'unhandled mock-gh call' >&2
exit 2
MOCK
    chmod +x "$dir/mock-gh"
}

run_case() {
    local name="$1"
    local existing_body="$2"
    local post_body="$3"
    local expected_status="$4"
    local current_is_draft="${5:-false}"
    local lookup_failure="${6:-}"
    local route="${7:-issues/1865/comments}"

    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    export MOCK_GH_LOG="$tmp/gh.log"
    make_mock_gh "$tmp" "$existing_body" "$current_is_draft" "$lookup_failure"

    printf '{"body":%s}\n' "$(jq -Rn --arg body "$post_body" '$body')" > "$tmp/body.json"

    set +e
    OPENSHELL_REAL_GH="$tmp/mock-gh" "$WRAPPER" api --method POST "repos/ai-openshell/openshell/$route" --input "$tmp/body.json" >/tmp/gh-wrapper-test.out 2>/tmp/gh-wrapper-test.err
    local status=$?
    set -e

    assert_status "$expected_status" "$status" "$name"
    rm -rf "$tmp"
    trap - RETURN
}

run_review_case() {
    local name="$1"
    local existing_body="$2"
    local expected_status="$3"

    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    export MOCK_GH_LOG="$tmp/gh.log"
    make_mock_gh "$tmp" "$existing_body"

    jq -n \
        --arg body '> **gator-agent**

## PR Review Status

The review is ready for author follow-up.

<details>
<summary>Gator metadata</summary>

- Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
        --arg payload '- Gator payload: `5`

</details>' \
        --arg inline_body '> **gator-agent**

**Warning:** Keep this validation bound to the accepted value.' \
        '{
            event: "COMMENT",
            body: ($body + "\n" + $payload),
            comments: [{
                path: "crates/example/src/lib.rs",
                line: 42,
                side: "RIGHT",
                body: $inline_body
            }]
        }' > "$tmp/review.json"

    set +e
    OPENSHELL_REAL_GH="$tmp/mock-gh" "$WRAPPER" api --method POST repos/ai-openshell/openshell/pulls/1865/reviews --input "$tmp/review.json" >/tmp/gh-wrapper-test.out 2>/tmp/gh-wrapper-test.err
    local status=$?
    set -e

    assert_status "$expected_status" "$status" "$name"
    rm -rf "$tmp"
    trap - RETURN
}

same_sha_body='> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`'

status_body() {
    printf '> **gator-agent**\n\n## Gator Status Update\n\n%s\n\n<!-- gator-status: %s -->\n\n- Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`\n- Gator payload: `5`\n- Next state: `gator:blocked`\n' \
        "${2:-Remaining action changed.}" "$1"
}
status_a="$(status_body '{"state":"gator:blocked","waiting_on":[{"id":"GATOR-11111111-01","action":"fix-or-waive"},{"id":"upgrade","action":"decide"}]}')"
status_b="$(status_body '{"state":"gator:blocked","waiting_on":[{"id":"upgrade","action":"decide"}]}')"
run_case "status acknowledges a contracted action set on the same head" "$same_sha_body" "$status_b" 0
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "first status after review submission" "" "$status_a" 0
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "unchanged status is silent" "$status_b" "$status_b" 20
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "status prose does not create a transition" "$status_b" \
    "$(status_body '{"waiting_on":[{"action":"decide","id":"upgrade"}],"state":"gator:blocked"}' 'Reworded explanation.')" 20
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "action order does not create a transition" "$status_a" \
    "$(status_body '{"state":"gator:blocked","waiting_on":[{"id":"upgrade","action":"decide"},{"id":"GATOR-11111111-01","action":"fix-or-waive"}]}')" 20
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "expanding the action set is public" "$status_b" "$status_a" 0
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" MOCK_EXTRA_EXISTING_BODY="$status_b" \
    run_case "A to B to A is a real transition" "$status_a" "$status_a" 0
run_case "status alone does not prove code review" "" "$status_a" 22
run_case "status can update a pre-review process blocker" \
    "${same_sha_body/## PR Review Status/## Blocked}" "$status_a" 0
run_case "duplicate status snapshots rejected" "$same_sha_body" \
    "$status_a
<!-- gator-status: {\"state\":\"gator:blocked\",\"waiting_on\":[]} -->" 22
run_case "public state must match the snapshot" "$same_sha_body" \
    "${status_a/Next state: \`gator:blocked\`/Next state: \`gator:watch-pipeline\`}" 22
run_case "malformed status rejected" "$same_sha_body" \
    "$(status_body '{"state":"gator:blocked","waiting_on":"upgrade"}')" 22
run_case "stale status head rejected" "$same_sha_body" "${status_a//0e4d7af7722fbedce2307d571b0c937a1eb3250f/1111111111111111111111111111111111111111}" 22
run_case "stale status payload rejected" "$same_sha_body" "${status_a/Gator payload: \`5\`/Gator payload: \`4\`}" 22
run_case "status lookup fails closed" "$same_sha_body" "$status_b" 21 false reviews
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "status mixed with another review rejected" "$same_sha_body" "$status_b
## PR Review Status" 22
run_case "status in a review request rejected" "$same_sha_body" "$status_b" 22 false "" pulls/1865/reviews
run_review_case "status does not reserve a review slot" "$status_a" 0
# A status never reserves the review slot, but an actual prior review still does.
MOCK_EXTRA_EXISTING_BODY="$status_b" \
    run_review_case "status does not allow a second code review" "$same_sha_body" 20

# A newer canonical review is a comparison boundary, regardless of transport.
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" MOCK_REVIEW_TIMESTAMP=2026-12-03T00:00:00Z \
    run_case "a newer submitted review permits a recurring blocker" "$status_a" "$status_a" 0
MOCK_EXTRA_EXISTING_BODY="$same_sha_body" \
    run_case "a newer review issue comment permits a recurring blocker" "$status_a" "$status_a" 0
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" MOCK_REVIEW_TIMESTAMP=2026-12-03T00:00:00Z \
    MOCK_REVIEW_STATE=PENDING \
    run_case "a pending review does not supersede public status" "$same_sha_body" "$status_a" 0
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" MOCK_REVIEW_TIMESTAMP=2026-12-03T00:00:00Z \
    MOCK_REVIEW_STATE=PENDING MOCK_EXTRA_EXISTING_BODY="$same_sha_body" \
    MOCK_EXTRA_TIMESTAMP=2026-11-29T00:00:00Z \
    run_case "a pending review does not reset status deduplication" "$status_a" "$status_a" 20
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" MOCK_REVIEW_STATE=PENDING \
    run_case "pending-only review is not a public baseline" "" "$status_a" 22
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" MOCK_REVIEW_TIMESTAMP=2026-12-01T00:00:00Z \
    MOCK_EXTRA_EXISTING_BODY="$status_b" \
    run_case "a status newer than the review still deduplicates" "$status_a" "$status_b" 20
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    MOCK_EXTRA_EXISTING_BODY=$'> **gator-agent**\n\n## Author Follow-Up Nudge\nHead SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
    run_case "a newer nudge does not reset status deduplication" "$status_a" "$status_a" 20
MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_case "changed CI actions remain public on the same head" \
    "$(status_body '{"state":"gator:blocked","waiting_on":[{"id":"e2e","action":"wait-for-check"}]}')" \
    "$(status_body '{"state":"gator:blocked","waiting_on":[{"id":"workflow","action":"approve-workflow"}]}')" 0

OPENSHELL_AGENT_OPTION_GITHUB=app MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_review_case "App can review a head already reviewed by the operator" "" 0
OPENSHELL_AGENT_OPTION_GITHUB=app MOCK_EXISTING_AUTHOR_ID=363243726 MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_review_case "App cannot review the same head twice" "" 20
MOCK_EXISTING_AUTHOR_ID=43 \
    run_review_case "other operators do not reserve the current user's review slot" "$same_sha_body" 0
run_case "fails closed without the authenticated user identity" "" "$same_sha_body" 21 false user

run_case "blocks duplicate marked comment" \
    "$same_sha_body" \
    '> **gator-agent**

## Re-check After CI Update' \
    20

run_case "allows first marked comment" \
    '> **gator-agent**

## PR Review Status

Head SHA: `different-sha`' \
    '> **gator-agent**

## Follow-Up Needed' \
    0

run_case "allows first versioned review disposition" \
    '' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`' \
    0

run_case "allows unmarked comment" \
    "$same_sha_body" \
    '/ok to test 0e4d7af7722fbedce2307d571b0c937a1eb3250f' \
    0

run_case "allows terminal cleanup" \
    "$same_sha_body" \
    '> **gator-agent**

## Monitoring Complete' \
    0

run_case "allows a same-SHA author nudge" \
    "$same_sha_body" \
    '> **gator-agent**

## Author Follow-Up Nudge

This PR has been in `gator:in-review` for more than 48 business hours with unresolved review feedback.

@author, please respond to the review comments or push an update.' \
    0

run_case "blocks a same-SHA status comment that is not a TTL nudge" \
    "$same_sha_body" \
    '> **gator-agent**

## CI Update

Checks completed for the current head.' \
    20

run_case "blocks new reviewer failure disposition" \
    '' \
    '> **gator-agent**

## Blocked

Gator is blocked from completing the required independent re-review for current head `0e4d7af7722fbedce2307d571b0c937a1eb3250f` because the `principal-engineer-reviewer` sub-agent failed before producing a review result due to a Codex token refresh/authentication error.' \
    20

run_case "ignores legacy reviewer failure disposition" \
    '> **gator-agent**

## Blocked

Gator is blocked from completing the required independent re-review for current head `0e4d7af7722fbedce2307d571b0c937a1eb3250f` because the `principal-engineer-reviewer` sub-agent failed before producing a review result due to a Codex token refresh/authentication error.' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`' \
    0

draft_blocked_body='> **gator-agent**

## Blocked

Gator is blocked because PR #1865 is still marked as a draft.

Next action: @author, mark the pull request ready for review.

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`'

run_case "ignores draft blocker after PR is ready" \
    "$draft_blocked_body" \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`' \
    0 \
    false

run_case "blocks duplicate draft blocker while PR remains draft" \
    "$draft_blocked_body" \
    '> **gator-agent**

## Blocked

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
    20 \
    true

run_review_case "allows first batched inline review as one disposition" \
    '' \
    0

run_review_case "blocks a later batched inline review for the same SHA" \
    "$same_sha_body" \
    20

run_case "rejects an unversioned review disposition" \
    '' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
    22

run_case "fails closed when comment history lookup fails" \
    '' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `2`' \
    21 \
    false \
    comments

process_blocked_body='> **gator-agent**

## Blocked

Required workflows await native approval. Code review remains deferred.

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Review mode: `initial; reviewer deferred for process blockers`
Blocked reason: `test_dispatch_required`'

run_review_case "allows first review after a deferred process report" \
    "$process_blocked_body" 0
MOCK_EXTRA_EXISTING_BODY="$same_sha_body" \
    run_review_case "an actual review still blocks alongside a process report" \
    "$process_blocked_body" 20
run_case "does not allow repeated process reports" \
    "$process_blocked_body" "$process_blocked_body" 20
run_case "does not allow CI updates after a process report" \
    "$process_blocked_body" '> **gator-agent**

## CI Update' 20
run_case "does not allow a review while still draft" \
    "$process_blocked_body" '> **gator-agent**

## PR Review Status' 20 true
run_review_case "does not ignore a blocker with review findings" \
    "$process_blocked_body
Carried finding: GATOR-11111111-01" 20
run_review_case "does not ignore an actual review mentioning deferral" \
    "$process_blocked_body
## PR Review Status
The review found a blocking regression." 20
run_review_case "does not infer review deferral from a generic blocker" \
    '> **gator-agent**

## Blocked
Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' 20

# The App approval is independent of the code-review disposition.
approval_dir="$(mktemp -d)"
cat > "$approval_dir/mock-gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$APPROVAL_LOG"
head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
review_fixture() {
    jq -n --arg head "${APPROVAL_REVIEW_HEAD:-$head}" \
        --arg state "${APPROVAL_PRIOR_STATE:-COMMENTED}" \
        --arg next "${APPROVAL_NEXT_STATE:-gator:watch-pipeline}" \
        --arg findings "${APPROVAL_FINDINGS:-}" \
        --arg decision "${APPROVAL_MAINTAINER_DECISION:-no}" \
        --arg blocked "${APPROVAL_BLOCKED_REASON:-}" \
        --argjson author "${APPROVAL_REVIEW_AUTHOR:-363243726}" '
        [{
            id: 1, user:{id:$author}, state:$state, commit_id:$head,
            submitted_at:(if $state == "PENDING" then null else "2026-12-10T00:00:00Z" end),
            created_at:"2026-12-10T00:00:00Z",
            body:"> **gator-agent**\n\n## PR Review Status\n\n\($findings)\n\n<details>\n<summary>Gator metadata</summary>\n\n- Head SHA: `\($head)`\n- Maintainer decision required: \($decision)\n- Next state: `\($next)`\n- Blocked reason: \($blocked)\n\n</details>"
        }]'
}
case "$*" in
    'api repos/ai-openshell/openshell/pulls/77')
        jq -n --arg author "$APPROVAL_AUTHOR" --argjson draft "${APPROVAL_DRAFT:-false}" \
            --arg head "$head" --arg base "${APPROVAL_BASE_REF:-main}" \
            '{state:"open",draft:$draft,user:{login:$author},labels:[{name:"test:e2e-kubernetes"}],head:{sha:$head},base:{ref:$base,repo:{default_branch:"main"}}}' ;;
    *'contents/MAINTAINERS.md --raw-field ref=main')
        printf '| Name | GitHub |\n| --- | --- |\n| Mae | [@Maint-One](https://github.com/Maint-One) |\nThanks to [@helper] for help.\n' ;;
    'api repos/ai-openshell/openshell/rules/branches/main')
        jq -n --arg name "${APPROVAL_CHECK_NAME:-OpenShell / Maintainer Approval}" \
            --argjson integration "${APPROVAL_CHECK_INTEGRATION:-15368}" '
            [{type:"required_status_checks",parameters:{required_status_checks:[
                {context:$name,integration_id:$integration}, {context:"CI",integration_id:15368}
            ]}}]' ;;
    'api repos/ai-openshell/openshell/rules/branches/release%2Fnext') printf '[]\n' ;;
    'pr checks '*|*'/actions/'*|*'/check-runs'*)
        echo 'Code approval must not query CI execution state' >&2
        exit 90 ;;
    'api graphql --paginate '*)
        jq -n --arg head "$head" --arg decision "${APPROVAL_REVIEW_DECISION:-REVIEW_REQUIRED}" \
            --argjson open "${APPROVAL_OPEN_THREAD:-false}" \
            --arg resolver "${APPROVAL_RESOLVER:-}" \
            --arg carried_resolver "${APPROVAL_CARRIED_RESOLVER:-}" \
            --argjson thread_author "${APPROVAL_THREAD_AUTHOR:-363243726}" '
            def thread($id; $resolved; $login):
                {id:$id,isResolved:$resolved,resolvedBy:(if $login == "" then null else {login:$login} end),
                 comments:{nodes:[{databaseId:2,author:{databaseId:$thread_author},body:"> **gator-agent**\n\n\($id)"}]}};
            {data:{repository:{pullRequest:{
                author:{login:"maintainer"},headRefOid:$head,baseRefOid:("b"*40),reviewDecision:$decision,
                reviewThreads:{nodes:[
                    (if $open or $resolver != "" then thread("GATOR-aaaaaaaa-01"; ($open | not); $resolver) else empty end),
                    (if $carried_resolver != "" then thread("GATOR-bbbbbbbb-01"; true; $carried_resolver) else empty end)
                ]}
            }}}}' ;;
    'api repos/ai-openshell/openshell/pulls/77/reviews?per_page=100 --paginate')
        if [[ "${APPROVAL_REVIEW_SOURCE:-review}" == review ]]; then review_fixture; else printf '[]\n'; fi ;;
    'api repos/ai-openshell/openshell/issues/77/comments?per_page=100 --paginate')
        if [[ -n "${APPROVAL_STATUS:-}" ]]; then
            if [[ "${APPROVAL_REVIEW_SOURCE:-review}" == issue ]]; then review_fixture; fi
            jq -n --arg next "$APPROVAL_STATUS" --arg head "${APPROVAL_STATUS_HEAD:-$head}" '
                [{id:2,user:{id:363243726},created_at:"2026-12-11T00:00:00Z",
                  body:"> **gator-agent**\n\n## Gator Status Update\n\n- Head SHA: `\($head)`\n- Next state: `\($next)`"}]'
        elif [[ "${APPROVAL_REVIEW_SOURCE:-review}" == issue ]]; then review_fixture
        else printf '[]\n'; fi ;;
    *) ;;
esac
MOCK
chmod +x "$approval_dir/mock-gh"
approve() {
    local identity="$1" author="$2" commit="$3"
    : > "$approval_dir/log"
    jq -n --arg commit "$commit" '{event:"APPROVE",commit_id:$commit,body:"> **gator-agent**\n\n## Gator Approval"}' > "$approval_dir/review.json"
    PATH="$(dirname "$WRAPPER"):$PATH" \
        APPROVAL_LOG="$approval_dir/log" APPROVAL_AUTHOR="$author" OPENSHELL_AGENT_OPTION_GITHUB="$identity" \
        OPENSHELL_REAL_GH="$approval_dir/mock-gh" "$WRAPPER" api --method POST \
        repos/ai-openshell/openshell/pulls/77/reviews --input "$approval_dir/review.json" \
        >/dev/null 2>"$approval_dir/err"
}
head77=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
# Public status is not code clearance, and CI status cannot veto clean code.
for status in gator:watch-pipeline gator:blocked gator:approval-needed; do
    APPROVAL_STATUS="$status" approve app maint-one "$head77"
done
for condition in APPROVAL_REVIEW_SOURCE=none APPROVAL_PRIOR_STATE=PENDING \
    APPROVAL_OPEN_THREAD=true APPROVAL_NEXT_STATE=gator:blocked \
    'APPROVAL_FINDINGS=Blocking findings:
- GATOR-aaaaaaaa-01: Unresolved summary-only code obligation'; do
    if (export APPROVAL_STATUS=gator:watch-pipeline "$condition"; approve app maint-one "$head77"); then
        echo "FAIL: status update bypassed code clearance: $condition" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
done
for source in review issue; do
    if APPROVAL_REVIEW_SOURCE="$source" APPROVAL_STATUS=gator:watch-pipeline \
        APPROVAL_FINDINGS=$'Blocking findings:\n- An unresolved summary-only regression' \
        approve app maint-one "$head77"; then
        echo "FAIL: status hid an untracked summary finding in $source" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
done
approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]
if grep -Eq '^pr checks |/actions/|/check-runs' "$approval_dir/log"; then
    echo 'FAIL: code approval depended on CI execution state' >&2
    exit 1
fi
APPROVAL_REVIEW_SOURCE=issue approve app maint-one "$head77"
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]
(
    export APPROVAL_NEXT_STATE=gator:blocked
    export APPROVAL_BLOCKED_REASON='`test_dispatch_required`'
    export APPROVAL_FINDINGS=$'Blocking findings:\n- None.\n\nCarried findings:\n- None.'
    approve app maint-one "$head77"
    for condition in \
        APPROVAL_BLOCKED_REASON=merge_conflicts \
        APPROVAL_BLOCKED_REASON= \
        APPROVAL_MAINTAINER_DECISION=yes \
        'APPROVAL_FINDINGS=Blocking findings:
- GATOR-aaaaaaaa-01: Still needs a fix'; do
        # Assign only the named fixture variable for this invocation.
        if (export "$condition"; approve app maint-one "$head77"); then
            echo "FAIL: test-dispatch recovery approved with $condition" >&2
            exit 1
        fi
        if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    done
)
for case in "user maint-one $head77" "app contributor $head77" "app helper $head77" "app maint-one bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; do
    # shellcheck disable=SC2086
    if approve $case; then echo "FAIL: approval allowed for: $case" >&2; exit 1; fi
    if grep -q -- '--method POST' "$approval_dir/log"; then echo "FAIL: approval posted for: $case" >&2; exit 1; fi
done
if APPROVAL_CHECK_NAME='Only CI' approve app maint-one "$head77"; then
    echo 'FAIL: approved without a required maintainer approval gate' >&2
    exit 1
fi
if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
for condition in \
    APPROVAL_CHECK_INTEGRATION=null \
    APPROVAL_BASE_REF=release/next \
    APPROVAL_REVIEW_SOURCE=none \
    APPROVAL_REVIEW_HEAD=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
    APPROVAL_REVIEW_AUTHOR=43 \
    APPROVAL_NEXT_STATE=gator:in-review \
    APPROVAL_OPEN_THREAD=true \
    APPROVAL_REVIEW_DECISION=CHANGES_REQUESTED; do
    export "$condition"
    if approve app maint-one "$head77"; then
        echo "FAIL: approval allowed for $condition" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    unset "${condition%%=*}"
done

# All same-head cases reuse the original App disposition, including its state.
export APPROVAL_NEXT_STATE=gator:in-review
export APPROVAL_FINDINGS=$'Blocking findings:\n- `GATOR-aaaaaaaa-01` · Fix the new finding\n\nCarried findings:\n- `GATOR-bbbbbbbb-01`: Address the earlier finding\n\nNon-blocking suggestions:\n- Follow up separately in GATOR-aaaaaaaa-02'
export APPROVAL_RESOLVER=Maint-One APPROVAL_CARRIED_RESOLVER=maint-one
for condition in \
    APPROVAL_OPEN_THREAD=true \
    APPROVAL_RESOLVER=contributor \
    APPROVAL_RESOLVER=gator-review-bot[bot] \
    APPROVAL_CARRIED_RESOLVER= \
    APPROVAL_THREAD_AUTHOR=43 \
    APPROVAL_MAINTAINER_DECISION='yes — scope decision'; do
    if (export "$condition"; approve app maint-one "$head77"); then
        echo "FAIL: same-head approval allowed for $condition" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
done
if APPROVAL_FINDINGS="${APPROVAL_FINDINGS/Non-blocking suggestions:/Blocking findings:}" approve app maint-one "$head77"; then
    echo 'FAIL: same-head approval allowed for an untracked blocker' >&2
    exit 1
fi
if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]

# A blank line within one findings list must not hide the second blocker.
export APPROVAL_FINDINGS="${APPROVAL_FINDINGS//$'Carried findings:\n'/}"
if APPROVAL_CARRIED_RESOLVER= approve app maint-one "$head77"; then
    echo 'FAIL: same-head approval skipped a blocker after a blank line' >&2
    exit 1
fi
if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]
unset APPROVAL_NEXT_STATE APPROVAL_FINDINGS APPROVAL_RESOLVER APPROVAL_CARRIED_RESOLVER

# A same-head clarification can clear without a repeat code review. The later
# status is deliberately optimistic; only verified clearance grants approval.
(
    export APPROVAL_NEXT_STATE=gator:follow-up-needed
    export APPROVAL_FINDINGS=$'Blocking findings:\n- `GATOR-aaaaaaaa-01`: Clarify the intended contract'
    export APPROVAL_STATUS=gator:watch-pipeline
    export APPROVAL_RESOLVER=Maint-One
    for source in review issue; do
        APPROVAL_REVIEW_SOURCE="$source" approve app maint-one "$head77"
    done
    for condition in \
        APPROVAL_RESOLVER= \
        APPROVAL_RESOLVER=contributor \
        APPROVAL_RESOLVER=gator-review-bot[bot] \
        APPROVAL_OPEN_THREAD=true \
        APPROVAL_FINDINGS= \
        APPROVAL_PRIOR_STATE=PENDING \
        APPROVAL_REVIEW_HEAD=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
        APPROVAL_MAINTAINER_DECISION='yes — scope decision' \
        'APPROVAL_FINDINGS=Blocking findings:
- `GATOR-aaaaaaaa-01`: Clarification
- An untracked summary obligation'; do
        if (export "$condition"; approve app maint-one "$head77"); then
            echo "FAIL: clarification clearance bypassed safeguard: $condition" >&2
            exit 1
        fi
        if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    done
    APPROVAL_STATUS=gator:blocked approve app maint-one "$head77"
    APPROVAL_STATUS= approve app maint-one "$head77"
)

for state in APPROVED DISMISSED; do
    if APPROVAL_PRIOR_STATE="$state" approve app maint-one "$head77"; then
        echo "FAIL: duplicate approval posted after $state" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
done
for arg in --approve -a; do
    if OPENSHELL_AGENT_OPTION_GITHUB=app OPENSHELL_REAL_GH="$approval_dir/mock-gh" \
        APPROVAL_LOG="$approval_dir/log" "$WRAPPER" pr review 77 "$arg" >/dev/null 2>&1; then
        echo "FAIL: gh pr review accepted an App approval without an explicit reviewed commit" >&2
        exit 1
    fi
done
# The App and user identities can both submit a COMMENT review.
jq -n '{event:"COMMENT",body:"note"}' > "$approval_dir/review.json"
for identity in user app; do
    APPROVAL_LOG="$approval_dir/log" OPENSHELL_AGENT_OPTION_GITHUB="$identity" \
        OPENSHELL_REAL_GH="$approval_dir/mock-gh" "$WRAPPER" api --method POST \
        repos/ai-openshell/openshell/pulls/77/reviews --input "$approval_dir/review.json" >/dev/null
done
profile="$(dirname "$WRAPPER")/../providers/github-app-gator.yaml"
ruby -ryaml -e '
  endpoints = YAML.safe_load_file(ARGV.fetch(0)).fetch("endpoints")
  writes = endpoints.flat_map { |e| e.fetch("rules", []) }
    .filter_map { |rule| rule["allow"] }.select { |rule| rule["method"] == "POST" }
  abort "App cannot submit reviews to the target" unless writes.any? { |rule| rule.fetch("path") == "/repos/{{OPTION_REPO}}/pulls/*/reviews" }
' "$profile"
# Only ai-openshell/openshell keeps the advisory-fork and workflow-approval rules.
render_profile() {
    OPENSHELL_AGENT_OPTION_REPO="$1" bash -c '
        while IFS= read -r line; do
            if [[ "$line" =~ \#\ only-if\ OPTION_REPO=([^[:space:]]+) ]]; then
                [[ "${BASH_REMATCH[1]}" == "$OPENSHELL_AGENT_OPTION_REPO" ]] || continue
            fi
            printf "%s\n" "${line//"{{OPTION_REPO}}"/$OPENSHELL_AGENT_OPTION_REPO}"
        done' < "$(dirname "$WRAPPER")/../providers/$2.yaml"
}
for profile_name in github-gator github-app-gator; do
    rendered="$(render_profile ai-openshell/desktop "$profile_name")"
    if grep -Eq 'ghsa|/actions/runs/' <<< "$rendered"; then
        echo "FAIL: $profile_name gives another repository openshell-only rules" >&2
        exit 1
    fi
    grep -q '/actions/runs/\*/approve' <<< "$(render_profile ai-openshell/openshell "$profile_name")"
done
grep -q 'OpenShell-ghsa-' <<< "$(render_profile ai-openshell/openshell github-gator)"
rm -rf "$approval_dir"

printf 'PASS: gh same-SHA guard tests\n'
