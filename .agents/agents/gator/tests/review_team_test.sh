#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATOR_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TEAM="$GATOR_DIR/bin/review-team"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/review-team-test.XXXXXX")"
trap '[[ -n "${KEEP_TMP:-}" ]] || rm -rf "$tmp"' EXIT

payload="$tmp/payload"
mkdir -p "$payload/skills/gator-gate"
cp -R "$GATOR_DIR/skills/gator-gate/references" "$payload/skills/gator-gate/references"
export OPENSHELL_AGENT_PAYLOAD_DIR="$payload"

head=0123456789abcdef0123456789abcdef01234567
# ledger MODE [OPEN_FINDING_ID...]: open IDs become unresolved Gator threads; a
# resolved thread is always present and never needs a fix check.
ledger() {
    local mode="$1"
    shift
    jq -n --arg mode "$mode" --arg head "$head" --args '
        {review_scope: {mode: $mode, current_head_sha: $head}, all_finding_ids: [],
         threads: ([$ARGS.positional[] | {finding_id: ., is_resolved: false}]
                   + [{finding_id: "GATOR-aaaaaaaa-09", is_resolved: true}])}' "$@" > "$tmp/ledger.json"
}
printf '# task\n' > "$tmp/task.md"
cat > "$tmp/plain.diff" <<'EOF'
diff --git a/crates/openshell-server/src/grpc/sandbox.rs b/crates/openshell-server/src/grpc/sandbox.rs
+++ b/crates/openshell-server/src/grpc/sandbox.rs
+    let x = 1;
EOF
cat > "$tmp/net-path.diff" <<'EOF'
diff --git a/crates/openshell-supervisor-network/src/l7/rest.rs b/crates/openshell-supervisor-network/src/l7/rest.rs
+    let x = 1;
EOF
cat > "$tmp/net-content.diff" <<'EOF'
diff --git a/crates/openshell-server/src/lib.rs b/crates/openshell-server/src/lib.rs
+    let s = TcpStream::connect(addr);
EOF

# Fake sub-agent: writes a canned envelope to the path named in its prompt.
# FAKE_FINDINGS lists members that report one finding; FAKE_FAIL lists members
# that always fail; FAKE_MERGE=drop omits one input from the merge report.
cat > "$tmp/fake-subagent" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
id="$1"
prompt="$(cat)"
echo "$id" >> "$FAKE_CALLS"
echo "$id ${OPENSHELL_SUBAGENT_REASONING:-default}" >> "$FAKE_CALLS.reasoning"
[[ " ${FAKE_FAIL:-} " != *" $id "* ]] || exit 1
out="$(sed -nE 's/^Write (your JSON|the merged) envelope to `([^`]*)`.*/\2/p' <<<"$prompt" | head -n 1)"
head="$FAKE_HEAD"
mode="$FAKE_MODE"
if [[ "$id" == review-merge ]]; then
    sources="$(printf '%s\n' "$prompt" |
        awk '/^## Member `/ { gsub(/[#`]/, ""); member = $2 } /"id": "/ && member != "" { match($0, /"id": "[^"]*"/); print member ":" substr($0, RSTART + 7, RLENGTH - 8) }')"
    [[ "${FAKE_MERGE:-}" != drop ]] || sources="$(head -n 1 <<<"$sources")"
    dropped="[]"
    if [[ "${FAKE_MERGE:-}" == drop_regression || "${FAKE_MERGE:-}" == no_reason ]]; then
        dropped_source="$(head -n 1 <<< "$sources")"
        sources="$(tail -n +2 <<< "$sources")"
        reason=""
        [[ "${FAKE_MERGE:-}" != drop_regression ]] || reason="Lost the regression"
        dropped="$(jq -nc --arg source "$dropped_source" --arg reason "$reason" '[{source:$source,reason:$reason}]')"
    fi
    jq -n --arg h "$head" --arg m "$mode" --arg s "$sources" --argjson dropped "$dropped" '{
        schema_version: 1, reviewed_head_sha: $h, review_mode: $m,
        findings: [{id: "GATOR-01234567-01", severity: "Warning"}],
        merge_report: {merged: [{id: "GATOR-01234567-01", sources: ($s | split("\n") | map(select(. != "")))}], dropped: $dropped}
    }' > "$out"
    exit 0
fi
if [[ " ${FAKE_FINDINGS:-} " == *" $id "* ]]; then
    findings="[{\"id\": \"$id-01\", \"severity\": \"Warning\"}]"
else
    findings='[]'
fi
extra='{}'
if [[ "$id" == principal-engineer-reviewer && -z "${FAKE_NO_FIX_CHECKS:-}" ]]; then
    open="$(sed -n '/^Open findings:/,$p' <<<"$prompt" | sed -nE 's/^- `(GATOR-[0-9a-f]{8}-[0-9]{2})`$/\1/p')"
    extra="$(jq -nc --arg open "$open" --arg verdict "${FAKE_FIX_VERDICT:-fixed}" \
        --arg finding "${FAKE_REGRESSION_LINK:-}" '
        ($open | split("\n") | map(select(. != ""))) as $ids |
        if $ids == [] then {} else
            {fix_checks: [$ids[] | {finding_id: ., verdict: $verdict, checked_at: ["a.rs:1"]}
                + (if $finding == "" then {} else {new_finding:$finding} end)]}
        end')"
fi
if [[ "$id" != principal-engineer-reviewer && " ${FAKE_NO_ANALYSIS:-} " != *" $id "* ]]; then
    extra='{"analysis": [{"target": "f", "scenarios": [{"scenario": "s", "checked_at": ["a.rs:1"], "verdict": "ok"}]}]}'
fi
if [[ "$id" == review-networking && " ${FAKE_NO_ANALYSIS:-} " != *" $id "* ]]; then
    extra="$(jq -c --argjson n "$FAKE_RULES" '. + {checklist: [range(1; $n + 1) | {rule: ., applies: false, verdict: "not_applicable"}]}' <<<"$extra")"
fi
if [[ "$id" == principal-engineer-reviewer && "$prompt" == *'## Specialist consult available'* &&
      -z "${FAKE_NO_CONSULT_FIELD:-}" ]]; then
    extra="$(jq -c --argjson consults "${FAKE_CONSULTS:-[]}" '. + {consults: $consults}' <<<"$extra")"
fi
[[ "$id" != "${FAKE_TIMEOUT_MEMBER:-}" ]] || exit 124
jq -n --arg h "$head" --arg m "$mode" --argjson f "$findings" --argjson x "$extra" \
    '{schema_version: 1, reviewed_head_sha: $h, review_mode: $m, findings: $f} + $x' > "$out"
echo "tokens used"
echo "100"
EOF
chmod +x "$tmp/fake-subagent"
export FAKE_RULES="$(grep -cE '^[0-9]+\. ' "$GATOR_DIR/skills/gator-gate/references/networking-checklist.md")"
export REVIEW_TEAM_SUBAGENT="$tmp/fake-subagent" FAKE_HEAD="$head" FAKE_CALLS="$tmp/calls"

run_team() {
    local args=()
    [[ "${TEST_FULL:-}" != 1 ]] || args+=(--full)
    : > "$FAKE_CALLS"
    : > "$FAKE_CALLS.reasoning"
    rm -f "$tmp/out.json"
    FAKE_MODE="$1" "$TEAM" "${args[@]}" --task "$tmp/task.md" --ledger "$tmp/ledger.json" \
        --diff "$tmp/$2" --out "$tmp/out.json" 2> "$tmp/stderr"
}
calls() { sort "$FAKE_CALLS" | tr '\n' ' '; }

# The original parallel roster remains available for replay.
TEST_FULL=1

# Initial review without networking changes: no networking member; no findings
# from focused members skips the merge and returns the generalist output.
ledger initial
FAKE_FINDINGS="principal-engineer-reviewer" run_team initial plain.diff
[[ "$(calls)" == "principal-engineer-reviewer review-compatibility review-contracts " ]]
jq -e '.findings[0].id == "principal-engineer-reviewer-01"' "$tmp/out.json" >/dev/null
grep -q 'tokens used' "$tmp/stderr"

# Networking paths and networking code in added lines both add the networking member.
run_team initial net-path.diff
[[ "$(calls)" == *"review-networking"* ]]
run_team initial net-content.diff
[[ "$(calls)" == *"review-networking"* ]]

# The networking member's prompt includes the checklist.
REVIEW_TEAM_WORKDIR="$tmp/work" run_team initial net-path.diff
grep -q '# Networking review checklist' "$tmp/work/review-networking.prompt.md"
grep -q 'provisional finding ID prefix `NET`' "$tmp/work/review-networking.prompt.md"
grep -q 'provisional finding ID prefix `CMP`' "$tmp/work/review-compatibility.prompt.md"
if grep -q 'Networking review checklist' "$tmp/work/review-contracts.prompt.md"; then exit 1; fi

# Follow-up reviews keep the contracts and compatibility members.
ledger follow_up
run_team follow_up plain.diff
[[ "$(calls)" == "principal-engineer-reviewer review-compatibility review-contracts " ]]

# critical_only drops the contracts and compatibility members and adds the
# correctness and security members, which default on only in that mode.
ledger critical_only
run_team critical_only plain.diff
[[ "$(calls)" == "principal-engineer-reviewer review-correctness review-security " ]]

# Open findings get fix checks from the generalist; resolved ones do not.
ledger follow_up GATOR-aaaaaaaa-01 GATOR-aaaaaaaa-02
REVIEW_TEAM_WORKDIR="$tmp/work-fix" run_team follow_up plain.diff
grep -q '^## Fix checks' "$tmp/work-fix/principal-engineer-reviewer.prompt.md"
grep -qx -- '- `GATOR-aaaaaaaa-02`' "$tmp/work-fix/principal-engineer-reviewer.prompt.md"
if grep -q 'GATOR-aaaaaaaa-09' "$tmp/work-fix/principal-engineer-reviewer.prompt.md"; then exit 1; fi
if grep -q 'Fix checks' "$tmp/work-fix/review-contracts.prompt.md"; then exit 1; fi
jq -e '[.fix_checks[].finding_id] == ["GATOR-aaaaaaaa-01", "GATOR-aaaaaaaa-02"]' "$tmp/out.json" >/dev/null

# A waiver is a separate disposition from a technical fix and survives merge.
grep -Fq 'including a maintainer who is also the PR author' \
    "$tmp/work-fix/principal-engineer-reviewer.prompt.md"
grep -Fq 'rather than `not_fixed` for the accepted behavior' \
    "$tmp/work-fix/principal-engineer-reviewer.prompt.md"
FAKE_FIX_VERDICT=waived FAKE_FINDINGS=review-contracts run_team follow_up plain.diff
jq -e '[.fix_checks[].verdict] == ["waived", "waived"]' "$tmp/out.json" >/dev/null

# Fix checks survive the merge.
FAKE_FINDINGS="review-contracts" run_team follow_up plain.diff
[[ "$(calls)" == *"review-merge"* ]]
jq -e '.fix_checks | length == 2' "$tmp/out.json" >/dev/null

# The merge remaps regressions to the surviving final ID; dropping a linked
# regression or omitting a drop reason is an invalid merge.
ledger follow_up GATOR-aaaaaaaa-01
regression_members="principal-engineer-reviewer review-contracts"
FAKE_FINDINGS="$regression_members" FAKE_FIX_VERDICT=regressed \
    FAKE_REGRESSION_LINK=principal-engineer-reviewer-01 run_team follow_up plain.diff
jq -e '.fix_checks[0].new_finding == .findings[0].id' "$tmp/out.json" >/dev/null
for merge in drop_regression no_reason; do
    if FAKE_FINDINGS="$regression_members" FAKE_FIX_VERDICT=regressed \
        FAKE_REGRESSION_LINK=principal-engineer-reviewer-01 FAKE_MERGE="$merge" run_team follow_up plain.diff; then
        echo "expected merge to reject $merge" >&2
        exit 1
    fi
    [[ ! -e "$tmp/out.json" ]]
done

# A generalist that skips fix checks, or reports a regression without naming
# the new finding, is retried and then fails the team.
if FAKE_NO_FIX_CHECKS=1 run_team follow_up plain.diff; then
    echo "expected missing fix check failure" >&2
    exit 1
fi
[[ "$(grep -c principal-engineer-reviewer "$FAKE_CALLS")" == 2 ]]
if FAKE_FIX_VERDICT=regressed run_team follow_up plain.diff; then
    echo "expected regression without a new finding to fail" >&2
    exit 1
fi

# Initial reviews have no fix checks.
ledger initial GATOR-aaaaaaaa-01
REVIEW_TEAM_WORKDIR="$tmp/work-initial" run_team initial plain.diff
if grep -q 'Fix checks' "$tmp/work-initial/principal-engineer-reviewer.prompt.md"; then exit 1; fi

# Focused findings go through the merge, which must account for every input.
ledger initial
FAKE_FINDINGS="principal-engineer-reviewer review-contracts" run_team initial plain.diff
[[ "$(calls)" == *"review-merge"* ]]
jq -e '.merge_report.merged[0].sources | length == 2' "$tmp/out.json" >/dev/null

if FAKE_MERGE=drop FAKE_FINDINGS="principal-engineer-reviewer review-contracts" run_team initial plain.diff; then
    echo "expected merge accounting failure" >&2
    exit 1
fi
[[ ! -e "$tmp/out.json" ]]
[[ "$(grep -c review-merge "$FAKE_CALLS")" == 2 ]]

# A member that keeps failing fails the team after one retry, without output.
if FAKE_FAIL="review-contracts" run_team initial plain.diff; then
    echo "expected member failure" >&2
    exit 1
fi
[[ ! -e "$tmp/out.json" ]]
[[ "$(grep -c review-contracts "$FAKE_CALLS")" == 2 ]]
grep -q 'members failed: review-contracts' "$tmp/stderr"

# A focused member that omits its analysis, or a networking member that skips
# checklist rules, is retried and then fails the team.
if FAKE_NO_ANALYSIS="review-contracts" run_team initial plain.diff; then
    echo "expected missing analysis failure" >&2
    exit 1
fi
[[ "$(grep -c review-contracts "$FAKE_CALLS")" == 2 ]]
if FAKE_RULES=3 run_team initial net-path.diff; then
    echo "expected incomplete checklist failure" >&2
    exit 1
fi

# Member reasoning applies to focused members only.
REVIEW_TEAM_MEMBER_REASONING=high run_team initial plain.diff
grep -qx 'principal-engineer-reviewer default' "$FAKE_CALLS.reasoning"
grep -qx 'review-contracts high' "$FAKE_CALLS.reasoning"

# Driver changes outside networking files do not add the networking member.
printf 'diff --git a/crates/openshell-driver-kubernetes/src/driver.rs b/crates/openshell-driver-kubernetes/src/driver.rs\n+ let x = 1;\n' > "$tmp/driver.diff"
run_team initial driver.diff
[[ "$(calls)" != *"review-networking"* ]]

# The config's member_reasoning applies without an override.
run_team initial plain.diff
grep -qx 'review-contracts high' "$FAKE_CALLS.reasoning"

# REVIEW_TEAM_MEMBERS replaces the default members, and can opt in members the
# config leaves out by default for the mode; mode and change triggers still apply.
REVIEW_TEAM_MEMBERS="review-networking" run_team initial net-path.diff
[[ "$(calls)" == "principal-engineer-reviewer review-networking " ]]
REVIEW_TEAM_MEMBERS="review-security review-correctness review-networking" run_team initial plain.diff
[[ "$(calls)" == "principal-engineer-reviewer review-correctness review-security " ]]

unset TEST_FULL

# Networking changes alone don't trigger a consult; the generalist decides.
ledger initial
run_team initial net-path.diff
[[ "$(cat "$FAKE_CALLS")" == principal-engineer-reviewer ]]
jq -e '.specialist_consults == [] and (has("consults") | not)' "$tmp/out.json" >/dev/null

cat "$tmp/net-path.diff" "$tmp/plain.diff" > "$tmp/mixed.diff"
net_path=crates/openshell-supervisor-network/src/l7/rest.rs
consults="$(jq -nc --arg path "$net_path" '[{
    member:"review-networking", question:"Check the changed proxy path for reload ordering.", paths:[$path]
}]')"
FAKE_CONSULTS="$consults" FAKE_FINDINGS=review-networking \
    REVIEW_TEAM_WORKDIR="$tmp/scoped" run_team initial mixed.diff
[[ "$(cat "$FAKE_CALLS")" == $'principal-engineer-reviewer\nreview-networking\nreview-merge' ]]
grep -q '# Networking review checklist' "$tmp/scoped/review-networking.prompt.md"
grep -q 'Check the changed proxy path for reload ordering.' "$tmp/scoped/review-networking.prompt.md"
cmp "$tmp/net-path.diff" "$tmp/scoped/review-networking.diff"
jq -e '.specialist_consults == ["review-networking"] and
    .merge_report.merged[0].sources == ["review-networking:review-networking-01"]' "$tmp/out.json" >/dev/null

# A concrete question can select a specialist even when the old path and
# added-line heuristics would not have triggered it.
manual="$(jq -c '.[0].paths = ["crates/openshell-server/src/grpc/sandbox.rs"]' <<<"$consults")"
FAKE_CONSULTS="$manual" run_team initial plain.diff
[[ "$(cat "$FAKE_CALLS")" == $'principal-engineer-reviewer\nreview-networking' ]]
jq -e '.specialist_consults == ["review-networking"]' "$tmp/out.json" >/dev/null

two_consults="$(jq -c '. + [.[0] | .member = "review-contracts" |
    .paths = ["crates/openshell-server/src/grpc/sandbox.rs"]]' <<<"$consults")"
for budget in 2 any -1 99999999999999999999999999999999999999999999; do
    OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET="$budget" FAKE_CONSULTS="$two_consults" \
        REVIEW_TEAM_WORKDIR="$tmp/two" run_team initial mixed.diff
    [[ "$(calls)" == "principal-engineer-reviewer review-contracts review-networking " ]]
    [[ "$(head -n 1 "$FAKE_CALLS")" == principal-engineer-reviewer ]]
    cmp "$tmp/net-path.diff" "$tmp/two/review-networking.diff"
    cmp "$tmp/plain.diff" "$tmp/two/review-contracts.diff"
    jq -e '.specialist_consults == ["review-networking", "review-contracts"]' "$tmp/out.json" >/dev/null
done
OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET=0 run_team initial mixed.diff
[[ "$(cat "$FAKE_CALLS")" == principal-engineer-reviewer ]]
if OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET=0 FAKE_CONSULTS="$consults" run_team initial mixed.diff; then
    echo "expected budget zero to reject a consult" >&2
    exit 1
fi
if OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET=any FAKE_CONSULTS="$(jq -c '. + .' <<<"$consults")" \
    run_team initial mixed.diff; then
    echo "expected duplicate specialists to be rejected even with an uncapped budget" >&2
    exit 1
fi

for invalid in \
    "$(jq -c '.[0].member = "not-a-reviewer"' <<<"$consults")" \
    "$(jq -c '.[0].paths = ["../outside.rs"]' <<<"$consults")" \
    "$(jq -c '.[0].question = " "' <<<"$consults")" \
    "$two_consults"; do
    if FAKE_CONSULTS="$invalid" run_team initial mixed.diff; then
        echo "expected invalid consult to fail" >&2
        exit 1
    fi
    [[ "$(cat "$FAKE_CALLS")" == $'principal-engineer-reviewer\nprincipal-engineer-reviewer' ]]
    [[ ! -e "$tmp/out.json" ]]
done

ledger critical_only GATOR-aaaaaaaa-01
ineligible="$(jq -c '.[0].member = "review-compatibility"' <<<"$consults")"
if FAKE_CONSULTS="$ineligible" run_team critical_only net-path.diff; then
    echo "expected specialist unavailable in critical_only to be rejected" >&2
    exit 1
fi
if FAKE_CONSULTS="$consults" FAKE_TIMEOUT_MEMBER=review-networking run_team critical_only net-path.diff; then
    echo "expected timed-out consult to fail without a review" >&2
    exit 1
fi
[[ "$(cat "$FAKE_CALLS")" == $'principal-engineer-reviewer\nreview-networking' ]]
grep -q 'consult timed out' "$tmp/stderr"
[[ ! -e "$tmp/out.json" ]]

# Modes that do not need a review are rejected.
ledger already_reviewed
if run_team already_reviewed plain.diff; then
    echo "expected already_reviewed rejection" >&2
    exit 1
fi

echo "review_team_test: ok"
