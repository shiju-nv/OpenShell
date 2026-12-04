#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Offline test for the replay harness: a fixture repository, a fake reviewer,
# and a fake judge. No model or network calls.

set -euo pipefail

REPLAY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../evals" && pwd)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/gator-replay-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

git init -q "$tmp/src"
git -C "$tmp/src" config user.email replay@example.invalid
git -C "$tmp/src" config user.name replay
printf 'fn main() {}\n' > "$tmp/src/main.rs"
git -C "$tmp/src" add main.rs
git -C "$tmp/src" commit -qm base
base="$(git -C "$tmp/src" rev-parse HEAD)"
printf 'fn main() { let _ = std::net::TcpStream::connect("10.0.0.1:80"); }\n' > "$tmp/src/main.rs"
git -C "$tmp/src" commit -qam head
head="$(git -C "$tmp/src" rev-parse HEAD)"
printf 'fn main() {}\n// fixed\n' > "$tmp/src/main.rs"
git -C "$tmp/src" commit -qam fix
fix="$(git -C "$tmp/src" rev-parse HEAD)"
git clone -q --bare "$tmp/src" "$tmp/cache.git"

jq -cn --arg b "$base" --arg h "$head" '
    {id: "ok-case", kind: "test", pr: 1, base_sha: $b, head_sha: $h, title: "Add a dial",
      body: "Later revision gives away the fix.", tags: ["small"],
     expected: [{summary: "Raw TcpStream::connect skips nodelay"}, {summary: "Unrelated defect"}]},
    {id: "fail-case", kind: "test", pr: 2, base_sha: $b, head_sha: $h, title: "Reviewer fails",
     body: "", tags: ["other"], expected: [{summary: "x"}]}
' > "$tmp/cases.jsonl"

cat > "$tmp/reviewer.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
task="$(cat)"
grep -q 'Head SHA: ' <<<"$task"
grep -q '### Pragmatic review calibration' <<<"$task"
grep -q '"mode": "initial"' <<<"$task"
grep -q 'TcpStream::connect' <<<"$task"
# The checkout must not expose history past the PR head.
[[ "$(git -C repo rev-list --all | wc -l | tr -d ' ')" == 2 ]]
[[ ! -e case.json && ! -e repo/.git/objects/info/alternates ]]
! git -C repo cat-file -e "$FIX_SHA^{commit}" 2>/dev/null
! grep -q 'gives away the fix' <<<"$task"
if grep -qx 'Pull request: #2' <<<"$task"; then exit 3; fi
head="$(git -C repo rev-parse HEAD)"
jq -n --arg h "$head" '{schema_version: 1, reviewed_head_sha: $h, review_mode: "initial", findings: [
    {id: "GATOR-\($h[0:8])-01", severity: "Warning", invariant: "Dial TCP with nodelay.",
     attacker_or_operator_prerequisite: "none", supported_entry_point: "main", sink: "connect",
     changed_location: {path: "main.rs", line: 1}, base_behavior: "no dial", head_behavior: "raw dial",
     observable_impact: "latency", reproducer: "run main", pr_ownership: "added here",
     requested_change: "use helper", scope: "latest_delta", sibling_sites: []},
    {id: "GATOR-\($h[0:8])-02", severity: "Warning", invariant: "Something else.",
     attacker_or_operator_prerequisite: "none", supported_entry_point: "main", sink: "x",
     changed_location: {path: "main.rs", line: 1}, base_behavior: "a", head_behavior: "b",
     observable_impact: "c", reproducer: "d", pr_ownership: "e",
     requested_change: "f", scope: "latest_delta", sibling_sites: []}
]}' > review-findings.raw.json
echo "tokens used"
echo "1,234"
EOF
chmod +x "$tmp/reviewer.sh"

cat > "$tmp/openshell" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1 $2 $3" == "--gateway test sandbox" ]]
shift 3
case "$1" in
    create)
        [[ " $* " == *' --no-auto-providers '* && " $* " != *' --provider '* ]]
        mkdir "$MOCK_GATEWAY/$3"
        ;;
    upload)
        [[ "$2" == --no-git-ignore ]]
        if [[ "$5" == /sandbox/replay ]]; then
            realpath "$4" > "$MOCK_GATEWAY/$3/input"
        fi
        ;;
    exec)
        [[ " $* " == *' --workdir /sandbox/replay/reviewer '* && " $* " != *' --env OPENSHELL_'* ]]
        env_args=()
        while [[ "$1" != -- ]]; do
            if [[ "$1" == --env ]]; then
                env_args+=("$2")
                shift
            fi
            name="$1"
            shift
        done
        cd "$(cat "$MOCK_GATEWAY/$name/input")"
        exec env -i PATH="$PATH" "${env_args[@]}" "${@:2}"
        ;;
    delete)
        if [[ "${MOCK_STALL_DELETE:-0}" == 1 ]]; then
            trap '' TERM
            exec sleep 60
        fi
        rm -rf "$MOCK_GATEWAY/$2"
        ;;
esac
EOF
chmod +x "$tmp/openshell"
mkdir "$tmp/gateway"
unset OPENSHELL_BIN
export PATH="$tmp:$PATH" MOCK_GATEWAY="$tmp/gateway"
runner=("$REPLAY_DIR/run-replay" --gateway test --image fixture)
reviewer="export FIX_SHA=$fix; bash -c $(printf '%q' "$(cat "$tmp/reviewer.sh")") < task.md"

cat > "$tmp/judge.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
grep -q '"blocking": true' "$1"
jq '(.findings | map(.id)) as $ids | {expected: [
    {index: 0, match: "blocking", finding_ids: [$ids[0]], rationale: "same"},
    {index: 1, match: "none", finding_ids: [], rationale: "absent"}
], extra_blocking: [{finding_id: $ids[1], assessment: "dubious", rationale: "style"}]}' judge-input.json > "$2"
EOF
chmod +x "$tmp/judge.sh"

GATOR_REPLAY_CACHE="$tmp/cache.git" "${runner[@]}" \
    --cases "$tmp/cases.jsonl" \
    --reviewer-command "$reviewer" \
    --judge-command "bash $tmp/judge.sh \"\$1\" \"\$2\"" \
    --label test --out "$tmp/run" --jobs 2 --timeout 60 > "$tmp/report.txt"

jq -e '
    .totals.cases == 2 and .totals.ok == 1 and .totals.failed == 1 and
    .totals.expected == 3 and .totals.caught_blocking == 1 and .totals.missed == 1 and
    .totals.extra_dubious == 1 and .totals.recall_blocking_pct == 33 and
    .totals.reviewer_tokens == 1234 and
    (.cases[] | select(.id == "fail-case") | .status == "reviewer_failed" and .reviewer_exit == 3)
' "$tmp/run/summary.json" >/dev/null || {
    cat "$tmp/report.txt" "$tmp/run/summary.json" >&2
    exit 1
}
grep -q 'All: 1/3 blocking (33%)' "$tmp/report.txt"

# Re-judging keeps the reviewer metrics and replaces the judgment.
cat > "$tmp/judge2.sh" <<'EOF2'
#!/usr/bin/env bash
jq '(.findings | map(.id)) as $ids | {expected: [
    {index: 0, match: "blocking", finding_ids: [$ids[0]], rationale: "same"},
    {index: 1, match: "blocking", finding_ids: [$ids[1]], rationale: "same"}
], extra_blocking: []}' judge-input.json > "$2"
EOF2
GATOR_REPLAY_CACHE="$tmp/cache.git" "$REPLAY_DIR/run-replay" \
    --cases "$tmp/cases.jsonl" --rejudge "$tmp/run" \
    --judge-command "bash $tmp/judge2.sh \"\$1\" \"\$2\"" > /dev/null
jq -e '.totals.caught_blocking == 2 and .totals.reviewer_tokens == 1234 and .totals.failed == 1' \
    "$tmp/run/summary.json" >/dev/null

# Tag selection and listing.
GATOR_REPLAY_CACHE="$tmp/cache.git" "$REPLAY_DIR/run-replay" \
    --cases "$tmp/cases.jsonl" --tag other --list > "$tmp/list.txt"
[[ "$(wc -l < "$tmp/list.txt" | tr -d ' ')" == 1 ]] && grep -q '^fail-case' "$tmp/list.txt"

# Comparing a run with itself reports every case.
"$REPLAY_DIR/score" "$tmp/run" "$tmp/run" | grep -q $'^ok-case\t2/2 +0p0d\t2/2 +0p0d$'
mkdir "$tmp/run/cases/stale"
cp "$tmp/run/cases/ok-case/result.json" "$tmp/run/cases/stale/"
"$REPLAY_DIR/score" "$tmp/run" >/dev/null
jq -e '.totals.cases == 2' "$tmp/run/summary.json" >/dev/null
if GATOR_REPLAY_CACHE="$tmp/cache.git" "${runner[@]}" --cases "$tmp/cases.jsonl" --case ok-case \
    --reviewer-command "$reviewer" --judge-command false --out "$tmp/run" > /dev/null 2>&1; then
    echo "replay reused an existing output directory" >&2
    exit 1
fi

# A custom judge cannot inflate recall with duplicate indices or invented IDs.
"$REPLAY_DIR/run-replay" --cases "$tmp/cases.jsonl" --rejudge "$tmp/run" \
    --judge-command 'jq -n "{index: 0, match: \"blocking\", finding_ids: [\"invented\"], rationale: \"no\"} | {expected: [., .], extra_blocking: []}" > "$2"' >/dev/null
jq -e '.totals.caught_blocking == 0 and (.cases[] | select(.id == "ok-case") | .status == "judge_failed")' \
    "$tmp/run/summary.json" >/dev/null

# Timeout kills the reviewer and records a failure.
GATOR_REPLAY_CACHE="$tmp/cache.git" "${runner[@]}" \
    --cases "$tmp/cases.jsonl" --case ok-case \
    --reviewer-command 'sleep 30' --judge-command 'false' \
    --label slow --out "$tmp/slow" --timeout 2 > /dev/null
jq -e '.cases[0].status == "reviewer_failed"' "$tmp/slow/summary.json" >/dev/null
[[ -z "$(ls -A "$tmp/gateway")" ]]

# The real guest watchdog kills both the reviewer and its TERM-resistant child.
started=$SECONDS
GATOR_REPLAY_CACHE="$tmp/cache.git" "${runner[@]}" \
    --cases "$tmp/cases.jsonl" --case ok-case \
    --reviewer-command 'trap "" TERM; sleep 60 & printf "%s %s\n" "$$" "$!" > reviewer.pids; wait "$!"' \
    --judge-command 'false' \
    --label stubborn --out "$tmp/stubborn" --timeout 2 > /dev/null
(( SECONDS - started < 30 ))
jq -e '.cases[0].status == "reviewer_failed"' "$tmp/stubborn/summary.json" >/dev/null
grep -Fq 'sent SIGKILL to remaining reviewer processes' "$tmp/stubborn/cases/ok-case/reviewer.stderr"
read -r parent_pid child_pid < "$tmp/stubborn/cases/ok-case/reviewer/reviewer.pids"
for pid in "$parent_pid" "$child_pid"; do
    state="$(ps -o stat= -p "$pid" || true)"
    [[ -z "$state" || "$state" == Z* ]]
done
[[ -z "$(ls -A "$tmp/gateway")" ]]

# Shorten only the host's cleanup deadline so a hung delete can be tested fast.
{
    printf '#!/usr/bin/env bash\nreal_timeout=%q\n' "$(command -v timeout)"
    cat <<'EOF'
if [[ "$1 $2" == '--kill-after=5 30' && " $* " == *' sandbox delete '* ]]; then
    set -- --kill-after=1 1 "${@:3}"
fi
exec "$real_timeout" "$@"
EOF
} > "$tmp/timeout"
chmod +x "$tmp/timeout"
MOCK_STALL_DELETE=1 GATOR_REPLAY_CACHE="$tmp/cache.git" \
    "${runner[@]}" --cases "$tmp/cases.jsonl" --case ok-case \
    --reviewer-command 'exit 124' --judge-command 'false' \
    --label stalled-delete --out "$tmp/stalled-delete" --timeout 2 > /dev/null
jq -e '.cases[0] | .status == "reviewer_failed" and .reviewer_exit == 124' \
    "$tmp/stalled-delete/summary.json" >/dev/null
grep -Eq 'could not delete sandbox .* \(exit 137\)' \
    "$tmp/stalled-delete/cases/ok-case/reviewer.stderr"

echo "replay_test: ok"
