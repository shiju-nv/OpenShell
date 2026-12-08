# Gator review replay

Replays historical pull requests through Gator's reviewer and scores how many
known defects it finds. Use it to baseline the reviewer and to check reviewer
prompt or team changes before they reach live pull requests.

Reviewers and the default judge run in separate disposable OpenShell
sandboxes. Only the pinned checkout, task, and reviewer payload go to the
reviewer. Expected defects, later Git objects, and host credentials stay
outside it. Attach only a trusted gateway-managed Codex inference provider.

## Cases

`cases.jsonl` holds one case per line: the pull request, the reviewed `base_sha`
and `head_sha`, and `expected` defects. The reviewer sees the pinned head's
commit subject. Set `body_at_head` only when you have a verified snapshot of
the PR body at the reviewed head; other PR descriptions stay out of the task.
Kinds:

- `gator_review_miss`: Gator reviewed this head, and another reviewer found an
  actionable defect that Gator did not.
- `gator_network_escape`: a networking defect that merged through a
  Gator-reviewed pull request and was fixed later. The head is the squash
  commit, so the diff is the merged change.
- `network_positive_control`: a networking defect from before Gator review data
  exists, kept because a reviewer can see it in the diff.
- `compatibility_review`: a public-contract regression caught on a pinned
  revision of a historical PR.

Tags `small`, `medium`, and `large` describe diff size. Large diffs are left in
`pr.diff` for the reviewer to read in chunks instead of being inlined.

Every replay uses `initial` review mode against an empty feedback ledger, even
when Gator originally found the defect's code in a follow-up round.

## Run

```shell
.agents/agents/gator/evals/run-replay --list
.agents/agents/gator/evals/run-replay \
  --gateway "$gateway" --image "$gator_image" --provider "$codex_provider" \
  --tag small --label baseline
.agents/agents/gator/evals/run-replay \
  --gateway "$gateway" --image "$gator_image" --provider "$codex_provider" \
  --tag small --label team --team
```

Use a Gator tooling image available to the selected gateway and GNU `timeout`
(`gtimeout` on macOS). The launcher reads
only the account ID from local Codex auth, or you can set `CODEX_ACCOUNT_ID`.
On execution timeout, the sandbox runner sends TERM to the command's process
group and kills remaining members after five seconds. Sandbox deletion has its
own deadline; a failed delete is logged without masking the execution failure
or stalling the batch. Use a new output directory for every run.

Pass `--team` to replay selective consults, or `--full-team` to compare with
the original parallel roster. For selective consults, pass
`--specialist-budget N` (default `1`; `any` or `-1` allows all eligible
specialists). `REVIEW_TEAM_MEMBERS` overrides the roster for
`--full-team`; `REVIEW_TEAM_MEMBER_REASONING` applies to either team option.
Without a team option, the run replays the subagent that `agent.yaml` exposes as
`REVIEWER_COMMAND`, with the manifest's harness model and reasoning. Use
`--manifest` to replay another manifest, `--expose` for another exposed
command, or `--reviewer-command` for an arbitrary command. A reviewer command
runs in the sandbox, reads `task.md`, and writes `review-findings.raw.json`.
A custom `--judge-command` runs on the trusted host.

Each case directory holds `reviewer/task.md`, the raw and validated findings,
the judge's `judgment.json`, logs, and `result.json`. The run directory holds
`run.json` and `summary.json`.

## Scoring

A Codex judge compares the validated findings with each expected defect and
reports `blocking`, `nonblocking`, `partial`, or `none`. It also labels every
unmatched blocking finding `plausible` or `dubious`, since the expected list
only covers known defects. The summary reports blocking recall, any-severity
recall, extra blockers, time, and tokens. Failed cases remain in the recall
denominator. Compare runs with the same case selection.

Compare two runs case by case:

```shell
.agents/agents/gator/evals/score BASELINE_RUN_DIR CANDIDATE_RUN_DIR
```

Judges and reviewers are nondeterministic. Treat a change of one or two cases as
noise unless it repeats across runs.

## Test

```shell
.agents/agents/gator/tests/replay_test.sh
```

The test uses a fixture repository and a stubbed gateway, reviewer, and judge.
