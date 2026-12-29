---
name: release-captain
description: Run the weekly OpenShell release captain checklist. Monday checks the pre-release train, triages failures and the compatibility review, and drafts the coordination post. Tuesday promotes the qualified pre-release after approval, verifies publication, follows the desktop and SDK pin bumps through release, and starts the next train. Trigger keywords - release captain, weekly release, Tuesday release, cut the release, release checklist, pre-release status, release train, start next train, stable release.
metadata:
  internal: true
---

# Release Captain

OpenShell publishes a stable release every Tuesday from a qualified pre-release ([RFC 0014](../../../rfc/0014-release-stability/README.md)). The release captain oversees the release processes: keeps the week's pre-release train moving, coordinates the last merges, cuts and verifies the release, follows the desktop and SDK pin bumps through publication, and starts the next train.

## Captain's responsibilities

The captain makes sure the release processes happen, including updating the OpenShell pins in `ai-openshell/desktop`, `ai-openshell/sdk-go`, `ai-openshell/sdk-python`, and `ai-openshell/sdk-typescript`. For a bump requiring review, the captain approves the PR once required build and test CI passes, subject to Guardrails and that repository's merge policy. Verify each SDK's publication after its stable bump merges; a successful core release or bump workflow does not prove the SDK was published.

If a bump or SDK release fails, the captain analyzes the failure and flags it to a maintainer or contributor responsible for the affected repository and code, with the PR, failed checks, and findings. The captain's failure-handling duty ends when that person acknowledges the problem and confirms they are investigating it; sending a notification alone is not a handoff. Record the owner and acknowledgement in the PR or coordination thread. The captain may choose to fix it, but is not required to do so.

## How to use this skill

| When | Ask | What happens |
|---|---|---|
| The week before your turn | "I'm release captain next week. Is the train ready?" | Checks that the next version's `-pre.1` exists. If not, ask this week's captain to start the train (Tuesday step 8). Then check each weekday that Auto-Tag's pre-release ran and passed (`gh run list --workflow release-prerelease.yml --limit 3`), and address failures as they happen (Monday step 3) instead of on Monday. |
| Monday | "Run the release captain Monday checklist." | Monday steps 1–4. |
| A pre-release failed | "`vX.Y.Z-pre.N` failed, help me fix it." | Monday step 3 and Recovery. |
| Tuesday | "Cut the release." | Tuesday steps 1–8, including desktop and SDK follow-up and ending with starting the next train. |

## Guardrails

Get explicit approval, with the exact command and target SHA, before pushing a tag, dispatching, rerunning, or cancelling a workflow, merging or approving a PR, or posting in Slack or GitHub. Never repoint a stable tag, delete a `-pre.N` tag, or start a second `Pre-release` run for a tag; it has no concurrency guard.

## How the train works

- A train has one base version, such as `v0.1.4`, fixed by its `-pre.1` tag. A patch train can't take breaking changes to Stable interfaces.
- `Release Auto-Tag` runs on weekdays at 14:00 Europe/Zurich. If `main` has commits since the latest `-pre.N`, it tags the next one and dispatches `Pre-release` (`release-prerelease.yml`, about 45 minutes). It skips when the train has no `-pre.1` or the base version is already stable.
- `Pre-release` builds, then publishes and qualifies in parallel, and writes a `release-notes` preview artifact. Pushing a `-pre.N` tag by hand starts it.
- `Release` (`release.yml`) is dispatched by hand with the stable version. It picks the highest `-pre.N` on `main` whose whole `Pre-release` run passed, creates the stable tag on that commit, and publishes without requalifying.
- Stable releases publish public schemas to `buf.build/openshell/core` with the release tag as the label; prereleases skip Buf publication. The Buf repository must exist and Actions must have a `BUF_TOKEN` secret with write access. A failed Buf push fails the release run; follow Recovery before rerunning the failed publication job.
- Pre-release and stable builds leave the `experimental` feature disabled. Release Dev enables it through `experimental: true`. Normal workspace builds, lint, and tests enable `experimental` without separate CI lanes for development features.

## Setup

```shell
export GH_REPO=ai-openshell/openshell
git fetch origin main --tags --force
PREV=$(git tag -l 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
git tag -l 'v*' --sort=-v:refname | grep -E -- '-pre\.[0-9]+$' | head -5
```

Find the `Pre-release` run for a tag. A tag pushed by hand runs on the tag; an Auto-Tag run is dispatched on `main`:

```shell
TAG=vX.Y.Z-pre.N
gh run list --workflow release-prerelease.yml --branch "$TAG"
gh run list --workflow release-prerelease.yml --event workflow_dispatch --commit "$(git rev-parse "$TAG^{commit}")"
```

Preview the candidate `Release` would promote, read-only:

```shell
VERSION=vX.Y.Z
wt=$(mktemp -d)
git worktree add -q --detach "$wt" origin/main
(cd "$wt" && GITHUB_REPOSITORY=ai-openshell/openshell uv run -q --no-project python tasks/scripts/select-release-candidate.py "$VERSION" --branch main | jq .)
git worktree remove --force "$wt"
```

## Monday: pre-flight

1. **Check the candidate.** Run the preview. If the latest `-pre.N` isn't the candidate, its run failed; read why:

   ```shell
   RUN=<run-id>
   gh run view "$RUN" --json jobs --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out") | "\(.name)\t\(.url)"'
   gh run view "$RUN" --log-failed
   ```

   If the next version has no `-pre.1`, start the train (Tuesday step 8).

   Check the SDKs' pre-release bump proposals and CI as described in Tuesday step 6, so SDK compatibility failures surface before stable publication. A pre-release pin does not publish an SDK release.

2. **Triage the compatibility review** when enabled for the candidate's run. Both Codex review jobs are temporarily skipped pending fixes; skip this step while they are disabled. When enabled, the review is advisory, and a green job doesn't mean it found no breaks:

   ```shell
   ATTEMPT=$(gh run view "$RUN" --json attempt --jq .attempt)
   dir=$(mktemp -d)
   gh run download "$RUN" -n "compatibility-review-run-$RUN-attempt-$ATTEMPT" -D "$dir"
   jq '{status, verdict: .review.verdict}' "$dir/report.json"
   cat "$dir/report.md"
   ```

   Only `complete` with `no_unaddressed_breaks` is clean. A real break needs a fix, a revert, a minor train, or a maintainer-approved exception with upgrade steps in the release notes.

3. **Fix forward.** A failed pre-release doesn't end the train. Find the cause, and let the failed run finish rather than cancelling it.

   A rerun repeats the same commit and workflow, so it only helps with a transient failure (see Recovery). Anything that needs a code or workflow fix ships in a new number: that `-pre.N` stays failed, and `Release` skips it. Merge the fix, then cut the next `-pre.N` from the tip of `main` after approval:

   ```shell
   gh workflow run release-auto-tag.yml --ref main
   ```

   Tag a specific commit by hand (as in Tuesday step 8) only when the tip of `main` isn't the commit you want.

4. **Draft the coordination post.** Start a thread in the OpenShell channel of the CNCF Slack. The release ships from `main` with no release branch, so the thread is for getting ready PRs reviewed and merged before the cutoff. List approved PRs:

   ```shell
   gh pr list --base main --state open --search "review:approved" --json number,title,author --jq '.[] | "#\(.number) \(.title) (@\(.author.login))"'
   ```

   The release ships the final pre-release's commit, if it passes. Pick a cutoff before Tuesday's Auto-Tag run, or a later one after which you tag the final pre-release by hand. Don't promise that everything merged by the cutoff ships, or name the next version.

   ```text
   :thread: OpenShell vX.Y.Z release, Tuesday <date>. I'm release captain this week.

   Status: vX.Y.Z-pre.N (<commit>) passed qualification. <blockers and owners, or "No blockers.">

   Reply here with any ready PRs you'd like in vX.Y.Z. Merge cutoff is <HH:MM UTC> (<local time>) Tuesday. <"Tuesday's automatic pre-release picks up everything merged by then" | "I'll cut the final pre-release after the cutoff">, and vX.Y.Z ships from it if it passes qualification. Anything that misses it goes in the next release.
   ```

   If the pre-release that ships was cut before the posted cutoff, say so in the thread, with its commit and time.

## Tuesday: cut the release

1. **Select the final candidate.** For a late cutoff, cut the final `-pre.N` after the cutoff as in Monday step 3. When it finishes, run the preview and repeat Monday step 2 for its run.

2. **Request approval.** Present the candidate tag, commit, qualification run, compatibility assessment, commits since `$PREV`, and release notes preview:

   ```shell
   git log --oneline --no-merges "$PREV..<candidate_tag>"
   gh run download "$RUN" -n release-notes -D "$dir/notes" && cat "$dir/notes/release-notes.md"
   ```

   The notes come from each PR's "Release Notes" section. To fix them, edit the PR, then preview with `gh workflow run release.yml --ref main -f tag="$VERSION" -f notes-only=true`.

3. **Dispatch the release.** After approval:

   ```shell
   gh workflow run release.yml --ref main -f tag="$VERSION"
   ```

4. **Watch and verify.** Check that `Select Qualified Prerelease` names the approved candidate, the GitHub Release has assets and no job failed:

   ```shell
   gh run watch <run-id> --exit-status
   gh release view "$VERSION" --json isPrerelease,publishedAt,assets --jq '{isPrerelease, publishedAt, assets: (.assets | length)}'
   ```

5. **Follow the desktop pin bump.** After stable publication, find desktop's `OpenShell Pin Bump` PR by core SHA: the stable release and its qualified prerelease share a commit.

   ```shell
   CORE_SHA=$(gh api "repos/ai-openshell/openshell/commits/$VERSION" --jq .sha)
   PINNED_SHA=$(gh api "repos/ai-openshell/desktop/contents/flake.lock?ref=main" --jq .content | base64 --decode | jq -er '.nodes.openshell.locked.rev')
   gh api "repos/ai-openshell/openshell/compare/$PINNED_SHA...$CORE_SHA?per_page=1" --jq .status
   ```

   Proceed only if the comparison returns `ahead`: the current desktop pin must be a strict ancestor of the released SHA. For `identical`, `behind`, or `diverged`, record the outcome and leave the pin unchanged. Stop on lookup errors. Recheck ancestry before dispatching or approving a bump; manual dispatch skips the workflow's scheduled ancestry check.

   ```shell
   gh pr list --repo ai-openshell/desktop --state open --head "openshell-pin/$CORE_SHA" --json number,title,state,url,headRefOid
   gh run list --repo ai-openshell/desktop --workflow openshell-bump.yml --limit 5
   ```

   Follow an open matching PR. If none exists, including when only closed historical PRs match, inspect the workflow run and Recovery below. After approval, request the intended tag explicitly rather than waiting for a schedule that could select a newer prerelease:

   ```shell
   gh workflow run openshell-bump.yml --repo ai-openshell/desktop --ref main -f tag="$VERSION"
   ```

   After a dispatch, wait for the workflow to complete and repeat the open-PR lookup. Inspect the open PR's diff, core pin, current head SHA, and required checks. A successful Pin Bump workflow does not mean the PR's own CI passed.

   ```shell
   PR=<desktop-pr-number>
   gh pr view "$PR" --repo ai-openshell/desktop --json url,state,headRefOid,reviewDecision,autoMergeRequest
   gh pr diff "$PR" --repo ai-openshell/desktop
   gh pr checks "$PR" --repo ai-openshell/desktop --required
   ```

   Check required build and test CI separately from `OpenShell / Maintainer Approval`: that gate runs on reviews and can be pending until the captain approves. When build and test CI passes, the captain approves the current PR head after operator approval under Guardrails. Follow desktop's normal merge policy; confirm the bump merges, or arrange the remaining merge action with a desktop maintainer if automerge is unavailable. Do not bypass required checks or approvals.

   On failure, use desktop's `MAINTAINERS.md` or recent contributors to identify an owner, then follow [Captain's responsibilities](#captains-responsibilities). Record the bump as blocked.

6. **Follow the SDK bumps and releases.** [sdk-go](https://github.com/ai-openshell/sdk-go), [sdk-python](https://github.com/ai-openshell/sdk-python), and [sdk-typescript](https://github.com/ai-openshell/sdk-typescript) run `core-watch.yml` hourly to open `core/<tag>` bump PRs. For each repository, find the PR for the exact core `$VERSION`, review its pin and generated changes, and check its own build and E2E CI. After approval under Guardrails, approve and follow that repository's merge policy. Go can automatically merge qualifying stable bumps with no proto changes when `CORE_AUTO_MERGE` is `on`; Python and TypeScript need review.

   Merging a stable pin to SDK `main` starts `release-tag.yml` for Go or `release.yml` for Python and TypeScript. Follow the run for the SDK merge commit, then verify the matching tag, published GitHub Release, expected assets, and exact version on the Go module proxy, PyPI (`openshell`), or npm (`@ai-openshell/sdk`). Pre-release pins do not publish SDK releases. Hand failures to an acknowledged SDK owner as described in Captain's responsibilities.

   If a bump is missing, inspect `core-watch` logs and existing open or closed proposals first. After approval, request the exact tag with `gh workflow run core-watch.yml --repo "$SDK_REPO" --ref main -f tag="$VERSION"`. For this command and Recovery, set `SDK_REPO` to the SDK repository, `SDK_SHA` to its intended merged commit on `main`, and `SDK_WORKFLOW` to its release workflow above. See Recovery for skipped proposals or failed publication.

7. **Close the loop.** Draft a short reply to the coordination thread. Point to the release notes rather than repeating them:

   ```text
   :white_check_mark: :ship: OpenShell vX.Y.Z is out: https://github.com/ai-openshell/openshell/releases/tag/vX.Y.Z

   It shipped from vX.Y.Z-pre.N (<commit>). I'll be starting the <next version>-pre.* jobs shortly for next week.

   Please check the release notes for upgrade notes that operators might care about. I'm also moving everything still open in the X.Y.Z milestone to <next milestone>.

   Thanks everyone!
   ```

   After approval, move the milestone's open items to the next milestone. Include the desktop and each SDK bump PR, whether they merged or await approval or merge, each SDK's published version, and any failure acknowledged by a named owner. Record lagging SDK releases explicitly.

8. **Start the next train.** This is this week's captain's last duty. Until the next `-pre.1` exists, Auto-Tag skips. Agree with the maintainers on patch (the default) or minor ([version selection](../../../rfc/0014-release-stability/release-version-selection.md)). Seed it on a commit after `$VERSION` with a passing `Release Dev` run:

   ```shell
   for sha in $(git rev-list --max-count=10 "$VERSION..origin/main"); do
     state=$(gh run list --workflow release-dev.yml --commit "$sha" --json status,conclusion --jq '.[0] | if .status == "completed" then .conclusion else .status end')
     echo "${sha:0:9} ${state:-none} $(git log -1 --format=%s "$sha")"
   done
   ```

   After approval, push the tag. The `-c` and `/dev/null` keep `git` from signing the tag and opening an editor:

   ```shell
   NEXT=vX.Y.Z-pre.1 NEXT_SHA=<commit>
   git -c tag.gpgSign=false tag "$NEXT" "$NEXT_SHA" </dev/null
   git push origin "refs/tags/$NEXT"
   ```

   The next train is ready when that `Pre-release` run passes, or its failure is handed to next week's captain.

## Recovery

| Symptom | Action |
|---|---|
| Transient infrastructure failure in a pre-release, including a registry push | After approval, `gh run rerun <run-id> --failed`. `Release` won't select the run until all of it passes. |
| Pre-release run ends in `startup_failure` | The workflow file is invalid at that commit. Fix it in a new `-pre.N` (Monday step 3). |
| Code defect or `Cargo Deny` advisory | Rerunning won't help. Fix it in a new `-pre.N` (Monday step 3). |
| Desktop bump missing or skipped | Check the bump run logs for missing `test-inputs:<core-sha>` or update failures. Scheduled runs skip closed bumps and revisions not ahead of the current pin. After resolving the cause, retry using [Tuesday step 5](#tuesday-cut-the-release)'s explicit-tag dispatch. |
| Desktop bump workflow or PR CI failed | Follow [Captain's responsibilities](#captains-responsibilities). |
| SDK bump missing or skipped | Inspect `core-watch.yml` logs, the current pin, and existing proposals. Closed proposals are deliberately skipped; Go also skips an existing `core/<tag>` branch without a PR. Resolve these cases with an SDK maintainer without regressing a newer pin, then use Tuesday step 6's explicit-tag dispatch after approval. |
| SDK stable bump merged but release did not start | Confirm the stable pin at the intended SDK commit on `main` and inspect the push-triggered release run. After approval with the exact SDK SHA, dispatch `gh workflow run "$SDK_WORKFLOW" --repo "$SDK_REPO" --ref main -f sha="$SDK_SHA"`. Do not push or move tags by hand. |
| SDK release partially published | Inspect registry state and all jobs first. After approval, rerun only the failed jobs with `gh run rerun <run-id> --repo "$SDK_REPO" --failed`; never repeat successful uploads. Python and TypeScript publish their GitHub Release last, so a missing published GitHub Release does not mean PyPI or npm is empty. If required artifacts expired or the publication state is unclear, arrange recovery with an SDK maintainer. SDK tags never move. |
| SDK bump CI or release failed | Follow [Captain's responsibilities](#captains-responsibilities); record the lagging version, failure, and acknowledged owner. |
| `Release` fails after selection | After approval, rerun only the failed jobs that haven't published. If the run's artifacts expired or its jobs were skipped, dispatch `Release` again with `-f tag=vX.Y.Z`; it publishes only what is missing. `sign-oci-artifacts` signs only what its own run built: if it fails on a kept image or chart, rerun the failed jobs of the run that published it, or release the next patch version. Never rerun all jobs (`gh run rerun <run-id>` without `--failed`) once anything is published: the rebuild cannot sign what is published. |

## Related

- `release-openshell`: the short procedure behind Tuesday steps 1–4.
- `watch-github-actions`: general `gh run` monitoring and log retrieval.
- `CI.md`: release workflows, qualification profile, and scanner policies.
