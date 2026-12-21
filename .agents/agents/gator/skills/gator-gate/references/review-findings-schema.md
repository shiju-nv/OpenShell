# Review findings contract

Before invoking the reviewer, require JSON with this envelope:

```json
{
  "schema_version": 1,
  "reviewed_head_sha": "<40-character head SHA>",
  "review_mode": "<initial|follow_up|critical_only>",
  "findings": []
}
```

Each proposed finding uses these fields:

```json
{
  "id": "GATOR-12345678-01",
  "severity": "Critical",
  "invariant": "The complete contract shared by equivalent cases.",
  "attacker_or_operator_prerequisite": "Capability required to reach the case.",
  "supported_entry_point": "Supported API, CLI, protocol, or runtime path.",
  "sink": "Operation where the defect becomes observable.",
  "changed_location": {
    "path": "path/to/file.rs",
    "line": 123
  },
  "base_behavior": "Behavior at the reviewed base or previous reviewed tree.",
  "head_behavior": "Behavior introduced or materially worsened at this head.",
  "observable_impact": "Concrete security, data-loss, correctness, or maintainability impact.",
  "reproducer": "Minimal deterministic test or constrained reproducer.",
  "pr_ownership": "Why the pull request owns or worsens this problem.",
  "requested_change": "A proportionate fix that closes the invariant.",
  "scope": "latest_delta",
  "sibling_sites": [
    "Other known site covered by this same invariant and finding ID."
  ]
}
```

`severity` is `Critical`, `Warning`, or `Suggestion`. `scope` is:

- `latest_delta` for a new issue introduced by the mode-appropriate diff.
- `carried` for an existing obligation. Preserve its finding ID and do not
  create a replacement thread.
- `unchanged_critical` only for newly evidenced Critical security, data-loss,
  or correctness defects in unchanged code.

Run:

```bash
validate-review-findings review-findings.raw.json /tmp/gator-review-feedback-ledger.json \
  > review-findings.json
```

The validator sets `blocking`, `classification`, and `validation_errors`.
Only entries with `blocking: true` may block or become inline comments. A
Critical or Warning missing any evidence field becomes a non-blocking
`hypothesis`. A second finding with the same invariant is also downgraded;
list sibling sites on the first finding instead. Suggestions always remain
non-blocking. In `critical_only` mode, a supported Warning is `held`: it does
not block and is not posted, and Gator asks a maintainer whether to post it.

These fields are Gator's internal evidence contract, not the public comment
format. After validation, render blockers using the human-first
`Summary`/`Fix`/`Verify` card and conditional `Agent context` defined in the
gator-gate skill. Do not expose the schema's evidence labels as prose headings.

For a finite family, put every known member in `sibling_sites` under one
invariant and one finding ID. On later rounds, update that finding instead of
creating a sibling finding.

## Fix checks

In `follow_up` and `critical_only` modes, the envelope includes a `fix_checks`
entry for every unresolved Gator finding in the ledger:

```json
{
  "fix_checks": [
    {
      "finding_id": "GATOR-12345678-01",
      "verdict": "fixed",
      "checked_at": ["path/to/file.rs:123"],
      "note": "The authorization check now runs before the lookup on every route."
    }
  ]
}
```

`verdict` is `fixed`, `not_fixed`, `regressed`, `waived`, or `unclear`. The
reviewer treats a fix as new code and checks it against the finding's
invariant for every case the invariant covers. `regressed` means the fix
introduced a new defect; `new_finding` names that finding in the same envelope.

Use `waived` when a verified maintainer accepts the finding's behavior, even
when they are the PR author and the thread is still open. Consult the ledger's
`actor_permissions` (`write`, `maintain`, or `admin`); unknown authority needs
verification by Gator. Include the accepting reply's URL and authority in
`note`. A waiver accepts the behavior without requiring a technical fix.
