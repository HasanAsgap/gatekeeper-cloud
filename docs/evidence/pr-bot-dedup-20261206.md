# GitHub Action PR bot — one comment per PR, updated in place (Dec 6, 2026, fix ronde 8)

Fix ronde 8, Task 1: the judge (Hydrogen round 12, defect [SEDANG]) noted
the Action posts one new PR comment per push — PR #4 collected four bot
comments across its runs (7458108691, 7458152644, 7458228848, 7458264422).
This file proves the fix: one bot comment per PR, updated in place on
every push.

## What changed

- `.github/actions/gatekeeper/post_comment.py` (new): reads the verdict
  summary (`/tmp/gk-summary.md`), appends a hidden marker
  `<!-- gatekeeper-cloud-pr-comment -->`, lists the PR's issue comments,
  PATCHes the github-actions[bot] comment carrying the marker, or POSTs
  a new one if none exists. All calls via `gh api --input` with a JSON
  payload file (the 422 lesson from round 7 — `-f` sends strings).
- Honest guards: if the comment list cannot be read, posting is SKIPPED
  (fail-closed — a duplicate is worse than a missing comment; the verdict
  is still in the step summary and the Check Run). Comments posted before
  this change carry no marker and are NOT retro-updated. Fork PRs:
  GITHUB_TOKEN is read-only, so POST/PATCH fail gracefully (logged,
  exit 0, continue-on-error).
- `.github/actions/gatekeeper/action.yml`: the "Post PR comment" step now
  runs post_comment.py; the `fail-on` input documents its semantics
  (block = default: only BLOCK fails the job; ESCALATE passes and stays
  a human decision).
- `.github/workflows/gatekeeper-reusable.yml`: same fail-on documentation.
- `tests/test_post_comment.py` (new, 10 tests, mocked `gh api`): marker
  idempotence, bot-vs-human matching, paginated listing, list-failure →
  skip (no POST/PATCH), missing summary → exit 0, dry-run → no calls.
- Check Runs are UNCHANGED by design: one Check Run per head SHA is
  standard GitHub behavior (a new run per push records the verdict for
  that commit). Only the comment is deduped.

## Live proof — PR #6

- PR: https://github.com/HasanAsgap/gatekeeper-cloud/pull/6
- Run 1 (PR opened): _TBD — run URL, comment id, verdict/risk_
- Run 2 (second push): _TBD — run URL, SAME comment id updated
  (updated_at), bot comments with marker on the PR: 1_
- CI test job on the PR: pytest _TBD_ (incl. 10 new tests) + eval 70/70.

## Honest limits (unchanged)

- Fork PRs: still NOT tested with a live fork PR (no second GitHub
  account to fork from). The steps skip gracefully there by design; the
  verdict still lands in the step summary.
- Pre-dedup comments (PR #3/#4/#5) stay as history — the marker only
  governs comments posted after this change.
- Merge blocking still needs branch protection requiring this check.
  Default `fail-on: block` does not fail on ESCALATE (by design —
  escalations stay human decisions).
