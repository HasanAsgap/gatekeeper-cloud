# GitHub Action PR bot — proof it runs (Dec 6, 2026, stretch ronde 7)

Stretch ronde 7, Task A: the judge (Hydrogen round 11, defect #2) said the
Action "only fails the step; it posts no PR comment, no review/Check Run,
and is not demoed in the Actions tab". This file proves all three now work
on REAL GitHub Actions runs, with the workflow `GITHUB_TOKEN` — no PAT.

Repo HEAD at merge: `8b9781e` (PR #3 + #5 + #4 merged). Verified numbers
unchanged at this HEAD: eval **70/70**, recall **49/49**, false escalation
**0/21**, unsafe auto-fix **0** (re-run locally 6 Dec 2026 ~20:40 WIB).

## What was built

- `.github/actions/gatekeeper/action.yml` — new opt-in inputs
  `post-comment` (default `"false"`) + `github-token` (pass
  `secrets.GITHUB_TOKEN`), new outputs `result-json` / `summary-md`, and
  three new steps (all `if: always()` + `continue-on-error`, so a BLOCK
  verdict or a missing permission never hides the verdict):
  1. **Post PR comment** — `gh pr comment` with the verdict markdown
     (verdict, risk, signals, PolicyGate audit, escalation pack / patch).
  2. **Create Check Run** — `gh api .../check-runs`, conclusion
     `success` (allow_fix) / `neutral` (escalate) / `failure` (block).
  3. **Post Safe-Fixer patch as suggested change** —
     `.github/actions/gatekeeper/suggest_patch.py` parses the Safe-Fixer
     patch against the PR diff, computes the exact new-file line range,
     and posts a review comment with a `` ```suggestion `` block.
- `.github/workflows/ci.yml` (dogfood job) and
  `.github/workflows/gatekeeper-reusable.yml` enable it with the workflow
  token (`pull-requests: write` + `checks: write`; reusable workflow
  defaults `post-comment: "true"`).

## Proof — real runs (all links are public)

### PR #3 — the feature itself (ESCALATE 100/100)
- PR: https://github.com/HasanAsgap/gatekeeper-cloud/pull/3
- Run: https://github.com/HasanAsgap/gatekeeper-cloud/actions/runs/47654186287
  (job `gatekeeper-dogfood`, 15 s, pass)
- PR comment (github-actions[bot], id `7458055022`,
  2026-12-06T13:18:31Z): `ESCALATE (Risk 100/100)`, run `c5591eecb56a` —
  full text saved in `stretch-r7/pr3-comment.md`. Reasons:
  `protected_path_touched` (+30), `destructive_pattern: os.unlink(`
  (+35, the script deletes its own temp file — the gate flagging its own
  bot script is the fail-closed rule working as designed),
  `diff_too_large` 318 lines (+45), `non_trivial_code_change` (+10).
- Check Run: https://github.com/HasanAsgap/gatekeeper-cloud/runs/146096804672
  — name `Gatekeeper Cloud`, status completed, conclusion **neutral**,
  title `Gatekeeper Cloud — escalate (Risk 100/100)`. JSON saved in
  `stretch-r7/pr3-checkrun.json`; job log in `stretch-r7/pr3-dogfood-job.log`.
- Suggest step correctly skipped: `no Safe-Fixer patch (verdict !=
  allow_fix or clean diff); nothing to suggest`.
- Merged as `a81a0d4`.

### PR #4 — the suggested-patch loop (ALLOW_FIX 0/100 → suggestion → applied → merged)
- PR: https://github.com/HasanAsgap/gatekeeper-cloud/pull/4
- The PR deliberately introduced one typo (`typo libary` in
  `ARCHITECTURE.md`) so the bot had a real Safe-Fixer patch to suggest.
- Run 47654573429: comment id `7458108691` (`ALLOW_FIX Risk 0/100`, run
  `9f048d98b051`) + Check Run
  https://github.com/HasanAsgap/gatekeeper-cloud/runs/146098017500
  (conclusion **success**). The suggestion step FAILED on this run —
  see "The 422 bug" below.
- Run 47655425478 (after the branch was reset to master + typo commit
  only): the Action posted the suggested change — review comment id
  `4816978734`, github-actions[bot], `ARCHITECTURE.md:36-36`,
  2026-12-06T13:31:14Z, body:
  ````suggestion
  | Safe-Fixer | ... | ... repairs use a small built-in typo library, gate-checked |
  ````
  JSON saved in `stretch-r7/pr4-suggestion.json`; job log
  (`posted suggestion: ARCHITECTURE.md:36-36`, `suggestion comments
  posted: 1, failed: 0`) in `stretch-r7/pr4-dogfood-job.log`.
- The suggestion was then applied as commit `189e3a5` (`libary` →
  `library`); the re-run (47655680314) posted `allow_fix risk=0` with
  `no Safe-Fixer patch (clean diff); nothing to suggest` — no second
  suggestion, as designed. PR merged as `8b9781e`.

### PR #5 — the 422 fix itself (ESCALATE 100/100)
- PR: https://github.com/HasanAsgap/gatekeeper-cloud/pull/5
- Run 47655080511: comment id `7458180445` (`ESCALATE 100/100`) + Check
  Run https://github.com/HasanAsgap/gatekeeper-cloud/runs/146099620727
  (conclusion **neutral**). Merged as `7ad5e49`.

## The 422 bug (found live, fixed, re-verified)

First version of `suggest_patch.py` posted with `gh api -f line=36`.
GitHub rejected it: `422 "For 'properties/line', \"36\" is not an integer"`
— `-f` sends every value as a string. The failure was visible in the
job log (`warning: failed to post suggestion for ARCHITECTURE.md:36-36:
gh: Invalid request`) and the script wrongly counted the attempt as
posted. Fix (PR #5): post via `gh api --input` with a JSON payload file
(real integers for `line`/`start_line`) and count posted vs failed
honestly. The JSON-payload shape was verified first by a manual API
smoke test on PR #4 (review comment `4816953473` posted, then deleted
via the API so PR #4 stayed clean for the Action's own run), then by
the Action itself on run 47655425478.

## Honest limits — what the bot still does NOT do

- **Fork PRs:** for `pull_request` events from forks, `GITHUB_TOKEN`
  is read-only — the comment / Check Run / suggestion steps skip
  gracefully (logged, `continue-on-error`), the verdict still lands
  in the step summary and the job result. Not tested with a live fork
  PR in this round.
- **One comment per PR (FIXED ronde 8):** `post_comment.py` updates a
  single bot comment in place (hidden marker); PR #6 proved it live
  (comment 7459735946 posted on run 1, updated on run 2 — see
  `pr-bot-dedup-20261206.md`). Comments posted before the fix stay as
  history (no marker, not retro-updated).
- **Suggestions only for Safe-Fixer patches:** a suggestion is posted
  only when verdict is `allow_fix` AND the Safe-Fixer found a hygiene
  defect (leftover typo / trailing whitespace / unsorted import).
  A clean diff posts no suggestion; ESCALATE/BLOCK post none.
  At most 5 suggestion comments per run; hunks whose patch shape does
  not match the PR diff 1:1 are skipped, never guessed.
- **Merge blocking** still needs branch protection requiring this
  check (unchanged from ronde 6). Default `fail-on: block` does not
  fail on ESCALATE.
- **Live mode** still needs `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`
  secrets; the dogfood runs above are deterministic mode.

## Video v7 demo script (Actions tab, for the video subagent)

Record the GitHub Actions tab on the repo (no voiceover change needed
beyond the steps below). Use these exact runs — all public, all green:
1. Open https://github.com/HasanAsgap/gatekeeper-cloud/actions — show
   the `CI` workflow, run `47655425478` (PR #4, 6 Dec 2026 13:31 WIB).
2. Open job `gatekeeper-dogfood` — show the step list: the composite
   action expands to `Run Gatekeeper Cloud on PR diff`, then
   `Post PR comment with verdict`, `Create Check Run with verdict`,
   `Post Safe-Fixer patch as suggested change`.
3. In the log, highlight the lines `Gatekeeper Cloud verdict=allow_fix
   risk=0/100`, `posted PR comment on #4`, `created Check Run
   conclusion=success`, `posted suggestion: ARCHITECTURE.md:36-36`.
4. Cut to PR #4 (https://github.com/HasanAsgap/gatekeeper-cloud/pull/4):
   show the bot comment (`ALLOW_FIX Risk 0/100`), the green
   `Gatekeeper Cloud` check in the checks list, and the review comment
   with the `` ```suggestion `` block on `ARCHITECTURE.md:36`
   (libary → library) — then the follow-up commit `189e3a5` applying it.
5. For the ESCALATE side, show run `47654186287` (PR #3): comment
   `ESCALATE Risk 100/100` + Check Run conclusion neutral at
   https://github.com/HasanAsgap/gatekeeper-cloud/runs/146096804672.

## Raw artifacts (in this folder, `stretch-r7/`)

- `pr3-comment.md` — full text of the PR #3 bot comment.
- `pr3-checkrun.json`, `pr4-checkrun.json` — Check Run API objects.
- `pr3-dogfood-job.log`, `pr4-dogfood-job.log` — full `gatekeeper-dogfood`
  job logs for the two headline runs.
- `pr4-suggestion.json` — the posted review comment object
  (id 4816978734).
- `pr4-result.json` — local CLI reproduction of the PR #4 gate result
  (allow_fix, risk 0, patch libary → library).
- `taskB/` — Task B screening (see `real-world-llm-screen-20261206.md`).
