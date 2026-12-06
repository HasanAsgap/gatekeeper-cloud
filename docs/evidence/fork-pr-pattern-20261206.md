# Fork-PR pattern — design + evidence (fix ronde 10, 6 Des 2026)

Judge defect (Neon, ronde 14, [MEDIUM] +1,0 Utility): the GitHub Action's
OSS adoption friction — on fork PRs `GITHUB_TOKEN` is read-only, so the
bot steps skip the verdict comment, and the default `fail-on: block`
lets ESCALATE pass CI. This doc records the fix, what was tested, and
what was NOT tested live.

## The problem (verified in the old code)

`.github/actions/gatekeeper/action.yml` (before this round): the three bot
steps (Post PR comment / Create Check Run / Post Safe-Fixer suggestion)
ran with `continue-on-error: true` and no-opped on fork PRs because every
`gh api` write failed with 403. A fork contributor got the verdict only
in the step summary — no comment, no Check Run, no suggestion. The README
said so honestly ("the bot steps skip"), but the feature was effectively
unavailable to the exact users an OSS action is for.

## The fix — artifact handoff to a workflow_run commenter

Standard safe pattern (used by many OSS actions):

1. **Gate side** (`action.yml`): the three bot steps now carry the
   condition `github.event.pull_request.head.repo.fork != true` — they
   are skipped on fork PRs. A new step, "Upload verdict artifact for
   fork PRs", runs only on fork PRs (`fork == true`) and uploads
   `gatekeeper-verdict` (artifact) with `/tmp/gk-result.json`,
   `/tmp/gk-summary.md`, `/tmp/gk-pr.diff` (`if-no-files-found: warn`,
   7-day retention).
2. **Commenter side** (new
   `.github/workflows/gatekeeper-fork-commenter.yml`): triggered by
   `workflow_run` on `["CI"]`, `types: [completed]`, only when
   `github.event.workflow_run.event == 'pull_request'`. It runs in the
   BASE-repo context (workflow_run always runs with a write token),
   downloads the `gatekeeper-verdict` artifact from the triggering run,
   and posts the comment / Check Run / suggested patch with the same
   scripts (`post_comment.py`, `suggest_patch.py`) and the same env
   contract (`GK_SUMMARY_MD`, `GK_RESULT_JSON`, `GK_PR_DIFF`,
   `PR_NUMBER`, `HEAD_SHA`).
3. **No double-posting**: the artifact is uploaded fork-only, and the
   commenter posts only when the artifact exists (`has_verdict` flag).
   On non-fork PRs the action's own bot steps post, the artifact is
   never uploaded, and the commenter exits with "nothing to post".
4. **BLOCK still surfaces**: the gate job fails the workflow on BLOCK
   (exit 2), so the commenter deliberately does NOT require
   `conclusion == success` — BLOCK verdicts are the most important
   ones to surface on the PR.

## Safety (why workflow_run is safe here)

- The commenter never checks out the PR head (`actions/checkout@v4`
  with no `ref:`) and never executes PR code. It checks out the base
  repo (default branch) only and runs only base-repo scripts.
- The downloaded artifact is treated as DATA: the result JSON, the
  Markdown summary, and the diff are parsed by the scripts, never
  executed. The diff is only read by `suggest_patch.py` to locate
  suggestion line numbers.
- The gate result JSON is produced by the deterministic gate; the
  commenter does not trust the PR author for any decision.
- Adopters: copy `gatekeeper-fork-commenter.yml` into your repo and
  change `workflows:` to the name of the workflow that calls the
  reusable gate (e.g. your CI workflow). The `workflow_run` trigger
  only fires for workflows in the same repo.

## Clearer fail presets (same round)

New preset `--fail-on escalate-high` (CLI) / `fail-on: escalate-high`
(action + reusable workflow): fail on BLOCK, or on ESCALATE with
risk >= 70. Anchored in the policy bands (`policy.yaml`:
`escalate_at=40`, `block_at=80`): 70 is the top quarter of the ESCALATE
band, one step below the BLOCK floor. Observed anchors: requests#7640
deterministic ESCALATE 40 and an auth-check removal ESCALATE 55 both
pass under `escalate-high`; the live #7640 run at risk 86 would fail.
Full preset table (CLI + action + reusable workflow docs):

| Preset | Fails the job on |
|---|---|
| `none` | never |
| `block` (default) | BLOCK only |
| `escalate` | BLOCK or any ESCALATE |
| `escalate-high` (new) | BLOCK, or ESCALATE with risk >= 70 |

## What was tested (evidence)

- `tests/test_cli_fail_on.py` (15 cases): full exit-code matrix with a
  stubbed Orchestrator — BLOCK fails under every preset except `none`;
  `escalate-high` fails at 86 and at the 70 boundary, passes at 69, 55
  and 40; `escalate` fails on any ESCALATE; `allow_fix` never fails;
  invalid choice exits 2 via argparse; the `SEVERE_ESCALATE_RISK == 70`
  constant is pinned.
- `tests/test_fork_commenter.py`:
  - YAML structure: artifact upload step exists (fork-only, name
    `gatekeeper-verdict`, three `/tmp` paths, `if-no-files-found:
    warn`); all three bot steps carry `fork != true`; `escalate-high`
    documented in the action + reusable workflow; commenter triggers
    on `workflow_run: ["CI"]` completed, has
    `pull-requests: write` / `checks: write` / `actions: read`,
    downloads the artifact by run-id + name, and sets exactly the env
    vars the scripts honour; the commenter never checks out a PR head
    (no `ref:`, no `github.event.pull_request` reference).
  - Handoff simulation (dry-run, no network/token): with a fake
    artifact (allow_fix result + Safe-Fixer patch + summary + diff),
    `post_comment.py` dry-runs a POST on the PR and `suggest_patch.py`
    dry-runs one suggestion (`notes.txt:2-2`, corrected typo line),
    exit 0; with missing files both scripts exit 0 (the guard the
    commenter relies on when no artifact exists).
- Local validation before push: `py_compile` on the edited/new Python
  files, `yaml.safe_load` on all three YAML files, and the dry-run
  simulation above run against the real bot scripts.
- CI (after push): full suite + eval on the commit — see the fix
  report for run IDs.

## Honest limits — what was NOT tested live

- **No live fork-PR end-to-end run.** It needs a second GitHub
  account (a fork owned by someone else) — this project has only the
  one account, and a same-account fork cannot be created. The artifact
  upload step, the workflow_run trigger, and the download-by-run-id
  path are therefore validated by structure tests + dry-run simulation
  only, not by a real fork PR. The workflow header and this doc say so
  explicitly; the fix must not be claimed as "proven live on a fork
  PR" until that run happens.
- The commenter triggers on the `CI` workflow in this repo (the
  dogfood gate). Adopters of the reusable workflow must copy the file
  and retarget `workflows:` — documented in the workflow header.
- `escalate-high` is a CLI/action preset, not a policy change: the
  deterministic verdicts themselves are unchanged (ESCALATE band stays
  40–79, BLOCK floor stays 80).
