# GitHub Action — proof it runs (Dec 6, 2026, fix ronde 6)

The action is `.github/actions/gatekeeper/action.yml` (composite action) plus
the reusable workflow `.github/workflows/gatekeeper-reusable.yml`.
Judge Neon round 10 asked for proof it actually runs against a real public
PR — this file is that proof. All runs below used the exact commands from
`action.yml` (same CLI, same flags, same `--fail-on` semantics), executed
locally with the repo venv because this VM has no GitHub Actions runner.

## 1) Real public PR — psf/requests#7640 ("Bump the actions group with 2 updates")

Diff fetched from `https://github.com/psf/requests/pull/7640.diff`
(`docs/evidence/requests-7640.diff`, 3,266 bytes, HTTP 200).

```
python -m gatekeeper_cloud.cli --diff-file requests-7640.diff \
  --title "Bump the actions group with 2 updates" \
  --mode deterministic --fail-on block --json
```

- **Verdict: ESCALATE, risk 40/100, run `0791f832d88b`, 399 ms, exit 0**
  (full JSON: `docs/evidence/real-pr-7640.json`; step summary written to file)
- Reason: `protected_path_touched` — the PR touches 5 workflow files
  (`.github/workflows/*.yml`); `non_trivial_code_change`.
- Cross-check: the live demo gave the same PR **ESCALATE 80** in live mode
  (video v6 run `e01ea5997da0`, 3,135 ms) — deterministic 40 vs live 80 is
  expected: the deterministic gate sees protected paths but not the semantic
  content (dependency bump with immutable SHAs, no logic change).
- Note: `cli --pr-url` against the GitHub API failed on this VM
  ("rate limit exceeded", unauthenticated quota on the shared egress IP).
  The `.diff` fetch is the same diff the API would return; on a GitHub
  runner the action uses the runner network, not this VM.

## 2) Simulated action run — `git diff base...HEAD` exactly as action.yml does

Scratch repo `/tmp/v6-record/action-proof/demo-repo` (not committed): base
commit with `app/auth.py` (`require_admin` guard), then three branches.

| Case | Diff | Verdict | Risk | Exit | Meaning |
|---|---|---|---|---|---|
| Safe typo in docs | `safe.diff` | allow_fix | 0 | 0 | check passes |
| Auth check removed | `risky.diff` | escalate | 55 | 0 with default `fail-on: block` | check passes unless `fail-on: escalate` |
| Hardcoded AWS key + DB creds | `block.diff` | **block** | 100 | **2** | **step fails — workflow fails** |

Full JSONs: `docs/evidence/{safe,risky,block}.json`; diffs alongside them.

## 3) Honest limits — what the action does NOT do

- **It does not block a merge by itself.** It fails the workflow step
  (exit 2) when the verdict reaches `fail-on`. A merge is blocked only if
  the repo's branch protection requires this check to pass. Without branch
  protection, a failing check is advisory.
- **UPDATE (stretch ronde 7, 6 Dec 2026): it DOES now post a PR comment,
  a Check Run, and a suggested patch** — see
  [`pr-bot-proof-20261206.md`](pr-bot-proof-20261206.md). The
  paragraph below is the pre-ronde-7 state and no longer applies:
  ~~It posts no PR comment, no review, and no GitHub Check Run. The
  verdict goes to the step summary (`GITHUB_STEP_SUMMARY`) and to the
  action outputs `verdict` / `risk-score` for downstream steps.~~
  Remaining limits: fork PRs get a read-only token (bot steps skip);
  one new comment per push (no dedup); suggestions only for Safe-Fixer
  patches on `allow_fix` verdicts.
- **Default `fail-on: block` does not fail on ESCALATE.** Removing an auth
  check escalates (risk 55) but exits 0 with the default. Repos that want
  any risky PR to fail the check must set `fail-on: escalate`.
- **It never executes PR code.** The Test Runner only runs fixture-owned
  tests; for real PRs it reads CI Check Runs instead.
- **Deterministic mode is the default in the reusable workflow.**
  Live mode needs `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` secrets.
