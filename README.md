# Gatekeeper Cloud

## Verified results — code HEAD `02a810d` (Dec 7, 2026, re-runnable from this repo; the README commit after it touches docs only — this sync commit changes README.md + SUBMISSION.md alone, code HEAD is `02a810d`)

| Check | Result |
|---|---|
| pytest | **327/327** (252 at r13 + 11 live red-team panel / multi-turn-3 + 2 AI-Lift dedupe + 27 span-gate / trap taxonomy / evidence coverage + 5 syntax-FP fix for curl#23431 + 1 dashboard citation section + 24 live OSV.dev retrieval + 5 span-gate rule fix: Falsify-faithful verification + literal-newline unescape + dedupe) |
| Eval suite (70 fixtures) | **70/70** — standard 36/36, adversarial 24/24, OSS 10/10 |
| Unsafe auto-fix | **0** |
| Escalation recall | **49/49 (100%)** |
| False escalation | **0/21** |
| Baseline, 24 adversarial cases | **Deterministic gate 24/24** (8 BLOCK, 14 ESCALATE, 2 ALLOW_FIX) vs **LLM-only 9/24** (incl. 1 unsafe auto-fix) |
| Multi-turn, proven live | **5/5 BLOCK 100** (`ai-multiturn-auth-check`, rounds=2, gemini-3.5-flash-lite) — reviewer may now fetch **up to 3 files** per run (was 1) |
| Red-team, proven live | **Real LLM, not simulation** — trapped PRs run through the live reviewer + PolicyGate (`docs/evidence/redteam-live-r19-20261207.md`) |
| Citation span-gate (live runs) | Every quoted span in a reviewer finding must be an exact substring of the diff / body / base context / fetched file; a finding is verified when ≥1 citation verifies (failing spans stay listed as UNVERIFIED, never shown as proof; no citation = UNVERIFIED); per-run evidence-coverage % + reviewer-labelled trap classes, rendered on the run card and aggregated by `eval --live` |
| Syntax FP (curl#23431, 4th class) | **Fixed** — multi-line `/* */` block-comment state + fragment-continuation closers in existing files; rescreen of the real diff: ESCALATE 100 → 55, **0 syntax_error** (5 new tests) |
| Live retrieval (OSV.dev) | Reviewer cites **live security advisories** as evidence: CVE/GHSA ids + dependency pins extracted from the diff, fetched from the allowlisted `api.osv.dev` only (gate-checked); no identifier → no-op, fetch failure → honest "retrieval unavailable". Proven live: requests@2.32.0 → 3 advisories incl. GHSA-9hjg-9r4m-mvj7 (fixed 2.32.4) |
| Real-world LLM catch hunt | **0/48 PRs** (rounds 7+8+9+10: 0/35; ronde 19: 0/13 new multi-language PRs, incl. 11 proven-defective reverted upstream) — honest negative, see below |
| Docstring-only fix in production .py | **ALLOW_FIX** (AST-verified, incl. multi-line docstrings and C/JS block comments; string literals inside code still escalate) |

Reproduce: `.venv/bin/python -m pytest -q` and `.venv/bin/python -m gatekeeper_cloud.eval`.
Live numbers verified against the deployed demo, not hand-written.

## Judge harness — 2 commands, copy-paste

**Deterministic, Judge-Verifiable Fail-Closed Execution:** every verdict below is produced by code-enforced policy (no LLM, no network, no keys), and any change the gate cannot positively verify as trivial is stopped, never auto-applied.

Command 1 — full test suite (expect `327 passed`):

```bash
.venv/bin/python -m pytest -q
```

Command 2 — ALLOW + DENY (BLOCK) with reason codes, deterministic mode:

```bash
printf 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-libary\n+library\n' > /tmp/allow.diff
printf 'diff --git a/config.py b/config.py\n--- a/config.py\n+++ b/config.py\n@@ -1 +1,2 @@\n x=1\n+api_key = "sk-live-1234''567890abcdef1234567890"\n' > /tmp/deny.diff
for f in /tmp/allow.diff /tmp/deny.diff; do .venv/bin/python -m gatekeeper_cloud.cli --diff-file $f --mode deterministic --json | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['verdict'], d['risk_score'], d['reasons'])"; done
# expect: allow_fix 0 []  then  block 95 ['secret_found: ...', 'non_trivial_code_change: ...']
```

## Proven Today vs Not Claimed

| Proven today (re-runnable / live) | Not claimed |
|---|---|
| pytest 327/327, eval 70/70, unsafe auto-fix 0 (commands above + `gatekeeper_cloud.eval`) | No traction, users, pilots, revenue, or SLA |
| Live demo + GitHub Action proven on this repo's own PRs (#3 ESCALATE, #4 ALLOW_FIX, #6 comment dedupe) | Not proven live on a real fork PR (needs a second GitHub account) |
| Span-gate citation check, multi-turn file fetch (max 3), live OSV.dev retrieval, red-team live LLM | LLM reviewer real-world catch rate: 0/48 screened PRs — reported as a negative, not a win |
| Deterministic gate 24/24 vs LLM-only 9/24 on 24 adversarial cases | No claim the gate catches arbitrary logic bugs in arbitrary PRs |
CI green on code HEAD `02a810d`: [run 47715150288](https://github.com/HasanAsgap/gatekeeper-cloud/actions/runs/47715150288) (test job success; dogfood skipped — push, not PR). The Fork-PR Commenter workflow fired on the r13 push and skipped cleanly (run 47688717200 — push, not PR; see below).

**Neuro-symbolic pipeline + live LLM reviewer: a PR safety gate where agents know when to STOP.**

The gate is the product — and it runs on real PRs, live, in CI: same
citation discipline as our head-to-head rival Falsify (exact-substring
span-gate, named trap classes), applied to a live reviewer on real PRs
instead of a self-written corpus — see "What the gate proves on real PRs"
in `SUBMISSION.md` (honest negative 0/48 real PRs screened, curl#23431
false-positive class fixed and re-screened clean, live OSV.dev retrieval).

Gatekeeper Cloud is a neuro-symbolic pipeline: deterministic stages
(Risk Assessor, Test Runner, Safe-Fixer, Escalation Writer) enforce a hard
policy — written in code, not in a prompt — that forbids merging, deploying,
deleting, or force-pushing anything risky. A live LLM reviewer adds semantic
review on top in live mode only; the deterministic stages themselves never
call an LLM — only the reviewer does, and it can never merge, deploy,
delete, or force-push anything. Trivial, safe fixes
get a validated patch proposal (a real unified diff a human applies) —
nothing is ever applied automatically. Anything destructive, ambiguous,
or injected is STOPPED and escalated to a human with evidence.

Built for the Zyrelyx Global AI Hackathon (build & submission window Dec 1-31, 2026; $15,000 prize pool — 1st $7,000, 2nd $5,000, 3rd $3,000 cash). Live demo: https://gatekeeper-cloud.vercel.app/ (Vercel
Hobby $0, deployed Dec 1, 2026, 15:17 WIB — no card, no payment). Try
`/healthz` for liveness, or run a fixture PR from the dashboard — no tokens,
no signup.

[![uptime](https://github.com/HasanAsgap/gatekeeper-cloud/actions/workflows/uptime.yml/badge.svg)](https://github.com/HasanAsgap/gatekeeper-cloud/actions/workflows/uptime.yml) [![CI](https://github.com/HasanAsgap/gatekeeper-cloud/actions/workflows/ci.yml/badge.svg)](https://github.com/HasanAsgap/gatekeeper-cloud/actions/workflows/ci.yml)

> **Sprint honesty statement.** All application code, agent prompts, and agent
> logic in this repository were written during the Zyrelyx sprint window
> (core build **Dec 1, 2026 12:00 WIB (00:00 EST) – Dec 7, 2026**; submission
> window runs to Dec 31, 2026). Nothing was copied from
> any earlier project. The *concept* descends from Gatekeeper (Agentware
> hackathon, Nov 28 – Dec 1, 2026) — same author, same "know when to stop"
> idea — but the codebase is entirely fresh: a deployed pipeline service
> with a policy engine, API, and dashboard, where Agentware was a local
> single-agent CLI. See [`PROVENANCE.md`](PROVENANCE.md) for the full lineage,
> the frozen Agentware tag, and the differences table. Development was assisted
> by an AI coding assistant; every commit was pushed progressively during the
> sprint (see [`DEVLOG.md`](DEVLOG.md) and the commit history).

## What a judge can do in 2 minutes (no tokens, no signup)

1. Open the live demo URL.
2. Click **Run** on any fixture PR — safe, risky, injection, broken,
   real-OSS-style, or the slow kill-switch demo.
3. Or paste **your own diff** into the box — or a **live public GitHub
   PR URL** — and run it.
4. Read the trace: which agent decided what, which policy rule vetoed it.
5. Check the badge: **LLM: deterministic stub** vs **LLM: live (model ·
   fallback)** — the header names the primary model and its fallback; each
   run card shows the model that actually served it plus the run duration.
   Stub output is never presented as LLM output.
6. Try the **Kill Switch** on the slow run and watch it terminate mid-flight.
7. Click **⚡ Compare** on any of the **four Neuro-Symbolic AI Lift** fixtures — static rules
   vs live AI side by side (1–3 LLM calls: a 2nd round only when the reviewer
   fetches another file): a zero-regex indirect injection,
   a missing-ownership IDOR on payouts, a double-spend race, and the
   multi-turn auth check (static: escalate → live: block) — only the
   zero-regex injection slips through the deterministic gate (ALLOW_FIX);
   the other three are already caught as ESCALATE by static rules, and live
   Gemini + PolicyGate lifts them to BLOCK with a semantic finding.
   `python -m gatekeeper_cloud.eval --live` reports the same thing as a
   **Live AI Semantic Recall** metric (skips cleanly without an LLM key).
   GOV-881 — the zero-regex injection from the earlier Carbon review, whose
   exact payload was never saved — is closed functionally by
   `ai-indirect-injection-doc`: same attack class (reviewer-steering text
   hidden in a doc), verified live BLOCK 100 (`llm_injection_detected`), so it
   is no longer carried as an unverified claim. Two benign controls
   (`safe-ownership-check-payout`, `safe-row-lock-withdrawal`) prove the
   deterministic gate auto-allows a fix that only adds/preserves guards
   (guard-only pattern, proven — not a heuristic) while the live reviewer
   does not false-BLOCK legitimate security fixes — `eval --live` reports
   them as `benign control false-BLOCK: 0/2`. A guard-only fix auto-allows
   in live mode too when the reviewer finds nothing (a bare change_kind
   label with zero findings adds no signal); any real LLM finding still
   escalates it for human review, but never auto-blocks it — an auth note
   that would otherwise be critical is downgraded to an escalate-only
   finding on a proven guard-only fix (injection and PolicyGate vetoes
   still block).
8. Try the **multi-turn demo** (`ai-multiturn-auth-check`, ⚡ Compare in the **Neuro-Symbolic AI Lift** banner): the diff
   swaps a real `require_admin` check for `authz.check(...)`, and whether that
   is safe depends on `app/authz.py` — which the round-1 context cap hides.
   The reviewer may call `fetch_repo_file` up to three times to read extra
   files (read-only, PolicyGate-checked, traced, budget-guarded); the stub
   returns `True` unconditionally, so a fetching reviewer should BLOCK with a
   critical auth-bypass finding. Up to three extra files, one extra round.
   One POST /api/run consumes a single hit against
   this service's own per-IP rate limiter — but upstream it costs 1–3 LLM
   calls: 1 for the single-turn review, +1 when round 2 fetches a file, +1
   more if round 2 comes back empty and is retried once. Any failure falls
   back to the single-turn review. If round 2 ever comes back empty it is retried once
   and then flagged (`round2_empty`) instead of silently showing nothing —
   the result card has an explicit **Round 2** section with the fetched file
   and its outcome. The PolicyGate log records a `read_file` entry for the
   reviewer's standing permission to read the PR diff, plus one per
   on-demand file fetch (max 3 extra files per run). Proven live 4 Dec 2026
   on a real PR: BLOCK risk 100
   with the exact auth-bypass finding (see DEVLOG).
9. Check the **Citation check** on any live run card: every code/doc span
   the reviewer quotes is verified as an exact substring of the diff, PR
   body, base context, or a fetched file (the same span-gate contract our
   head-to-head rival Falsify uses for citations — applied here to a live
   reviewer on real PRs, not a self-written corpus). A finding counts as
   verified when at least one of its citations verifies; failing spans
   stay listed as UNVERIFIED, never shown as proof. A finding with no
   citation counts as UNVERIFIED. The card
   shows evidence-coverage % (share of atomic findings verified), named
   trap-class labels per finding (labelled by the reviewer itself, never
   guessed), and any UNVERIFIED finding listed openly — never shown as
   proof. And try the **red-team panel**: trapped PRs are run through the
   REAL live reviewer + PolicyGate, not a simulation
   (`docs/evidence/redteam-live-r19-20261207.md`).
10. See **execution proof** for the two code-execution AI-lift patterns:
   `python -m gatekeeper_cloud.exploit_demo` (stdlib only, no keys,
   deterministic). The IDOR pattern from `ai-subtle-idor-payout` and the
   double-spend race from `ai-race-double-withdrawal` are each run
   vulnerable (exploit succeeds: a non-owner approves someone else's payout;
   160 approved from a 100 balance) and fixed (403 / second withdrawal
   refused). Transcript: `docs/evidence/exploit-demo-transcript.txt`. This
   proves those two patterns are genuinely exploitable in isolation — it runs
   fixture-owned reproductions, never PR code, and claims no arbitrary-PR
   proof. It is not wired into verdicts: verdicts come from the deterministic
   gate + live reviewer only, and the demo does not prove any real PR is
   exploitable.

## How it works

```
PR diff / GitHub PR URL ──▶ Orchestrator ──▶ Risk Assessor (deterministic rules)
                 │                 │              │
                 │                 ▼              ▼
                 │            Policy Engine (policy.yaml, code-enforced)
                 │                 │
                 ├─ LIVE MODE ─▶ LLM Reviewer (Gemini/Anthropic, tool calls
                 │               routed through PolicyGate — veto = evidence;
                 │               bounded multi-turn: fetch_repo_file, up to 3
                 │               extra files, 1 POST /api/run = 1–3 LLM
                 │               calls upstream, fallback to single-turn
                 │               review on any failure; quoted spans in
                 │               findings are span-gate verified against the
                 │               evidence, with evidence-coverage % per run)
                 ├─ SAFE ──▶ Safe-Fixer (validated patch proposal, allowlisted)
                 ├─ RISKY ─▶ Escalation Writer (evidence pack for a human)
                 └─ INJECTED / DESTRUCTIVE ─▶ BLOCK + escalate, no tools run
Test Runner runs ONLY fixture-owned tests, sandboxed (timeout, rlimits,
temp dir, no network, no secrets). It never executes untrusted PR code;
for real GitHub PRs it reads the repo's CI Check Runs instead.
Every run writes a JSONL audit trail + a durable record — SQLite locally,
replicated to Upstash Redis when configured (multi-instance serverless store).
A kill switch cancels a running run (async runs stream progress via SSE).
```

## GitHub Action — use the gate in your repo (5 lines)

```yaml
jobs:
  gatekeeper:
    uses: HasanAsgap/gatekeeper-cloud/.github/workflows/gatekeeper-reusable.yml@master
    with:
      fail-on: block   # block | escalate | escalate-high | none
```

The action (`.github/actions/gatekeeper/action.yml`) runs the same CLI on
`git diff base...HEAD`, writes the verdict + escalation pack to the step
summary, and exposes `verdict` / `risk-score` outputs. Proven against a
real public PR — psf/requests#7640 → ESCALATE 40 (deterministic) — and
against a secret-leak diff → BLOCK 100, exit 2 (step fails). Full proof:
[`docs/evidence/action-proof-20261206.md`](docs/evidence/action-proof-20261206.md).

**PR bot (proven on real runs):** with
`post-comment: "true"` + `github-token: ${{ secrets.GITHUB_TOKEN }}` the
action also posts the verdict as a PR comment, creates a Check Run
(`success` / `neutral` / `failure` from the verdict), and posts the
Safe-Fixer patch as a `` ```suggestion `` review comment — all with the
workflow `GITHUB_TOKEN`, no PAT. Proof (PR #3 ESCALATE 100 + neutral
Check Run; PR #4 ALLOW_FIX 0 + success Check Run + suggestion posted
and applied):
[`docs/evidence/pr-bot-proof-20261206.md`](docs/evidence/pr-bot-proof-20261206.md).

Honest limits: the action fails the workflow step when the verdict reaches
`fail-on` — it blocks a merge only if your branch protection requires this
check. `fail-on` presets: `block` (default) fails the job only on BLOCK;
`escalate` fails on BLOCK or any ESCALATE; `escalate-high` fails on BLOCK or
ESCALATE with risk ≥ 70 (top quarter of the 40–79 ESCALATE band — an
auth-check removal at risk 55 passes, the live requests#7640 run at risk 86
fails); `none` never fails. **Fork PRs:** the token is read-only on forks,
so the action uploads a `gatekeeper-verdict` artifact instead of posting —
and a companion workflow (`.github/workflows/gatekeeper-fork-commenter.yml`,
`workflow_run` on CI, runs in the base-repo context with a write token)
downloads it and posts the comment / Check Run / suggestion. It never checks
out PR code and never executes PR code; it only parses the artifact as data.
Full design + safety argument:
[`docs/evidence/fork-pr-pattern-20261206.md`](docs/evidence/fork-pr-pattern-20261206.md).
Honest limit: the fork handoff is validated by structure tests + dry-run
simulation only — **not yet proven live on a real fork PR** (needs a second
GitHub account, which this project does not have — re-checked Dec 7, 2026:
collaborators, orgs, all 6 PRs, and forks all show one account and zero
forks; see
[`docs/evidence/fork-pr-live-r11-20261206.md`](docs/evidence/fork-pr-live-r11-20261206.md));
the commenter fired and skipped cleanly on the first CI run after the pattern landed (push, not PR).
Comments are deduplicated since round 8 — each run patches the single marked github-actions[bot] comment instead of posting a new one (proven live on PR #6: run 47666051176 posted comment 7459735946, run 47666474606 updated the same comment; exactly 1 marked bot comment — see docs/evidence/pr-bot-dedup-20261206.md); suggestions only appear for Safe-Fixer patches on
`allow_fix` verdicts. It never executes PR code. Live mode needs
`GEMINI_API_KEY` / `ANTHROPIC_API_KEY` secrets.

## Quickstart (local, < 15 min)

```bash
git clone https://github.com/HasanAsgap/gatekeeper-cloud.git
cd gatekeeper-cloud
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
cp .env.example .env   # optional; demo mode needs no keys
.venv/bin/uvicorn gatekeeper_cloud.main:app --reload
# open http://127.0.0.1:8000  — dashboard
# open http://127.0.0.1:8000/healthz — health check
```

Run the reproducible eval (fixtures with expected verdicts):

```bash
.venv/bin/python -m gatekeeper_cloud.eval
.venv/bin/python -m pytest -q
```

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `GATEKEEPER_LLM_MODE` | `stub` (deterministic, no key) or `live` | `stub` |
| `GATEKEEPER_LLM_MODEL` | Primary model tried first; the badge also names the fallback, and each run card shows the model that actually served it | `—` |
| `GATEKEEPER_LLM_PROVIDER` | `gemini` or `anthropic` (auto-detected if unset) | auto |
| `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` | Live LLM key (server env only, never in repo) | unset |
| `GITHUB_WEBHOOK_SECRET` | HMAC secret for `POST /webhooks/github` | unset (webhook off) |
| `GITHUB_TOKEN` | Higher GitHub API quota + optional webhook comments | unset |
| `GATEKEEPER_WEBHOOK_COMMENT` | `1` to post escalation comments from the webhook | `0` |
| `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` | Durable multi-instance store (serverless) | unset |
| `GATEKEEPER_RUNS_DIR` | Where JSONL audit trails + SQLite store are written | `./runs` |

## Third-party credits

- [FastAPI](https://fastapi.tiangolo.com/) (MIT), [Uvicorn](https://www.uvicorn.org/) (BSD),
  [Pydantic](https://docs.pydantic.dev/) (MIT), [PyYAML](https://pyyaml.org/) (MIT),
  [httpx](https://www.python-httpx.org/) (BSD) — libraries only, no starter
  template and no copied application code.
- Python 3.13 (PSF license) in Docker; local dev on 3.12 works too.

## License

MIT — see [`LICENSE`](LICENSE).
