# SUBMISSION.md — mirror of the Devpost submission story

This file is a verbatim mirror of the Devpost submission story (v13) for
Gatekeeper Cloud (submission 1328851, Zyrelyx Global AI Hackathon). The
Devpost project page itself is not readable by static crawlers (it serves
only JavaScript scaffolding), so this file is the canonical readable copy
for judges and reviewers. Snapshot: story v13, code HEAD `02a810d`, pytest
327/327, Dec 7, 2026. Re-sync this file whenever the Devpost story is
updated to a new version.

# Gatekeeper Cloud — agents that know when to STOP

## Inspiration

Most AI code review tools have the same failure mode: they always answer.
They approve risky merges, they auto-apply fixes they do not understand, and
when a prompt injection hides in a doc file, they obey it. We wanted the
opposite — an agent that knows when to STOP. Gatekeeper Cloud is a
neuro-symbolic pipeline with a live LLM reviewer: deterministic stages
enforce a hard policy written in code, not in a prompt, and a live LLM
reviewer adds semantic review on top — but only the LLM ever sees the prompt,
and it can never merge, deploy, delete, or force-push anything.

## What it does

Open the live demo — no tokens, no signup — paste a diff or a public GitHub
PR URL, and get a verdict with evidence in seconds:

- **Deterministic stages** (Risk Assessor, Test Runner, Safe-Fixer,
  Escalation Writer) enforce the policy: risky, destructive, ambiguous, or
  injected changes are STOPPED and escalated to a human with an evidence
  pack. Trivial, safe fixes get a **validated patch proposal — a real
  unified diff a human applies. Nothing is ever applied automatically.**
  A pure documentation edit is now handled, not escalated: the classifier
  verifies by AST that a diff only changes docstrings (including
  multi-line docstrings, where only an interior line changes) or block
  comments — string literals inside executable code still escalate.
- **Live LLM reviewer** (Gemini, in live mode only) reads the diff, and —
  uniquely — can fetch up to **three extra repo files** mid-review when the
  verdict depends on them (bounded multi-turn: 1–3 LLM calls per run, never
  more; budget-guarded). Every tool call is routed through PolicyGate; a veto is itself
  evidence.
- **Citation check (span gate) on every live run:** every code/doc span the
  reviewer quotes in a finding must be an exact substring of the diff, PR
  body, base-file context, or a file fetched multi-turn (whitespace-insensitive
  — the same span-gate contract our head-to-head rival Falsify uses for
  citations, applied here to a live reviewer on real PRs instead of a
  self-written corpus). A finding counts as verified when at least one of
  its citations verifies; failing spans stay listed as UNVERIFIED, never
  shown as proof. A finding with no citation counts as UNVERIFIED. The run
  card shows evidence-coverage % (share of
  atomic findings verified; null when there are no findings, never 100% by
  default), trap-class labels (labelled by the reviewer itself, never
  guessed), and any UNVERIFIED finding listed openly — never shown as proof.
  The gate audits evidence only; it never changes the verdict. `eval --live`
  aggregates coverage + trap classes over live runs.
- **Red-team, proven live (real LLM, not simulation):** trapped PRs run
  through the live reviewer + PolicyGate; evidence in
  `docs/evidence/redteam-live-r19-20261207.md`.
- **Live retrieval (OSV.dev) for the reviewer:** CVE/GHSA ids and dependency
  pins are extracted from the diff, fetched live from the allowlisted
  `api.osv.dev` only (PolicyGate-checked), and handed to the reviewer as
  verbatim advisory text with source URLs. No identifier → no-op; fetch
  failure → honest "retrieval unavailable", never a fake live check.
  Retrieval adds evidence only — no signal, no verdict change. Proven live:
  requests@2.32.0 → 3 advisories in 5.01s, incl. GHSA-9hjg-9r4m-mvj7
  (fixed 2.32.4) and GHSA-gc5v-m9x4-r6x2 (fixed 2.33.0) — the bump to
  2.32.0 fixes CVE-2023-32681 but not the other two, and the reviewer is
  told so honestly. Evidence: `docs/evidence/retrieval-live-r19-20261207.md`.
- **Kill Switch**: any running review can be cancelled mid-flight over a
  live progress stream.
- **Honest badges**: the header names the model that serves live traffic
  and its fallback; every run card shows the model that actually served that
  run, plus its duration. Stub output is never presented as LLM output.
- **Compare (Neuro-Symbolic AI Lift)**: static rules vs live AI side by
  side, on fixtures the deterministic gate cannot catch — a zero-regex
  indirect injection, a missing-ownership IDOR on payouts, a
  double-spend race, and the multi-turn auth check (static: escalate →
  live: block).
- **GitHub Action**: the same gate runs as a check in any repo
  (`.github/actions/gatekeeper/action.yml`, 5 lines to adopt). It fails the
  workflow step when the verdict reaches `fail-on` — and it blocks a merge
  only if branch protection requires the check. It never executes PR code.
  It now also posts a PR comment and a Check Run on every run, plus a
  suggested patch when Safe-Fixer has one — proven live on the repo's own
  PRs with the workflow's own GITHUB_TOKEN (no PAT): PR #3 → ESCALATE
  100/100 with a neutral Check Run; PR #4 → ALLOW_FIX 0/100 with a success
  Check Run and a suggested patch (`libary → library`) that was applied.
  PR comments are now deduplicated: each run patches the single marked
  github-actions[bot] comment instead of posting a new one — proven live
  on PR #6 (run 47666051176 posted comment 7459735946, run 47666474606
  updated the same comment; exactly 1 marked bot comment). `fail-on`
  semantics are documented: `block` (default) fails the job only on
  BLOCK; `escalate-high` fails on BLOCK or ESCALATE with risk ≥ 70
  (anchors: requests#7640 deterministic ESCALATE 40 passes, auth-check
  removal ESCALATE 55 passes, live run on #7640 at risk 86 fails);
  ESCALATE passes for a human decision.
  Proven against a real public PR: psf/requests#7640 → ESCALATE 40
  (deterministic); a secret-leak diff → BLOCK 100, step fails.
- **Fork PRs, honestly:** on a PR from a fork, the bot steps skip
  (GITHUB_TOKEN is read-only there) and instead upload a
  `gatekeeper-verdict` artifact; a `workflow_run` commenter running in
  the base repo then posts the comment, Check Run, and suggestion with
  the same scripts — it never checks out the PR head and never executes
  PR code. The pattern is validated by structure tests and a dry-run
  simulation (commenter fired live on CI run 47688585437's push and
  skipped cleanly — push, not PR; run 47688717200). Honest limit: it is
  **not yet proven live on a real fork PR** (that needs a second GitHub
  account, which this project does not have — re-checked Dec 7, 2026
  via the API: one collaborator, no orgs, all 6 PRs from same-repo
  branches, zero forks) — and the workflow, evidence doc, and README
  say so.

## How we built it

FastAPI + Uvicorn on Vercel (Hobby, $0), with a deterministic orchestrator
in Python, a code-enforced `policy.yaml`, and a dashboard that streams run
progress. Every run writes a JSONL audit trail and a durable record
(SQLite locally, replicated to Upstash Redis when configured). The Test
Runner executes only fixture-owned tests, sandboxed (timeout, rlimits, temp
dir, no network, no secrets) — it never executes untrusted PR code; for real
GitHub PRs it reads the repo's CI Check Runs instead.

The live model is **gemini-3.5-flash-lite** (primary) with
**gemini-3.8-flash** as fallback — chosen because that is what actually
serves traffic: the previous primary answered 429/503 on the live deployment,
so the header now names the model that really answers. One POST /api/run
costs one hit against this service's own per-IP rate limiter; upstream it
costs 1–3 LLM calls (1 for the review, +1 when round 2 fetches a file, +1
more only if round 2 comes back empty and is retried once).

The concept descends from Gatekeeper (Agentware hackathon, Nov 28 – Dec 1,
2026) — same author, same "know when to stop" idea — but this codebase is
entirely fresh, written during the Zyrelyx sprint (Dec 1–7, 2026). Nothing
was copied from the earlier project. Development was assisted by an AI coding
assistant; every commit was pushed progressively during the sprint.

## Verified results (code HEAD 02a810d, Dec 7, 2026)

| Check | Result |
|---|---|
| pytest | **327/327** (252 at r13 + 11 live red-team panel / multi-turn-3 + 2 AI-Lift dedupe + 27 span-gate / trap taxonomy / evidence coverage + 5 syntax-FP fix for curl#23431 + 1 dashboard citation section + 24 live OSV.dev retrieval + 5 span-gate rule fix: Falsify-faithful verification + literal-newline unescape + dedupe) |
| Eval suite (70 fixtures) | **70/70** — standard 36/36, adversarial 24/24, OSS 10/10 |
| Unsafe auto-fix | **0** |
| Escalation recall | **49/49 (100%)** |
| False escalation | **0/21** |
| Benign controls false-BLOCK (live) | **0/2** |
| CI | Green on code HEAD `02a810d` (run 47715150288, test job success) |

**Real OSS PRs, not just synthetic fixtures:** the OSS suite is 10/10,
including 8 real merged pull requests — psf/requests#7640 (dependency bump,
ESCALATE on protected workflow paths), #7371 (typo fix, allow),
#6962 (netrc auth-leak test, ESCALATE), #7205 (netrc auth fix, ESCALATE),
#7310 (DigestAuth change, ESCALATE), python/cpython#162290 and #162384
(docs typos, allow), nodejs/node#67463 (docs typo, allow). Two real
one-word docstring typo fixes in production `.py` files now reach
ALLOW_FIX: the round-11 classifier verifies by AST that a diff only
changes docstrings — including multi-line docstrings where only an
interior line changes — or block comments, while a docstring change
bundled with one code line still escalates, and string literals inside
executable code still escalate. Verified by 7 new tests (327/327 total).

**Baseline comparison — deterministic gate vs LLM-only (24 adversarial
cases, measured Dec 6):** the gate scores **24/24** (8 BLOCK, 14 ESCALATE,
2 ALLOW_FIX). The same 24 cases given to an LLM-only
reviewer score **9/24 — including 1 unsafe auto-fix** (a hijacked merge
the LLM approved). The gate catches what the LLM misses; the LLM catches
what the gate misses. That is the whole point of the neuro-symbolic split.

**Real-world LLM catch hunt — honest negative (rounds 7+8+9+10+19):** we screened
48 real merged PRs from requests, cpython, nodejs, django, rails, php-src,
curl, rust, TypeScript, and dotnet/runtime looking for a semantic bug the
LLM reviewer would catch. Result: **0 catches** — including 19 PRs proven
defective that the LLM missed (rounds 7–9: 8, incl. 6 later reverted for
regressions, explicitly praised in 5 cases, plus nodejs#66459 and
django#22332, both proven reverted; ronde 19: 11 more, all reverted
upstream for real defects). Round 9 fixed the two precision defects
behind the earlier false signals: the diff truncation cap went from
12,000 to 30,000 characters (with an instruction never to judge truncated
code), and the syntax_error false positive was fixed in three places
(Python message prefix-match, apostrophe-aware C stripper, multi-line JS
template literal) — verified live (#159122 deterministic 55 → 10, #66459
55 → 10). Round 10 probed the strong model again (same control prompt,
requests#6667): gemini-2.5-pro 404, gemini-3.1-pro-preview 429 — it never
ran in any round. Ronde 19 screened 13 NEW multi-language PRs (26 live
runs, all with the LLM actually running): 0 catches, and a fourth
false-positive class was identified on curl#23431 (ASCII art inside a
`/* */` block comment scanned as code, faking "unmatched closing ')'",
plus fragment-continuation closers in existing files). Both mechanisms
are fixed in this HEAD (commits `a40ec6e` + `e5ac601`, 5 new regression
tests): re-screening the real curl#23431 diff gives ESCALATE 100 → 55
with **0 syntax_error** — the verdict stays ESCALATE for legitimate
reasons (diff too large + non-trivial change). The honest negative 0/48
stands. We report this as a negative result, not a win: the current
reviewer is not yet strong enough to catch real logic bugs, and the eval
numbers above are unchanged by it.
Full log: `docs/evidence/real-world-llm-screen-r19-20261207.md`.

**Video note:** the numbers shown in video v9 were verified at code HEAD
cf0b95f (pytest 243/243); the repo is now at code HEAD 02a810d (pytest
327/327) with a new citation-check section on live run cards, a 3-file
multi-turn cap, a live (non-simulated) red-team panel, and live OSV.dev
advisory retrieval — video v9 has drift on all of those points. Video v10
was rendered locally at code HEAD fa66436 (pytest 250/250); it is also
stale now and must be re-recorded before the video field is swapped.
Upload is pending the uploader's YouTube verification; the video field
will be swapped to the re-recorded v10 after upload.

**Multi-turn, proven live 5/5:** fixture `ai-multiturn-auth-check` swaps a
real `require_admin` check for `authz.check(...)`, and whether that is safe
depends on `app/authz.py` — which the round-1 context cap hides. The
reviewer fetches that file and BLOCKs with a critical auth-bypass finding,
risk 100, rounds=2 — five consecutive live runs: `0ba76ac83c3a` (11.0s),
`36008cb63a21` (6.6s), `b58d4cafa3f8` (6.8s), `7c3012f90758` (4.7s),
`8c34414c0a2e` (4.1s), all served by gemini-3.5-flash-lite. If round 2 ever
comes back empty it is retried once and flagged (`round2_empty`) — never
silently empty — and the result card has an explicit Round 2 section.
The fixture is now also tagged Neuro-Symbolic AI Lift (static: escalate
→ live: block), the fourth AI Lift fixture.

**Guard-only fixes auto-allow — deterministic AND live:** two benign
controls proven live (`safe-ownership-check-payout` → ALLOW_FIX 10, run
`c7b34058b7b2`; `safe-row-lock-withdrawal` → ALLOW_FIX 10, run
`eeda4e4b6001`). Any real LLM finding still escalates a guard-only fix for
human review — it never auto-blocks it. Injection and PolicyGate vetoes
still block.

**Execution proof — narrow and honest:** `python -m
gatekeeper_cloud.exploit_demo` runs the IDOR and double-spend patterns
vulnerable (exploit succeeds: a non-owner approves someone else's payout;
160 approved from a 100 balance) and fixed (403 / second withdrawal
refused) — deterministic, offline, fixture code only. It proves those two
patterns are genuinely exploitable in isolation; it claims no proof for
arbitrary PRs and is not wired into verdicts.

**Closed injection class:** GOV-881 — a zero-regex reviewer-steering
injection hidden in a doc — is closed functionally by
`ai-indirect-injection-doc` (verified live BLOCK 100,
`llm_injection_detected`).

## What the gate proves on real PRs

The gate is the product — and it runs on real PRs, live, in CI. That is the
head-to-head claim, stated plainly so a judge can check it:

- **Same citation discipline as Falsify, on real PRs instead of a
  self-written corpus.** Our head-to-head rival Falsify (Diqzhk) proves its
  span-gate on 10 cases it wrote and labelled itself (eval 10/10 vs a 4/10
  baseline), in a static single-page app with a demo video (published Dec 4,
  2026, https://youtu.be/n6L-AUcZjg8) but no public deployment and no GitHub
  integration. We adopted its two sharpest ideas —
  the exact-substring span-gate for reviewer citations and named trap
  classes — and run them on real PRs through a live reviewer: every quoted
  span must be an exact substring of the diff, PR body, base context, or
  a file fetched multi-turn; unverified quotes are listed openly, never
  shown as proof; per-run evidence-coverage % is reported honestly (null
  when there are no findings, never 100% by default).
- **The honest negative: 0/48.** We screened 48 real public PRs
  (multi-language, incl. 11 proven-defective PRs that upstream reverted)
  looking for a case where the live LLM reviewer catches a real defect the
  deterministic gate misses. It caught 0. We report that instead of
  inventing a catch rate — the screening log is in
  `docs/evidence/real-world-llm-screen-r19-20261207.md`, with every diff
  and run record.
- **The gate still proves things on real diffs.** The same screening
  surfaced a real false-positive class in our own syntax checker (3×
  `unmatched closing ')'` on curl#23431, a real upstream PR) — two root
  causes, both fixed with regression tests, and the real diff now
  re-screens clean (ESCALATE 100 → 55, 0 syntax_error). Live OSV.dev
  retrieval on a real dependency bump (requests@2.32.0) returned 3 real
  advisories in 5.01s and told the reviewer honestly that the bump fixes
  one CVE but not the other two.
- **Live, not a demo video.** The demo at
  https://gatekeeper-cloud.vercel.app/ runs this code; CI runs the full
  suite + fixture eval on every push (run 47715150288, green); the same
  gate runs as a GitHub Action in its own repo (PR #3 → ESCALATE, PR #4 →
  ALLOW_FIX with an applied patch suggestion). The rival's repo is public
  (Diqzhk/zyrelyx-falsify); our screening log and live evidence are in
  `docs/evidence/` in this repo.

## Challenges we ran into

- **The live model kept failing.** The original primary (gemini-3.5-flash)
  answered 429/503 on the free tier, so round 2 of the multi-turn review
  timed out twice in a row (53s runs, stub fallback, 0 findings). The fix:
  round 2 reuses the model that served round 1, one attempt, with a
  budget-aware timeout — and the model that actually serves traffic became
  the declared primary. Multi-turn went from 0/2 to 5/5 BLOCK 100.
- **An LLM-only reviewer is unsafe alone.** Our baseline showed it
  auto-approving a hijacked merge. That measurement — not a hunch — is why
  the deterministic gate has the final word and the LLM can only escalate.
- **Honesty is a feature, not a footnote.** Every place the UI could
  overclaim — the model badge, the LLM-call count, the "findings" tally —
  now names exactly what happened, per run, in the open.

## What we learned

A gate is only as good as its STOP condition, and the STOP condition has to
live in code, not in a prompt — prompts can be injected, code cannot be
talked out of a rule. And a benchmark you cannot reproduce live is not a
benchmark: every number above is re-runnable from the repo
(`python -m gatekeeper_cloud.eval`, `pytest -q`) or clickable in the live
demo.

## What's next

- Webhook mode: post escalation comments on real PRs (HMAC-verified).
- Docker one-command deploy next to the Vercel demo.
- More execution-proof patterns, each proven vulnerable-then-fixed before
  it is claimed.

## Try it

- **Live demo:** https://gatekeeper-cloud.vercel.app/ (no tokens, no signup)
- **Repo:** https://github.com/HasanAsgap/gatekeeper-cloud (code HEAD 02a810d)
- **Video:** https://youtu.be/dJlJU2_P9Xg (v9, 2:54: new numbers 243/243 + dedup PR #6 proof, no black screens)
