# Provenance — where this code came from (and where it did NOT)

## Sprint statement

Every file in this repository — application code, agent prompts, agent logic,
fixtures, tests, docs — was written during the Zyrelyx Global AI Hackathon
sprint window: **Dec 1, 2026 12:00 WIB (00:00 EST) through Dec 7, 2026**.
The repository itself was created on GitHub after 12:00 WIB on Dec 1, 2026,
and commits were pushed progressively throughout the sprint. GitHub's
server-side push timestamps are the evidence; no commit dates were edited,
no history was squashed, no force-push erased the trail.

## Concept lineage (idea only — no code reused)

Gatekeeper Cloud descends from **Gatekeeper**, built for the Agentware
hackathon (Nov 28 – Dec 1, 2026) by the same author (Hasan Asgap). The idea
carried over: *an agent that knows when to STOP instead of fixing everything*.
The code did not carry over — not one file, module, prompt, fixture, or
regex was copied, imported, or vendored from Agentware.

- Agentware repo: https://github.com/HasanAsgap/gatekeeper
- Frozen at tag **`agentware-frozen-pre-zyrelyx`** → commit `d714da0`
  (last code commit Nov 30, 2026 17:00 UTC — before the Zyrelyx sprint).
  No commits were made to that repo during the Zyrelyx sprint.
- A code-similarity check (Zyrelyx vs. the frozen Agentware tag) is run
  before submission; the result is recorded in `DEVLOG.md`.

## What is genuinely different (checkable)

| | Gatekeeper (Agentware) | Gatekeeper Cloud (this repo) |
|---|---|---|
| Form | Local single-agent CLI | Deployed multi-agent service |
| Agents | 1 | 5 specialists + orchestrator (Risk Assessor, LLM Reviewer, Test Runner, Safe-Fixer, Escalation Writer) |
| Policy | Prompt-level guidance | Policy engine in code (`policy.yaml` + gate) |
| Interface | Terminal | HTTP API + web dashboard |
| Tests | Runs project tests locally | Sandboxed fixture-only tests; reads CI status for real repos |
| GitHub | None | Live: SSRF-safe `pr_url` analyzer + CI Check Runs + HMAC webhook + reusable GitHub Action (dogfooded in CI) |
| Audit | Log lines | JSONL audit trail per run + kill switch |
| Eval | Ad-hoc | Reproducible fixture eval with published metrics |

## What existed before the sprint (planning only)

Before Dec 1, 12:00 WIB there was only a plan: the concept name, the four
agent roles, the stack choice (Python + FastAPI), and the 7-day schedule.
No code and no agent prompts were written before the sprint window.

## Third-party material

- Libraries: FastAPI, Uvicorn, Pydantic, PyYAML, httpx (see README credits).
- No starter template, no copied application code, no copied prompts.
- Secret-scan and injection-detection patterns are standard public patterns,
  written fresh for this repo.
- Development was assisted by an AI coding assistant (Muse) under the
  author's direction during the sprint.
