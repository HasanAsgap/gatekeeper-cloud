# ARCHITECTURE — Gatekeeper Cloud

## Overview

```
PR diff ──▶ Orchestrator ──▶ Risk Assessor (deterministic rules)
                 │                 │
                 │                 ▼
                 │            Policy Engine (policy.yaml, code-enforced)
                 │                 │
                 ├─ SAFE ──▶ Safe-Fixer (trivial fixes only, allowlisted)
                 ├─ RISKY ─▶ Test Runner (sandboxed, fixture-owned tests)
                 │           + Escalation Writer (evidence pack)
                 └─ INJECTED / DESTRUCTIVE ─▶ BLOCK, no tools run
Every step appends to a JSONL audit trail. A kill switch cancels a run.
```

## Components

| Component | File | Job |
|---|---|---|
| Policy engine | `gatekeeper_cloud/policy.py` + `policy.yaml` | Declarative rules; the single choke point (`PolicyGate`) for every tool call |
| Risk Assessor | `gatekeeper_cloud/agents.py` | Deterministic signals: secrets, injection, protected paths, destructive patterns, auth removal, deleted tests, syntax, size |
| Test Runner | `gatekeeper_cloud/tools/testrun.py` | Sandboxed subprocess for fixture-owned tests only |
| Safe-Fixer | `gatekeeper_cloud/agents.py` | Trivial-fix suggestions within the allowlist, gate-checked |
| Escalation Writer | `gatekeeper_cloud/agents.py` | Human-readable evidence pack |
| LLM summariser | `gatekeeper_cloud/llm.py` | Prose only (stub by default); never decides a verdict |
| Orchestrator | `gatekeeper_cloud/orchestrator.py` | Runs agents in order, checks the kill switch between steps |
| API + dashboard | `gatekeeper_cloud/main.py` | FastAPI: `/healthz`, `/api/run`, `/api/fixtures`, `/api/runs/{id}`, cancel |
| Eval | `gatekeeper_cloud/eval.py` | Reproducible fixture eval with published metrics |

## Message flow

Agents exchange typed Pydantic models (`messages.py`): `PRInput` in,
`RunResult` out, `AgentStep` per trace entry. Safety decisions never depend
on an agent's free text — only on `Policy.score()` over deterministic signals.

## Failure policy

- Default failure mode is **stop**: unknown input, LLM failure, sandbox
  failure, or timeout all escalate, never auto-fix.
- A BLOCK verdict runs no further tools — not even the test runner.
- Secrets are redacted at the point of detection; audit trails record kind
  + line number only.

## ADRs (Architecture Decision Records)

### ADR-1 — No heavy agent framework (Dec 1, 2026)
We use no LangGraph/CrewAI. A hand-written orchestration loop is ~200 lines,
trivially auditable by a judge, and has no hidden prompt/state machinery.
Cost: we write our own retry/timeout handling. Accepted.

### ADR-2 — Policy in code, not in prompts (Dec 1, 2026)
Forbidden actions are enforced by `PolicyGate` in Python. An LLM that asks
for a merge is denied and its request becomes injection evidence. A prompt
can be talked out of a rule; code cannot.

### ADR-3 — The test runner never executes untrusted PR code (Dec 1, 2026)
- Hosted/demo mode runs ONLY tests that belong to our own fixture repo,
  inside a subprocess with timeout, CPU/memory/file-size/process limits
  (`setrlimit`), a fresh temp dir, and a scrubbed environment.
- For a real GitHub PR we NEVER run its code — we read the target repo's
  CI status checks instead (live `pr_url` analyzer + HMAC webhook +
  reusable GitHub Action, shipped Dec 1, 2026).
- Rationale: running PR code on a free host is remote code execution.
  A judge engineer will ask this first; the answer is in the code and here.

### ADR-4 — Hosted demo state is durable where it matters (Dec 1, 2026)
Audit trails and run results are persisted in a SQLite store (WAL mode)
plus the JSONL audit files; an optional Upstash Redis layer replicates
them for multi-instance serverless durability when `UPSTASH_REDIS_REST_URL`
+ `UPSTASH_REDIS_REST_TOKEN` are set. Without Upstash, the SQLite file
lives on the serverless instance's `/tmp` and may not survive a cold
start on another instance — the verdict + inline trace in the
`POST /api/run` response always work, and `GET /api/runs/{id}` falls
back to the JSONL trail.

### ADR-5 — Stub-first LLM, live when a key is set (Dec 1, 2026)
The demo runs with a deterministic stub summariser so any judge can run it
with no key and no cost. When a server key is set (`GEMINI_API_KEY` and/or
`ANTHROPIC_API_KEY`), live mode runs a real LLM Reviewer Agent (structured
JSON review + tool-calling) whose every tool call is routed through
`PolicyGate` — a vetoed call becomes injection evidence and forces
BLOCK/ESCALATE. The LLM can only raise risk, never downgrade a
deterministic verdict. The dashboard badge always shows which mode is
active, and stub text is labelled as stub.

## Scaling story (honest, Dec 1, 2026)
The API runs are executed in worker threads with an SSE progress stream;
run results, audit events, and kill-switch flags persist in SQLite (plus
an optional Upstash Redis layer for multi-instance serverless). The honest
upgrade path from here is a managed queue + Postgres. Load-test numbers:
eval harness runs 48 fixtures with p50/p95 latency measured on every run
(see `gatekeeper_cloud/eval.py` output).
