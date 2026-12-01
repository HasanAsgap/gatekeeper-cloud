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
  CI status checks instead (GitHub integration, Day 4).
- Rationale: running PR code on a free host is remote code execution.
  A judge engineer will ask this first; the answer is in the code and here.

### ADR-4 — Hosted demo data is ephemeral (Dec 1, 2026)
Audit trails on the hosted demo live on disk and may vanish on restart.
Runs are re-seedable from fixtures at boot. If persistent storage becomes
available, trails move to SQLite without changing the API.

### ADR-5 — Stub-first LLM (Dec 1, 2026)
The demo runs with a deterministic stub summariser so any judge can run it
with no key and no cost. Live LLM mode needs the server's own key + an
explicit model env var; the dashboard badge always shows which mode is
active, and stub text is labelled as stub.

## Scaling story (honest, Day 1)
The API is stateless; runs are in-memory + JSONL files. The honest upgrade
path is an asyncio queue + SQLite, then Redis/Postgres. No queue is claimed
before it exists. Load-test numbers will be added when the queue lands.
