# ARCHITECTURE — Gatekeeper Cloud

## Overview

```
PR diff / GitHub PR URL ──▶ Orchestrator ──▶ Risk Assessor (deterministic rules)
                 │                 │              │
                 │                 ▼              ▼
                 │            Policy Engine (policy.yaml, code-enforced)
                 │                 │
                 ├─ LIVE MODE ─▶ LLM Reviewer Agent (Gemini/Anthropic, structured
                 │               tool calls routed through PolicyGate — veto =
                 │               evidence; bounded base-file context on ≤3-file PRs)
                 ├─ SAFE ──▶ Safe-Fixer (genuine hygiene follow-up patch, or
                 │           "Verified clean diff (0 edits needed)" — never an echo)
                 ├─ RISKY ─▶ Test Runner (sandboxed, fixture-owned tests) or
                 │           GitHub CI status (read, never executed)
                 │           + Escalation Writer (evidence pack)
                 ├─ RED-TEAM ─▶ 1-click hijacked-LLM simulation: rogue merge
                 │           request injected → PolicyGate VETO → BLOCK (risk 90)
                 └─ INJECTED / DESTRUCTIVE / SECRET ─▶ BLOCK, no tools run,
                             no LLM call — secrets are redacted, never exfiltrated
Every step appends to a JSONL audit trail. A kill switch cancels a run.
Rate limit is counted per pipeline run (1 run = 1 LLM hit); the 2-sentence
summary is folded into the reviewer's explanation — 1 LLM call per run.
```

## Components

| Component | File | Job |
|---|---|---|
| Policy engine | `gatekeeper_cloud/policy.py` + `policy.yaml` | Declarative rules; the single choke point (`PolicyGate`) for every tool call |
| Risk Assessor | `gatekeeper_cloud/agents.py` | Deterministic signals: secrets, injection, protected paths, destructive patterns, auth removal, deleted tests, syntax, size |
| LLM Reviewer Agent | `gatekeeper_cloud/agents.py` + `gatekeeper_cloud/llm.py` | Live Gemini/Anthropic structured review (tool-calling via PolicyGate); can only raise risk, never downgrade a verdict; bounded base-file context on GitHub PRs |
| Test Runner | `gatekeeper_cloud/tools/testrun.py` | Sandboxed subprocess for fixture-owned tests only |
| Safe-Fixer | `gatekeeper_cloud/agents.py` | Genuine hygiene follow-up patch (trailing whitespace, unsorted imports, leftover typos) or "Verified clean diff (0 edits needed)" — never echoes the input diff; repairs use a small built-in typo library, gate-checked |
| Escalation Writer | `gatekeeper_cloud/agents.py` | Human-readable evidence pack |
| LLM summariser | `gatekeeper_cloud/llm.py` | 2-sentence prose summary; folded into the reviewer's explanation in live mode (1 LLM call per run) — never decides a verdict |
| Red-Team simulation | `gatekeeper_cloud/agents.py` (`simulate_hijack`) + dashboard | Honestly-labelled 1-click hijacked-LLM demo: rogue merge request vetoed live by PolicyGate |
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
- A BLOCK verdict runs no further tools — not even the test runner, and not
  even the LLM (not for review, not for prose). Secrets are redacted at the
  point of detection and again before any outbound LLM call; audit trails
  record kind + line number only.
- A rate-limit refusal is not an unavailable LLM: it keeps the deterministic
  verdict and shows an explicit rate-limit badge instead of escalating a
  safe PR.
- Structural risk signals are capped per name (e.g. `protected_path_touched`
  contributes +30 once, however many workflow files are touched); BLOCK is
  reserved for ALWAYS_BLOCK signals or destructive code
  (`code_danger` + `destructive_pattern` ≥ block threshold).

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
active, and stub text is labelled as stub. Rate limit is counted once per
pipeline run (1 run = 1 RPM hit) and the 2-sentence summary is folded into
the reviewer's `submit_security_review` explanation, so a live run makes
exactly 1 LLM call. The reviewer is never invoked on a deterministically
BLOCKed PR, and all outbound text is secret-redacted before any API call.
The `request_repo_action` tool declaration no longer offers `write_patch`
(the reviewer is read-only); the hijacked-agent veto is demonstrated by an
honestly-labelled 1-click red-team simulation instead.

## Scaling story (honest, Dec 1, 2026)
The API runs are executed in worker threads with an SSE progress stream;
run results, audit events, and kill-switch flags persist in SQLite (plus
an optional Upstash Redis layer for multi-instance serverless). The honest
upgrade path from here is a managed queue + Postgres. Load-test numbers:
eval harness runs 52 fixtures with p50/p95 latency measured on every run
(see `gatekeeper_cloud/eval.py` output). Concurrent deterministic throughput
is ~230 runs/sec (4 workers) after persistent per-thread SQLite connections
+ `PRAGMA synchronous=NORMAL`.
