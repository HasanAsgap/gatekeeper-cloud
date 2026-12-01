# DEVLOG — Gatekeeper Cloud sprint diary

Daily, honest build log. Times in WIB (Asia/Jakarta).

## Day 1 — Tue Dec 1, 2026

- **12:01** — Sprint opens. Repo `HasanAsgap/gatekeeper-cloud` created (public,
  after 12:00 WIB). Agentware repo frozen with tag
  `agentware-frozen-pre-zyrelyx` → `d714da0`; no commits there during sprint.
- **12:06** — Scaffold commit: README, PROVENANCE, DEVLOG, LICENSE, Dockerfile,
  CI, requirements. No application code yet.
- **12:15** — Policy engine + deterministic tools (diff parser, secret scan,
  injection detector, bounded file reader, sandboxed test runner) + 19 tests.
  Policy gate proven: LLM-ordered merge is DENIED and becomes evidence.
- **12:25** — 10 labelled fixture PRs (safe/risky/injection/broken/ambiguous).
  First eval run caught a real bug: `curl | sh` pattern missed
  `curl https://… | sh` — pattern fixed to `| sh` / `| bash`.
- **12:30** — Orchestrator (4 agents + kill switch + JSONL audit), LLM
  summariser (stub default, live opt-in), eval harness, FastAPI + dashboard,
  ARCHITECTURE.md with 5 ADRs. **Eval 10/10: unsafe auto-fix 0,
  escalation recall 8/8 (100%), false escalation 0/2, p50 1ms / p95 49ms.**
  Tests 25/25 passing.
- **12:35** — Server smoke-tested live over HTTP: `/healthz` ok (stub mode),
  10 fixtures listed, injection fixture → BLOCK risk 80 with escalation
  pack, pasted safe diff → ALLOW_FIX risk 0, dashboard 200, JSONL audit
  trail written per run.
- **12:40** — Deploy: code is deploy-ready (Dockerfile, port 7860) but NO
  hosting account is connected (no HF token, Vercel not connected, no
  Docker in this VM). `DEPLOY.md` written with HF Spaces (primary) /
  Render (backup) steps. **Butuh AL: pilih host + beri akses** (buat Space
  HF, atau otorisasi Vercel, atau buat service Render) — asisten deploy
  begitu akses ada. Ini satu-satunya blocker Day 1.
- *(entries appended as the day progresses)*
