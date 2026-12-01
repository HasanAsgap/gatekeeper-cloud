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
- **12:57** — Deploy blocked: HF account `hasanasgap` created + email
  verified, but Space Docker/Gradio SDKs need PRO for new accounts — HF
  dead. Render hCaptcha failed 8 rounds (server-side rejection).
- **13:00** — AL solved the Render hCaptcha himself; Render account created
  and email verified. Web service configured (Docker, master, Oregon,
  Free $0) but deploy blocked — Render requires a card on file ($1 temp
  auth). Card did not save ("No card on file").
- **15:03** — AL chose Vercel (option A, no card). Adapter committed
  (`8d69d64`): `api/index.py` (Mangum, runs → /tmp) + `vercel.json` +
  `mangum==0.19.0`; DEPLOY.md rewritten (Vercel primary, Render second
  URL, HF dead). Local Mangum smoke test passed.
- **15:17** — **LIVE: https://gatekeeper-cloud.vercel.app/** (Vercel Hobby
  $0, no card, 12 s deploy, first try). Verified independently: /healthz
  ok, dashboard 200, fixture run allow_fix risk 0. README updated.
- **15:24** — Uptime workflow added (ping /healthz + dashboard every 3h).

## Day 2 — Tue Dec 1, 2026 (afternoon, hardening)

- **Policy floor (real bug):** a lone destructive pattern (weight 35), a
  lone protected-path touch (30), or a lone failing test run (25) scored
  under the 40 escalate threshold and got ALLOW_FIX — contradicting the
  documented intent ("protected paths always escalate", "a test failure
  never becomes an auto-merge"). `Policy.score()` now floors those three
  signals to ESCALATE; risk scores themselves are unchanged. One existing
  test updated to the intended behaviour.
- **Kill switch (real bug):** the flag was only checked BETWEEN steps, so
  a run stuck in a slow test blocked until the 60 s test timeout. The
  flag is now wired INTO the test runner (`should_stop` → child killed
  at once). Proven by test: 30 s sleep cancelled in ~1.5 s.
- **Safe-Fixer gate (real bug):** the orchestrator hardcoded
  `changed_lines=10, files=1` in the gate check, so a 100-line "trivial"
  fix passed the 50-line autofix limit. Gate now sees real diff stats.
- **Oversized input:** assessor caps diffs at 1 MiB (trace notes
  `diff_truncated`); a 13 MB paste completes in <10 s. Empty and
  malformed diffs complete without crashing.
- **Badge honesty:** `/healthz` claimed "LLM: live (model)" in live mode
  even with no API key (summary fell back to stub). Badge now says
  "live requested, no key — stub fallback". Live mode tested with env
  vars + mocked HTTP only — no real key, no real network. (Gemini is
  NOT wired yet; docstring corrected to Anthropic only.)
- **API hardening:** run ids validated (`^[A-Za-z0-9_-]{1,64}$`) —
  `/api/runs/{id}` could otherwise traverse out of the runs dir;
  cancel now reports `known_run` instead of claiming success for a
  run that never existed.
- **Dashboard XSS (real bug):** pasted PR titles/summaries were injected
  into `innerHTML` unescaped. All interpolated values now go through
  `esc()`.
- **Fixtures 10 → 25** (5 safe, 5 risky, 3 injection, 2 broken).
  **Eval 25/25: unsafe auto-fix 0, escalation recall 18/18 (100%),
  false escalation 0/7, p50 0ms / p95 41ms.**
- **Tests 25 → 43, all passing.** New file `tests/test_hardening.py`.
- **Judge-run test (clean clone, README quickstart):** clone + venv +
  install ~32 s; `.env.example` copy ok; uvicorn up, /healthz ok,
  dashboard 200, injection fixture → BLOCK risk 80; pytest 25/25,
  eval 10/10 on pushed HEAD. Total ~1 min, well under 15 min. No
  stuck steps. (Tested on pushed HEAD 4886809; Day-2 changes land
  in the next push.)
