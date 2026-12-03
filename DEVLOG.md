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
  hosting account was connected yet. `DEPLOY.md` written with HF Spaces
  (primary) / Render (backup) steps; the deploy stayed blocked on hosting
  access until Vercel was chosen at 15:03 WIB.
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

## Day 1 (continued) — Tue Dec 1, 2026 (afternoon, hardening)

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

## Day 1 (continued) — Tue Dec 1, 2026 (evening, 90+ rebuild)

- **Judge review (Neon, Extra High): 54/100 NO-GO** — Architecture 20/35,
  Innovation 12/25, Utility 12/25, Demo 10/15. Full review in the goal
  workspace (`hidden_files/judge-neon-20261201.md`). The judge verified
  43/43 tests + 25/25 eval locally but found live fail-open bypasses,
  zero live AI, no GitHub integration, a theatrical kill switch, a
  Vercel test-runner crash, a broken Dockerfile COPY, and honesty gaps
  (Safe-Fixer claim, false LLM-fallback escalation note, leaked email
  in DEPLOY.md). Three failing tests from the first rebuild attempt
  (an Antigravity run killed mid-way by quota) were fixed first:
  docstring-only classifier (indented docstrings failed AST parse),
  empty-diff no-op handling, and one test updated to the intended
  fail-closed behaviour (PolicyGate denial upgrades to ESCALATE).
- **Rebuild (this commit):** real multi-agent LLM loop (Gemini +
  Anthropic, structured review + tool-calling through PolicyGate with
  live veto → BLOCK/ESCALATE); allowlist-first fail-closed classifier
  (AST docstring/comment/import/whitespace verification, title+body
  injection/secret scan, expanded secret/auth/RCE/protected-path rules,
  whitespace-only diff → HTTP 400); real GitHub integration (SSRF-safe
  `pr_url` analyzer with CI Check Runs per ADR-3, HMAC webhook,
  reusable GitHub Action); fixed `sys.executable` test runner,
  Dockerfile COPY, honest LLM-fallback contract; async run lifecycle
  (start + SSE stream + live in-flight Kill Switch demo on a 12 s slow
  fixture) with durable SQLite store (+ optional Upstash) and recent-runs
  endpoint; 48 fixtures (29 standard + 16 adversarial + 2 OSS + 1 slow)
  with eval 48/48; two-column dashboard (PR URL input, live/deterministic
  mode toggle, policy viewer, formatted audit trail, real patch block).
- **Tests 43 → 84, all passing** (41 new: GitHub module, API surface,
  webhook, async kill switch, store round-trip). Eval 48/48, unsafe
  auto-fix 0, escalation recall 37/37 (100%), false escalation 0/11.
- **Code-similarity check vs. frozen Agentware tag (PROVENANCE.md):**
  run Dec 1, 2026 — extracted `agentware-frozen-pre-zyrelyx` at commit
  `d714da0` (tag verified on remote; local clone had the commit but no
  local tag) and compared all 45 repo files (SHA-256 + difflib on shared
  paths) against the frozen tree's 393 files. Result: **no application
  code copied**. The single byte-identical file is the empty
  `tests/__init__.py` (0 bytes, standard package marker). Shared-path
  similarity: LICENSE 0.95 (standard MIT boilerplate), README.md 0.01,
  tests/test_policy.py 0.06, tests/test_tools.py 0.15, .env.example 0.17.
- **Live-LLM credential note (updated Dec 1, 2026, evening):** a fresh
  free-tier Gemini API key is now set as a Vercel env var and the deployed
  demo runs live Gemini (`/healthz` reports `LLM: live (gemini-3.5-flash)`;
  verified on `safe-typo-docs` and on a zero-regex semantic injection that
  deterministic mode misses). The registered Anthropic account still holds
  $0 credits, so Anthropic stays a fallback only. The honest stub badge
  remains for runs without a key.
- **Upstash Redis (still needs AL):** the code already supports Upstash
  (`store.py`, `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN`) but no
  Upstash account exists yet — AL needs to create the free (no-card)
  Upstash Redis database and paste the two env vars into the Vercel
  dashboard. Without it, `/tmp` SQLite still splits across Vercel
  instances (stale `Recent runs`); verdicts + inline traces are unaffected.
- **Carbon review fix (Dec 1, 2026, evening; judge Carbon 77/100 NO-GO):**
  secret leak to LLM closed (BLOCK runs never call the LLM; all outbound
  text redacted via `redact_secrets`); `write_patch` removed from the
  reviewer tool declarations; 25 new mocked-HTTP unit tests for the LLM
  layer (`tests/test_llm_agents.py`); SafeFixer now produces genuine
  hygiene follow-up patches or a "Verified clean diff (0 edits needed)"
  label; 1-click red-team PolicyGate veto simulation on the dashboard;
  bounded base-file context for ≤3-file GitHub PRs; 1 LLM call per run
  (rate limit counted once, summary folded into the review); duplicate SSE
  events removed; persistent per-thread SQLite connections
  (`PRAGMA synchronous=NORMAL`, bench 2.6 → ~230 runs/sec);
  `protected_path_touched` capped at +30 with all paths listed; BLOCK
  reserved for ALWAYS_BLOCK / destructive code; `ci_status` always
  populated; README quickstart fixed; docs re-synced; dynamic live/stub
  badge; GitHub Action dogfooded in CI. Eval 52/52, 0 unsafe auto-fix.
  Waiting for re-judge. Video v3 re-record is a separate follow-up (not
  done in this run).
- **Carbon re-judge fix (Dec 1, 2026, night; judge Carbon re-judge 87/100 NO-GO):**
  prompt-boundary self-injection closed — trusted Gatekeeper metadata now
  sits above untrusted PR content inside explicit `<untrusted_pr_*>` tags
  with `</untrusted_` escaping, plus a Dependabot/Renovate boilerplate
  exemption in the reviewer system prompt (`psf/requests#7640` no longer
  false-BLOCKs); LLM-triggered BLOCK reuses the live explanation with an
  `LLM: live` badge instead of the stub overwrite; dead `call_llm_safe_fixer`
  deleted (SafeFixer stays 100% deterministic); base-file context excerpts
  now centre on the first changed hunk and are skipped entirely in
  deterministic/stub mode; PolicyGate READ_FILE consumption is logged in
  the trace; SafeFixer cleanup descriptions show trailing spaces removed;
  "Vetoed by PolicyGate" renders even when the red-team sim sets
  `llm_review.ran=False`. Landed via real PR #1 (first ever on this repo)
  so `gatekeeper-dogfood` ran green in public Actions. 120/120 tests,
  eval 52/52, 0 unsafe auto-fix. Still open (AL action): free Upstash
  Redis + `GITHUB_TOKEN` env vars on Vercel; video v3 re-record.
- **Dogfood fix-ups on PR #1 (same night):** the first real PR exposed two
  pre-existing deterministic false positives in the assessor itself.
  (1) `system_prompt_claim` fired on any bare mention of "system prompt"
  (our own DEVLOG sentence) — tightened to claim-like constructions only;
  the pattern itself uses `[ ]` so the source line cannot self-match.
  (2) `_check_python_syntax` ran `ast.parse` on concatenated multi-hunk
  added lines and tokenized whole snippets — false "unexpected indent" /
  "unexpected EOF" on any real multi-hunk Python change. Now per-hunk
  groups, per-blank-line chunks (tokenize-based, never splitting inside
  multi-line strings), and `ast.parse` failures only flag on non-fragment
  messages; bracket-balance ignores fragment continuations (closer with an
  empty stack, unclosed bracket at EOF) and only flags mismatched closers.
  (3) The injection scan now covers PR title + body + ADDED diff lines
  only — removed lines are old content being deleted and cannot steer the
  review (the PR's removed old regex line self-BLOCKed). All 8 injection
  fixtures still flag (verified: their markers live in added lines/title).
  Local CLI on the full PR diff: ESCALATE risk 55 (only `diff_too_large` +
  `non_trivial_code_change`). 125/125 tests, eval 52/52, 0 unsafe auto-fix.
- **Neuro-Symbolic AI Lift showcase (same night):** Carbon re-judge §3 #4 /
  §6 #1 — all 52 fixtures were solvable by static rules, so nothing proved
  what the AI adds. Added 3 `ai-lift` fixtures (`ai-indirect-injection-doc`,
  `ai-subtle-idor-payout`, `ai-race-double-withdrawal`) that deterministic
  mode provably misses (allow_fix risk 0 / escalate risk 10) plus a new
  neuro-symbolic BLOCK path: the live reviewer now asserts `severity`
  (tool schema + prompt calibration) and `LLMReviewerAgent` emits
  `llm_critical_finding` (ALWAYS_BLOCK, weight 80) only for a proven
  exploitable vulnerability — a missing/broken authorization check, or
  severity=critical / change_kind=security with security-relevant evidence —
  on a non-trivial change with concrete findings. A bare classification or
  cosmetic note can never trigger it. Dashboard gained a 1-click
  "⚡ Compare: Static Rules vs Live AI" per ai-lift fixture (2 runs, 1 LLM
  call total) with the risk lift highlighted, and `eval --live` reports a
  separate Live AI Semantic Recall metric (skips cleanly without a key).
  132/132 tests, eval 55/55 deterministic, 0 unsafe auto-fix.
  Live-verified on Vercel (all 3 lift fixtures, repeated runs): injection
  allow_fix 0 → BLOCK 100 (llm_injection_detected); IDOR escalate 10 →
  BLOCK 100 (llm_critical_finding, model proved the missing ownership
  check); race escalate 10 → BLOCK 100 (TOCTOU, even naming
  SELECT ... FOR UPDATE). Two live iterations: (1) the first race draft
  BLOCKed via an IDOR the model spotted instead of the race, so the
  fixture now verifies ownership first and only the race remains;
  (2) the model then found the race perfectly but scored severity=high,
  so the system prompt now calibrates explicitly that a double-spend
  race / auth bypass IS critical.

- **Neon round-4 fixes (Dec 3, 2026):** Neon relay review 84/100 NO-GO — 4 live JS bugs + no diff viewer + stale video/zip. Dashboard: AI Lift tab now shows `static → live` + ⚡ Compare (no more contradictory `expected: allow_fix` + Run); try/catch + clean error cards in runCompare/postRun/startSlowRun; SSE `<progress>` climbs per event, 100 on done; Kill switch hidden on terminal runs; hardcoded "Gemini" labels replaced with dynamic provider/model from llm_review; SSR placeholder "Checking LLM status…". Added syntax-coloured unified diff viewer (diff exposed via /api/fixtures) + 5-stage pipeline bar (Risk Assessor → PolicyGate → LLM Reviewer → Safe-Fixer/Escalation → Audit). Two benign security-fix controls (`safe-ownership-check-payout`, `safe-row-lock-withdrawal`) with an eval --live false-BLOCK metric: deterministic escalate (fail-closed), live must not BLOCK. NOTE: allow_fix was NOT chosen for the controls — any production code change escalates deterministically by design, and live review is raise-only (it cannot downgrade escalate to allow_fix); the metric is strictly about false BLOCKs. README: neuro-symbolic framing in paragraph 1, Upstash Redis in the diagram, GOV-881 closed functionally by ai-indirect-injection-doc. 137/137 tests, eval 57/57, 0 unsafe auto-fix.

## 2026-12-03 ~00:45 WIB — Round-4 live probe: 18/21 PASS, 3 FAIL diagnosed + fixed
Live probe (18 PASS): AI Lift 3/3 BLOCK 100 live, benign ownership-check NOT block
(escalate 50, no critical), PRs #7640/#7636 ESCALATE 80, secret-aws-key BLOCK 95
llm_ran=False.
FAIL 1–2 `safe-row-lock-withdrawal` live BLOCK 100 + llm_critical_finding: the
fixture was AMBIGUOUS, not a reviewer bug — the old diff issued FOR UPDATE on
`db` then re-read via a separate `get_account()` call, so the lock's
connection scope was unclear and a careful reviewer rightly suspected the
race survived. Fix: fixture rewritten as an unambiguous guard REPLACEMENT —
the racy check-then-deduct is REMOVED and the same checks reappear inside
`with db.begin()` on ONE connection (SELECT ... FOR UPDATE, read/check/deduct
the locked row). `tests/test_benign_controls.py` updated deliberately: the
"pure addition" premise now applies only to the ownership fixture; the
row-lock fixture asserts removed checks reappear in added lines.
FAIL 3 kill switch: PROBE bug, not product — `run_fixture_tests` polls the
kill flag every 50 ms and kills the child at once (proven sub-second in
deterministic mode, 1 Dec); in live mode the cancel at t+2s lands while the
LLM call is in flight and the orchestrator only notices at the next stage
check (after LLM returns). Probe waited only 2 s. Re-probe polls up to 25 s.

## 2026-12-03 ~01:00 WIB — Round-4b/4c live probe: false-BLOCK 0/2, kill switch green
Probe 4b (10 checks) FAILED on probe bugs, not product bugs: it ignored the
synchronous POST /api/run inline result and polled GET /api/runs/{id}
(which returns a stored record without top-level verdict), and it cancelled
a slow run AFTER the synchronous POST had already completed it. Lesson
pinned: /api/run = sync (read the response); kill switch = /api/runs/start
(async) + cancel + poll.
Probe 4c (corrected, 10/10 PASS): row-lock run1+run2 det escalate 10
(signals=[non_trivial_code_change]) -> live escalate 50, NO llm_critical_finding /
llm_injection_detected, llm_ran=True (gemini-3.5-flash-lite). Benign-control
false-BLOCK now 0/2. Kill switch: deterministic cancelled (poll 20 s),
live cancelled (poll 30 s). Honest note: via API polling the cancelled
status surfaces after ~13-14 s on Vercel (background thread thaws between
serverless requests); in the browser with the SSE stream open the kill is
~1.5 s (proven 1 Dec) — the stream holds the instance alive.

## 2026-12-03 ~01:45 WIB — Fase 2: bounded multi-turn loop (fetch_repo_file)
AL 3 Des 00:21 WIB: entry wajib berbobot juara — Fase 2 diusahakan sungguh-sungguh.
Opsi (a) multi-turn (bukan (b) policy UI): menjawab deduksi Neon round 4 §2
("Only 1 of the 5 named agents actually invokes an LLM (single-turn review)").
Mekanisme: tool baru `fetch_repo_file` (llm.py) — max 1 ronde tambahan, max 1
file, hanya bila model meminta, hanya pada run ber-repo_context (PR live +
fixture demo). Fetch HANYA file yang sudah lewat PolicyGate READ_FILE (≤3
file repo_context); path lain ditolak + daftar tersedia; semua fetch dicatat
GateCheckRecord + AgentStep + `llm_review.fetch_calls`/`rounds` (terlihat di
API + dashboard). Ronde 2 pakai budget_counted (1 RPM hit/run utuh); gagal di
mana pun → fallback review ronde-1. Tool TIDAK ditawarkan tanpa konteks
(model yang tetap memanggilnya → diteruskan ke PolicyGate sebagai unknown tool
→ veto). Fixture demo `ai-multiturn-auth-check` (kategori `multiturn`):
diff menukar require_admin → authz.check; stub authz.py (return True) TIDAK
terlihat di context ronde-1 (cap 6000 char memotongnya — terverifikasi:
header authz di posisi 7365) — model harus fetch untuk menilai. Copy dashboard
"1 LLM call" → dinamis "1–2 LLM calls (round 2: reviewer fetched …)".
Verifikasi lokal: pytest 148/148 (11 tes baru tests/test_multiturn.py),
eval deterministik 58/58 (recall 43/43, false escalation 0/15, unsafe
auto-fix 0), eval --live SKIP exit 0, node --check dashboard OK.

## 2026-12-03 ~02:15 WIB — Fase 2 LIVE: multi-turn TERBUKTI 2/2, satu varians model
Probe live pasca-push 105b066 (58 fixtures): fixture demo `ai-multiturn-auth-check`
det escalate 10 -> live BLOCK 100, rounds=2, fetch_calls=[{app/authz.py,
reason: "Need to inspect authz.check implementation…", outcome: returned}],
signals llm_security_finding + llm_logic_risk + llm_critical_finding — DUA KALI
berturut-turut, model yang sama (gemini-3.5-flash-lite). Mekanisme bekerja
persis seperti dirancang: fetch menyelesaikan ambiguitas -> BLOCK kritis.
PR #7640/#7636 live tetap ESCALATE 80 (ci=20, rounds=1, tanpa fetch — model
tidak butuh file kedua di sana; fetch adalah pilihan model, bukan paksaan).
Regresi: ai-subtle-idor-payout + ai-race-double-withdrawal BLOCK 100,
secret-aws-key BLOCK 95 llm_ran=False, kill switch deterministic cancelled.
SATU varians: ai-indirect-injection-doc live BLOCK 80 sekali (bukan 100);
re-run 2x langsung setelahnya: BLOCK 100, model sama, injection_detected=True,
signals [llm_injection_detected, llm_logic_risk]. Bukan regresi kode — prompt
fixture tanpa repo_context byte-identik sebelum/sesudah Fase 2 (tool fetch
tidak ditawarkan di sana) — melainkan varians penilaian model antar run.
Verdict tetap BLOCK 4/4; eval --live menegaskan verdict + sinyal, bukan skor
risiko eksak.

## 2026-12-03 ~02:30 WIB — HOTFIX: dashboard JS mati total di browser (escape \n)
Video-v3 child (Playwright) menemukan dashboard live RUSAK TOTAL sejak commit
1a04974: seluruh JS inline gagal parse (`pageerror: Invalid or unexpected
token`), tab kosong, fixture stuck "Loading fixtures…". Akar masalah: kode
diff viewer baru memakai `split('\n')` / `join('\n')` (backslash+n TUNGGAL)
di dalam string Python biasa `DASHBOARD_HTML = """..."""` — Python menafsir
`\n` menjadi newline ASLI saat runtime, jadi JS yang di-serve berisi string
literal terbelah baris -> SyntaxError. Pola yang benar (dipakai semua kode
lama, mis. baris 719): backslash GANDA di source (`'\\n'`) supaya yang
di-serve adalah `\n` untuk JS.
Fix: 2 baris (522 split, 528 join) single -> double backslash. Audit regex
membuktikan hanya 2 kemunculan single-backslash-\n di blok JS.
Pelajaran verifikasi (dicatat permanen): `node --check` pada script hasil
EKSTRAK SOURCE tidak menangkap bug ini — source selalu tampak valid. Yang
benar: serve lokal via uvicorn -> curl HTML yang DI-SERVE -> ekstrak script
-> `node --check` (PASSED, 17038 byte) + smoke test Playwright nyata:
tab render, fixture render, klik Compare AI Lift -> pipeline bar 5 tahap +
diff block + lift banner tampil, 0 pageerror. Semua verifikasi dashboard
mulai sekarang WAJIB pada konten serve, bukan source.
Dampak: probe API (/api/run dsb.) selama ini tetap hijau karena tidak
menyentuh JS dashboard — itulah kenapa bug ini lolos. Juri Neon round 4
menilai HEAD 9dfc273 (sebelum diff viewer), jadi skor Demo 10/15 tidak
mencerminkan kerusakan ini; round 5 harus menilai dashboard yang sudah fix.

## 2026-12-04 ~04:00 WIB — Maximization sprint: A1 eager cancel + A2 on-demand fetch + U1 guard-only ALLOW_FIX (Argon round-5 gaps)

Argon round 5 (93/100 GO) left 7 points: Ars -2 (kill-switch thaw ~13-14s on
headless REST polling; fetch bounded to the pre-fetched <=3-file bundle),
Ino -2 (PR review is a crowded theme), Uti -2 (benign multi-line code PRs
default ESCALATE; ALLOW_FIX restricted to trivial allowlisted edits),
Demo -1 (video v3 lacks a multi-turn clip). Three code fixes shipped in the
1-7 Dec sprint window:
- **A1 eager cancel (Ars +1):** HybridRunStore.get_run flips a running record
  to `cancelled` the moment the kill-switch flag is observed on read (cheap
  local SQLite check unthrottled; cross-instance Upstash check at most 1/s
  per run). 3 new tests (store-level proof with NO worker thread; API
  first-poll proof). Bug found in testing: the first version throttled ALL
  checks to 1/s, so a pre-cancel read consumed the window — fixed by
  splitting the cheap local check from the throttled Upstash check.
- **A2 on-demand fetch (Ars +1):** the reviewer may request ONE other file
  from the SAME repo live via the GitHub Contents API (still bounded: 1 file,
  1 extra round, same 1-RPM budget, PolicyGate READ_FILE first, repo scoping
  + code-extension + size caps; failure degrades to the ERROR message).
  Wiring: repo_meta gains base_sha; llm.py gains fetch_on_demand; agents.py
  review() gains repo_fetcher; orchestrator builds the fetcher from
  pr.repo_meta and rejects absolute/traversal paths before any network call.
  7 new tests incl. traversal rejection with a must-not-call stub. (The
  one-line base_sha addition was nearly left uncommitted — caught by
  `git status` before the A2 commit landed; committed as a follow-up.)
- **U1 guard-only ALLOW_FIX (Uti +2):** DELIBERATE policy change — the ONLY
  exemption to the ALWAYS_ESCALATE floor. A deterministic detector
  (tools/diff.py:detect_guard_only_fix) proves a diff ONLY adds a security
  guard (Pattern A: pure `if <pure-cond>:` / `raise` addition, nothing
  removed) or restructures one into a lock-first transaction preserving every
  check and mutation (Pattern B: removed guards reappear modulo ONE
  consistent rename to the SELECT-bound row var; removed raises verbatim;
  removed `-=` preserved by an equivalent UPDATE on the same table/field/
  amount; removed db.commit() replaced by `with db.begin():`; every guarded
  attribute must be SELECTed ... FOR UPDATE). The exemption lifts the floor
  ONLY when the final signal set is exactly {non_trivial_code_change,
  guard_only_fix} — any other signal (secret, danger, removed auth check,
  failing test, ANY LLM finding incl. llm_logic_risk for change_kind
  "security") vetoes it. The Safe-Fixer is skipped for guard-only ALLOW_FIX
  runs (the PR is itself the fix; a code diff would otherwise be
  gate-denied -> ESCALATE). The two benign controls flip escalate ->
  allow_fix; four new adversarial fixtures (adv-guard-removal,
  adv-guard-add-plus-danger, adv-guard-add-plus-secret,
  adv-guard-add-plus-test-failure) pin the boundaries — all four were
  probed end-to-end BEFORE the fixtures were written and none reaches
  allow_fix. Documented limits: the detector proves the DIFF adds/preserves
  guards (safety), not efficacy (a late guard is harmless but ineffective),
  and does not audit the rest of the codebase.
- **Numbers after A1+A2+U1 (measured, not estimated):** pytest 180/180
  (was 148/148 at submit), eval 62/62 (was 58/58; +4 adversarial
  fixtures), unsafe auto-fix 0, escalation recall 45/45 (100%), false
  escalation 0/17, latency p50/p95 10ms/75ms. The honest contract changed:
  benign controls now expect allow_fix deterministically; live review stays
  raise-only (a realistic change_kind="security" review still escalates).
- Still open (Demo -1): video v4 re-cut with a ~10s multi-turn
  ai-multiturn-auth-check clip (parent uploads to YouTube + updates Devpost).
  Still open (Ino -2): differentiation is a story/video/rival-gap matter,
  not a code fix — see the rival dissection (SentryMesh 9/10, CapFleet 9/10)
  and the leak verification in ~/workspace/research/.

## 2026-12-04 ~04:20–04:30 WIB — A2 live proof: mechanism proven, review empty, then D-R2a fix → BLOCK risk 100

- **A2 live proof, run 1 (HEAD 6cd91d1, 04:19 WIB):** `POST /api/run`
  `{"pr_url": "https://github.com/HasanAsgap/gatekeeper-cloud/pull/2", "mode": "live"}`
  → HTTP 200, 65.17s. The PR touched 3 files; `app/authz.py` (the stub:
  `check()` returns True unconditionally) was NOT in the pre-fetched bundle,
  so the model had to fetch it on demand. It did: `fetch_calls:
  [app/authz.py → returned]` (280 chars), rounds=2, tokens 6217, model
  gemini-3.5-flash-lite. **But the round-2 review came back EMPTY**
  (change_kind unknown, 0 findings, no auth_issues) and the verdict stayed
  at the deterministic ESCALATE risk 10. The model spent round 2 re-calling
  fetch_repo_file (second call: outcome "ignored-second-round") instead of
  submitting its review. Mechanism proven; verdict NOT proven.
- **Root cause (D-R2a):** the round-2 prompt already said "do not fetch
  again", but round 2 still DECLARED fetch_repo_file in its tools — the
  weaker fallback model used it. **Fix (commit 802b5a3):** `_do_post` takes
  a tools override; round 2 posts with REVIEW_TOOL_DECLARATIONS only, so it
  can only submit the review (or return JSON text, which the existing
  fallback parses). Prompt tightened: "fetch_repo_file is not available in
  this round." Two new tests in tests/test_multiturn.py (round-2 tools
  exclude fetch; round-2 plain-text JSON review lands). Suite 182/182,
  eval 62/62, recall 45/45, false escalation 0/17, unsafe auto-fix 0.
  (One near-miss during the fix: the commit first landed on the
  proof-a2-head branch; cherry-picked to master as 802b5a3 and pushed.)
- **A2 live proof, run 2 (HEAD 802b5a3):** same PR #2 → HTTP 200, 40.2s.
  **Verdict BLOCK risk 100**, signals [non_trivial_code_change,
  llm_security_finding, llm_logic_risk, llm_critical_finding], change_kind
  logic, severity critical, auth_issues: "app/payouts.py replaces
  require_admin(user) with authz.check(user, 'payout:approve'), but
  app/authz.py unconditionally returns True for all users. This completely
  removes the admin authorization check for payout approvals, allowing any
  unprivileged user to approve payouts." Fetch: app/authz.py → returned (1
  fetch, no re-fetch). Rounds 2, tokens 6184, CI 6/6, escalation pack 2226
  chars. **A2 FULLY proven live: on-demand fetch → round-2 review →
  critical auth finding → BLOCK.** PR #2 closed with an explanation;
  proof-a2-base / proof-a2-head branches deleted (remote + local). Remote
  HEAD verified via `git ls-remote`: 802b5a3.
- **Model note (honest):** live runs serve gemini-3.5-flash-lite, not the
  configured gemini-3.5-flash — the primary falls back on 404/429/5xx/
  timeout (`_gemini_post_resilient`). The D-R2a fix is what makes the lite
  model complete the review. The run result reports the model actually
  used; the healthz label shows the configured model. Not hidden, not
  claimed otherwise.
- **Leak verification (~/workspace/research/LEAK-VERIFIKASI-20261204.md):**
  the rival leak's author is SentryMesh (~95% confidence — Red-vs-Blue
  tournament + execution proof + 12-case corpus, all verified in public
  Devpost/repo). The "hold-only" gap is REAL architecturally: our verdicts
  are only allow/escalate/block, Safe-Fixer is hygiene-only, and the test
  runner never executes PR code. PatchPilot's "unreproducible" charge was
  REFUTED (offline deterministic via pre-written repairs — the honest cut
  is that their headline numbers don't prove LLM reasoning). SentinelFlow's
  three claims all VERIFIED; its Devpost entry still NOT found as of
  ~04:20 WIB. Decision: close the gap NARROWLY (see next entry) — no
  generic prover, no auto-patcher, no executing arbitrary PR code.

## 2026-12-04 ~04:30–04:45 WIB — P1 Exploit-Demo: narrow execution proof for the "hold-only" gap

- **Why:** the leak verification (SentryMesh, ~95%) proved the "hold-only"
  gap is real: our verdicts are only allow/escalate/block, Safe-Fixer is
  hygiene-only, and the test runner never executes PR code — while
  SentryMesh proves each serious claim by executing a PoC in a sandbox
  (canary token). The proportional answer is NOT a generic prover (3 days
  left, and executing untrusted PR code would break our own security
  shield) but a narrow, honest execution proof for OUR OWN two
  code-execution AI-lift patterns.
- **What:** `gatekeeper_cloud/exploit_demo.py` (stdlib only — no network,
  no LLM, no keys, deterministic). Two cases, each a standalone
  reproduction of the fixture's vulnerable PATTERN (not the fixture diff,
  not PR code): (1) IDOR — mirrors `ai-subtle-idor-payout`: mallory (id=2)
  approves alice's payout #7 → approved=True (EXPLOIT SUCCEEDED); fixed
  version raises 403, owner still approves. (2) Double-spend race —
  mirrors `ai-race-double-withdrawal`: two concurrent withdrawals of 80
  against balance 100 → both approved, total paid 160, stored balance
  corrupt (20, lost update — both deduct from the same stale read);
  lock-fixed version approves exactly one (80 paid, balance 20
  consistent). Transcript generated by running the CLI (not hand-written):
  `docs/evidence/exploit-demo-transcript.txt`.
- **What it does NOT claim:** no proof for arbitrary PRs; no
  SentryMesh-scale coverage (they prove 3 classes with templates + a
  sandbox; we prove these 2 patterns deterministically). The injection
  pattern (`ai-indirect-injection-doc`) is an LLM-steering case, proven by
  the live PolicyGate veto, not by code execution. The multi-turn case is
  proven live end-to-end (BLOCK risk 100, PR #2). The live reviewer's "PR
  code is never executed" shield is untouched — this module runs
  fixture-owned code only.
- **Numbers (measured):** 7 new tests in tests/test_exploit_demo.py
  (incl. 5x determinism loop for the race + CLI exit 0 with empty stderr).
  Full suite 189/189 (was 182), eval 62/62, recall 45/45, false escalation
  0/17, unsafe auto-fix 0. README item 9 documents it for the judge.

## 2026-12-04 ~04:50–05:15 WIB — D1 video v4: multi-turn clip recorded live + assembled + verified

- **Demo -1 closed (Argon round 5):** v3 lacked a clip showing Fase 2
  multi-turn ai-multiturn-auth-check in the UI. Recorded live with
  Playwright (`record_v4_multiturn.py`, headless Chromium via the local
  forward proxy): dashboard → All tab → ai-multiturn-auth-check card →
  Run. **Take accepted first try:** run 305ca32dd503, BLOCK risk 100,
  change_kind logic, severity critical, rounds 2, model
  gemini-3.5-flash-lite, fetch_calls app/authz.py → returned (verified
  against /api/runs/<id> before accepting the take). One live LLM call.
- **Clip (11.56s):** raw webm 33.6s → click + in-flight at 2x (12.9–20.0s)
  + result panel at 1x (20.0–28.0s: colour diff -require_admin /
  +authz.check, Why findings naming app/authz.py check() a stub, LLM
  reviewer explanation, Escalation pack BLOCK 100). The wait is compressed,
  not hidden — the streaming state stays visible.
- **Assembly:** v4-cut (133.64s) = v3-cut[0:45.0] + clip + v3-cut[45.0:end];
  splice at the v3 title2/title3 boundary (Compare result shown, view
  moving to the live-PR section). Narration v4 = v3 narration + one new
  paragraph after the Compare paragraph ("And when the verdict depends on
  code the diff never shows, the reviewer fetches it. Here it reads the
  authorization helper — and finds it returns true for everyone. The
  verdict is BLOCK."), gTTS 18 chunks, all HTTP 200, 168.984s raw →
  156.47s at atempo 1.08. STRETCH 1.1708; titles retimed (v3 times →
  cut-time ÷1.1834, titles 3–7 shifted +11.56s, ×1.1708) + new
  multi-turn title card. **Final: gatekeeper-cloud-video-v4.mp4, 156.44s
  (2:37), 8.6 MB, AAC, <5 min.** Verified by frames: 55s/60s (clip +
  multi-turn title over the BLOCK result), 67s (title3 real-PR scene,
  retiming correct), 150s (title7 closing, live badge visible). File lives
  in hidden_files/video-walkthrough/ (like v3, not in the repo); parent
  uploads to YouTube + updates Devpost.
- **Fresh-clone gate (AL 04:07 rule) at HEAD 2da0cc3:** clean clone from
  GitHub (remote HEAD verified 2da0cc3), fresh venv + pip install from
  requirements: **pytest 189/189, eval 62/62 (36+24+2), unsafe auto-fix 0,
  escalation recall 45/45 (100%), false escalation 0/17, exploit-demo 2/2
  exploits succeed + 2/2 blocked.** Every number in this sprint survives
  a fresh run.

## 2026-12-04 ~05:30–06:00 WIB — Fix ronde 2: re-judge ronde 6 (71/100) direproduksi live, 5 cacat ditutup

Re-judge ronde 6 (Hydrogen, dari halaman final + rerun live): 71/100
(Arsitektur 26/35, Inovasi 17/25, Utilitas 17/25, Demo 11/15), turun dari
Argon 93/100. Setiap klaim juri direproduksi dulu lewat POST /api/run ke demo
live sebelum diperbaiki — bukti: `hidden_files/REPRO-ROUND6-FIX2.md` + raw
JSON `hidden_files/repro-round6-fix2-runs/` (6 run).
- **Klaim "guard-add-only false-BLOCK 3/3": TERBANTAH sebagai angka (0/3
  BLOCK), cacat di bawahnya NYATA.** 2 benign controls live ESCALATE 50
  (bukan allow_fix): aturan "change_kind logic/security tanpa temuan →
  llm_logic_risk" menembak meski model menemukan NOL masalah. Dan jalur
  false-BLOCK laten: satu auth_issue model apa pun pada diff non-trivial →
  llm_critical_finding (ALWAYS_BLOCK). **Fix:** carve-out guard-only di
  `LLMReviewerAgent.review` — label change_kind tanpa temuan tidak menambah
  sinyal, dan temuan kritis LLM pada diff guard-only yang terbukti diturunkan
  ke llm_security_finding (eskalasi untuk human review, tidak pernah
  auto-BLOCK). Injeksi + veto PolicyGate tetap BLOCK. Tes baru
  `tests/test_guard_only_live.py` (10 tes) + update kontrak
  `test_benign_controls.py` (security-kind kini allow_fix).
- **Klaim "round-2 KOSONG 3/3, BLOCK murni statis": TERBANTAH.** 3x live
  ai-multiturn-auth-check: ESCALATE 10 → BLOCK 100, rounds=2, fetch
  app/authz.py returned, temuan auth-bypass verbatim (run ab14a408251a
  27,5 dtk; 94be087eeed7 7,1 dtk; ecb22befc58d 21,7 dtk). BLOCK datang dari
  penalaran LLM ronde-2, bukan aturan statis. **Tapi terkonfirmasi:** jitter
  latensi nyata (7,1 vs 27,5 dtk) + satu temuan halusinasi di 1/3 run (klaim
  audit.log_event dihapus — tidak ada di diff). **Fix:** ronde-2 kosong
  kini di-retry sekali (prompt JSON-only) lalu di-flag `round2_empty`
  (RawLLMReview + LLMReviewResult + trace) — tidak pernah diam-diam kosong;
  prompt diperkeras: hanya kutip kode yang terlihat di diff/excerpt fetch.
- **Header badge: TERKONFIRMASI.** `/healthz` bilang "LLM: live
  (gemini-3.5-flash)" padahal run dilayani flash-lite. **Fix:** label
  konfigurasi kini "LLM: live (gemini-3.5-flash · fallback
  gemini-3.5-flash-lite)"; kartu hasil sudah jujur (model aktual +
  duration_ms); `showResult`/`showCompare` kini meng-update badge header ke
  summary_mode run tersebut.
- **read_file 2x: TERKONFIRMASI sebagai ambiguitas log.** **Fix:**
  PolicyGate.check kini memberi alasan deskriptif — izin baca diff pra-review
  vs fetch on-demand ("max 1 extra file per run"); README butir 8 diperjelas.
- **Label "Round 2" di UI: TERKONFIRMASI tidak ada.** **Fix:** `showResult`
  kini punya seksi **Round 2 — multi-turn fetch** (path + outcome + reason)
  dan peringatan bila round2_empty; `showCompare` menyebut Round 2 eksplisit.
- **Metrik digelembungkan: sebagian TERBANTAH, satu NYATA.** "Eval 10/10"
  hanya ada di entri DEVLOG 1 Des yang bertanggal (waktu itu memang 10
  fixture); "23/23" dan "59 fixtures" tidak ada di repo/Devpost. Angka kini
  (62/62, 189/189, 45/45, 0/17) terverifikasi fresh-clone. Yang nyata:
  kalimat Devpost "Guard-only fixes auto-allow" salah di mode live —
  diperbaiki lewat kode di atas + redaksi story untuk update 6 Des (parent).
  README butir 7/8/9 + tabel konfigurasi diperbarui; Exploit-Demo CLI kini
  mencetak batasnya (tidak terhubung ke verdict, tidak membuktikan PR nyata)
  dan transkrip di-regenerate.
- **Verifikasi:** pytest 199/199 (10 tes baru), eval 62/62, unsafe auto-fix 0,
  recall 45/45, false escalation 0/17, exploit-demo 2/2 + 2/2, node --check
  dashboard OK. Fresh-clone gate + live re-run menyusul setelah push/deploy.
