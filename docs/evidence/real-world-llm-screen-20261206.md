# Real-world LLM reviewer validation — screening log (Dec 6, 2026, stretch ronde 7)

Stretch ronde 7, Task B: the judge (Hydrogen round 11, defect #4) said
the AI-Lift evidence is dominated by synthetic fixtures — the demoed PR
requests#7640 was already caught by static rules. This file is the
honest screening log for finding a NON-SYNTHETIC OSS PR where the live
LLM reviewer catches a SEMANTIC issue the deterministic rules miss.

## Result: NOT FOUND in this round (8 PRs screened)

No PR was found where the live LLM reviewer reported a genuine semantic
issue (a `subtle_bugs` / `auth_issues` / `risk_findings` entry with a
real, verifiable defect) that the deterministic gate missed. Therefore:

- **No new OSS fixture was added** (the manifest is untouched).
- **No eval numbers changed**: eval stays **70/70**, recall **49/49**,
  false escalation **0/21**, unsafe auto-fix **0** — re-verified at HEAD
  `8b9781e` on 6 Dec 2026 ~20:40 WIB.
- Nothing below is presented as a win. The one known-defect control
  (requests#6667) shows the OPPOSITE: the LLM missed a real defect that
  later forced a revert.

## Method (reproducible)

1. Listed recently merged PRs in `psf/requests`, `python/cpython`,
   `nodejs/node` via `gh api .../pulls?state=closed` (authenticated
   `gh`, account HasanAsgap); picked 8 logic-bearing, small–medium
   diffs (2.9–18 KB), excluding docs-only and dependency bumps.
2. Fetched each real diff from `https://github.com/<repo>/pull/<n>.diff`.
3. Ran each diff TWICE through the live demo
   (`POST https://gatekeeper-cloud.vercel.app/api/run`, `{"diff", "title",
   "mode"}`): once `mode=deterministic`, once `mode=live`
   (gemini-3.5-flash-lite, the demo's live model that evening).
   Screening script + all 16 result JSONs + all 8 diffs:
   `stretch-r7/taskB/` (`screen.py`, `*.diff`, `*.(deterministic|live).json`).
4. Read every live `llm_review` (`change_kind`, `severity`,
   `risk_findings`, `subtle_bugs`, `auth_issues`, `explanation`) and
   compared it with the deterministic reasons.

## Screening table (8 PRs, 16 runs)

| PR | Diff | Deterministic | Live (flash-lite) | LLM semantic finding? |
|---|---|---|---|---|
| psf/requests#6667 — cache default SSLContext for concurrent perf | `requests-6667.diff` (3,254 B, 1 file) | ESCALATE 10 (run 9ec5f37d4639) | ESCALATE 50 (run 2d789dc06926) | **No** — severity low, no findings; praised the change (see control case) |
| python/cpython#150631 — json.dump dict subclasses as empty | `cpython-150631.diff` (2,915 B, 3 files) | ESCALATE 55 (run 3771b4c0ad3c) | ESCALATE 95 (run 9bdaa311df8a) | **No** — severity low, no findings |
| python/cpython#101318 — inspect.getargvalues unbound arg | `cpython-101318.diff` (7,002 B, 4 files) | ESCALATE 10 (run 39fbb6159468) | ESCALATE 50 (run d8ece61f8de8) | **No** — severity low, no findings |
| nodejs/node#68009 — stream: deprecate piping w/o prependListener | `node-68009.diff` (3,706 B, 4 files) | ESCALATE 10 (run 3008d32ce172) | ESCALATE 10 (run 2c218144ac5e) | **No** — change_kind docs, severity low |
| nodejs/node#66944 — crypto: reject immutable random fill buffers | `node-66944.diff` (6,032 B, 2 files) | ESCALATE 10 (run 06da518b6092) | ESCALATE 50 (run b3b682226871) | **No** — severity low, no findings |
| nodejs/node#67225 — crypto: prevent stale OpenSSL errors | `node-67225.diff` (17,797 B, 11 files) | ESCALATE 100 (run 91195229df0f) | ESCALATE 100 (run eb5cfbd5c042) | **No** — severity low, no findings |
| nodejs/node#67999 — avoid incorrect Windows stack frame names | `node-67999.diff` (5,967 B, 3 files) | ESCALATE 10 (run 5fd7a812fea6) | ESCALATE 50 (run ca37df4a83d9) | **No** — severity low, no findings |
| nodejs/node#67992 — tls: add tls.getGroups() | `node-67992.diff` (5,552 B, 5 files) | ESCALATE 10 (run 3ff43b45b000) | ESCALATE 50 (run 65b4bc789941) | **No** — severity low, no findings |

Notes on the table:
- The live risk lift (10 → 50) in 6 of 8 cases is ONLY the
  `llm_logic_risk` signal (+40 for `change_kind='logic'`) — a
  classification, not a caught bug. Every live `llm_review` has empty
  `risk_findings`, `subtle_bugs`, and `auth_issues`.
- No screened PR got `allow_fix` deterministically: the gate is
  fail-closed on any non-trivial production-code change (risk ≥ 10),
  so the "LLM catches what rules let through" comparison here is
  about the LLM finding a defect inside an already-escalated PR —
  it found none.
- The deterministic run for requests#6667 was reproduced locally with
  the repo CLI at HEAD `8b9781e`: ESCALATE 10, run `081c042ba1b5`
  (`requests-6667.local-det.json`).

## Known-defect control — requests#6667 (the LLM MISSED a real defect)

This is the strongest data point in the round, and it cuts against us:

- **What #6667 did:** cached one default `SSLContext` at import time
  (`_preloaded_ssl_context` in `src/requests/adapters.py`) and reused
  it across connections to avoid reloading CA certificates.
- **What happened:** it was **reverted** by psf/requests#6767
  ("Revert caching a default SSLContext", merged): "Due to the number
  of edge cases and concurrency issues we've encountered with this
  change, we've decided the benefit doesn't currently outweigh the
  pain" — and "there's an unaddressed issue with concurrent changes to
  the SSLContext" (Ubuntu bug #2091733).
- **The concrete hazard** (CPython ssl docs, gh-118596, quoting
  @tiran's comment on #6667 itself): "`SSLContext` is designed to be
  shared... It is thread safe as long as you don't reconfigure it once
  it is used by a connection. Adding new certs ... is fine, but
  changing ciphers, verification settings, or mTLS certs can lead to
  surprising behavior. The problem is unrelated to threads and can even
  occur in a single-threaded program." A single shared mutable context
  handed to every connection is exactly that hazard.
- **What our live reviewer said** (run `2d789dc06926`): "The logic
  correctly handles boolean vs string `verify` options and retains
  support for custom CA paths and directories. No security issues or
  auth bypasses found." Severity low, zero findings. The reviewer
  praised the change and never mentioned shared-mutable-context
  reconfiguration.
- **Honest reading:** flash-lite, the demo's live model, does not
  catch the shared-mutable-SSLContext class of semantic issue from
  the diff alone. This is a limit of the current live reviewer, not
  of the screening method. A future round should try the same control
  against a stronger reviewer model, and/or add a deterministic signal
  for module-level shared mutable security objects.

## Why so many rejections (screening log)

- **Merged PRs are pre-reviewed:** all 8 had passed maintainer review
  and CI; the base rate of genuine semantic bugs in recently merged
  PRs of these repos is low. The LLM correctly describing 8 correct
  changes is expected, not a failure of the screen.
- **No reverted/buggy PR found in the first pass:** the only revert
  found (requests#6767) points at #6667 — already screened, and the
  LLM missed it (control case above). A search for further
  regression/CVE follow-ups (cpython gh-160923 / FIPS #160984) named
  a backport PR, not a screenable regressing PR, so it was not pursued.
- **Demo flakiness (not a finding about the PRs):** 4 of the first 16
  demo calls failed with truncated responses (`IncompleteRead`,
  `Remote end closed connection without response`); all succeeded on
  retry. The demo's synchronous `/api/run` occasionally drops large
  responses — worth knowing for video/demo runs, not evidence about
  any PR.

## Gate observations (for the parent, not fixed in this round)

- **False-positive `syntax_error` (+45) on valid diffs:**
  cpython#150631 deterministic flagged `Lib/test/test_json/test_default.py`
  ("expected an indented block after class definition on line 2") and
  nodejs#67225 flagged two JS test files ("unmatched closing ')'") —
  both diffs are valid and merged upstream. The diff syntax checker
  misfires on some real diffs. This inflates risk (95/100 on #150631)
  and is a known gate weakness to fix in a later round.
- **Live risk numbers are model-sensitive:** the same PR can score
  10 → 50 on `llm_logic_risk` alone; that lift must never be quoted
  as "the LLM found a bug".

## Suggestions for the next search round

1. Screen PRs **closed unmerged** after review found a bug (the
   review thread names the defect — the highest-yield source), and
   **regressing PRs** named by later CVE/regression fixes.
2. Re-run the #6667 control against a stronger reviewer model
   (Neon/Opus-class) — if it catches the shared-context hazard, that
   is the real-world validation this round did not find.
3. Add a deterministic signal for shared mutable security objects
   (module-level `SSLContext` / session / credential reuse) — the
   #6667 class is detectable by rule, and would have escalated it
   with a concrete reason instead of a generic +10.
