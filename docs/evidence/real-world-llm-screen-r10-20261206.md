# Real-world LLM catch hunt — round 10 probe (6 Des 2026, ~23:50 WIB)

## Result: strong model still unavailable — no re-screening possible

This round's only strong-model check (fix ronde 10, task 1): one call per
model with the requests#6667 control review, using the exact round-9
prompt (`docs/evidence/stretch-r9/taskB/bonus-6667-prompt.txt`, 6.148
bytes) through the registered Gemini connector helper
(`custom.gemini/bin/gemini.py generate`).

| Model | Result |
|---|---|
| gemini-2.5-pro | HTTP **404** Not Found — model not served for this key (same as rounds 8 and 9) |
| gemini-3.1-pro-preview | HTTP **429** Too Many Requests — preview quota exhausted (same as rounds 8 and 9) |
| gemini-pro-latest | **NOT TRIED** — hard-stop rule: after a 429, no further Gemini calls this round |

Raw outputs: `docs/evidence/stretch-r10/taskB/bonus-r10-run.log`,
`gemini-2.5-pro-6667-r10.txt`, `gemini-3.1-pro-preview-6667-r10.txt`.
The API key is never shown in any of them (the helper resolves it through
the connector's surrogate exchange; the 404/429 responses prove the key
authenticated — a dead key would return 401, and the `models` list call
before the probe succeeded).

## Consequence

- Cumulative screening stays **0/35 PRs** (rounds 7+8+9) — unchanged.
  No new PRs were screened this round: re-screening the 8 proven-defective
  PRs with the flash-lite reviewer would only repeat the 0/35 result, and
  the judge's +6,0 defect explicitly requires a *frontier* model catch.
- The [HIGH] defect from round 14 (0/35 real-world AI Lift) remains
  OPEN. Retry the probe when Gemini pro quota recovers; the prompt and
  method are frozen in this directory.
- No code, numbers, or eval results changed because of this probe.
  pytest / eval figures in this round come from the fork-pattern work
  (see `FIX-RONDE10-20261206.md`), not from screening.
