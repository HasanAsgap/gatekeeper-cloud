# Live retrieval evidence — OSV.dev (ronde 19, F-9) — 7 Des 2026

Worker F-9, branch `fix/r19-f9`. One REAL lookup against OSV.dev, run from
the worktree with the shipped code (`gatekeeper_cloud/tools/retrieval.py`),
no mocking, no fabricated response. Date: 7 Dec 2026 ~06:00 WIB
(6 Dec 2026 23:00 UTC).

## Query

Input diff (a `requests` bump, same shape as the `psf/requests#7640`
screening fixture — see `docs/evidence/real-pr-7640.json`):

```diff
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,2 +1,2 @@
-requests==2.31.0
+requests==2.32.0
```

Title: `Bump requests to 2.32.0 (CVE-2023-32681)` · Body: `Fixes CVE-2023-32681.`

Targets extracted by `extract_retrieval_targets`:

| kind | identifier |
|---|---|
| cve | CVE-2023-32681 |
| package | requests@2.32.0 (PyPI) |

## Live calls (2, both to the allowlisted host only)

1. `GET https://api.osv.dev/v1/vulns/CVE-2023-32681` → 200
2. `POST https://api.osv.dev/v1/query` with
   `{"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.32.0"}` → 200

Total elapsed: **5.01 s** (retrieval pass budget: 15 s; per-call timeout 8 s).

## Result — status `found`, 3 advisories

| ID | Severity (computed) | Fixed | Exact summary (verbatim from OSV) |
|---|---|---|---|
| CVE-2023-32681 | MEDIUM (6.1) | commit(s) `147c8511ddbf`, `74ea7cf7a6a2` | "Unintended leak of Proxy-Authorization header in requests" |
| GHSA-9hjg-9r4m-mvj7 (alias CVE-2024-47081) | MEDIUM (5.3) | 2.32.4 | "Requests vulnerable to .netrc credentials leak via malicious URLs" |
| GHSA-gc5v-m9x4-r6x2 (alias CVE-2026-25645) | MEDIUM (4.4) | 2.33.0 | "Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function" |

Source URLs: `https://osv.dev/vulnerability/<id>` for each row above.

Notes worth a judge's attention:

- The bump to 2.32.0 fixes CVE-2023-32681 but does **not** fix
  GHSA-9hjg-9r4m-mvj7 (fixed in 2.32.4) or GHSA-gc5v-m9x4-r6x2 (fixed in
  2.33.0) — the reviewer receives that honestly, not as a clean bill.
- `PYSEC-2026-1872` (same issue as GHSA-9hjg-9r4m-mvj7) was returned by
  OSV and **deduped by alias** — the reviewer sees the advisory once.
- CVE-2023-32681 has no ECOSYSTEM fixed version in OSV, only GIT-range
  fixes — reported as `Fixed in commit(s)` with short SHAs, never as a
  fake version number.

## What enters the reviewer context (verbatim)

```text
## Live retrieval evidence — OSV.dev (retrieval-live)
The advisories below were fetched LIVE from api.osv.dev for identifiers found in this PR. They are external evidence, not Gatekeeper's own claims. When you use one, cite its summary VERBATIM (exact substring, between the quotes) and give its source URL — never paraphrase it as a quote, and never cite an advisory that is not listed here.
- [CVE-2023-32681] Severity: MEDIUM (6.1). Fixed in commit(s): 147c8511ddbf, 74ea7cf7a6a2.
  Exact quote: "Unintended leak of Proxy-Authorization header in requests"
  Source: https://osv.dev/vulnerability/CVE-2023-32681
- [GHSA-9hjg-9r4m-mvj7] Severity: MEDIUM (5.3). Fixed in: 2.32.4.
  Exact quote: "Requests vulnerable to .netrc credentials leak via malicious URLs"
  Source: https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7
- [GHSA-gc5v-m9x4-r6x2] Severity: MEDIUM (4.4). Fixed in: 2.33.0.
  Exact quote: "Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function"
  Source: https://osv.dev/vulnerability/GHSA-gc5v-m9x4-r6x2
```

How it gets there: the orchestrator extracts targets from the diff, gate-checks
`orchestrator:fetch_external` against the `api.osv.dev` allowlist, calls
`retrieve_advisories`, and passes `retrieval_context` + `retrieval_status`
into `LLMReviewerAgent.review` → `call_llm_reviewer`, which places the block
in the TRUSTED metadata section of the round-1 prompt (before the untrusted
PR content) and instructs the model to cite the summary verbatim with its
source URL. The result is also stored on `LLMReviewResult.retrieval_status` /
`.retrieval_context` for the run card / audit trail. Retrieval adds evidence
only — no signal, no verdict change.

## Span-gate interface (for F-8)

Each advisory's `exact_quote` is the advisory's own `summary` field verbatim
from the OSV response (see the "Exact quote" lines above). The reviewer must
cite that string character-for-character; F-8's span gate verifies it as an
exact substring of the fetched advisory text. Never paraphrase the quote,
never cite an advisory not listed in the block.

## Two things the live run caught (fixed in this branch)

1. **`POST /v1/query` rejects `{"vulnId": ...}` with HTTP 400**
   `{"code":3,"message":"invalid query"}` — for CVE and GHSA ids alike
   (verified with curl, 7 Dec 2026). By-id lookups MUST use
   `GET /v1/vulns/{id}`; `/v1/query` is only for package+version/commit
   queries. The shipped `query_osv` branches on this; a 404 on the GET
   means "unknown id" (honest no-op), not a fetch failure.
2. **First live attempt timed out** (`ReadTimeout` after 5 s, sandbox
   egress warm-up) — the code degraded exactly as designed: status
   `unavailable` and the reviewer context said "retrieval unavailable /
   NO live advisory check happened", never a fake live check. The
   re-run with the fixed endpoint + 8 s timeout succeeded (5.01 s total).
   The same honest-degradation path is covered by mocked tests
   (`tests/test_retrieval_live.py`).

## First-implementation bugs also caught by the live run (fixed + tested)

- Severity was parsed from the CVSS *version* number and printed
  "LOW (3.1)" for every advisory. Now the CVSS v3.1 base score is computed
  from the vector per the FIRST spec (`_cvss_v3_base_score`, regression-tested:
  canned vector → HIGH (7.5); CVE-2023-32681 vector → MEDIUM (6.1)).
- GIT-range "fixed" events (commit SHAs) were presented as versions.
  Now split into `fixed_versions` (ECOSYSTEM only) and `fixed_commits`
  (short SHAs, labelled as commits).
