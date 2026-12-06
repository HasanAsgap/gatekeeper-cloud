# DEPLOY — getting Gatekeeper Cloud live

Status (Dec 1, 2026, evening): **LIVE on Vercel — https://gatekeeper-cloud.vercel.app/**
(Vercel Hobby $0, no card, first deployed Dec 1, 2026, 15:17 WIB).
Auto-deploys on every push to `master`. Verified live: `/healthz` ok,
dashboard 200, fixture runs return verdicts, 48/48 eval fixtures pass.

## Primary — Vercel, Hobby $0, no card

Why: no card required on Hobby (personal/non-commercial use — hackathon
demo fits), and no sleep on idle, so judges (Dec 8–12) never hit a cold
start. The serverless adapter is in this repo: `api/index.py`
(Mangum wrapper, runs dir → `/tmp/gatekeeper-runs`) + `vercel.json`
(rewrite all routes to `/api/index`) + `mangum==0.19.0` in
`requirements.txt`. No secrets needed for the stub-mode demo.

To redeploy: push to `master`. To verify from outside:
`<url>/healthz` → `{"status":"ok",...}`, then `POST /api/run` with
`{"fixture_id": "safe-typo-docs"}` → verdict `allow_fix`.

Optional live-LLM env vars (set in the Vercel dashboard, never in the
repo): `GATEKEEPER_LLM_MODE=live`, `GEMINI_API_KEY` and/or
`ANTHROPIC_API_KEY`, `GATEKEEPER_LLM_MODEL` (optional; defaults to
`gemini-3.5-flash-lite` / `claude-3-5-haiku-latest` — flash-lite is the
default since 6 Dec 2026 because it is the model that actually served live
runs while gemini-3.5-flash answered 429/503; the default falls back to
`gemini-3.8-flash` on HTTP 404/429/5xx/timeout. Setting
`GATEKEEPER_LLM_MODEL=gemini-3.5-flash` explicitly restores flash as
primary with flash-lite then 3.8-flash as fallbacks. Google no longer
serves the 2.5 models to brand-new keys). Without a key the demo
stays in honest deterministic-stub mode. Optional GitHub webhook:
`GITHUB_WEBHOOK_SECRET` (+ `GITHUB_TOKEN` and `GATEKEEPER_WEBHOOK_COMMENT=1`
to post escalation comments). Optional durable multi-instance store:
`UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN`.

Known limitation (honest): without Upstash, the SQLite run store lives
in the serverless instance's `/tmp` and may not survive a cold start on
another instance. The verdict + inline trace in the `POST /api/run`
response always work, and `GET /api/runs/{id}` falls back to the JSONL
audit trail.

## Alternative — Render, free web service: BLOCKED on card

A Render account exists and a web service was configured (Docker, master,
Oregon, Free $0/month) but NOT deployed — Render requires a card on file
before any deploy, with a temporary $1 authorization (claimed refundable).
The card was never saved ("No card on file" in Billing). If the card is
saved later, deploy it as a second URL. Caveat: free tier sleeps after
idle (cold start of tens of seconds for judges).

## Alternative — Hugging Face Spaces: DEAD

Docker and Gradio SDKs are disabled for new HF accounts ("require a paid
plan" / PRO). No Space was created. Do not pursue unless PRO is bought
(it is not).

## Uptime during judging (Dec 8–12)

- GitHub Actions workflow `.github/workflows/uptime.yml` pings the live
  URL every 3 hours and fails if it is down; status badge in README.
- After submission (Dec 6), `main` is frozen; only uptime hotfixes.

## Local / Docker

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q        # full suite
.venv/bin/python -m gatekeeper_cloud.eval
.venv/bin/uvicorn gatekeeper_cloud.main:app --port 8000
docker build -t gatekeeper-cloud . && docker run -p 7860:7860 gatekeeper-cloud
```
