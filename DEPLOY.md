# DEPLOY — getting Gatekeeper Cloud live

Status (Day 1, Dec 1, 2026): **code is deploy-ready; no live URL yet.**
The app is verified locally (25/25 tests, eval 10/10, smoke-tested over HTTP).
What is missing is a hosting account — see "What AL needs to do" below.

## Option A (primary) — Hugging Face Spaces, Docker SDK

Why: free, Docker-based (same image as local), stable public URL, no
sleep on the Docker SDK tier per current HF docs (verify at deploy time).

1. Create a Space at https://huggingface.co/spaces (account: Hasan Asgap),
   SDK: **Docker**, hardware: CPU basic (free).
2. Push this repo's contents to the Space repo, or connect the Space to
   this GitHub repo. The `Dockerfile` is already Space-compatible:
   it serves on port `7860` (HF's expected port) and defaults to
   `GATEKEEPER_LLM_MODE=stub` (no API key needed).
3. No secrets required for the demo. For live-LLM mode, set in Space
   Settings → Variables: `GATEKEEPER_LLM_MODE=live`,
   `GATEKEEPER_LLM_MODEL=<model>`, `ANTHROPIC_API_KEY=<key>`.
4. Verify: open `<space-url>/healthz` → `{"status":"ok",...}`.

## Option B (backup) — Render, free web service

Why: simple Docker deploy. Caveat: free tier sleeps after idle, so a judge
may hit a cold start of tens of seconds. Keep as the second URL in README.

1. https://render.com → New → Web Service → connect this GitHub repo.
2. Environment: Docker. No build command needed (Dockerfile).
3. Same env vars as Option A (none required for stub mode).
4. Verify `/healthz` from outside.

## Option C — Vercel (serverless)

Possible (Muse has a Vercel connector) but NOT yet configured: the app
would need a serverless adapter (`api/index.py`) and the runs directory
moved to `/tmp`. Only pursue if Options A/B are unavailable.

## Uptime during judging (Dec 8–12)

- GitHub Actions workflow (to be added Day 2) pings the live URL every
  few hours and fails if it is down; status badge in README.
- After submission (Dec 6), `main` is frozen; only uptime hotfixes.

## What AL needs to do

Pick **one** and tell the assistant (or do it — 5 minutes):
- **HF Spaces**: create the Space (or share a write token via Secure Vault)
  so the assistant can push the Docker image.
- **or Vercel**: open the Vercel connect link the assistant sends and
  authorize, then the assistant deploys.
- **or Render**: create the web service from this repo.

Until then the demo runs locally: `uvicorn gatekeeper_cloud.main:app`.
