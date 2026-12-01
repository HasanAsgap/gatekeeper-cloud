# DEPLOY — getting Gatekeeper Cloud live

Status (Day 1, Dec 1, 2026): **Vercel adapter in repo, tested locally;
no live URL yet.** AL chose Vercel (Option A) at 15:03 WIB — no card needed.
Local checks: 25/25 tests pass; Mangum smoke test `GET /healthz` → 200
`{"status":"ok",...}` and `POST /api/run` (fixture safe-typo-docs) → 200,
verdict `allow_fix`, 7 trace lines.

## Option A (primary) — Vercel, Hobby $0, no card

Why: no card required on Hobby (personal/non-commercial use — hackathon
demo fits), and no sleep on idle, so judges (Dec 8–12) never hit a cold
start. The serverless adapter is already in this repo: `api/index.py`
(Mangum wrapper, runs dir → `/tmp/gatekeeper-runs`) + `vercel.json`
(rewrite all routes to `/api/index`) + `mangum==0.19.0` in
`requirements.txt`. No secrets needed for stub-mode demo.

1. Authorize Vercel via GitHub (AL, ~2 min, no card, no form).
2. Import repo `HasanAsgap/gatekeeper-cloud`, framework preset: Other.
3. Deploy; verify from outside: `<url>/healthz` → `{"status":"ok",...}`,
   then `POST /api/run` with `{"fixture_id": "safe-typo-docs"}` →
   verdict `allow_fix`.

Known limitation (honest): `/tmp` is per-instance on serverless, so
`GET /api/runs/{id}` may 404 if a later request lands on another
instance. The verdict + inline trace in the `POST /api/run` response
always work.

## Option B (second URL) — Render, free web service

Status: BLOCKED on card. Account created (aldyfitry67@gmail.com, email
verified Dec 1 13:00 WIB); web service configured (Docker, master,
Oregon, Free $0/month) but NOT deployed — Render requires a card on file
before any deploy, with a temporary $1 authorization (claimed refundable).
Card submission did not save ("No card on file" in Billing). If the card
is saved later, deploy it as the second URL. Caveat: free tier sleeps
after idle (cold start of tens of seconds for judges).

## Option C — Hugging Face Spaces: DEAD

Docker and Gradio SDKs are disabled for new HF accounts ("require a paid
plan" / PRO). Account `hasanasgap` exists and is email-verified, but no
Space was created. Do not pursue unless PRO is bought (it is not).

## Uptime during judging (Dec 8–12)

- GitHub Actions workflow (to be added Day 2) pings the live URL every
  few hours and fails if it is down; status badge in README.
- After submission (Dec 6), `main` is frozen; only uptime hotfixes.

## What AL needs to do

Authorize Vercel via GitHub when the assistant sends the connect link
(~2 min, no card). That is the only remaining manual step for the live URL.
