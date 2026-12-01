"""Vercel serverless adapter for Gatekeeper Cloud.

Place this file at repo root as api/index.py, add vercel.json beside it,
and add mangum to requirements.txt. Vercel runs it as a Python serverless
function; no card is needed on the Hobby plan.

Live state: deployed at https://gatekeeper-cloud.vercel.app/ (auto-deploy
on push to master). Runs are written to /tmp (GATEKEEPER_RUNS_DIR) because
the serverless filesystem is read-only except /tmp. The SQLite run store
also lives in /tmp, so it is per-instance ephemeral unless the optional
Upstash Redis env vars are set (see DEPLOY.md); GET /api/runs/{id} falls
back to the JSONL audit trail. The run verdict + inline trace in the
POST /api/run response always work.

Live LLM mode needs server env vars (GATEKEEPER_LLM_MODE=live plus
GEMINI_API_KEY and/or ANTHROPIC_API_KEY); without a key the demo stays
in honest deterministic-stub mode.
"""
import os
import sys

os.environ.setdefault("GATEKEEPER_RUNS_DIR", "/tmp/gatekeeper-runs")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mangum import Mangum  # noqa: E402

from gatekeeper_cloud.main import app  # noqa: E402

handler = Mangum(app, lifespan="off")
