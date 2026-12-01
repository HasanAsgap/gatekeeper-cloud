"""Vercel serverless adapter for Gatekeeper Cloud (DRAFT - untested).

Place this file at repo root as api/index.py, add vercel.json beside it,
and add mangum to requirements.txt. Vercel runs it as a Python serverless
function; no card is needed on the Hobby plan.

Caveats for the build team to verify on a test deploy:
- Runs are written to /tmp (GATEKEEPER_RUNS_DIR) because the serverless
  filesystem is read-only except /tmp, and /tmp is per-instance ephemeral:
  GET /api/runs/{id} may 404 if a later request lands on another instance.
  The run verdict + inline trace in the POST /api/run response still work.
- Add `mangum==0.19.0` to requirements.txt (or api/requirements.txt).
- Keep stub mode: no secrets needed for the demo.
"""
import os
import sys

os.environ.setdefault("GATEKEEPER_RUNS_DIR", "/tmp/gatekeeper-runs")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mangum import Mangum  # noqa: E402

from gatekeeper_cloud.main import app  # noqa: E402

handler = Mangum(app, lifespan="off")
