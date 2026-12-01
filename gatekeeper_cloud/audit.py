"""Audit trail — JSONL per run + durable SQLite/Upstash mirror.

Every agent step is written to ``<GATEKEEPER_RUNS_DIR>/<run_id>.jsonl`` AND
mirrored into the pluggable durable RunStore (SQLite locally/Docker, plus
Upstash Redis REST when configured in serverless deployments).
Nothing secret is ever written here: secret findings record kind + line
number only, never the value.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid

from .messages import AgentStep
from .store import get_store


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


# Run ids are server-generated hex (or safe client-supplied ids). Reject anything
# else so a crafted id can never escape the runs directory (../ traversal).
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def runs_dir() -> str:
    return os.environ.get("GATEKEEPER_RUNS_DIR", "./runs")


class AuditTrail:
    def __init__(self, run_id: str) -> None:
        if not _RUN_ID_RE.match(run_id):
            raise ValueError(f"invalid run id: {run_id!r}")
        self.run_id = run_id
        self.path = os.path.join(runs_dir(), f"{run_id}.jsonl")
        os.makedirs(runs_dir(), exist_ok=True)

    def record(self, step: AgentStep) -> None:
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        line = {
            "ts": ts,
            "run_id": self.run_id,
            "agent": step.agent,
            "event": step.event,
            "detail": step.detail,
        }
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")
        try:
            get_store().append_event(self.run_id, step, ts=ts)
        except Exception:
            pass

    def read(self) -> list[dict]:
        if os.path.exists(self.path):
            out = []
            with open(self.path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        out.append(json.loads(line))
            if out:
                return out
        try:
            return get_store().get_events(self.run_id)
        except Exception:
            return []
