"""JSONL audit trail — one file per run, one line per agent step.

Hosted demo data is ephemeral (re-seeded fixture runs at boot); the trail
is the evidence a human reviewer replays. Nothing secret is ever written
here: secret findings record kind + line number only, never the value.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid

from .messages import AgentStep


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


# Run ids are server-generated hex. Reject anything else so a crafted id
# can never escape the runs directory (../ traversal) via the API.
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
        line = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_id": self.run_id,
            "agent": step.agent,
            "event": step.event,
            "detail": step.detail,
        }
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")

    def read(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out
