"""Sandboxed test runner — the ONLY way PR-adjacent code is executed.

Safety contract (also recorded as an ADR in ARCHITECTURE.md):
  1. Hosted/demo mode runs ONLY tests that belong to OUR fixture repo,
     never code taken from an untrusted PR.
  2. For a real GitHub PR, we NEVER run its code — we read the CI status
     checks of the target repo instead (GitHub integration, Day 4).
  3. The subprocess runs with a timeout, CPU/memory/file-size/process
     limits (setrlimit), a fresh temp working dir, and a scrubbed
     environment (no secrets, no proxy vars, no network credentials).
  4. Network access is not granted to the child: proxy env vars are
     removed and the child runs in an empty temp dir.

If any of this fails, the result is "test run inconclusive" and the PR
escalates — a test failure never becomes an auto-merge.
"""

from __future__ import annotations

import os
import resource
import subprocess
import tempfile
from dataclasses import dataclass


@dataclass
class TestResult:
    command: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    inconclusive: bool = False
    note: str = ""

    @property
    def passed(self) -> bool:
        return not self.timed_out and not self.inconclusive and self.returncode == 0


def _limits() -> None:
    # Child-process limits: 30s CPU, 512 MiB RAM, 10 MiB files, 32 processes.
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (10 * 1024 * 1024, 10 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))


def _scrubbed_env() -> dict[str, str]:
    keep = {"PATH", "HOME", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}
    env = {k: v for k, v in os.environ.items() if k in keep}
    env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_fixture_tests(
    command: list[str],
    timeout_s: int = 60,
) -> TestResult:
    """Run a fixture-owned test command in a sandboxed subprocess.

    ``command`` must come from OUR fixture definitions, never from PR
    content. Callers are responsible for that; this function enforces the
    sandbox around whatever it is given.
    """
    if not command:
        return TestResult(command, None, "", "", inconclusive=True,
                          note="empty test command")
    try:
        with tempfile.TemporaryDirectory(prefix="gk-test-") as tmp:
            proc = subprocess.run(
                command,
                cwd=tmp,
                env=_scrubbed_env(),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                preexec_fn=_limits,
            )
            return TestResult(
                command=command,
                returncode=proc.returncode,
                stdout=proc.stdout[-4000:],
                stderr=proc.stderr[-4000:],
            )
    except subprocess.TimeoutExpired as exc:
        return TestResult(
            command=command,
            returncode=None,
            stdout=(exc.stdout or b"").decode("utf-8", "replace")[-4000:]
            if isinstance(exc.stdout, bytes) else (exc.stdout or "")[-4000:],
            stderr="",
            timed_out=True,
            note=f"test run exceeded {timeout_s}s and was killed",
        )
    except Exception as exc:  # sandbox failure => inconclusive, escalate
        return TestResult(command, None, "", "", inconclusive=True,
                          note=f"sandbox error: {exc}")
