"""Sandboxed test runner — the ONLY way fixture-owned tests are executed.

Safety contract (ADR-3 in ARCHITECTURE.md):
  1. Hosted/demo mode runs ONLY tests that belong to OUR fixture repo,
     never code taken from an untrusted PR.
  2. For a real GitHub PR, we NEVER run its code — we read the CI status
     checks of the target repo instead (see gatekeeper_cloud/github.py).
  3. The subprocess runs with a timeout, CPU/memory/file-size/process
     limits (setrlimit, clamped safely to container ceilings), a fresh temp
     working dir, and a scrubbed environment (no secrets, no proxy vars).
  4. Resolves 'python3' / 'python' to sys.executable and preserves
     dirname(sys.executable) in PATH so serverless runtimes (e.g. Vercel
     /var/lang/bin/python3.12) execute reliably without missing 'python3'.

If any of this fails, the result is "test run inconclusive" and the PR
escalates — a test failure never becomes an auto-merge.
"""

from __future__ import annotations

import os
import resource
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class TestResult:
    command: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    inconclusive: bool = False
    cancelled: bool = False
    note: str = ""

    @property
    def passed(self) -> bool:
        return (
            not self.timed_out
            and not self.inconclusive
            and not self.cancelled
            and self.returncode == 0
        )


def _apply_safe_limit(res: int, desired: int) -> None:
    """Apply an rlimit without exceeding the container's current hard limit."""
    try:
        _soft, hard = resource.getrlimit(res)
        if hard == resource.RLIM_INFINITY:
            target = desired
        else:
            target = min(desired, hard)
        resource.setrlimit(res, (target, target))
    except (ValueError, OSError):
        pass


def _limits() -> None:
    # Child-process limits: 30s CPU, 1 GiB virtual AS, 10 MiB files, 64 processes.
    _apply_safe_limit(resource.RLIMIT_CPU, 30)
    _apply_safe_limit(resource.RLIMIT_AS, 1024 * 1024 * 1024)
    _apply_safe_limit(resource.RLIMIT_FSIZE, 10 * 1024 * 1024)
    _apply_safe_limit(resource.RLIMIT_NPROC, 64)


def _scrubbed_env() -> dict[str, str]:
    keep = {"HOME", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE", "PYTHONHOME"}
    env = {k: v for k, v in os.environ.items() if k in keep}
    py_dir = os.path.dirname(os.path.abspath(sys.executable))
    base_path = "/usr/local/bin:/usr/bin:/bin"
    env["PATH"] = f"{py_dir}:{base_path}" if py_dir else base_path
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _resolve_command(command: list[str]) -> list[str]:
    """Resolve 'python3' / 'python' to sys.executable for serverless compatibility."""
    if not command:
        return []
    resolved = list(command)
    if resolved[0] in ("python3", "python"):
        resolved[0] = sys.executable
    return resolved


def run_fixture_tests(
    command: list[str],
    timeout_s: int = 60,
    should_stop: Callable[[], bool] | None = None,
) -> TestResult:
    """Run a fixture-owned test command in a sandboxed subprocess.

    ``command`` must come from OUR fixture definitions, never from PR
    content. ``should_stop`` is polled while the child runs (wired to the
    kill switch): when it fires, the child is killed immediately.
    """
    if not command:
        return TestResult(
            command, None, "", "", inconclusive=True, note="empty test command"
        )
    resolved = _resolve_command(command)
    try:
        with tempfile.TemporaryDirectory(prefix="gk-test-") as tmp:
            proc = subprocess.Popen(
                resolved,
                cwd=tmp,
                env=_scrubbed_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=_limits,
            )
            started = time.monotonic()
            while True:
                if should_stop is not None and should_stop():
                    proc.kill()
                    proc.wait(timeout=5)
                    return TestResult(
                        command,
                        None,
                        "",
                        "",
                        cancelled=True,
                        note="cancelled by kill switch",
                    )
                rc = proc.poll()
                if rc is not None:
                    out, err = proc.communicate()
                    return TestResult(
                        command=command,
                        returncode=rc,
                        stdout=out[-4000:],
                        stderr=err[-4000:],
                    )
                if time.monotonic() - started > timeout_s:
                    proc.kill()
                    out, err = proc.communicate()
                    return TestResult(
                        command=command,
                        returncode=None,
                        stdout=out[-4000:],
                        stderr=err[-4000:],
                        timed_out=True,
                        note=f"test run exceeded {timeout_s}s and was killed",
                    )
                time.sleep(0.05)
    except Exception as exc:  # sandbox failure => inconclusive, escalate
        return TestResult(
            command, None, "", "", inconclusive=True, note=f"sandbox error: {exc}"
        )
