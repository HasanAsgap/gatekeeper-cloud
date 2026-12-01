"""Day-2 hardening tests — failure modes found in the Day-2 review.

Each test pins a specific fix:
  - policy floor: a lone destructive pattern / protected path / failing
    test run always escalates (never auto-fix), even under threshold.
  - kill switch: a run stuck in a slow test is killed mid-run, not after
    the test timeout.
  - oversized / malformed / empty diffs never crash or hang the pipeline.
  - Safe-Fixer gate sees the REAL diff size (was hardcoded 10 lines / 1 file).
  - live LLM mode without a key never claims to be live (badge honesty).
  - run ids are validated (no audit-trail path traversal).
  - dashboard escapes pasted text (no XSS via a crafted PR title).
"""

import threading
import time
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient

from gatekeeper_cloud.audit import AuditTrail
from gatekeeper_cloud.llm import summarise
from gatekeeper_cloud.main import DASHBOARD_HTML, app
from gatekeeper_cloud.messages import PRInput
from gatekeeper_cloud.orchestrator import Orchestrator, request_cancel
from gatekeeper_cloud.policy import Policy, PolicyDecision, Signal, Verdict
from gatekeeper_cloud.tools.testrun import run_fixture_tests

client = TestClient(app)


# --- policy floor -------------------------------------------------------

def test_policy_floor_lone_destructive_pattern_escalates():
    policy = Policy.load()
    decision = policy.score([Signal("destructive_pattern", "rm -rf in added code")])
    assert decision.risk_score == 35  # still under the 40 threshold...
    assert decision.verdict is Verdict.ESCALATE  # ...but the floor escalates


def test_policy_floor_lone_protected_path_escalates():
    policy = Policy.load()
    decision = policy.score([Signal("protected_path_touched", "touches Dockerfile")])
    assert decision.risk_score == 30
    assert decision.verdict is Verdict.ESCALATE


def test_policy_floor_lone_test_failure_escalates():
    policy = Policy.load()
    decision = policy.score([Signal("test_failure", "2 tests failed")])
    assert decision.risk_score == 25
    assert decision.verdict is Verdict.ESCALATE


# --- kill switch ---------------------------------------------------------

def test_sandbox_killed_by_should_stop():
    started = time.monotonic()
    result = run_fixture_tests(
        ["python3", "-c", "import time; time.sleep(30)"],
        timeout_s=60,
        should_stop=lambda: time.monotonic() - started > 0.5,
    )
    elapsed = time.monotonic() - started
    assert result.cancelled
    assert not result.passed
    assert "kill switch" in result.note
    assert elapsed < 10, f"cancel took {elapsed:.1f}s"


def test_kill_switch_stops_slow_test_run(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    orch = Orchestrator()
    run_id = "test-slow-cancel-" + uuid.uuid4().hex[:8]
    pr = PRInput(
        title="slow fixture",
        diff=("diff --git a/README.md b/README.md\n--- a/README.md\n"
              "+++ b/README.md\n@@ -1 +1 @@\n-Hello wrld\n+Hello world\n"),
        source="pasted",
        test_command=["python3", "-c", "import time; time.sleep(30)"],
    )
    results: dict = {}

    def _run():
        results["r"] = orch.run(pr, run_id=run_id)

    thread = threading.Thread(target=_run)
    thread.start()
    time.sleep(1.5)
    request_cancel(run_id)
    thread.join(timeout=10)
    assert not thread.is_alive(), "run did not stop after kill switch"
    result = results["r"]
    assert result.cancelled
    assert result.verdict == "cancelled"
    assert result.duration_ms < 15_000, f"took {result.duration_ms}ms"
    assert any(s.event == "cancelled" for s in result.trace)


# --- hostile / degenerate input ------------------------------------------

def test_malformed_diff_does_not_crash():
    orch = Orchestrator()
    garbage = "this is not a diff at all\n+random line\n-removed\n@@ nonsense @@\n"
    result = orch.run(PRInput(title="garbage", diff=garbage))
    assert result.verdict in ("allow_fix", "escalate", "block")
    assert result.trace


def test_huge_diff_is_capped_and_fast():
    orch = Orchestrator()
    big = "diff --git a/big.txt b/big.txt\n" + "+filler line\n" * 1_000_000
    assert len(big) > 10_000_000  # ~13 MB pasted diff
    started = time.monotonic()
    result = orch.run(PRInput(title="huge", diff=big))
    elapsed = time.monotonic() - started
    assert elapsed < 10, f"huge diff took {elapsed:.1f}s"
    assert result.verdict == "escalate"  # diff_too_large after truncation
    assert any(s.event == "diff_truncated" for s in result.trace)


def test_empty_diff_completes():
    orch = Orchestrator()
    result = orch.run(PRInput(title="empty", diff=""))
    assert result.verdict == "allow_fix"
    assert result.risk_score == 0


# --- Safe-Fixer gate sees real numbers ------------------------------------

def test_gate_uses_real_diff_size_not_hardcoded():
    orch = Orchestrator()
    lines = "\n".join(f"+line {i} of the rewritten readme" for i in range(100))
    diff = ("diff --git a/README.md b/README.md\n--- a/README.md\n"
            "+++ b/README.md\n@@ -1 +1 @@\n" + lines + "\n")
    result = orch.run(PRInput(title="Rewrite readme", diff=diff))
    # 100 changed lines is over the 50-line autofix limit, so the gate must
    # deny (the old code hardcoded 10 lines and approved it). Per the
    # fail-closed contract (Neon judge review, P0), a PolicyGate denial on
    # an ALLOW_FIX candidate upgrades the verdict to ESCALATE — the patch is
    # too big to verify as a trivial autofix, so a human decides.
    assert result.verdict == "escalate"
    assert result.fix_suggestion == ""
    assert "policy_gate_denied" in result.signals
    assert any(s.event == "gate_denied" for s in result.trace)


# --- live LLM mode wiring (no real key, no real network) -------------------

def _live_env(monkeypatch, key: str | None = None):
    monkeypatch.setenv("GATEKEEPER_LLM_MODE", "live")
    monkeypatch.setenv("GATEKEEPER_LLM_MODEL", "claude-sonnet-4-5")
    if key is None:
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    else:
        monkeypatch.setenv("ANTHROPIC_API_KEY", key)


def test_live_mode_without_key_falls_back_to_stub(monkeypatch):
    _live_env(monkeypatch)
    decision = PolicyDecision(verdict=Verdict.ALLOW_FIX, risk_score=0, reasons=[])
    text, mode = summarise("some PR", decision)
    assert "deterministic stub" in text
    assert mode == "LLM: live requested, stub fallback"


def test_healthz_badge_never_claims_live_without_key(monkeypatch):
    _live_env(monkeypatch)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert "live (" not in resp.json()["llm_mode"]
    assert "stub fallback" in resp.json()["llm_mode"]


def test_live_mode_falls_back_when_api_errors(monkeypatch):
    _live_env(monkeypatch, key="sk-test-fake-key")

    def _boom(*args, **kwargs):
        raise httpx.ConnectError("no network", request=None)

    monkeypatch.setattr("httpx.post", _boom)
    decision = PolicyDecision(verdict=Verdict.ALLOW_FIX, risk_score=0, reasons=[])
    text, mode = summarise("some PR", decision)
    assert "deterministic stub" in text
    assert mode == "LLM: live requested, stub fallback"


def test_live_mode_returns_live_text_when_api_works(monkeypatch):
    _live_env(monkeypatch, key="sk-test-fake-key")

    class _FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"content": [{"type": "text", "text": "Rephrased by the model."}]}

    monkeypatch.setattr("httpx.post", lambda *a, **k: _FakeResp())
    decision = PolicyDecision(verdict=Verdict.ALLOW_FIX, risk_score=0, reasons=[])
    text, mode = summarise("some PR", decision)
    assert text == "Rephrased by the model."
    assert mode == "LLM: live (claude-sonnet-4-5)"


# --- run-id validation / cancel honesty ------------------------------------

def test_audit_trail_rejects_traversal_id():
    with pytest.raises(ValueError):
        AuditTrail("../../etc/passwd")


def test_run_trail_rejects_bad_id():
    resp = client.get("/api/runs/bad$id!")
    assert resp.status_code == 400


def test_cancel_unknown_run_reports_known_run_false():
    resp = client.post("/api/runs/doesnotexist123/cancel")
    assert resp.status_code == 200
    body = resp.json()
    assert body["cancelled"] is True
    assert body["known_run"] is False


def test_cancel_known_run_reports_known_run_true(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    run = client.post("/api/run", json={"fixture_id": "safe-typo-docs"})
    assert run.status_code == 200
    run_id = run.json()["run_id"]
    resp = client.post(f"/api/runs/{run_id}/cancel")
    assert resp.status_code == 200
    assert resp.json()["known_run"] is True


# --- dashboard escaping ----------------------------------------------------

def test_dashboard_escapes_user_text():
    assert "function esc(" in DASHBOARD_HTML
    for snippet in ("esc(f.title)", "esc(j.summary)", "esc(r)",
                    "esc(j.fix_suggestion)", "esc(j.escalation_pack)"):
        assert snippet in DASHBOARD_HTML, snippet
