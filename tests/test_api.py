"""Tests for the new API surface (main.py): pr_url runs, whitespace 400,
mode passthrough + fail-closed live mode, GitHub webhook, async runs +
SSE stream + live kill switch, recent runs, policy viewer, store round-trip.
"""

import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

import gatekeeper_cloud.main as main_mod
from gatekeeper_cloud.main import app
from gatekeeper_cloud.messages import PRInput
from gatekeeper_cloud.store import get_store

client = TestClient(app)


def _sig(secret: str, payload: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


# --- pr_url runs ------------------------------------------------------------

def test_run_rejects_bad_pr_url():
    resp = client.post("/api/run", json={"pr_url": "https://evil.com/o/r/pull/1"})
    assert resp.status_code == 400


def test_run_accepts_pr_url_with_mocked_fetch(monkeypatch):
    def fake_fetch(url, mode="auto", max_diff_bytes=1_000_000):
        return PRInput(
            title="Fix typo in README",
            diff=("diff --git a/README.md b/README.md\n--- a/README.md\n"
                  "+++ b/README.md\n@@ -1 +1 @@\n-See the documenation.\n+See the documentation.\n"),
            source="github:o/r#42",
            pr_url=url,
            mode=mode,
            ci_checks=[{"source": "check_run", "name": "ci",
                        "status": "completed", "conclusion": "success"}],
        )
    monkeypatch.setattr(main_mod, "fetch_github_pr", fake_fetch)
    resp = client.post("/api/run", json={"pr_url": "https://github.com/o/r/pull/42"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "allow_fix"
    assert body["source"] == "github:o/r#42"
    assert body["ci_status"]["checks"][0]["conclusion"] == "success"


def test_run_rejects_whitespace_only_diff():
    resp = client.post("/api/run", json={"title": "blank", "diff": "   \n  "})
    assert resp.status_code == 400


def test_run_rejects_bad_mode():
    resp = client.post("/api/run", json={"fixture_id": "safe-typo-docs", "mode": "turbo"})
    assert resp.status_code == 400


def test_live_mode_without_key_escalates_fail_closed(monkeypatch):
    # Live LLM explicitly requested, no key anywhere: an ALLOW_FIX candidate
    # must escalate (llm_unavailable), never silently stay allow_fix.
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("GATEKEEPER_LLM_MODE", raising=False)
    resp = client.post("/api/run", json={"fixture_id": "safe-typo-docs", "mode": "live"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "escalate"
    assert "llm_unavailable" in body["signals"]


# --- GitHub webhook -----------------------------------------------------------

def test_webhook_requires_secret(monkeypatch):
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    resp = client.post("/webhooks/github", content=b"{}", headers={"X-GitHub-Event": "ping"})
    assert resp.status_code == 503


def test_webhook_rejects_bad_signature(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
    payload = b'{"action":"opened"}'
    resp = client.post("/webhooks/github", content=payload, headers={
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": "sha256=deadbeef",
    })
    assert resp.status_code == 401


def test_webhook_ping_ok(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
    payload = b'{"zen":"hi"}'
    resp = client.post("/webhooks/github", content=payload, headers={
        "X-GitHub-Event": "ping",
        "X-Hub-Signature-256": _sig("s3cret", payload),
    })
    assert resp.status_code == 200
    assert resp.json()["event"] == "ping"


def test_webhook_ignores_non_pr_events(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
    payload = b'{"action":"created"}'
    resp = client.post("/webhooks/github", content=payload, headers={
        "X-GitHub-Event": "issue_comment",
        "X-Hub-Signature-256": _sig("s3cret", payload),
    })
    assert resp.status_code == 200
    assert resp.json()["status"] == "ignored"


def test_webhook_pr_opened_runs_pipeline(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
    monkeypatch.delenv("GATEKEEPER_WEBHOOK_COMMENT", raising=False)

    def fake_fetch(url, mode="auto", max_diff_bytes=1_000_000):
        return PRInput(
            title="Fix typo in README",
            diff=("diff --git a/README.md b/README.md\n--- a/README.md\n"
                  "+++ b/README.md\n@@ -1 +1 @@\n-See the documenation.\n+See the documentation.\n"),
            source="github:o/r#42",
            pr_url=url,
            mode=mode,
        )
    monkeypatch.setattr(main_mod, "fetch_github_pr", fake_fetch)
    payload = json.dumps({
        "action": "opened",
        "pull_request": {"html_url": "https://github.com/o/r/pull/42"},
    }).encode()
    resp = client.post("/webhooks/github", content=payload, headers={
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": _sig("s3cret", payload),
        "Content-Type": "application/json",
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "allow_fix"
    assert body["pr_url"] == "https://github.com/o/r/pull/42"


# --- async runs + SSE + live kill switch ---------------------------------------

def test_async_start_and_stream_fast_run(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    start = client.post("/api/runs/start", json={"fixture_id": "safe-typo-docs"})
    assert start.status_code == 200
    run_id = start.json()["run_id"]
    assert start.json()["status"] == "running"
    with client.stream("GET", f"/api/runs/{run_id}/stream") as resp:
        assert resp.status_code == 200
        text = resp.read().decode()
    assert '"event": "done"' in text
    rec = client.get(f"/api/runs/{run_id}").json()
    assert rec["status"] == "completed"
    assert rec["result"]["verdict"] == "allow_fix"


def test_async_kill_switch_cancels_slow_run_mid_flight(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    start = client.post("/api/runs/start", json={"fixture_id": "slow-kill-switch-demo"})
    assert start.status_code == 200
    run_id = start.json()["run_id"]
    time.sleep(1.0)  # let the 12 s test run get in flight
    cancel = client.post(f"/api/runs/{run_id}/cancel")
    assert cancel.status_code == 200
    assert cancel.json()["known_run"] is True
    deadline = time.monotonic() + 10
    status = None
    while time.monotonic() < deadline:
        rec = client.get(f"/api/runs/{run_id}").json()
        status = rec.get("status")
        if status == "cancelled":
            break
        time.sleep(0.25)
    assert status == "cancelled", f"run never cancelled (status={status})"
    assert rec["result"]["verdict"] == "cancelled"


def test_eager_cancel_flips_running_record_on_read(tmp_path, monkeypatch):
    """Argon round-5 fix: a headless REST poller must see 'cancelled' at once
    after the kill switch is set — even when NO worker thread ever wakes
    (on Vercel serverless the frozen worker took ~13-14 s to notice)."""
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    store = get_store()
    run_id = "eager-cancel-test-1"
    store.mark_running(run_id, "slow test", "test:eager")
    assert store.get_run(run_id)["status"] == "running"
    store.mark_cancelled(run_id)
    t0 = time.monotonic()
    rec = store.get_run(run_id)
    assert time.monotonic() - t0 < 2.0
    assert rec["status"] == "cancelled"
    assert rec["result"]["verdict"] == "cancelled"
    # Idempotent: a second read stays cancelled, and the audit trail records it.
    assert store.get_run(run_id)["status"] == "cancelled"
    events = store.get_events(run_id)
    assert any(e["event"] == "cancelled_eager" for e in events)


def test_eager_cancel_leaves_uncancelled_running_alone(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    store = get_store()
    run_id = "eager-cancel-test-2"
    store.mark_running(run_id, "slow test", "test:eager")
    assert store.get_run(run_id)["status"] == "running"
    assert store.get_run(run_id)["status"] == "running"
    assert store.get_run(run_id)["status"] == "running"


def test_eager_cancel_visible_via_api_first_poll(tmp_path, monkeypatch):
    """End-to-end: cancel a run that has NO worker thread at all (it was only
    marked running in the store); the FIRST GET already reports cancelled.
    Deliberately starts no slow-run thread, so no worker can linger into
    later tests."""
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    store = get_store()
    run_id = "eager-cancel-api-test-1"
    store.mark_running(run_id, "slow test", "test:eager")
    cancel = client.post(f"/api/runs/{run_id}/cancel")
    assert cancel.status_code == 200
    assert cancel.json()["cancelled"] is True
    assert cancel.json()["known_run"] is True
    rec = client.get(f"/api/runs/{run_id}").json()
    assert rec["status"] == "cancelled", f"first poll after cancel: {rec.get('status')}"
    assert rec["result"]["verdict"] == "cancelled"


def test_stream_unknown_run_404s():
    resp = client.get("/api/runs/doesnotexist123/stream")
    assert resp.status_code == 404


def test_recent_runs_lists_completed_run(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    run = client.post("/api/run", json={"fixture_id": "safe-typo-docs"})
    assert run.status_code == 200
    run_id = run.json()["run_id"]
    recent = client.get("/api/runs?limit=5").json()
    assert any(r["run_id"] == run_id for r in recent)
    assert recent[0]["verdict"] == "allow_fix"


def test_run_trail_reads_from_store(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    run = client.post("/api/run", json={"fixture_id": "safe-typo-docs"})
    run_id = run.json()["run_id"]
    trail = client.get(f"/api/runs/{run_id}").json()
    assert trail["status"] == "completed"
    assert trail["result"]["run_id"] == run_id


# --- policy viewer ------------------------------------------------------------

def test_policy_endpoint_exposes_enforced_policy():
    resp = client.get("/api/policy")
    assert resp.status_code == 200
    body = resp.json()
    assert "typo" in body["autofix_allowlist"]
    assert body["autofix_limits"]["max_changed_lines"] == 50
    assert "policy_gate_veto" in body["always_block"]


# --- durable store round-trip ---------------------------------------------------

def test_store_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    store = get_store()
    run = client.post("/api/run", json={"fixture_id": "safe-typo-docs"})
    run_id = run.json()["run_id"]
    rec = store.get_run(run_id)
    assert rec is not None
    assert rec["verdict"] == "allow_fix"
    assert store.get_events(run_id), "audit events persisted"
    store.mark_cancelled(run_id)
    assert store.is_cancelled(run_id)
    recent = store.list_recent_runs(limit=5)
    assert any(r["run_id"] == run_id for r in recent)


# --- dashboard wiring -------------------------------------------------------------

def test_dashboard_has_new_controls():
    from gatekeeper_cloud.main import DASHBOARD_HTML
    for snippet in (
        "prurl", "mode-sel", "slow-kill-switch-demo", "EventSource",
        "KILL SWITCH", "/api/policy", "/api/runs",
    ):
        assert snippet in DASHBOARD_HTML, snippet
