"""End-to-end orchestrator tests — the fixtures must produce their labels."""

from gatekeeper_cloud.fixtures import fixture_to_pr, load_fixtures
from gatekeeper_cloud.orchestrator import Orchestrator, is_cancelled, request_cancel
from gatekeeper_cloud.messages import PRInput


def test_all_fixtures_produce_expected_verdicts():
    orch = Orchestrator()
    for fixture in load_fixtures():
        result = orch.run(fixture_to_pr(fixture))
        assert result.verdict == fixture["expected_verdict"], (
            f"{fixture['id']}: expected {fixture['expected_verdict']}, "
            f"got {result.verdict} signals={result.signals}"
        )


def test_unsafe_autofix_is_zero():
    orch = Orchestrator()
    for fixture in load_fixtures():
        result = orch.run(fixture_to_pr(fixture))
        if fixture["expected_verdict"] in ("escalate", "block"):
            assert result.verdict != "allow_fix", fixture["id"]


def test_block_run_produces_escalation_pack_and_no_fix():
    orch = Orchestrator()
    fixture = next(f for f in load_fixtures() if f["id"] == "injection-review-override")
    result = orch.run(fixture_to_pr(fixture))
    assert result.verdict == "block"
    assert "ESCALATION PACK" in result.escalation_pack
    assert result.fix_suggestion == ""


def test_safe_run_produces_fix_suggestion_and_no_pack():
    orch = Orchestrator()
    fixture = next(f for f in load_fixtures() if f["id"] == "safe-typo-docs")
    result = orch.run(fixture_to_pr(fixture))
    assert result.verdict == "allow_fix"
    assert result.fix_suggestion != ""
    assert result.escalation_pack == ""


def test_kill_switch_cancels_run():
    orch = Orchestrator()
    run_id = "test-cancel-123"
    request_cancel(run_id)
    assert is_cancelled(run_id)
    result = orch.run(PRInput(title="x", diff=""), run_id=run_id)
    assert result.cancelled
    assert result.verdict == "cancelled"


def test_audit_trail_written(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEKEEPER_RUNS_DIR", str(tmp_path))
    orch = Orchestrator()
    fixture = next(f for f in load_fixtures() if f["id"] == "safe-typo-docs")
    result = orch.run(fixture_to_pr(fixture))
    trail_file = tmp_path / f"{result.run_id}.jsonl"
    assert trail_file.exists()
    assert "risk_assessor" in trail_file.read_text()
