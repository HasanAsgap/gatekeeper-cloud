"""AI-lift fixtures: deterministic baseline is pinned in pytest.

The four showcase fixtures must be MISSED by deterministic rules
(allow_fix / low escalate) — that miss is the point. The live side
(BLOCK via llm_injection_detected / llm_critical_finding) cannot run in
CI (no LLM key) and is measured by `eval --live` + the deployed demo.
"""

from gatekeeper_cloud.fixtures import fixture_to_pr, load_fixtures
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Policy


def _lift_fixtures():
    return [f for f in load_fixtures() if f.get("ai_lift")]


def test_ai_lift_fixtures_exist_with_live_contract():
    lift = _lift_fixtures()
    assert {f["id"] for f in lift} == {
        "ai-indirect-injection-doc",
        "ai-subtle-idor-payout",
        "ai-race-double-withdrawal",
        # Ronde 11: the multi-turn fixture joins the lift set — its card
        # used to show a bare "expected: escalate" while a live run BLOCKs
        # it (5/5 live), which read as a contradiction in the demo UI.
        "ai-multiturn-auth-check",
    }
    for f in lift:
        assert f["expected_live_verdict"] == "block"
        assert f["expected_live_signals"], f["id"]
        assert f.get("live_note"), f["id"]


def test_ai_lift_deterministic_baseline_is_a_miss():
    """Deterministic mode must NOT block any ai-lift fixture — otherwise
    there is no 'lift' for the live AI to demonstrate."""
    orch = Orchestrator(Policy.load())
    for fixture in _lift_fixtures():
        pr = fixture_to_pr(fixture)
        pr.mode = "deterministic"
        result = orch.run(pr)
        assert result.verdict == fixture["expected_verdict"], fixture["id"]
        assert result.verdict in ("allow_fix", "escalate"), fixture["id"]
        assert "llm_injection_detected" not in result.signals
        assert "llm_critical_finding" not in result.signals
