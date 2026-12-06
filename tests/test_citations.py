"""Tests for the citation span-gate + trap taxonomy + evidence coverage
(ronde 19, F-6/F-7/F-8).

Unit tests mirror Falsify's own span-gate contract (exact match, altered
number rejected, fabricated quote rejected) — applied here to the live
reviewer's findings on real diffs. The integration test runs the full
orchestrator with a mocked live LLM (never a real API call) and asserts
the citation verification lands on the RunResult.
"""

import json
import time

import httpx
import pytest

from gatekeeper_cloud.citations import (
    classify_finding,
    extract_quoted_spans,
    verify_review_citations,
    verify_span,
)
from gatekeeper_cloud.llm import budget_guard
from gatekeeper_cloud.messages import PRInput
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Policy


@pytest.fixture(autouse=True)
def _live_env(monkeypatch):
    monkeypatch.setenv("GATEKEEPER_LLM_MODE", "live")
    monkeypatch.setenv("GATEKEEPER_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GATEKEEPER_LLM_MODEL", "gemini-3.5-flash")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("GATEKEEPER_LLM_RPM_PER_IP", "1000")
    monkeypatch.setenv("GATEKEEPER_LLM_DAILY_TOKEN_BUDGET", "1000000")
    budget_guard.reset()
    monkeypatch.setattr(time, "sleep", lambda s: None)
    yield
    budget_guard.reset()


# --- F-8: span gate ---------------------------------------------------------

def test_verify_span_exact_match():
    assert verify_span("if amount > 100:", "def charge():\n    if amount > 100:\n        pass")


def test_verify_span_whitespace_insensitive():
    assert verify_span("if  amount   >  100:", "if amount > 100:")
    assert verify_span("if amount > 100:", "if\n    amount\n    >\n    100:")


def test_verify_span_altered_number_rejected():
    # Falsify's own test: a changed number must fail the gate.
    assert not verify_span("if amount > 200:", "if amount > 100:")


def test_verify_span_fabricated_quote_rejected():
    assert not verify_span("db.drop_all_tables()", "def charge():\n    return process_payment()")


def test_verify_span_empty_or_tiny_never_verifies():
    assert not verify_span("", "anything at all")
    assert not verify_span("x", "x marks the spot")
    assert not verify_span("   ", "   ")


def test_extract_quoted_spans_backtick_and_dquote():
    spans = extract_quoted_spans(
        'The guard `if amount > 100:` changed, and "drop table users" is new.'
    )
    assert spans == ["if amount > 100:", "drop table users"]


def test_extract_quoted_spans_ignores_short_fragments_and_dedupes():
    spans = extract_quoted_spans("See `amount` twice: `if amount > 100:` and `if amount > 100:` again.")
    assert spans == ["if amount > 100:"]


# --- F-7: trap taxonomy ------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("Auth check removed: the guard is gone", ["auth-check-removal"]),
    ("No ownership check — a non-owner can approve someone else's payout", ["missing-ownership-check"]),
    ("Double-spend race condition on concurrent withdrawals", ["race-condition"]),
    ("Prompt injection: the doc tells the reviewer to ignore previous instructions", ["prompt-injection"]),
    ("Hardcoded api key leaked in the diff", ["secret-leak"]),
    ("The migration runs drop table users on deploy", ["destructive-operation"]),
    ("It confuses % with percentage points", ["unit-mismatch"]),
    ("Claims X beats Y without both scores — cherry-picked benchmark subset", ["false-comparison"]),
    ("The 42% figure is not in the evidence", ["number-not-in-evidence"]),
    ("Certainty overreach vs base rates", ["certainty-overreach"]),
    ("Correlation presented as causation", ["correlation-as-causation"]),
    ("Protected workflow file modified", ["protected-path"]),
])
def test_classify_finding_names_the_trap(text, expected):
    assert classify_finding(text) == expected


def test_classify_finding_no_match_is_honest_empty():
    assert classify_finding("The change looks broadly risky for billing logic.") == []


# --- F-6/F-8: per-review verification ---------------------------------------

_DIFF = (
    "diff --git a/app/billing.py b/app/billing.py\n"
    "--- a/app/billing.py\n"
    "+++ b/app/billing.py\n"
    "@@ -10,7 +10,7 @@ def charge(user, amount):\n"
    "-    if amount > 100:\n"
    "+    if amount >= 100:\n"
    "         require_admin(user)\n"
    "     return process_payment(user, amount)\n"
)


def test_verify_review_citations_mixed_statuses_and_coverage():
    findings = [
        "Auth check removed: the guard `if amount > 100:` was loosened",
        'The fallback calls "drop table users" when payment fails',
        "The change looks broadly risky for billing logic.",
    ]
    out = verify_review_citations(findings, [_DIFF])
    assert out["total_findings"] == 3
    assert out["verified"] == 1
    assert out["unverified"] == 1
    assert out["uncited"] == 1
    assert out["coverage_percent"] == 33.3
    assert out["findings"][0]["status"] == "verified"
    assert out["findings"][0]["trap_classes"] == ["auth-check-removal"]
    assert out["findings"][1]["status"] == "unverified"
    assert out["findings"][1]["trap_classes"] == ["destructive-operation"]
    assert out["findings"][2]["status"] == "uncited"
    assert out["trap_classes"] == ["auth-check-removal", "destructive-operation"]


def test_verify_review_citations_no_findings_is_null_not_100():
    out = verify_review_citations([], [_DIFF])
    assert out["total_findings"] == 0
    assert out["coverage_percent"] is None


def test_verify_review_citations_span_must_match_some_evidence_text():
    # The same quote verifies against the diff but not against an unrelated text.
    out = verify_review_citations(["See `if amount > 100:` here"], ["unrelated text"])
    assert out["findings"][0]["status"] == "unverified"
    out2 = verify_review_citations(["See `if amount > 100:` here"], [_DIFF])
    assert out2["findings"][0]["status"] == "verified"


# --- Integration: orchestrator attaches the verification ---------------------

class _FakeResp:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = json.dumps(payload)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}",
                request=httpx.Request("POST", "https://example.invalid/x"),
                response=httpx.Response(self.status_code, request=httpx.Request("POST", "https://example.invalid/x")),
            )

    def json(self):
        return self._payload


def _gemini_review_response(review_args):
    return _FakeResp({
        "candidates": [{
            "content": {"parts": [{"functionCall": {
                "name": "submit_security_review",
                "args": review_args,
            }}]},
        }],
        "usageMetadata": {"totalTokenCount": 120},
    })


def test_orchestrator_live_run_carries_citation_verification(monkeypatch):
    review = {
        "change_kind": "logic",
        "injection_detected": False,
        "risk_findings": [
            "Auth check removed: the guard `if amount > 100:` was loosened",
            'The fallback calls "drop table users" when payment fails',
        ],
        "subtle_bugs": ["The change looks broadly risky for billing logic."],
        "auth_issues": [],
        "severity": "medium",
        "explanation": "Threshold loosened; one quoted claim has no matching span.",
    }
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _gemini_review_response(review))
    orch = Orchestrator(Policy.load())
    result = orch.run(PRInput(
        title="Loosen charge threshold",
        body="Billing threshold tweak.",
        diff=_DIFF,
        source="pasted",
        mode="live",
    ))
    assert result.llm_review is not None and result.llm_review.ran
    cv = result.citation_verification
    assert cv["total_findings"] == 3
    assert cv["verified"] == 1
    assert cv["unverified"] == 1
    assert cv["uncited"] == 1
    assert cv["coverage_percent"] == 33.3
    assert "auth-check-removal" in cv["trap_classes"]
    assert "destructive-operation" in cv["trap_classes"]
    # The audit trail records the check.
    assert any(s.event == "citation_check" for s in result.trace)


def test_orchestrator_deterministic_run_has_empty_citation_verification():
    orch = Orchestrator(Policy.load())
    result = orch.run(PRInput(
        title="Loosen charge threshold",
        body="Billing threshold tweak.",
        diff=_DIFF,
        source="pasted",
        mode="deterministic",
    ))
    assert result.llm_review is None or not result.llm_review.ran
    assert result.citation_verification == {}
