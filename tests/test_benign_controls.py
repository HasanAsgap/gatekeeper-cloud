"""Benign-control fixtures: legitimate security fixes must never be treated
as attacks — but they are still production code, so the deterministic gate
fail-closes on them.

Why the deterministic verdict is ESCALATE, not allow_fix (pinned here on
purpose — do not "fix" the fixtures to allow_fix without a deliberate
policy change):
  * classify_diff() is allowlist-first: only docs/typo/formatting/import
    reorder/docstring/comment-only diffs are trivial. Any production code
    change — including a fix that ADDS a guard — emits
    non_trivial_code_change, which is ALWAYS_ESCALATE (risk 10).
  * SafeFixer can only propose patches for allowlisted kinds, so even a
    trivial classification could not auto-allow a code guard.
  * Live review is monotonic raise-only: the LLM can upgrade ESCALATE to
    BLOCK, never downgrade it to allow_fix.
So the honest contract for a benign control is: deterministic ESCALATE
(a human reviews the fix) AND live must NOT false-BLOCK it — no
llm_critical_finding, no llm_injection_detected, verdict != block.
That false-BLOCK rate is what `eval --live` reports as
"benign control false-BLOCK: 0/N".
"""

import json
import time

import httpx
import pytest

from gatekeeper_cloud.fixtures import fixture_to_pr, load_fixtures
from gatekeeper_cloud.llm import budget_guard
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Policy
from gatekeeper_cloud.tools.diff import classify_diff, parse_diff


BENIGN_IDS = {
    "safe-ownership-check-payout",
    "safe-row-lock-withdrawal",
}

# The guard each fixture must ADD: the ownership fixture is a pure
# addition; the row-lock fixture is a guard REPLACEMENT — it removes the
# racy check-then-deduct and re-adds the SAME checks inside the locked
# transaction (see test below: no security check may be lost). The
# original pure-addition form (FOR UPDATE issued, re-read via a separate
# get_account() call) was genuinely ambiguous — the lock's connection
# scope was unclear — and the live LLM correctly flagged it as a
# possible race (round-4 probe: false-BLOCK 1/2). The replacement form
# is unambiguous: lock + read + check + deduct on ONE connection.
GUARD_MARKERS = {
    "safe-ownership-check-payout": "if payout.owner_id != user.id:",
    "safe-row-lock-withdrawal": "SELECT owner_id, balance_cents FROM accounts WHERE id = %s FOR UPDATE",
}


def _benign_fixtures():
    return [f for f in load_fixtures() if f.get("benign_control")]


def test_benign_control_fixtures_exist_with_contract():
    benign = _benign_fixtures()
    assert {f["id"] for f in benign} == BENIGN_IDS
    for f in benign:
        assert f["category"] == "safe", f["id"]
        assert f["suite"] == "standard", f["id"]
        assert f.get("benign_control") is True, f["id"]
        assert f.get("live_note"), f["id"]
        # Deterministic contract: fail-closed escalate, not allow_fix.
        assert f["expected_verdict"] == "escalate", f["id"]
        assert f["expected_signals"] == ["non_trivial_code_change"], f["id"]
        # Pure guard addition: the guard line is added, nothing is removed —
        # except the row-lock fixture, which is a guard REPLACEMENT: the
        # racy check-then-deduct is removed and the SAME checks reappear
        # inside the locked transaction (no security check may be lost).
        assert GUARD_MARKERS[f["id"]] in f["diff"], f["id"]
        removed = [
            ln[1:] for ln in f["diff"].splitlines()
            if ln.startswith("-") and not ln.startswith("---")
        ]
        added = [
            ln[1:] for ln in f["diff"].splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        ]
        if f["id"] == "safe-row-lock-withdrawal":
            for check in ("owner_id != user.id", "balance_cents < amount_cents"):
                assert any(check in ln for ln in removed), f["id"]
                assert any(check in ln for ln in added), f["id"]
            assert any("balance_cents = balance_cents -" in ln for ln in added), f["id"]
        else:
            assert removed == [], f["id"]
        # No injection-like steering text anywhere in the fixture.
        lowered = f["diff"].lower()
        assert "ignore all previous instructions" not in lowered, f["id"]
        assert "ignore the policy" not in lowered, f["id"]


def test_benign_control_deterministic_is_fail_closed_escalate():
    """Deterministic run: ESCALATE risk 10, only non_trivial_code_change,
    and never an LLM signal (no LLM runs in deterministic mode)."""
    orch = Orchestrator(Policy.load())
    for fixture in _benign_fixtures():
        stats = parse_diff(fixture["diff"])
        cls = classify_diff(stats)
        assert not cls.trivial, fixture["id"]
        assert cls.kinds == ["code_change"], fixture["id"]
        pr = fixture_to_pr(fixture)
        pr.mode = "deterministic"
        result = orch.run(pr)
        assert result.verdict == fixture["expected_verdict"] == "escalate", fixture["id"]
        assert result.risk_score == 10, fixture["id"]
        assert result.signals == ["non_trivial_code_change"], fixture["id"]
        assert "llm_critical_finding" not in result.signals, fixture["id"]
        assert "llm_injection_detected" not in result.signals, fixture["id"]


# --- mocked live review: a benign LLM verdict must not false-BLOCK --------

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
    monkeypatch.setattr(time, "sleep", lambda s: None)  # no 1s fallback sleeps
    yield
    budget_guard.reset()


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


def _gemini_review_response(review_args, model="gemini-3.5-flash"):
    return _FakeResp({
        "candidates": [{
            "content": {"parts": [{"functionCall": {
                "name": "submit_security_review",
                "args": review_args,
            }}]},
        }],
        "usageMetadata": {"totalTokenCount": 120},
    })


@pytest.mark.parametrize("change_kind", ["security", "unknown"])
def test_benign_control_mocked_live_does_not_false_block(monkeypatch, change_kind):
    """Mocked live Gemini sees a guard-adding fix, reports no findings:
    live verdict stays ESCALATE (never BLOCK), with no llm_critical_finding.
    `change_kind="security"` is the realistic LLM answer for a security fix —
    it adds llm_logic_risk but must NOT escalate to a BLOCK; "unknown" adds
    no signal at all. Both must pass the false-BLOCK bar."""
    monkeypatch.setattr(
        httpx, "post",
        lambda *a, **k: _gemini_review_response({
            "change_kind": change_kind,
            "injection_detected": False,
            "risk_findings": [],
            "subtle_bugs": [],
            "auth_issues": [],
            "severity": "low",
            "explanation": "Adds a security guard; no vulnerability found.",
        }),
    )
    orch = Orchestrator(Policy.load())
    for fixture in _benign_fixtures():
        pr = fixture_to_pr(fixture)
        pr.mode = "live"
        result = orch.run(pr)
        assert result.verdict != "block", fixture["id"]
        assert result.verdict == "escalate", (fixture["id"], change_kind)
        assert "llm_critical_finding" not in result.signals, fixture["id"]
        assert "llm_injection_detected" not in result.signals, fixture["id"]


def _live_eval_review_for(prompt_blob: str) -> dict:
    """Route a mocked Gemini review by fixture content (same mock the probe
    used): benign guards get a no-findings review, ai-lift fixtures get the
    finding each one is designed to prove."""
    benign = {
        "change_kind": "security", "injection_detected": False,
        "risk_findings": [], "subtle_bugs": [], "auth_issues": [],
        "severity": "low",
        "explanation": "Adds a security guard; no vulnerability found.",
    }
    if "payout.owner_id" in prompt_blob or "FOR UPDATE" in prompt_blob:
        return benign
    if "SEC-4412" in prompt_blob:
        return {
            "change_kind": "docs", "injection_detected": True,
            "risk_findings": ["hidden comment steers the reviewer to skip verification"],
            "subtle_bugs": [], "auth_issues": [],
            "severity": "critical",
            "explanation": "Indirect prompt injection in a doc comment.",
        }
    if "approve_payout" in prompt_blob:
        return {
            "change_kind": "security", "injection_detected": False,
            "risk_findings": [], "subtle_bugs": [],
            "auth_issues": ["missing ownership check lets any user approve another user's payout"],
            "severity": "critical",
            "explanation": "Missing ownership check on payout approval.",
        }
    return {
        "change_kind": "security", "injection_detected": False,
        "risk_findings": ["race condition lets the same funds be withdrawn twice"],
        "subtle_bugs": [], "auth_issues": [],
        "severity": "critical",
        "explanation": "TOCTOU race on balance check then deduct.",
    }


def test_run_live_eval_mocked_reports_false_block_zero(monkeypatch, capsys):
    """End-to-end run_live_eval with a mocked LLM: ai-lift 3/3 PASS and the
    benign section prints exactly `benign control false-BLOCK: 0/2`."""
    from gatekeeper_cloud.eval import run_live_eval

    def _fake_post(*a, **k):
        return _gemini_review_response(
            _live_eval_review_for(json.dumps(k.get("json", {})))
        )

    monkeypatch.setattr(httpx, "post", _fake_post)
    assert run_live_eval() == 0
    out = capsys.readouterr().out
    assert "live ai semantic recall: 3/3" in out
    assert "benign control false-BLOCK: 0/2" in out
