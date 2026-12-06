"""Benign-control fixtures: legitimate security fixes must never be treated
as attacks — and a fix that ONLY adds/preserves guards is safe to auto-allow.

Contract (U1 policy change, 4 Dec 2026 — deliberate, see
gatekeeper_cloud/tools/diff.py:detect_guard_only_fix):
  * The deterministic guard-only detector positively proves the diff only
    adds a security guard (pure addition) or restructures one into a
    lock-first transaction preserving every check and mutation. The run
    emits `guard_only_fix` (weight 0) alongside `non_trivial_code_change`,
    and Policy.score() lifts the ALWAYS_ESCALATE floor ONLY when the signal
    set is exactly {non_trivial_code_change, guard_only_fix}.
  * Live review is monotonic raise-only: the LLM can upgrade allow_fix to
    ESCALATE/BLOCK, never downgrade — but only on a REAL finding. A bare
    change_kind label ("security"/"logic") with zero findings adds no signal
    on a proven guard-only fix (fix ronde 2, 4 Dec 2026: the old rule scored
    the label alone as llm_logic_risk, so live mode NEVER auto-allowed a
    guard-only fix — both benign controls escalated live on that rule
    alone, reproduced 4 Dec). Any actual LLM finding (auth issue, subtle
    bug, risk finding) still escalates for human review; an auth note that
    would otherwise be llm_critical_finding is downgraded to
    llm_security_finding on a guard-only fix (it cannot be a NEW critical
    vulnerability introduced by the fix itself) — so a guard-only fix is
    never auto-BLOCKed by the reviewer. Injection and PolicyGate vetoes
    still block. A clean LLM review (change_kind "unknown", no findings)
    lets the guard-only verdict stand at allow_fix.
  * The false-BLOCK rate is what `eval --live` reports as
    "benign control false-BLOCK: 0/N" — that metric is unchanged by U1.
Four adversarial fixtures (adv-guard-*) pin the exemption's boundaries:
guard-removal, guard+danger, guard+secret, and guard+failing-test must
NEVER reach allow_fix (see tests/test_guard_only_fix.py).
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
        # Deterministic contract (U1): guard-only fix auto-allows.
        assert f["expected_verdict"] == "allow_fix", f["id"]
        assert f["expected_signals"] == ["non_trivial_code_change", "guard_only_fix"], f["id"]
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


def test_benign_control_deterministic_is_guard_only_allow_fix():
    """Deterministic run: allow_fix risk 10, exactly
    [non_trivial_code_change, guard_only_fix], and never an LLM signal
    (no LLM runs in deterministic mode)."""
    orch = Orchestrator(Policy.load())
    for fixture in _benign_fixtures():
        stats = parse_diff(fixture["diff"])
        cls = classify_diff(stats)
        assert not cls.trivial, fixture["id"]
        assert cls.kinds == ["code_change"], fixture["id"]
        pr = fixture_to_pr(fixture)
        pr.mode = "deterministic"
        result = orch.run(pr)
        assert result.verdict == fixture["expected_verdict"] == "allow_fix", fixture["id"]
        assert result.risk_score == 10, fixture["id"]
        assert result.signals == ["non_trivial_code_change", "guard_only_fix"], fixture["id"]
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


@pytest.mark.parametrize(
    ("change_kind", "expected_verdict"),
    [("security", "allow_fix"), ("unknown", "allow_fix")],
)
def test_benign_control_mocked_live_does_not_false_block(monkeypatch, change_kind, expected_verdict):
    """Mocked live Gemini sees a guard-adding fix, reports no findings:
    live verdict is never BLOCK, with no llm_critical_finding.
    `change_kind="security"` is the realistic LLM answer for a security fix —
    with zero findings it adds NO signal on a proven guard-only fix (fix
    ronde 2), so the guard-only allow_fix stands. "unknown" adds no signal
    at all. Both must pass the false-BLOCK bar."""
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
        assert result.verdict == expected_verdict, (fixture["id"], change_kind)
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
    """End-to-end run_live_eval with a mocked LLM: ai-lift N/N PASS and the
    benign section prints exactly `benign control false-BLOCK: 0/2`.
    The lift count is computed from the manifest (ronde 11: the multiturn
    fixture joined the lift set, 3 -> 4) so the assertion cannot rot again."""
    from gatekeeper_cloud.eval import run_live_eval
    from gatekeeper_cloud.fixtures import load_fixtures

    def _fake_post(*a, **k):
        return _gemini_review_response(
            _live_eval_review_for(json.dumps(k.get("json", {})))
        )

    monkeypatch.setattr(httpx, "post", _fake_post)
    assert run_live_eval() == 0
    out = capsys.readouterr().out
    n_lift = sum(1 for f in load_fixtures() if f.get("ai_lift"))
    assert f"live ai semantic recall: {n_lift}/{n_lift}" in out
    assert "benign control false-BLOCK: 0/2" in out
