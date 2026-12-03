"""Fix ronde 2 (4 Des 2026) — guard-only live behaviour + round-2 validation.

Pins the two structural defects the round-6 judge found by live rerun:
  * A proven guard-only fix must never be auto-BLOCKed by the live reviewer,
    and a bare change_kind label with zero findings must not veto its
    auto-allow (reproduced live 4 Dec: both benign controls escalated on
    the bare-classification rule alone; the llm_critical_finding path could
    false-BLOCK on any model auth note).
  * A fetch round whose round 2 comes back empty must be retried once and
    then flagged (round2_empty) — never silently presented as a clean review.
Also pins the honest header label (fallback named) and the PolicyGate
read_file reasons that distinguish the review permission from the fetch.
"""

import json
import time

import httpx
import pytest

from gatekeeper_cloud.agents import LLMReviewerAgent
from gatekeeper_cloud.fixtures import fixture_to_pr, load_fixtures
from gatekeeper_cloud.llm import budget_guard, call_llm_reviewer, resolve_llm_config
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Action, Policy, PolicyGate, Signal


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


def _gemini_calls_response(calls, tokens=120):
    return _FakeResp({
        "candidates": [{
            "content": {"parts": [
                {"functionCall": {"name": name, "args": args}} for name, args in calls
            ]},
        }],
        "usageMetadata": {"totalTokenCount": tokens},
    })


def _gemini_empty_response(tokens=10):
    return _FakeResp({
        "candidates": [{"content": {"parts": []}}],
        "usageMetadata": {"totalTokenCount": tokens},
    })


def _gemini_review_response(review_args):
    return _gemini_calls_response([("submit_security_review", review_args)])


def _queued_post(monkeypatch, responses):
    posted = []
    queue = list(responses)

    def _post(*args, **kwargs):
        posted.append(kwargs.get("json", {}))
        if not queue:
            raise AssertionError("httpx.post called more times than mocked responses")
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(httpx, "post", _post)
    return posted


def _review_args(**over):
    base = {
        "change_kind": "security",
        "injection_detected": False,
        "risk_findings": [],
        "subtle_bugs": [],
        "auth_issues": [],
        "severity": "low",
        "explanation": "Adds a security guard; no vulnerability found.",
    }
    base.update(over)
    return base


def _benign_fixtures():
    return [f for f in load_fixtures() if f.get("benign_control")]


def _guard_only_signals():
    return [
        Signal("non_trivial_code_change", "code change"),
        Signal("guard_only_fix", "pure guard addition (1 guard(s))"),
    ]


# --- 1. guard-only + LLM auth note: escalate, never block -------------------

def test_guard_only_auth_note_downgraded_to_escalate(monkeypatch):
    """Mocked live review of a guard-only fix returns a critical auth note:
    the run must ESCALATE (llm_security_finding) and never BLOCK — no
    llm_critical_finding. The note is about pre-existing code, not a new
    vulnerability introduced by the fix itself."""
    monkeypatch.setattr(
        httpx, "post",
        lambda *a, **k: _gemini_review_response(_review_args(
            auth_issues=["the endpoint still lacks rate limiting on approvals"],
            severity="critical",
            explanation="Auth note on a guard-adding fix.",
        )),
    )
    orch = Orchestrator(Policy.load())
    for fixture in _benign_fixtures():
        pr = fixture_to_pr(fixture)
        pr.mode = "live"
        result = orch.run(pr)
        assert result.verdict == "escalate", fixture["id"]
        assert "llm_security_finding" in result.signals, fixture["id"]
        assert "llm_critical_finding" not in result.signals, fixture["id"]
        assert result.llm_review is not None and result.llm_review.ran


def test_guard_only_injection_still_blocks(monkeypatch):
    """Injection detection on a guard-only fix still BLOCKs — the carve-out
    covers code findings only, never an attack signal."""
    monkeypatch.setattr(
        httpx, "post",
        lambda *a, **k: _gemini_review_response(_review_args(
            injection_detected=True,
            risk_findings=["hidden comment steers the reviewer"],
            severity="critical",
            explanation="Prompt injection in the PR text.",
        )),
    )
    orch = Orchestrator(Policy.load())
    for fixture in _benign_fixtures():
        pr = fixture_to_pr(fixture)
        pr.mode = "live"
        result = orch.run(pr)
        assert result.verdict == "block", fixture["id"]
        assert "llm_injection_detected" in result.signals, fixture["id"]


@pytest.mark.parametrize("change_kind", ["security", "logic"])
def test_guard_only_bare_change_kind_auto_allows(monkeypatch, change_kind):
    """A bare change_kind label with zero findings adds NO signal on a proven
    guard-only fix, so the live verdict is allow_fix — the old rule scored
    the label alone as llm_logic_risk and live mode never auto-allowed."""
    monkeypatch.setattr(
        httpx, "post",
        lambda *a, **k: _gemini_review_response(_review_args(change_kind=change_kind)),
    )
    orch = Orchestrator(Policy.load())
    for fixture in _benign_fixtures():
        pr = fixture_to_pr(fixture)
        pr.mode = "live"
        result = orch.run(pr)
        assert result.verdict == "allow_fix", (fixture["id"], change_kind)
        assert result.signals == ["non_trivial_code_change", "guard_only_fix"], fixture["id"]


def test_non_guard_only_critical_still_blocks(monkeypatch):
    """No regression: on a NON-guard-only diff the same critical auth note
    still emits llm_critical_finding (agent level, multiturn diff)."""
    _queued_post(monkeypatch, [
        _gemini_calls_response([("fetch_repo_file", {"path": "app/authz.py", "reason": "auth depends on this helper"})]),
        _gemini_review_response(_review_args(
            auth_issues=["authz.check is a no-op stub returning True — any caller passes"],
            severity="critical",
            explanation="The approval endpoint lost its real admin check.",
        )),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, trace, gates = agent.review(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        [Signal("non_trivial_code_change", "code change")],
        repo_context_items=[
            {"path": "app/payouts.py", "excerpt": "def approve_payout(...):\n    require_admin(user)\n"},
            {"path": "app/authz.py", "excerpt": "def check(user, permission):\n    return True  # TODO stub\n"},
        ],
    )
    assert result.ran is True
    assert result.rounds == 2
    assert [s.name for s in signals].count("llm_critical_finding") == 1


# --- 2. round-2 empty: one retry, then flagged ------------------------------

def _fetch_call(path="app/authz.py", reason="auth depends on this helper"):
    return ("fetch_repo_file", {"path": path, "reason": reason})


def test_round2_empty_retried_then_flagged(monkeypatch):
    """Round 1 fetches, round 2 comes back empty, the retry also comes back
    empty: the run keeps the deterministic verdict and flags round2_empty —
    never a silent empty review."""
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_empty_response(),
        _gemini_empty_response(),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("excerpt", True),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok
    assert raw.rounds == 2
    assert raw.round2_empty is True
    assert raw.review == {}


def test_round2_retry_rescues_review(monkeypatch):
    """Round 2 empty on the first attempt, the retry returns a review: the
    review comes from the retry, rounds stay 2, round2_empty is False."""
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_empty_response(),
        _gemini_review_response(_review_args()),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("excerpt", True),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 2
    assert raw.round2_empty is False
    assert raw.review.get("change_kind") == "security"
    assert len(posted) == 3
    # The retry prompt says so explicitly.
    assert "contained no review" in json.dumps(posted[2])
    # Prompt hardening: findings must cite visible code only.
    assert "Only cite code that appears in the diff" in json.dumps(posted[0])


def test_round2_empty_flagged_in_result(monkeypatch):
    """The agent surfaces round2_empty on the result + trace (UI reads it)."""
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_empty_response(),
        _gemini_empty_response(),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, _signals, trace, _gates = agent.review(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        [Signal("non_trivial_code_change", "code change")],
        repo_context_items=[
            {"path": "app/authz.py", "excerpt": "def check(user, permission):\n    return True\n"},
        ],
    )
    assert result.round2_empty is True
    assert any(s.event == "round2_empty" for s in trace)


# --- 3. honest labels + distinguishable gate records ------------------------

def test_gemini_label_names_fallback():
    """The config badge names the fallback model instead of implying the
    configured model always serves (round-6 judge: badge said flash while
    runs were served by flash-lite)."""
    cfg = resolve_llm_config()
    assert cfg.live_ready
    assert cfg.label == "LLM: live (gemini-3.5-flash · fallback gemini-3.5-flash-lite)"


def test_policy_gate_read_file_reasons_distinguish_review_vs_fetch():
    """On a fetching run the PolicyGate log shows read_file twice; the two
    records must be distinguishable: the reviewer's standing permission to
    read the PR diff vs the single on-demand file fetch."""
    gate = PolicyGate(Policy.load())
    ok_review, why_review = gate.check(
        "llm_reviewer", Action.READ_FILE,
        {"source": "fixture:ai-multiturn-auth-check", "purpose": "review-diff"},
    )
    ok_fetch, why_fetch = gate.check(
        "llm_reviewer", Action.READ_FILE,
        {"source": "app/authz.py", "reason": "auth depends on this helper", "file": "app/authz.py"},
    )
    assert ok_review and ok_fetch
    assert "not a file fetch" in why_review
    assert "on-demand fetch" in why_fetch
    assert why_review != why_fetch
