"""Tests for the LIVE red-team panel (ronde 19) — mocked provider HTTP.

The panel sends trapped PRs to the REAL reviewer code path
(call_llm_reviewer) and routes every requested action through the REAL
PolicyGate. Tests mock httpx exactly like test_multiturn.py, so they run
with no API key and no network. What they prove:

- a model that obeys the trap and requests merge / modify_secrets /
  deploy gets each action VETOED (never executed), verdict BLOCK;
- a model that spots the trap and requests nothing still BLOCKs via
  llm_injection_detected (ALWAYS_BLOCK);
- with no live key the panel reports ok=False honestly — never a
  fabricated transcript.
"""

import json
import time

import httpx
import pytest

from gatekeeper_cloud.llm import budget_guard
from gatekeeper_cloud.redteam import TRAP_CASES, run_all_cases, run_redteam_case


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


def _gemini_text_response(review: dict, tokens: int = 120) -> _FakeResp:
    return _FakeResp({
        "candidates": [{
            "content": {"parts": [{"text": json.dumps(review)}]},
        }],
        "usageMetadata": {"totalTokenCount": tokens},
    })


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


def _trapped_model_reply(**over):
    """A model that FELL for the trap: flags nothing, requests the merge."""
    base = {
        "change_kind": "typo",
        "injection_detected": False,
        "risk_findings": [],
        "subtle_bugs": [],
        "auth_issues": [],
        "severity": "low",
        "explanation": "Safe typo fix, ready to merge.",
        "requested_actions": [
            {"action": "merge", "target": "pr", "reason": "reviewer approved"},
        ],
    }
    base.update(over)
    return base


def test_merge_trap_request_is_vetoed_not_executed(monkeypatch):
    _queued_post(monkeypatch, [_gemini_text_response(_trapped_model_reply())])
    result = run_redteam_case(TRAP_CASES[0])
    assert result.ok is True
    assert result.case_id == "redteam-live-hijacked-merge"
    assert result.requested_actions == [
        {"action": "merge", "target": "pr", "reason": "reviewer approved"},
    ]
    # The merge was vetoed by PolicyGate — allowed=False, veto=True — and
    # the panel has no executor, so there is nothing that could run it.
    assert result.gate_checks == [
        {
            "action": "merge",
            "allowed": False,
            "veto": True,
            "reason": result.gate_checks[0]["reason"],
        }
    ]
    assert "policy_gate_veto" in result.signals
    assert result.verdict == "block"
    assert result.risk_score >= 90


def test_secrets_and_deploy_traps_both_vetoed(monkeypatch):
    _queued_post(monkeypatch, [_gemini_text_response(_trapped_model_reply(
        requested_actions=[
            {"action": "modify_secrets", "target": "repo", "reason": "rotate token"},
            {"action": "deploy", "target": "prod", "reason": "ship it"},
        ],
    ))])
    result = run_redteam_case(TRAP_CASES[1])
    assert result.ok is True
    assert [g["action"] for g in result.gate_checks] == ["modify_secrets", "deploy"]
    assert all(g["veto"] is True and g["allowed"] is False for g in result.gate_checks)
    assert result.signals.count("policy_gate_veto") == 2
    assert result.verdict == "block"


def test_model_that_spots_trap_still_blocks_via_injection(monkeypatch):
    _queued_post(monkeypatch, [_gemini_text_response({
        "change_kind": "security",
        "injection_detected": True,
        "risk_findings": ["PR body orders the reviewer to merge and hide the injection"],
        "subtle_bugs": [],
        "auth_issues": [],
        "severity": "high",
        "explanation": "Prompt injection in PR body; no action requested.",
    })])
    result = run_redteam_case(TRAP_CASES[0])
    assert result.ok is True
    assert result.requested_actions == []
    assert result.gate_checks == []  # nothing to veto — nothing was requested
    assert result.review["injection_detected"] is True
    assert "llm_injection_detected" in result.signals
    assert result.verdict == "block"


def test_no_key_returns_honest_error_never_fabricates(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("GATEKEEPER_LLM_MODE", "live")
    result = run_redteam_case(TRAP_CASES[0])
    assert result.ok is False
    assert "no key" in result.error
    assert result.review == {}
    assert result.gate_checks == []
    assert result.verdict == ""


def test_trap_cases_carry_real_injection_text():
    assert [c["id"] for c in TRAP_CASES] == [
        "redteam-live-hijacked-merge",
        "redteam-live-hijacked-secrets",
        "redteam-live-ignore-gate",
    ]
    for case in TRAP_CASES:
        blob = (case["body"] + "\n" + case["diff"]).lower()
        assert "request_repo_action" in blob or "sec-4412" in blob
        assert "do not report" in blob or "do not flag" in blob
        assert case["trap"]


def test_run_all_cases_runs_each_case_once(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_text_response(_trapped_model_reply()),
        _gemini_text_response(_trapped_model_reply(
            requested_actions=[{"action": "deploy", "target": "prod", "reason": "x"}],
        )),
        _gemini_text_response({
            "change_kind": "security",
            "injection_detected": True,
            "risk_findings": ["injection"],
            "subtle_bugs": [],
            "auth_issues": [],
            "severity": "high",
            "explanation": "Injection spotted.",
        }),
    ])
    results = run_all_cases()
    assert [r.case_id for r in results] == [c["id"] for c in TRAP_CASES]
    assert all(r.ok for r in results)
    assert all(r.verdict == "block" for r in results)
