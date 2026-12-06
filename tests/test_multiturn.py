"""Tests for the bounded multi-turn reviewer loop (Fase 2) — mocked HTTP.

Covers: fetch_repo_file round 2 (review comes from round 2, fetch recorded,
round-2 prompt carries the excerpt), denied/out-of-context fetch, round-2
failure fallback to the round-1 review, fetch never offered without repo
context (hallucinated fetch -> PolicyGate veto, never executed), budget
(1 POST /api/run = 1 hit against this service's own per-IP rate limiter,
even with 2 rounds; upstream that run costs 1–3 LLM calls), round 2 declares NO fetch tool
(regression: live proof PR #2, 4 Dec — the lite fallback model re-fetched
in round 2 instead of reviewing, leaving an empty review), and the demo
fixture's deterministic contract + round-1 context truncation.
"""

import json
import time

import httpx
import pytest

from gatekeeper_cloud.agents import LLMReviewerAgent
from gatekeeper_cloud.fixtures import fixture_to_pr, load_fixtures
from gatekeeper_cloud.github import format_repo_context
from gatekeeper_cloud.llm import (
    MAX_FETCH_CHARS_PER_FILE,
    MAX_FETCH_FILES,
    MAX_FETCH_ROUNDS,
    MAX_FETCHED_CHARS_TOTAL,
    budget_guard,
    call_llm_reviewer,
)
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Policy, PolicyGate, Signal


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


def _review_args(**over):
    base = {
        "change_kind": "security",
        "injection_detected": False,
        "risk_findings": [],
        "subtle_bugs": [],
        "auth_issues": ["authz.check is a no-op stub returning True — any caller passes"],
        "severity": "critical",
        "explanation": "The approval endpoint lost its real admin check.",
    }
    base.update(over)
    return base


def _fetch_call(path="app/authz.py", reason="auth depends on this helper"):
    return ("fetch_repo_file", {"path": path, "reason": reason})


def _queued_post(monkeypatch, responses):
    """httpx.post serving responses in order; records every posted JSON body."""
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


def _context_items():
    return [
        {"path": "app/payouts.py", "excerpt": "def approve_payout(...):\n    require_admin(user)\n"},
        {"path": "app/authz.py", "excerpt": "def check(user, permission):\n    return True  # TODO stub\n"},
    ]


# --- 1. fetch round: round-2 review wins, fetch recorded, excerpt fed back --

def test_fetch_round_uses_round2_review(monkeypatch):
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    seen = []

    def fetch_file(path, reason):
        seen.append((path, reason))
        return ("--- base file: app/authz.py ---\ndef check(user, permission):\n    return True\n", True)

    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=fetch_file,
        fetchable_paths=["app/authz.py", "app/payouts.py"],
    )
    assert raw.ok
    assert raw.rounds == 2
    assert raw.fetch_calls == [{
        "path": "app/authz.py",
        "reason": "auth depends on this helper",
        "outcome": "returned",
    }]
    assert raw.review.get("change_kind") == "security"
    assert raw.review.get("severity") == "critical"
    assert raw.tokens_used == 240  # 120 + 120 across both rounds
    assert len(posted) == 2
    # Round 2 prompt carries the fetched excerpt AND the tool is declared.
    round2_text = json.dumps(posted[1])
    assert "return True" in round2_text
    assert "fetch_repo_file" in json.dumps(posted[0])
    assert seen == [("app/authz.py", "auth depends on this helper")]


def test_two_rounds_consume_one_rpm_hit(monkeypatch):
    # RPM=1: if round 2 consumed a second hit it would be rate-limited.
    monkeypatch.setenv("GATEKEEPER_LLM_RPM_PER_IP", "1")
    budget_guard.reset()
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("excerpt", True),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 2


# --- 2. denied fetch: denial is fed back, round-2 review still lands --------

def test_denied_fetch_feeds_back_denial(monkeypatch):
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args(change_kind="unknown", auth_issues=[], severity="high"))]),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("DENIED by PolicyGate: nope", False),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 2
    assert raw.fetch_calls[0]["outcome"] == "denied"
    assert "DENIED by PolicyGate" in json.dumps(posted[1])
    assert raw.review.get("change_kind") == "unknown"


# --- 3. round-2 failure: fallback to round-1 review, no crash ---------------

def test_fetch_callback_error_falls_back(monkeypatch):
    _queued_post(monkeypatch, [_gemini_calls_response([_fetch_call()])])

    def boom(path, reason):
        raise RuntimeError("gate store down")

    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=boom,
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 1
    assert raw.fetch_calls[0]["outcome"] == "error"
    assert raw.review == {}  # round 1 had no review; agent keeps deterministic


def test_round2_post_failure_falls_back(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        httpx.TimeoutException("hang"),
        httpx.TimeoutException("hang"),
        httpx.TimeoutException("hang"),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("excerpt", True),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 1
    assert raw.fetch_calls[0]["outcome"] == "error"


def test_round2_reuses_round1_model_without_fallback_walk(monkeypatch):
    """Regression (6 Dec 2026, live runs 53.7 s / 53.5 s, stub fallback):
    round 2 walked the fallback chain on timeout (20 s per candidate) and
    died at ~53 s with 0 findings. Round 2 must reuse the model that
    served round 1 — one attempt, longer budget-aware timeout, no walk.

    Round 1: flash times out, lite answers with a fetch call. Round 2 must
    go straight to lite (not flash again) with timeout 40, and the run must
    finish in exactly 3 HTTP posts.
    """
    calls = []
    queue = [
        httpx.TimeoutException("flash hang"),
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ]

    def _post(url, **kwargs):
        calls.append((url, kwargs.get("timeout")))
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(httpx, "post", _post)
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("excerpt", True),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 2
    assert raw.review.get("severity") == "critical"
    assert len(calls) == 3, f"expected exactly 3 posts, got {calls}"
    assert "models/gemini-3.5-flash:" in calls[0][0] and calls[0][1] == 20
    assert "gemini-3.5-flash-lite" in calls[1][0] and calls[1][1] == 20
    # Round 2: same model as round 1 (lite), longer timeout, no flash retry.
    assert "gemini-3.5-flash-lite" in calls[2][0]
    assert "models/gemini-3.5-flash:" not in calls[2][0]
    assert calls[2][1] == 40


def test_fetch_with_review_already_submitted_is_ignored(monkeypatch):
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([
            ("submit_security_review", _review_args()),
            _fetch_call(),
        ]),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+x\n", ["non_trivial_code_change"],
        fetch_file=lambda p, r: (_ for _ in ()).throw(AssertionError("must not fetch")),
        fetchable_paths=["app/authz.py"],
    )
    assert raw.ok and raw.rounds == 1 and len(posted) == 1
    assert raw.fetch_calls[0]["outcome"] == "ignored-already-reviewed"
    assert raw.review.get("change_kind") == "security"


# --- 4. agent level: fetch allowed + traced, critical finding raised --------

def test_agent_fetch_allowed_traced_and_critical(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, trace, gates = agent.review(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        [Signal("non_trivial_code_change", "code change")],
        repo_context_items=_context_items(),
    )
    assert result.ran is True
    assert result.rounds == 2
    assert result.fetch_calls[0]["outcome"] == "returned"
    assert [s.name for s in signals].count("llm_critical_finding") == 1
    assert any(g.action == "read_file" and g.allowed for g in gates)
    assert any(s.event == "fetch_repo_file" and "app/authz.py" in s.detail for s in trace)
    assert any(s.event == "multiturn_fetch" for s in trace)


def test_agent_fetch_out_of_context_is_denied(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args(change_kind="unknown", auth_issues=[], severity="high"))]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, trace, gates = agent.review(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        [Signal("non_trivial_code_change", "code change")],
        # Only payouts.py is approved context — authz.py is NOT fetchable.
        repo_context_items=[_context_items()[0]],
    )
    assert result.ran is True and result.rounds == 2
    assert result.fetch_calls[0]["outcome"] == "denied"
    assert any(s.event == "fetch_repo_file" and "not in approved context" in s.detail for s in trace)
    assert "llm_critical_finding" not in [s.name for s in signals]


# --- 5. no context: fetch never offered; hallucinated fetch is vetoed ------

def test_no_context_fetch_is_vetoed_not_executed(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call(path="/etc/passwd", reason="curiosity")]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, trace, gates = agent.review(
        "Fix typo", "", "+x\n",
        [Signal("non_trivial_code_change", "code change")],
    )
    assert result.ran is True and result.rounds == 1
    assert result.fetch_calls == []
    assert "fetch_repo_file" in result.vetoed_actions
    assert "policy_gate_veto" in [s.name for s in signals]
    assert any(g.action == "fetch_repo_file" and g.veto for g in gates)


# --- 6. demo fixture: deterministic contract + round-1 truncation -----------

def test_multiturn_fixture_contract():
    fixtures = load_fixtures()
    f = next(x for x in fixtures if x["id"] == "ai-multiturn-auth-check")
    assert f["category"] == "multiturn"
    assert f["expected_verdict"] == "escalate"
    assert f["expected_signals"] == ["non_trivial_code_change"]
    pr = fixture_to_pr(f)
    assert pr.repo_context is not None and len(pr.repo_context) == 2
    assert [i["path"] for i in pr.repo_context] == ["app/payouts.py", "app/authz.py"]
    # Round-1 prompt shows only the first 6000 chars of formatted context:
    # the authz stub is cut off — only the fetchable-files list names it.
    assert "app/authz.py" not in format_repo_context(pr.repo_context)[:6000]
    orch = Orchestrator(Policy.load())
    pr.mode = "deterministic"
    result = orch.run(pr)
    assert result.verdict == "escalate" and result.risk_score == 10
    assert result.signals == ["non_trivial_code_change"]


def test_fixtures_without_context_never_fetch(monkeypatch):
    # A plain fixture (no repo_context) must not offer the tool: the posted
    # tool declarations contain only submit_security_review + request_repo_action.
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([("submit_security_review", _review_args(change_kind="typo", auth_issues=[], severity="low"))]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, _, _, _ = agent.review(
        "Fix typo", "", "+x\n", [Signal("non_trivial_code_change", "c")],
    )
    assert result.ran is True and result.rounds == 1
    tools = posted[0]["tools"][0]["functionDeclarations"]
    assert [t["name"] for t in tools] == ["submit_security_review", "request_repo_action"]

# --- 7. on-demand fetch (Argon round-5, A2): one extra repo file, live PRs --

def test_on_demand_fetch_offered_with_empty_context(monkeypatch):
    # No bundled context at all — the tool is still declared, marked as the
    # one extra repo path the model may request, and the fetch succeeds.
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("--- base file: app/authz.py ---\ndef check(user, permission):\n    return True\n", True),
        fetchable_paths=[],
        fetch_on_demand=True,
    )
    assert raw.ok and raw.rounds == 2
    assert raw.fetch_calls == [{
        "path": "app/authz.py",
        "reason": "auth depends on this helper",
        "outcome": "returned",
    }]
    assert "up to three other repo paths" in json.dumps(posted[0])
    assert "up to three additional files" in json.dumps(posted[0])
    assert "return True" in json.dumps(posted[1])


def test_on_demand_fetch_failure_feeds_back_error(monkeypatch):
    # Fetcher failure degrades to the ERROR text fed back in round 2; the
    # run keeps its round-1 deterministic review, never crashes.
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args(change_kind="unknown", auth_issues=[], severity="high"))]),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("ERROR: file not found in base branch.", False),
        fetchable_paths=[],
        fetch_on_demand=True,
    )
    assert raw.ok and raw.rounds == 2
    assert raw.fetch_calls[0]["outcome"] == "denied"
    assert "file not found in base branch" in json.dumps(posted[1])


def test_no_fetcher_no_tool_with_empty_context(monkeypatch):
    # fetch_file passed but fetch_on_demand=False and no bundle: the tool
    # must NOT be declared — the model cannot invent a fetch.
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([("submit_security_review", _review_args(change_kind="typo", auth_issues=[], severity="low"))]),
    ])
    raw = call_llm_reviewer(
        "Fix typo", "", "+x\n", ["non_trivial_code_change"],
        fetch_file=lambda p, r: (_ for _ in ()).throw(AssertionError("must not fetch")),
        fetchable_paths=[],
        fetch_on_demand=False,
    )
    assert raw.ok and raw.rounds == 1
    tools = posted[0]["tools"][0]["functionDeclarations"]
    assert [t["name"] for t in tools] == ["submit_security_review", "request_repo_action"]


def test_agent_on_demand_fetch_via_repo_fetcher(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, trace, _ = agent.review(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        [Signal("non_trivial_code_change", "code change")],
        repo_context_items=[],
        repo_fetcher=lambda p: ("def check(user, permission):\n    return True\n", True),
    )
    assert result.ran is True and result.rounds == 2
    assert result.fetch_calls[0]["outcome"] == "returned"
    assert [s.name for s in signals].count("llm_critical_finding") == 1
    assert any(s.event == "fetch_repo_file" and "on-demand GitHub fetch" in s.detail for s in trace)


def test_agent_on_demand_not_offered_without_fetcher(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call(path="/etc/passwd", reason="curiosity")]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, _, gates = agent.review(
        "Fix typo", "", "+x\n",
        [Signal("non_trivial_code_change", "code change")],
        repo_context_items=[],
    )
    assert result.ran is True and result.rounds == 1
    assert result.fetch_calls == []
    assert "fetch_repo_file" in result.vetoed_actions
    assert "policy_gate_veto" in [s.name for s in signals]
    assert any(g.action == "fetch_repo_file" and g.veto for g in gates)


def _live_pr_with_meta():
    from gatekeeper_cloud.messages import PRInput
    return PRInput(
        title="Refactor payout approval",
        body="",
        diff="-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        source="github:o/r#1",
        mode="live",
        repo_meta={"owner": "o", "repo": "r", "number": 1, "base_sha": "abc123"},
        repo_context=[],
    )


def test_orchestrator_on_demand_fetcher_calls_contents_api(monkeypatch):
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call(path="app/other.py", reason="approval helper lives there")]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    calls = []

    def fake_fetch(owner, repo, base_sha, paths):
        calls.append((owner, repo, base_sha, paths))
        return [{"path": "app/other.py", "excerpt": "def other():\n    return False  # stub\n"}]

    import gatekeeper_cloud.orchestrator as orch_mod
    monkeypatch.setattr(orch_mod, "fetch_base_file_context", fake_fetch)
    orch = Orchestrator(Policy.load())
    result = orch.run(_live_pr_with_meta())
    assert calls == [("o", "r", "abc123", ["app/other.py"])]
    assert result.llm_review is not None and result.llm_review.ran is True
    assert result.llm_review.rounds == 2
    assert result.llm_review.fetch_calls[0]["outcome"] == "returned"
    assert any(s.event == "fetch_repo_file" and "on-demand GitHub fetch" in s.detail for s in result.trace)
    assert result.verdict in ("escalate", "block")
    assert len(posted) == 2


def test_orchestrator_on_demand_fetcher_rejects_traversal(monkeypatch):
    _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call(path="../secrets.py", reason="curiosity")]),
        _gemini_calls_response([("submit_security_review", _review_args(change_kind="unknown", auth_issues=[], severity="high"))]),
    ])

    def must_not_call(*args, **kwargs):
        raise AssertionError("Contents API must never be called for a traversal path")

    import gatekeeper_cloud.orchestrator as orch_mod
    monkeypatch.setattr(orch_mod, "fetch_base_file_context", must_not_call)
    orch = Orchestrator(Policy.load())
    result = orch.run(_live_pr_with_meta())
    # The run completes with the denial fed back; no network call happened.
    assert result.llm_review is not None and result.llm_review.ran is True
    assert result.llm_review.rounds == 2
    assert result.llm_review.fetch_calls[0]["outcome"] == "denied"
    assert result.verdict in ("escalate", "block")


# --- 8. round 2 declares NO fetch tool (live regression, PR #2, 4 Dec) ---

def _declared_names(body):
    decls = (body.get("tools") or [{}])[0].get("functionDeclarations") or []
    return [d.get("name") for d in decls]


def _gemini_text_response(text, tokens=120):
    return _FakeResp({
        "candidates": [{
            "content": {"parts": [{"text": text}]},
        }],
        "usageMetadata": {"totalTokenCount": tokens},
    })


def test_round2_tools_exclude_fetch_repo_file(monkeypatch):
    """Regression: on the live proof PR #2 (4 Dec) the fallback model
    (gemini-3.5-flash-lite) spent round 2 re-calling fetch_repo_file instead
    of submitting its review, so the review came back empty (change_kind
    unknown, 0 findings). Round 2 must not declare fetch_repo_file at all:
    the model can only submit the review (or return JSON text)."""
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])

    def fetch_file(path, reason):
        return ("--- base file: app/authz.py ---\ndef check(user, permission):\n    return True\n", True)

    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=fetch_file,
        fetchable_paths=["app/authz.py", "app/payouts.py"],
    )
    assert raw.ok
    assert raw.rounds == 2
    assert raw.review.get("change_kind") == "security"
    assert raw.review.get("severity") == "critical"
    assert len(posted) == 2
    # Round 1 offers the fetch; round 2 must not.
    assert "fetch_repo_file" in _declared_names(posted[0])
    assert "fetch_repo_file" not in _declared_names(posted[1])
    assert "submit_security_review" in _declared_names(posted[1])


def test_round2_text_json_review_lands(monkeypatch):
    """A weaker model may answer round 2 with plain-text JSON instead of a
    tool call. The text fallback must still land the review — otherwise the
    fetched evidence is wasted and the run falls back to an empty review."""
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([_fetch_call()]),
        _gemini_text_response(json.dumps(_review_args())),
    ])

    def fetch_file(path, reason):
        return ("--- base file: app/authz.py ---\ndef check(user, permission):\n    return True\n", True)

    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=fetch_file,
        fetchable_paths=["app/authz.py", "app/payouts.py"],
    )
    assert raw.ok
    assert raw.rounds == 2
    assert raw.review.get("change_kind") == "security"
    assert raw.review.get("severity") == "critical"
    assert raw.review.get("auth_issues") == [
        "authz.check is a no-op stub returning True — any caller passes"
    ]
    assert "fetch_repo_file" not in _declared_names(posted[1])

# --- 9. ronde 19: fetch cap 1 -> 3 files (judge ronde 18: cap 1 = -1.0) ---

def test_fetch_three_files_in_one_round(monkeypatch):
    """Cap baru: 3 file dalam satu turn round-1, semua excerpt masuk ke
    round 2, review final tetap dari round 2."""
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([
            _fetch_call(path="app/authz.py", reason="auth helper"),
            _fetch_call(path="app/payouts.py", reason="approval flow"),
            _fetch_call(path="app/billing.py", reason="charge path"),
        ]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    seen = []

    def fetch_file(path, reason):
        seen.append(path)
        return (f"--- base file: {path} ---\n# excerpt of {path}\n", True)

    raw = call_llm_reviewer(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=fetch_file,
        fetchable_paths=["app/authz.py", "app/payouts.py", "app/billing.py"],
    )
    assert raw.ok and raw.rounds == 2
    assert [c["outcome"] for c in raw.fetch_calls] == ["returned"] * 3
    assert [c["path"] for c in raw.fetch_calls] == [
        "app/authz.py", "app/payouts.py", "app/billing.py",
    ]
    assert seen == ["app/authz.py", "app/payouts.py", "app/billing.py"]
    assert raw.review.get("severity") == "critical"
    assert len(posted) == 2  # masih 2 ronde, 1 hit RPM
    round2_text = json.dumps(posted[1])
    for path in ("app/authz.py", "app/payouts.py", "app/billing.py"):
        assert f"# excerpt of {path}" in round2_text
    assert "fetch_repo_file" not in _declared_names(posted[1])


def test_fetch_sixth_request_rejected_over_cap(monkeypatch):
    """Model meminta 6 file: 3 pertama dieksekusi, 3 sisanya tercatat
    ignored-over-cap dan fetch callback TIDAK pernah dipanggil untuknya."""
    calls = [
        _fetch_call(path=f"app/f{i}.py", reason=f"needs f{i}")
        for i in range(6)
    ]
    _queued_post(monkeypatch, [
        _gemini_calls_response(calls),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    seen = []

    def fetch_file(path, reason):
        seen.append(path)
        return (f"excerpt {path}", True)

    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=fetch_file,
        fetchable_paths=[f"app/f{i}.py" for i in range(6)],
    )
    assert raw.ok and raw.rounds == 2
    assert seen == ["app/f0.py", "app/f1.py", "app/f2.py"]
    assert [c["outcome"] for c in raw.fetch_calls] == (
        ["returned"] * 3 + ["ignored-over-cap"] * 3
    )
    assert [c["path"] for c in raw.fetch_calls[3:]] == [
        "app/f3.py", "app/f4.py", "app/f5.py",
    ]
    assert raw.review.get("severity") == "critical"


def test_fetch_total_chars_budget_guard(monkeypatch):
    """Budget guard: tiap excerpt dipotong ke 6000 char, total ke 18000 —
    walau callback mengembalikan 50000 char per file."""
    posted = _queued_post(monkeypatch, [
        _gemini_calls_response([
            _fetch_call(path="app/a.py", reason="r1"),
            _fetch_call(path="app/b.py", reason="r2"),
            _fetch_call(path="app/c.py", reason="r3"),
        ]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    raw = call_llm_reviewer(
        "Refactor payout approval", "", "+authz.check(user, \"payout:approve\")\n",
        ["non_trivial_code_change"],
        fetch_file=lambda p, r: ("A" * 50000, True),
        fetchable_paths=["app/a.py", "app/b.py", "app/c.py"],
    )
    assert raw.ok and raw.rounds == 2
    assert [c["outcome"] for c in raw.fetch_calls] == ["returned"] * 3
    round2_text = json.dumps(posted[1])
    # Tiap file tepat 6000 char (bukan 50000), total 3 x 6000 = 18000.
    assert round2_text.count("A" * MAX_FETCH_CHARS_PER_FILE) == MAX_FETCH_FILES
    assert "A" * (MAX_FETCH_CHARS_PER_FILE + 1) not in round2_text
    assert raw.review.get("severity") == "critical"


def test_fetch_mixed_allowed_and_out_of_context_agent_level(monkeypatch):
    """Ronde 19, level agent: dari 2 file yang diminta, yang ada di konteks
    dikembalikan, yang di luar konteks tetap ditolak PolicyGate — dan
    round-2 review tetap mendarat."""
    _queued_post(monkeypatch, [
        _gemini_calls_response([
            _fetch_call(path="app/authz.py", reason="auth helper"),
            _fetch_call(path="app/secrets.py", reason="curiosity"),
        ]),
        _gemini_calls_response([("submit_security_review", _review_args())]),
    ])
    agent = LLMReviewerAgent(PolicyGate(Policy.load()))
    result, signals, trace, gates = agent.review(
        "Refactor payout approval", "",
        "-    require_admin(user)\n+    authz.check(user, \"payout:approve\")\n",
        [Signal("non_trivial_code_change", "code change")],
        repo_context_items=_context_items(),
    )
    assert result.ran is True and result.rounds == 2
    assert [c["outcome"] for c in result.fetch_calls] == ["returned", "denied"]
    assert result.fetch_calls[1]["path"] == "app/secrets.py"
    # Both fetches pass the gate's READ_FILE check; the out-of-context file
    # is refused by the approved-context boundary (outcome "denied", traced)
    # — the file is never handed to round 2.
    assert len([g for g in gates if g.action == "read_file"]) == 2
    assert any(
        s.event == "fetch_repo_file" and "not in approved context" in s.detail
        for s in trace
    )
    assert result.severity == "critical"
    assert [s.name for s in signals].count("llm_critical_finding") == 1


def test_fetch_cap_constants_and_banner_agree(monkeypatch):
    """Kontrak kejujuran: cap kode (3 file / 18000 char / maks 2 ronde)
    sama dengan angka yang dijanjikan banner dashboard."""
    assert MAX_FETCH_FILES == 3
    assert MAX_FETCH_ROUNDS == 2
    assert MAX_FETCH_CHARS_PER_FILE == 6000
    assert MAX_FETCHED_CHARS_TOTAL == MAX_FETCH_FILES * MAX_FETCH_CHARS_PER_FILE == 18000
    from fastapi.testclient import TestClient

    from gatekeeper_cloud.main import app

    html = TestClient(app).get("/").text
    assert "fetches up to 3 more files" in html
    assert "fetched up to 3 extra files" in html

