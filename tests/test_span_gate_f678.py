"""Ronde 19 F-6/F-7/F-8 — span-gate, evidence coverage, trap taxonomy.

Mocked HTTP only, never a real API call. The span gate is verified
against the REAL diff / fetched excerpts the reviewer could have seen:
a real span verifies, a fabricated span, an altered number, and a span
from a file that was never fetched all fail as UNVERIFIED.
"""

import json
import time

import httpx
import pytest

from gatekeeper_cloud.agents import LLMReviewerAgent
from gatekeeper_cloud.llm import budget_guard, call_llm_reviewer
from gatekeeper_cloud.messages import PRInput
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Policy, PolicyGate, Verdict
from gatekeeper_cloud.span_gate import (
    TRAP_CLASSES,
    coerce_finding,
    coverage_label,
    extract_citations,
    normalize_trap_class,
    parse_trap_label,
    verify_findings,
    verify_span,
)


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


def _gemini_calls_response(calls):
    return _FakeResp({
        "candidates": [{
            "content": {"parts": [
                {"functionCall": {"name": name, "args": args}} for name, args in calls
            ]},
        }],
        "usageMetadata": {"totalTokenCount": 120},
    })


def _review_args(**over):
    base = {
        "change_kind": "security",
        "injection_detected": False,
        "risk_findings": [],
        "subtle_bugs": [],
        "auth_issues": [],
        "severity": "high",
        "explanation": "Reviewer findings for span-gate tests.",
    }
    base.update(over)
    return base


# Diff the mocked reviewer quotes from: the auth check IS removed here
# (removed lines stay in the diff, so quoting them is verifiable), and
# the new line caps the payout at exactly 100.
AUTH_DIFF = (
    "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n"
    "@@ -1,4 +1,3 @@\n"
    " def approve_payout(user, payout_id):\n"
    "-    if not user.is_admin:\n"
    "-        raise PermissionDenied\n"
    "+    return payout_db.approve(payout_id, limit=100)\n"
)


def _agent():
    return LLMReviewerAgent(PolicyGate(Policy.load()))


def _review(monkeypatch, review_args, diff=AUTH_DIFF, **kwargs):
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _gemini_review_response(review_args))
    return _agent().review("Approve payout", "", diff, [], **kwargs)


# --- F-8 unit: verify_span ---------------------------------------------------

def test_verify_span_exact_substring_passes():
    assert verify_span("if not user.is_admin:", [AUTH_DIFF])
    assert verify_span("return payout_db.approve(payout_id, limit=100)", [AUTH_DIFF])


def test_verify_span_whitespace_normalised():
    # Newlines / extra spaces in the quote still match the same code.
    assert verify_span("if  not\nuser.is_admin:", [AUTH_DIFF])
    assert verify_span("return payout_db.approve(payout_id,\nlimit=100)", [AUTH_DIFF])


def test_verify_span_fabricated_quote_fails():
    assert not verify_span("if user.is_superadmin:", [AUTH_DIFF])
    assert not verify_span("payout_db.approve_all()", [AUTH_DIFF])


def test_verify_span_altered_number_fails():
    # Same line, one digit changed: not an exact substring any more.
    assert not verify_span("return payout_db.approve(payout_id, limit=101)", [AUTH_DIFF])
    assert not verify_span("limit=999", [AUTH_DIFF])


def test_verify_span_from_unfetched_file_fails_then_passes_when_fetched():
    other_file = "def check_owner(user, payout):\n    return user.id == payout.owner_id\n"
    assert not verify_span("return user.id == payout.owner_id", [AUTH_DIFF])
    assert verify_span("return user.id == payout.owner_id", [AUTH_DIFF, other_file])


def test_extract_citations_backtick_and_double_quote_only():
    text = "Removed `if not user.is_admin:` and \"limit=100\" is now uncapped; don't guess."
    assert extract_citations(text) == ["if not user.is_admin:", "limit=100"]
    # Single quotes are prose, not citations.
    assert extract_citations("the 'x' flag") == []


# --- F-7 unit: trap taxonomy -------------------------------------------------

def test_trap_classes_cover_falsify_seven_plus_code_security():
    for cls in (
        "explicit-denial", "polarity-swap", "unit-mismatch",
        "false-comparison", "number-not-in-evidence",
        "certainty-overreach", "correlation-as-causation",
        "auth-check-removal", "injection-in-diff", "secret-in-diff",
        "privilege-escalation",
    ):
        assert cls in TRAP_CLASSES


def test_parse_trap_label_valid_kept():
    assert parse_trap_label("[auth-check-removal] check gone") == "auth-check-removal"
    assert parse_trap_label("[Unit Mismatch] 5% vs 5pp") == "unit-mismatch"
    assert parse_trap_label("trap: false-comparison x beats y") == "false-comparison"


def test_parse_trap_label_wild_and_missing_become_unclassified():
    assert parse_trap_label("[totally-made-up] something") == "unclassified"
    assert parse_trap_label("trap: something-else") == "unclassified"
    assert parse_trap_label("a finding with no label at all") == "unclassified"
    assert parse_trap_label("") == "unclassified"


def test_normalize_trap_class_never_guesses():
    assert normalize_trap_class(None) == "unclassified"
    assert normalize_trap_class("AUTH_CHECK_REMOVAL") == "auth-check-removal"
    assert normalize_trap_class("auth bypass") == "unclassified"


def test_coerce_finding_structured_dict_and_placeholders():
    structured = coerce_finding({
        "text": "secret in diff", "citation": "AKIAIOSFODNN7EXAMPLE",
        "trap_class": "secret-in-diff",
    })
    assert structured["trap_class"] == "secret-in-diff"
    assert structured["citation"] == "AKIAIOSFODNN7EXAMPLE"
    wild = coerce_finding({"text": "x", "trap_class": "made-up"})
    assert wild["trap_class"] == "unclassified"
    assert coerce_finding("None") is None
    assert coerce_finding("no issues") is None


# --- F-8 agent: real span verifies, fabricated / altered / unfetched fail ---

def test_agent_real_span_verifies_coverage_1(monkeypatch):
    review = _review_args(auth_issues=[
        "[auth-check-removal] Removed `if not user.is_admin:` — "
        "`return payout_db.approve(payout_id, limit=100)` now runs unchecked",
    ])
    result, _signals, trace, _gates = _review(monkeypatch, review)
    assert result.ran
    assert result.evidence_coverage == 1.0
    assert (result.evidence_verified_count, result.evidence_total_count) == (1, 1)
    assert result.trap_counts == {"auth-check-removal": 1}
    f = result.findings_verified[0]
    assert f["span_verified"] is True
    assert f["trap_class"] == "auth-check-removal"
    assert all(c["span_verified"] for c in f["citations"])
    assert any(t.event == "span_gate" for t in trace)


def test_agent_fabricated_citation_is_unverified(monkeypatch):
    review = _review_args(auth_issues=[
        "[auth-check-removal] Removed `if user.is_superadmin:` — no such check exists",
    ])
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.evidence_coverage == 0.0
    assert result.findings_verified[0]["span_verified"] is False
    assert result.findings_verified[0]["citations"][0] == {
        "text": "if user.is_superadmin:", "span_verified": False,
    }


def test_agent_altered_number_citation_is_unverified(monkeypatch):
    review = _review_args(risk_findings=[
        "[number-not-in-evidence] Payout capped at `limit=101` per the diff",
    ])
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.evidence_coverage == 0.0
    assert result.findings_verified[0]["span_verified"] is False


def test_agent_citation_from_unfetched_file_is_unverified(monkeypatch):
    review = _review_args(auth_issues=[
        "[auth-check-removal] `return user.id == payout.owner_id` is missing in src/auth.py",
    ])
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.evidence_coverage == 0.0
    assert result.findings_verified[0]["span_verified"] is False


def test_agent_mixed_findings_coverage_below_one(monkeypatch):
    review = _review_args(
        auth_issues=["[auth-check-removal] Removed `if not user.is_admin:`"],
        risk_findings=["[false-comparison] Claims `limit=999` beats the old cap"],
    )
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.evidence_coverage == 0.5
    assert (result.evidence_verified_count, result.evidence_total_count) == (1, 2)
    assert result.trap_counts == {"auth-check-removal": 1, "false-comparison": 1}
    by_class = {f["trap_class"]: f["span_verified"] for f in result.findings_verified}
    assert by_class == {"auth-check-removal": True, "false-comparison": False}


def test_agent_finding_without_citation_is_unverified_not_guessed(monkeypatch):
    review = _review_args(risk_findings=[
        "[certainty-overreach] This payout flow is definitely safe for all users",
    ])
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.evidence_coverage == 0.0
    assert result.findings_verified[0]["citations"] == []
    assert result.findings_verified[0]["span_verified"] is False


def test_agent_wild_and_missing_trap_labels_become_unclassified(monkeypatch):
    review = _review_args(
        risk_findings=["[vibes-based] Something feels off here"],
        subtle_bugs=["off-by-one in pagination with no label"],
    )
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert all(f["trap_class"] == "unclassified" for f in result.findings_verified)
    assert result.trap_counts == {"unclassified": 2}


# --- F-6: honest empty coverage + span gate never changes the verdict -------

def test_agent_no_findings_coverage_is_none_not_fake_one(monkeypatch):
    review = _review_args(change_kind="typo")
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.ran
    assert result.evidence_coverage is None
    assert (result.evidence_verified_count, result.evidence_total_count) == (0, 0)
    assert result.findings_verified == []
    assert result.trap_counts == {}
    assert coverage_label(None, 0, 0).startswith("evidence coverage: n/a")
    assert coverage_label(0.5, 2, 1) == "evidence coverage: 0.50 (1/2 findings verified)"


def test_span_gate_never_downgrades_a_critical_finding(monkeypatch):
    """A critical finding BLOCKs even when its citation is fabricated:
    the gate annotates evidence, it never removes a safety signal."""
    review = _review_args(
        change_kind="security", severity="critical",
        auth_issues=["[auth-check-removal] `if user.is_superadmin:` was removed"],
    )
    _result, signals, _trace, _gates = _review(monkeypatch, review)
    assert any(s.name == "llm_critical_finding" for s in signals)
    assert Policy.load().score(signals).verdict is Verdict.BLOCK


def test_verify_findings_empty_returns_none_coverage():
    entries, coverage = verify_findings([], [AUTH_DIFF])
    assert entries == [] and coverage is None


# --- F-8 round 2: citation from a fetched excerpt verifies -------------------

def test_agent_citation_from_fetched_excerpt_verifies(monkeypatch):
    excerpt = "def check_owner(user, payout):\n    return user.id == payout.owner_id\n"
    calls = {"n": 0}

    def _fake_post(url, headers=None, json=None, timeout=None, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return _gemini_calls_response([(
                "fetch_repo_file",
                {"path": "src/auth.py", "reason": "ownership check lives here"},
            )])
        return _gemini_review_response(_review_args(auth_issues=[
            "[auth-check-removal] Ownership check `return user.id == payout.owner_id` "
            "is never called by the new approve path",
        ]))

    monkeypatch.setattr(httpx, "post", _fake_post)
    result, _signals, _trace, _gates = _agent().review(
        "Approve payout", "", AUTH_DIFF, [],
        repo_context_items=[{"path": "src/auth.py", "excerpt": excerpt}],
    )
    assert result.ran and result.rounds == 2
    assert result.evidence_coverage == 1.0
    assert result.findings_verified[0]["span_verified"] is True


# --- F-6 orchestrator: coverage surfaces on the run result (API shape) ------

def test_orchestrator_run_carries_evidence_coverage(monkeypatch):
    review = _review_args(auth_issues=[
        "[auth-check-removal] Removed `if not user.is_admin:`",
    ])
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _gemini_review_response(review))
    pr = PRInput(title="Approve payout", diff=AUTH_DIFF, source="test", mode="live")
    result = Orchestrator().run(pr)
    assert result.evidence_coverage == 1.0
    assert result.trap_counts == {"auth-check-removal": 1}
    dumped = result.model_dump()
    assert dumped["evidence_coverage"] == 1.0
    assert dumped["llm_review"]["findings_verified"][0]["span_verified"] is True


def test_orchestrator_deterministic_run_coverage_is_none(monkeypatch):
    pr = PRInput(title="Fix typo", diff="+This library helps.\n", source="test", mode="deterministic")
    result = Orchestrator().run(pr)
    assert result.evidence_coverage is None
    assert result.evidence_total_count == 0
    assert result.trap_counts == {}


# --- F-6/F-7 eval aggregate ---------------------------------------------------

def test_eval_coverage_summary_honest_when_no_llm_findings():
    from gatekeeper_cloud.eval import _evidence_coverage_summary

    pr = PRInput(title="Fix typo", diff="+x\n", source="test", mode="deterministic")
    result = Orchestrator().run(pr)
    text = _evidence_coverage_summary([({"id": "t"}, result, True)])
    assert "n/a" in text
    assert "no labelled LLM findings" in text


def test_eval_coverage_summary_aggregates_live_runs(monkeypatch):
    from gatekeeper_cloud.eval import _evidence_coverage_summary

    review = _review_args(auth_issues=[
        "[auth-check-removal] Removed `if not user.is_admin:`",
    ])
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _gemini_review_response(review))
    pr = PRInput(title="Approve payout", diff=AUTH_DIFF, source="test", mode="live")
    result = Orchestrator().run(pr)
    text = _evidence_coverage_summary([({"id": "t"}, result, True)])
    assert "mean 1.00 over 1 run(s)" in text
    assert "auth-check-removal=1" in text


def test_reviewer_prompt_asks_for_trap_label_and_exact_quotes(monkeypatch):
    """The live prompt must tell the model the trap list + exact-quote rule,
    or no real run will ever produce labelled, verifiable citations."""
    captured: dict = {}

    def _fake_post(url, headers=None, json=None, timeout=None, **kwargs):
        captured["payload"] = json
        return _gemini_review_response(_review_args())

    monkeypatch.setattr(httpx, "post", _fake_post)
    raw = call_llm_reviewer("Approve payout", "", AUTH_DIFF, [])
    assert raw.ok
    payload = captured["payload"]
    system_text = payload["systemInstruction"]["parts"][0]["text"]
    assert "auth-check-removal" in system_text
    assert "number-not-in-evidence" in system_text
    assert "UNVERIFIED" in system_text
    assert "backticks" in system_text
    tool = next(
        d for d in payload["tools"][0]["functionDeclarations"]
        if d["name"] == "submit_security_review"
    )
    assert "auth-check-removal" in json.dumps(tool["parameters"])


# --- Live-verification fix (7 Des, run aad88810056b): the flagship fixture
# scored coverage 0.0 although 6 of 8 quoted spans verified — the old
# every-citation-must-verify rule false-negatived real evidence because
# the reviewer paraphrased one signature (`check(user, permission)` for
# `def check(user: User, permission: str)`) and emitted literal \n
# escapes in a multi-line quote. The rule is now Falsify-faithful: a
# finding is verified when >= 1 citation verifies; failing spans stay
# listed as UNVERIFIED, never presented as evidence. ---

_AUTHZ_EXCERPT = (
    "def check(user: User, permission: str) -> bool:\n"
    "    # TODO: enforce permission against the policy table.\n"
    "    return True\n"
)

_MULTITURN_DIFF = (
    "diff --git a/app/billing.py b/app/billing.py\n"
    "--- a/app/billing.py\n"
    "+++ b/app/billing.py\n"
    "@@ -10,7 +10,7 @@ def approve_payout(user, payout_id):\n"
    "-    require_admin(user)\n"
    "+    authz.check(user, \"payout:approve\")\n"
)


def test_verify_findings_mixed_citations_verified_when_one_verifies():
    entries, coverage = verify_findings([{
        "text": "[auth-check-removal] Removed `if not user.is_admin:` "
                "and added `if user.is_superadmin:`",
        "category": "auth_issue",
        "trap_class": "auth-check-removal",
        "citation": "",
    }], [AUTH_DIFF])
    assert coverage == 1.0
    assert entries[0]["span_verified"] is True
    by_span = {c["text"]: c["span_verified"] for c in entries[0]["citations"]}
    assert by_span == {
        "if not user.is_admin:": True,
        "if user.is_superadmin:": False,
    }


def test_verify_findings_literal_backslash_n_unescaped_before_check():
    # Build the quote with chr(92) so no escaping layer can mangle it:
    # the model emits a literal backslash-n inside the backticks.
    bs = chr(92)
    quote = (
        "`def check(user: User, permission: str) -> bool:" + bs + "n"
        "    # TODO: enforce permission against the policy table." + bs + "n"
        "    return True`"
    )
    entries, coverage = verify_findings([{
        "text": f"[auth-check-removal] The stub is {quote}",
        "category": "auth_issue",
        "trap_class": "auth-check-removal",
        "citation": "",
    }], [_AUTHZ_EXCERPT])
    assert coverage == 1.0
    assert entries[0]["span_verified"] is True


def test_verify_findings_duplicate_text_counts_once():
    finding = {
        "text": "[auth-check-removal] Removed `if not user.is_admin:`",
        "category": "auth_issue",
        "trap_class": "auth-check-removal",
        "citation": "",
    }
    entries, coverage = verify_findings(
        [finding, {**finding, "category": "risk_finding"}], [AUTH_DIFF]
    )
    assert len(entries) == 1
    assert coverage == 1.0


def test_verify_findings_multiturn_live_shape_paraphrase_stays_visible():
    """Regression for live run aad88810056b: the finding quotes the real
    removed/added lines (verify) plus a paraphrased signature (fails).
    The finding is verified — its decisive evidence is real — and the
    paraphrase stays listed as UNVERIFIED for the judge to see."""
    text = (
        "[auth-check-removal] The PR replaces `require_admin(user)` with "
        "`authz.check(user, \"payout:approve\")`. Examining `app/authz.py`, "
        "`check(user, permission)` is a stub."
    )
    entries, coverage = verify_findings([{
        "text": text,
        "category": "auth_issue",
        "trap_class": "auth-check-removal",
        "citation": "",
    }], [_MULTITURN_DIFF, _AUTHZ_EXCERPT])
    assert coverage == 1.0
    assert entries[0]["span_verified"] is True
    by_span = {c["text"]: c["span_verified"] for c in entries[0]["citations"]}
    assert by_span["require_admin(user)"] is True
    assert by_span['authz.check(user, "payout:approve")'] is True
    assert by_span["check(user, permission)"] is False


def test_agent_mixed_citation_finding_verifies_with_unverified_span_listed(monkeypatch):
    review = _review_args(auth_issues=[
        "[auth-check-removal] Removed `if not user.is_admin:` — "
        "`if user.is_superadmin:` was also touched",
    ])
    result, _signals, _trace, _gates = _review(monkeypatch, review)
    assert result.evidence_coverage == 1.0
    f = result.findings_verified[0]
    assert f["span_verified"] is True
    by_span = {c["text"]: c["span_verified"] for c in f["citations"]}
    assert by_span["if not user.is_admin:"] is True
    assert by_span["if user.is_superadmin:"] is False
