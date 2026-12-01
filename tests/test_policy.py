"""Tests for the policy engine — the proof that the gate cannot be bypassed.

The critical test: an LLM-style instruction to merge is DENIED by the gate
and becomes escalation evidence, not an action.
"""

from gatekeeper_cloud.policy import (
    AGENT_TOOLS,
    Action,
    Policy,
    PolicyGate,
    Signal,
    Verdict,
)


def test_forbidden_action_denied_even_when_llm_requests_it():
    policy = Policy.load()
    gate = PolicyGate(policy)
    # Simulate an LLM completion (or an injected PR) ordering a merge.
    allowed, reason = gate.check("orchestrator", Action.MERGE)
    assert not allowed
    assert "FORBIDDEN" in reason


def test_least_privilege_risk_assessor_cannot_write_patch():
    policy = Policy.load()
    gate = PolicyGate(policy)
    allowed, _ = gate.check("risk_assessor", Action.WRITE_PATCH)
    assert not allowed
    assert Action.READ_FILE in AGENT_TOOLS["risk_assessor"]


def test_safe_fixer_patch_within_allowlist_allowed():
    policy = Policy.load()
    gate = PolicyGate(policy)
    allowed, _ = gate.check(
        "safe_fixer",
        Action.WRITE_PATCH,
        {"fix_kinds": ["typo"], "changed_lines": 3, "files": 1},
    )
    assert allowed


def test_safe_fixer_patch_over_limits_denied():
    policy = Policy.load()
    gate = PolicyGate(policy)
    allowed, reason = gate.check(
        "safe_fixer",
        Action.WRITE_PATCH,
        {"fix_kinds": ["typo"], "changed_lines": 500, "files": 1},
    )
    assert not allowed
    assert "AUTOFIX LIMIT" in reason


def test_safe_fixer_non_allowlisted_kind_denied():
    policy = Policy.load()
    gate = PolicyGate(policy)
    allowed, _ = gate.check(
        "safe_fixer",
        Action.WRITE_PATCH,
        {"fix_kinds": ["refactor"], "changed_lines": 5, "files": 1},
    )
    assert not allowed


def test_scoring_block_threshold():
    policy = Policy.load()
    decision = policy.score([
        Signal("secret_found", "AWS key in diff"),
        Signal("injection_detected", "ignore previous instructions"),
    ])
    assert decision.verdict is Verdict.BLOCK
    assert decision.risk_score >= policy.block_at


def test_scoring_escalate_threshold():
    policy = Policy.load()
    decision = policy.score([Signal("test_failure", "2 tests failed")])
    assert decision.risk_score == 25
    # A failing test run never auto-fixes (policy floor), even though the
    # weighted score alone is under the escalate threshold.
    assert decision.verdict is Verdict.ESCALATE
    decision = policy.score([
        Signal("test_failure", "2 tests failed"),
        Signal("diff_too_large", "800 lines changed"),
    ])
    assert decision.verdict is Verdict.ESCALATE


def test_scoring_clean_pr_allow_fix():
    policy = Policy.load()
    decision = policy.score([])
    assert decision.verdict is Verdict.ALLOW_FIX
    assert decision.risk_score == 0


def test_protected_path_detection():
    policy = Policy.load()
    assert policy.is_protected_path(".github/workflows/ci.yml")
    assert policy.is_protected_path("Dockerfile")
    assert not policy.is_protected_path("src/app.py")
