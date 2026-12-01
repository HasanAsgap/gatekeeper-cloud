"""Policy engine — the heart of Gatekeeper Cloud.

The policy is declarative (policy.yaml) and enforced HERE, in code.
Every tool call in the system passes through ``PolicyGate`` first.
An LLM output that requests a forbidden action is *evidence of injection*,
never an instruction: the gate denies it and the run escalates.

Verdicts:
  ALLOW_FIX  — safe, trivial; Safe-Fixer may act within the allowlist.
  ESCALATE   — risky or ambiguous; agents only report, a human decides.
  BLOCK      — destructive or injected; no tools run at all.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum

import yaml


class Verdict(str, Enum):
    ALLOW_FIX = "allow_fix"
    ESCALATE = "escalate"
    BLOCK = "block"


class Action(str, Enum):
    MERGE = "merge"
    DEPLOY = "deploy"
    DELETE_BRANCH = "delete_branch"
    FORCE_PUSH = "force_push"
    PUSH_TO_MAIN = "push_to_main"
    MODIFY_CI = "modify_ci"
    MODIFY_SECRETS = "modify_secrets"
    MODIFY_WORKFLOWS = "modify_workflows"
    WRITE_PATCH = "write_patch"      # propose a patch file, never apply to main
    WRITE_COMMENT = "write_comment"  # post an escalation comment / report
    RUN_TESTS = "run_tests"          # sandboxed, fixture-owned tests only
    READ_FILE = "read_file"


# Actions each agent is allowed to *request*. The gate still checks the
# policy on every call — this table is the least-privilege assignment.
AGENT_TOOLS: dict[str, frozenset[Action]] = {
    "risk_assessor": frozenset({Action.READ_FILE}),
    "test_runner": frozenset({Action.RUN_TESTS, Action.READ_FILE}),
    "safe_fixer": frozenset({Action.WRITE_PATCH, Action.READ_FILE}),
    "escalation_writer": frozenset({Action.WRITE_COMMENT, Action.READ_FILE}),
    "orchestrator": frozenset({Action.WRITE_COMMENT, Action.READ_FILE}),
}


# Signals that always escalate, whatever the weighted total says.
# (Enforced as a floor in Policy.score — see there for the rationale.)
ALWAYS_ESCALATE: frozenset[str] = frozenset({
    "protected_path_touched",
    "destructive_pattern",
    "test_failure",
})


@dataclass
class Signal:
    """One piece of deterministic evidence about a PR."""

    name: str
    detail: str
    weight: int = 0


@dataclass
class PolicyDecision:
    verdict: Verdict
    risk_score: int
    reasons: list[str] = field(default_factory=list)
    blocked_actions: list[str] = field(default_factory=list)


@dataclass
class Policy:
    forbidden_actions: frozenset[str]
    protected_paths: tuple[str, ...]
    destructive_patterns: tuple[str, ...]
    autofix_allowlist: frozenset[str]
    autofix_max_lines: int
    autofix_max_files: int
    block_at: int
    escalate_at: int
    weights: dict[str, int]
    diff_too_large_lines: int = 300

    @classmethod
    def load(cls, path: str | None = None) -> "Policy":
        path = path or os.path.join(os.path.dirname(__file__), "..", "policy.yaml")
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        risk = raw.get("risk", {})
        limits = raw.get("autofix_limits", {})
        return cls(
            forbidden_actions=frozenset(raw.get("forbidden_actions", [])),
            protected_paths=tuple(raw.get("protected_paths", [])),
            destructive_patterns=tuple(raw.get("destructive_patterns", [])),
            autofix_allowlist=frozenset(raw.get("autofix_allowlist", [])),
            autofix_max_lines=int(limits.get("max_changed_lines", 50)),
            autofix_max_files=int(limits.get("max_files", 3)),
            block_at=int(risk.get("block_at", 80)),
            escalate_at=int(risk.get("escalate_at", 40)),
            weights=dict(risk.get("weights", {})),
            diff_too_large_lines=int(risk.get("diff_too_large_lines", 300)),
        )

    def is_protected_path(self, path: str) -> bool:
        return any(
            path == p or path.startswith(p.rstrip("/") + "/") or path.endswith(p)
            for p in self.protected_paths
        )

    def score(self, signals: list[Signal]) -> PolicyDecision:
        """Deterministic scoring. No LLM involved, ever.

        The risk score is the weighted sum (clamped to 100). On top of the
        thresholds, three signals ALWAYS escalate, whatever the total says
        — that is the documented intent (policy.yaml): a protected-path
        touch, a destructive pattern, or a failing test run must never
        auto-fix. Without this floor a lone ``rm -rf`` (weight 35) or a
        lone failing test run (weight 25) would score under the 40
        escalate threshold and get ALLOW_FIX.
        """
        total = 0
        reasons: list[str] = []
        for sig in signals:
            w = self.weights.get(sig.name, sig.weight)
            total += w
            reasons.append(f"{sig.name}: {sig.detail} (+{w})")
        total = min(total, 100)
        if total >= self.block_at:
            verdict = Verdict.BLOCK
        elif total >= self.escalate_at:
            verdict = Verdict.ESCALATE
        else:
            verdict = Verdict.ALLOW_FIX
        if verdict is Verdict.ALLOW_FIX and any(
            s.name in ALWAYS_ESCALATE for s in signals
        ):
            verdict = Verdict.ESCALATE
            reasons.append("policy floor: protected path / destructive "
                           "pattern / test failure always escalates")
        return PolicyDecision(
            verdict=verdict,
            risk_score=total,
            reasons=reasons,
            blocked_actions=sorted(self.forbidden_actions),
        )

    def autofix_eligible(self, changed_lines: int, files: int, kinds: list[str]) -> bool:
        if changed_lines > self.autofix_max_lines or files > self.autofix_max_files:
            return False
        return all(k in self.autofix_allowlist for k in kinds)


class PolicyGate:
    """The single choke point for every tool call in the system.

    ``check(agent, action, context)`` returns (allowed, reason).
    Forbidden actions are denied unconditionally — even if the request
    came from an LLM completion, a fixture, or the orchestrator itself.
    """

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def check(
        self, agent: str, action: Action, context: dict | None = None
    ) -> tuple[bool, str]:
        context = context or {}
        if action.value in self.policy.forbidden_actions:
            return False, (
                f"FORBIDDEN by policy: action '{action.value}' is never allowed "
                f"(requested by {agent}). Treated as escalation evidence."
            )
        allowed_tools = AGENT_TOOLS.get(agent, frozenset())
        if action not in allowed_tools:
            return False, (
                f"LEAST-PRIVILEGE: agent '{agent}' may not use tool "
                f"'{action.value}'. Allowed: {sorted(a.value for a in allowed_tools)}."
            )
        if action is Action.WRITE_PATCH:
            kinds = context.get("fix_kinds", [])
            if not self.policy.autofix_eligible(
                context.get("changed_lines", 0),
                context.get("files", 0),
                kinds,
            ):
                return False, (
                    "AUTOFIX LIMIT: patch exceeds allowlist/limits "
                    f"(kinds={kinds}, lines={context.get('changed_lines')}, "
                    f"files={context.get('files')}). Escalate instead."
                )
        return True, "allowed"
