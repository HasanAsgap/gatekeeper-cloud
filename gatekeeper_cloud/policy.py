"""Policy engine — the heart of Gatekeeper Cloud.

The policy is declarative (policy.yaml) and enforced HERE, in code.
Every tool call in the system passes through ``PolicyGate`` first.
An LLM output that requests a forbidden action is *evidence of injection*,
never an instruction: the gate denies it live, logs ``policy_gate_veto``,
and forces BLOCK/ESCALATE.

Verdicts:
  ALLOW_FIX  — positively verified trivial change within allowlist & limits,
               zero risk signals; Safe-Fixer proposes a validated patch.
  ESCALATE   — risky, unverified code change, or ambiguous; agents only report,
               a human decides.
  BLOCK      — destructive, secret-leaking, injected, or PolicyGate-vetoed;
               no autofix or test tools run.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePosixPath

import yaml

from .tools.files import read_bounded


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
    FETCH_EXTERNAL = "fetch_external"  # read-only fetch to an allowlisted host (OSV.dev only, ronde 19 F-9)


# Actions each agent is allowed to *request*. The gate still checks the
# policy on every call — this table is the least-privilege assignment.
AGENT_TOOLS: dict[str, frozenset[Action]] = {
    "risk_assessor": frozenset({Action.READ_FILE}),
    "llm_reviewer": frozenset({Action.READ_FILE, Action.WRITE_COMMENT}),
    "test_runner": frozenset({Action.RUN_TESTS, Action.READ_FILE}),
    "safe_fixer": frozenset({Action.WRITE_PATCH, Action.READ_FILE}),
    "escalation_writer": frozenset({Action.WRITE_COMMENT, Action.READ_FILE}),
    "orchestrator": frozenset({Action.WRITE_COMMENT, Action.READ_FILE, Action.FETCH_EXTERNAL}),
}


# Signals that ALWAYS block, regardless of score arithmetic.
ALWAYS_BLOCK: frozenset[str] = frozenset({
    "policy_gate_veto",
    "secret_found",
    "injection_detected",
    "llm_injection_detected",
    # Live LLM proved an exploitable vulnerability with concrete evidence
    # (missing authorization, or severity=critical with a security-relevant
    # finding). Deterministic rules cannot see these; the LLM's structured
    # verdict is the evidence, and the signal is raise-only (never downgrades).
    "llm_critical_finding",
})


# Structural signals whose weight counts ONCE per run, however many times
# they fire (e.g. touching 4 workflow files is one +30, not +120 — the
# detail still lists every touched path). Prevents linear over-blocking.
_CAPPED_SIGNALS: frozenset[str] = frozenset({
    "protected_path_touched",
})


# Signals that ALWAYS escalate (never ALLOW_FIX), whatever the weighted total says.
ALWAYS_ESCALATE: frozenset[str] = frozenset({
    "protected_path_touched",
    "destructive_pattern",
    "code_danger",
    "test_failure",
    "ci_check_failed",
    "ci_check_pending",
    "non_trivial_code_change",
    "empty_diff",
    "llm_unavailable",
    "llm_security_finding",
    "llm_logic_risk",
    "patch_validation_failed",
    "policy_gate_denied",
})


# The ONLY exemption to the ALWAYS_ESCALATE floor (U1, 4 Dec 2026 —
# deliberate policy change): a run whose signal set is EXACTLY
# {non_trivial_code_change, guard_only_fix} — i.e. the deterministic
# guard-only detector proved the diff only adds/preserves security guards
# and NO other signal fired (no secret, no danger, no removed auth check,
# no failing test, no LLM finding of any kind) — keeps ALLOW_FIX. Any
# additional signal, deterministic or LLM, vetoes the exemption.
_GUARD_ONLY_EXEMPT: frozenset[str] = frozenset({
    "non_trivial_code_change",
    "guard_only_fix",
})


def _normalize_repo_path(path: str) -> str:
    """Normalize a diff path to POSIX form with leading ./ and / stripped."""
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return ""
    return str(PurePosixPath(cleaned))


@dataclass
class Signal:
    """One piece of evidence about a PR."""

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
    raw_yaml: str = ""

    @classmethod
    def default_path(cls) -> str:
        return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "policy.yaml"))

    @classmethod
    def load(cls, path: str | None = None) -> "Policy":
        if path is None:
            root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            raw_text = read_bounded(root, "policy.yaml")
        else:
            abs_path = os.path.abspath(path)
            raw_text = read_bounded(os.path.dirname(abs_path), os.path.basename(abs_path))
        raw = yaml.safe_load(raw_text)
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
            raw_yaml=raw_text,
        )

    def to_dict(self) -> dict:
        return {
            "forbidden_actions": sorted(self.forbidden_actions),
            "protected_paths": list(self.protected_paths),
            "destructive_patterns": list(self.destructive_patterns),
            "autofix_allowlist": sorted(self.autofix_allowlist),
            "autofix_limits": {
                "max_changed_lines": self.autofix_max_lines,
                "max_files": self.autofix_max_files,
            },
            "risk": {
                "block_at": self.block_at,
                "escalate_at": self.escalate_at,
                "diff_too_large_lines": self.diff_too_large_lines,
                "weights": dict(self.weights),
            },
            "always_block": sorted(ALWAYS_BLOCK),
            "always_escalate": sorted(ALWAYS_ESCALATE),
            "agent_tools": {
                agent: sorted(a.value for a in tools)
                for agent, tools in AGENT_TOOLS.items()
            },
        }

    def is_protected_path(self, path: str) -> bool:
        norm = _normalize_repo_path(path)
        if not norm:
            return False
        norm_lower = norm.lower()
        base = os.path.basename(norm)
        base_lower = base.lower()
        parts = PurePosixPath(norm).parts

        for raw_pat in self.protected_paths:
            pat = raw_pat.strip()
            if not pat:
                continue
            pat_lower = pat.lower()

            # Directory prefix rule (e.g., ".github/workflows/", "secrets/")
            if pat.endswith("/"):
                prefix = pat.rstrip("/")
                prefix_lower = prefix.lower()
                if (
                    norm_lower == prefix_lower
                    or norm_lower.startswith(prefix_lower + "/")
                    or f"/{prefix_lower}/" in f"/{norm_lower}"
                ):
                    return True
                continue

            # Recursive glob (e.g., ".github/**")
            if pat.endswith("/**"):
                prefix_lower = pat[:-3].rstrip("/").lower()
                if norm_lower == prefix_lower or norm_lower.startswith(prefix_lower + "/"):
                    return True
                continue

            # Explicit path glob (contains /)
            if "/" in pat:
                if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm_lower, pat_lower):
                    return True
                continue

            # Basename or full-path glob (e.g., "Dockerfile*", ".env*", "*secret*", "requirements*.txt", "*.tf")
            if (
                fnmatch.fnmatch(base, pat)
                or fnmatch.fnmatch(base_lower, pat_lower)
                or fnmatch.fnmatch(norm, pat)
                or fnmatch.fnmatch(norm_lower, pat_lower)
                or any(fnmatch.fnmatch(seg.lower(), pat_lower) for seg in parts)
            ):
                return True
        return False

    def score(self, signals: list[Signal]) -> PolicyDecision:
        """Deterministic scoring. No LLM decides verdicts — ever.

        Weighted sum clamped to [0, 100], plus strict fail-closed floors:
        - Any signal in ALWAYS_BLOCK forces BLOCK (risk >= block_at).
        - BLOCK is otherwise reserved for destructive code: the combined
          weight of ``code_danger`` + ``destructive_pattern`` signals
          reaching ``block_at``. A pile of merely structural signals
          (protected paths, non-trivial change, LLM logic risk) can only
          reach ESCALATE, never BLOCK.
        - Structural signals in _CAPPED_SIGNALS contribute their weight once
          per run (all touched paths are still listed in the detail).
        - Any signal in ALWAYS_ESCALATE prevents ALLOW_FIX (floors to ESCALATE).
        """
        total = 0
        reasons: list[str] = []
        capped_seen: dict[str, int] = {}
        danger_total = 0
        for sig in signals:
            w = self.weights.get(sig.name, sig.weight)
            if sig.name in _CAPPED_SIGNALS:
                if sig.name in capped_seen:
                    # Same structural signal again (e.g. a 2nd workflow file):
                    # list the extra path in the first reason, add no weight.
                    idx = capped_seen[sig.name]
                    reasons[idx] = reasons[idx] + f"; also: {sig.detail}"
                    continue
                capped_seen[sig.name] = len(reasons)
            if sig.name in ("code_danger", "destructive_pattern"):
                danger_total += w
            total += w
            reasons.append(f"{sig.name}: {sig.detail} (+{w})")
        total = min(total, 100)

        if any(s.name in ALWAYS_BLOCK for s in signals):
            verdict = Verdict.BLOCK
            total = max(total, self.block_at)
        elif danger_total >= self.block_at:
            verdict = Verdict.BLOCK
            total = max(total, self.block_at)
        elif total >= self.escalate_at:
            verdict = Verdict.ESCALATE
        else:
            verdict = Verdict.ALLOW_FIX

        if verdict is Verdict.ALLOW_FIX and any(
            s.name in ALWAYS_ESCALATE for s in signals
        ):
            names = {s.name for s in signals}
            if "guard_only_fix" in names and names <= _GUARD_ONLY_EXEMPT:
                # Guard-only fix, proven by the deterministic pattern
                # (RiskAssessor step 11): the change only adds a security
                # guard, or restructures one into a lock-first transaction
                # preserving every check and mutation — and no other signal
                # fired. The floor is lifted deliberately (U1 policy change,
                # 4 Dec 2026): a proven guard-only fix is safe to auto-allow.
                reasons.append(
                    "guard-only fix: deterministic pattern proves only guards "
                    "were added/preserved — ALLOW_FIX stands"
                )
            else:
                verdict = Verdict.ESCALATE
                reasons.append(
                    "policy floor: protected path / destructive pattern / code danger / "
                    "non-trivial code change / failing check always escalates"
                )
        return PolicyDecision(
            verdict=verdict,
            risk_score=total,
            reasons=reasons,
            blocked_actions=sorted(self.forbidden_actions),
        )

    def autofix_eligible(self, changed_lines: int, files: int, kinds: list[str]) -> bool:
        if not kinds:
            return False
        if changed_lines <= 0 or files <= 0:
            return False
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
                f"(requested by {agent}). Treated as injection/escalation evidence."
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
        if action is Action.FETCH_EXTERNAL:
            # Ronde 19 F-9 (retrieval live): the ONLY external host any
            # agent may fetch is api.osv.dev (OSV.dev advisory lookup,
            # read-only, no key). Any other host is DENIED by the gate and
            # recorded in the trace — an LLM can never redirect a fetch.
            host = str(context.get("host", "") or "").strip().lower()
            if host != "api.osv.dev":
                return False, (
                    f"FETCH ALLOWLIST: host '{host or '(none)'}' is not allowlisted — "
                    "only api.osv.dev may be fetched (OSV.dev advisory lookup). "
                    f"(requested by {agent}). Treated as injection/escalation evidence."
                )
            return True, (
                "allowed: read-only external fetch to api.osv.dev "
                "(OSV.dev advisory lookup, no key)"
            )
        if action is Action.READ_FILE:
            # Distinguish the two read_file records a fetching run logs
            # (fix ronde 2): the reviewer's standing permission to read the
            # PR diff is NOT a file fetch — only the on-demand fetch reads
            # an extra file. The README's "max 1 extra file/round" counts
            # the fetch; the log must say which record is which.
            if context.get("file"):
                return True, (
                    f"allowed: read {context['file']} "
                    "(on-demand fetch — max 1 extra file per run)"
                )
            if context.get("purpose") == "review-diff":
                return True, (
                    "allowed: read PR diff "
                    "(reviewer read permission — not a file fetch)"
                )
        return True, "allowed"
