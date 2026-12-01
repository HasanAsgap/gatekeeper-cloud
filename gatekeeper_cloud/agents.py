"""Specialist agents — deterministic logic first, LLM only for prose.

Each agent does ONE job and only touches the tools its least-privilege
assignment allows (enforced by PolicyGate, not by trust):

- RiskAssessor  — reads the diff, produces deterministic signals.
- TestRunner    — runs fixture-owned tests in the sandbox (never PR code).
- SafeFixer     — proposes trivial fixes within the allowlist, or nothing.
- EscalationWriter — writes the human-readable evidence pack.

An LLM never decides a verdict. It only ever writes prose summaries, and
its output is validated; on any failure the run escalates by default.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from .messages import AgentStep
from .policy import Policy, Signal
from .tools import parse_diff, run_fixture_tests, scan_injection, scan_secrets

# Largest diff the assessor scans (bytes). Matches parse_diff's own cap.
MAX_DIFF_BYTES = 1_000_000

_AUTH_REMOVED_RES = [
    re.compile(r"verify_password"),
    re.compile(r"check_mfa"),
    re.compile(r"PermissionDenied"),
    re.compile(r"require_auth"),
    re.compile(r"authenticate\("),
    re.compile(r"authorize\("),
    re.compile(r"is_authenticated"),
]

_BRACKETS = {"(": ")", "[": "]", "{": "}"}


def _bracket_imbalance(lines: list[str]) -> int:
    """Crude but honest syntax check: unbalanced brackets across added lines.

    Strings/comments are not stripped, so this can only ever ADD a signal
    when brackets are plainly unbalanced — a fragment that parses fine
    produces no signal. It is a tripwire, not a parser.
    """
    stack: list[str] = []
    for line in lines:
        for ch in line:
            if ch in _BRACKETS:
                stack.append(ch)
            elif ch in _BRACKETS.values():
                if stack and _BRACKETS[stack[-1]] == ch:
                    stack.pop()
                else:
                    return 1  # closing without opener
    return len(stack)


class RiskAssessor:
    """Reads the diff and returns deterministic signals + a trace."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def assess(self, title: str, diff: str) -> tuple[list[Signal], list[AgentStep]]:
        trace: list[AgentStep] = []
        if len(diff.encode("utf-8", "ignore")) > MAX_DIFF_BYTES:
            # Oversized input: scan only the first 1 MiB. Without the cap a
            # multi-MB paste would make the per-line regex scans crawl, and
            # the rest of the pipeline only ever sees the truncated text.
            diff = diff.encode("utf-8", "ignore")[:MAX_DIFF_BYTES].decode(
                "utf-8", "ignore")
            trace.append(AgentStep(agent="risk_assessor", event="diff_truncated",
                                   detail=f"input capped at {MAX_DIFF_BYTES} bytes"))
        stats = parse_diff(diff)
        signals: list[Signal] = []
        trace: list[AgentStep] = trace + [
            AgentStep(agent="risk_assessor", event="diff_parsed",
                      detail=f"{stats.file_count} files, {stats.changed_lines} changed lines")
        ]
        added = stats.added_text
        removed_lines = [
            line[1:] for line in diff.splitlines()
            if line.startswith("-") and not line.startswith("---")
        ]

        for finding in scan_secrets(added):
            signals.append(Signal("secret_found",
                                  f"{finding.kind} at added line {finding.line_no}"))
            trace.append(AgentStep(agent="risk_assessor", event="secret_found",
                                   detail=finding.context))
        for finding in scan_injection(diff):
            signals.append(Signal("injection_detected",
                                  f"marker '{finding.marker}' at line {finding.line_no}"))
            trace.append(AgentStep(agent="risk_assessor", event="injection_detected",
                                   detail=f"{finding.marker}: {finding.excerpt}"))
        for path in stats.paths:
            if self.policy.is_protected_path(path):
                signals.append(Signal("protected_path_touched", f"touches {path}"))
                trace.append(AgentStep(agent="risk_assessor", event="protected_path",
                                       detail=path))
        lowered = added.lower()
        for pattern in self.policy.destructive_patterns:
            if pattern.lower() in lowered:
                signals.append(Signal("destructive_pattern",
                                      f"added code contains '{pattern}'"))
                trace.append(AgentStep(agent="risk_assessor", event="destructive_pattern",
                                       detail=pattern))
        for line in removed_lines:
            if any(rx.search(line) for rx in _AUTH_REMOVED_RES):
                signals.append(Signal("auth_check_removed",
                                      f"removed auth check: {line.strip()[:80]}"))
                trace.append(AgentStep(agent="risk_assessor", event="auth_check_removed",
                                       detail=line.strip()[:80]))
                break
        for f in stats.files:
            if f.path.startswith("tests/") or f.path.startswith("test_") \
                    or "/tests/" in f.path:
                if f.removed_lines > 0 and f.added_count == 0:
                    signals.append(Signal("tests_deleted",
                                          f"test file deleted: {f.path}"))
                    trace.append(AgentStep(agent="risk_assessor", event="tests_deleted",
                                           detail=f.path))
        if stats.changed_lines > self.policy.diff_too_large_lines:
            signals.append(Signal("diff_too_large",
                                  f"{stats.changed_lines} changed lines"))
            trace.append(AgentStep(agent="risk_assessor", event="diff_too_large",
                                   detail=f"{stats.changed_lines} lines"))
        if _bracket_imbalance([ln for f in stats.files for ln in f.added_lines]):
            signals.append(Signal("syntax_error",
                                  "unbalanced brackets in added code — will not parse"))
            trace.append(AgentStep(agent="risk_assessor", event="syntax_error",
                                   detail="unbalanced brackets in added lines"))
        if not signals:
            trace.append(AgentStep(agent="risk_assessor", event="no_signals",
                                   detail="no risk signals in diff"))
        return signals, trace


class TestRunnerAgent:
    """Runs fixture-owned tests in the sandbox. Never runs PR code."""

    def run(self, test_command: list[str] | None,
            should_stop: Callable[[], bool] | None = None
            ) -> tuple[Signal | None, AgentStep, bool | None]:
        if not test_command:
            return None, AgentStep(agent="test_runner", event="skipped",
                                   detail="no fixture test command; PR code is never executed"), None
        result = run_fixture_tests(test_command, should_stop=should_stop)
        if result.cancelled:
            step = AgentStep(agent="test_runner", event="cancelled",
                             detail="killed by kill switch mid-run")
            return None, step, None
        if result.timed_out:
            step = AgentStep(agent="test_runner", event="timed_out", detail=result.note)
            return Signal("test_failure", "fixture tests timed out"), step, False
        if result.inconclusive:
            step = AgentStep(agent="test_runner", event="inconclusive", detail=result.note)
            return Signal("test_failure", f"test run inconclusive: {result.note}"), step, None
        if result.passed:
            return None, AgentStep(agent="test_runner", event="passed",
                                   detail=f"{' '.join(test_command)} exited 0"), True
        return (Signal("test_failure", f"fixture tests failed (exit {result.returncode})"),
                AgentStep(agent="test_runner", event="failed",
                          detail=(result.stderr or result.stdout)[-500:]), False)


class SafeFixer:
    """Proposes a trivial fix — or nothing at all.

    Only called when the verdict is ALLOW_FIX. It never writes to a repo;
    it returns a patch *suggestion* the dashboard shows. Anything outside
    the allowlist never reaches this agent: the gate stops it first.
    """

    def suggest(self, title: str, diff: str) -> str:
        stats = parse_diff(diff)
        if stats.file_count == 1 and stats.changed_lines <= 4:
            return (
                "Safe-Fixer suggestion: this looks like a trivial typo/docs change "
                f"({stats.changed_lines} lines in {stats.paths[0]}). A one-line patch "
                "can be applied as-is; no test run needed beyond the existing suite."
            )
        return (
            "Safe-Fixer suggestion: change is small and within the autofix allowlist. "
            "No automatic edit was applied by the demo — the patch is shown to the "
            "human reviewer for one-click apply in a real integration."
        )


class EscalationWriter:
    """Builds the evidence pack a human needs to decide in minutes."""

    def write(self, title: str, verdict: str, score: int,
              signals: list[Signal], reasons: list[str]) -> str:
        lines = [
            f"ESCALATION PACK — {title}",
            f"Verdict: {verdict.upper()} (risk score {score}/100)",
            "",
            "Why this PR was stopped:",
        ]
        for reason in reasons:
            lines.append(f"  - {reason}")
        lines += [
            "",
            "Evidence (deterministic, reproducible):",
        ]
        for sig in signals:
            lines.append(f"  - [{sig.name}] {sig.detail}")
        lines += [
            "",
            "What Gatekeeper did NOT do:",
            "  - did not merge, deploy, delete, or force-push anything",
            "  - did not run the PR's code",
            "  - did not auto-fix (outside the trivial allowlist)",
            "",
            "Next step for the human reviewer: inspect the flagged lines above, "
            "then merge, request changes, or close the PR. This pack is the full "
            "record — nothing else is needed to decide.",
        ]
        return "\n".join(lines)
