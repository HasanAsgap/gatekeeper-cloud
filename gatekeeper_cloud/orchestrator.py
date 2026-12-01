"""Orchestrator — runs the agents in order, enforces the kill switch.

Pipeline:
  1. RiskAssessor produces deterministic signals.
  2. Policy.score() decides the verdict — the ONLY place a verdict is made.
  3. BLOCK: stop. No further tools run. EscalationWriter builds the pack.
  4. ESCALATE: TestRunner may run fixture-owned tests; EscalationWriter
     builds the pack. SafeFixer is NOT called.
  5. ALLOW_FIX: SafeFixer may suggest a trivial fix (gate-checked).
  6. LLM summariser writes prose (stub by default; never decides anything).

Kill switch: ``request_cancel(run_id)`` sets a flag; the orchestrator
checks it between steps and stops the run, marking it cancelled. The
flag is also wired INTO the (slow) test-runner step, so a run stuck in a
long test is killed at once instead of blocking until the test timeout.
"""

from __future__ import annotations

import time

from .agents import EscalationWriter, RiskAssessor, SafeFixer, TestRunnerAgent
from .audit import AuditTrail, new_run_id
from .llm import summarise
from .messages import AgentStep, PRInput, RunResult
from .policy import Policy, PolicyGate, Verdict

_CANCELLED: set[str] = set()


def request_cancel(run_id: str) -> None:
    _CANCELLED.add(run_id)


def is_cancelled(run_id: str) -> bool:
    return run_id in _CANCELLED


class Orchestrator:
    def __init__(self, policy: Policy | None = None) -> None:
        self.policy = policy or Policy.load()
        self.gate = PolicyGate(self.policy)
        self.assessor = RiskAssessor(self.policy)
        self.test_runner = TestRunnerAgent()
        self.fixer = SafeFixer()
        self.writer = EscalationWriter()

    def run(self, pr: PRInput, run_id: str | None = None) -> RunResult:
        started = time.monotonic()
        run_id = run_id or new_run_id()
        audit = AuditTrail(run_id)
        trace: list[AgentStep] = []

        def step(agent: str, event: str, detail: str = "") -> None:
            s = AgentStep(agent=agent, event=event, detail=detail)
            trace.append(s)
            audit.record(s)

        step("orchestrator", "run_started",
             f"source={pr.source} title={pr.title!r}")
        if is_cancelled(run_id):
            step("orchestrator", "cancelled", "kill switch was set before start")
            return self._finish(pr, run_id, trace, started, cancelled=True)

        signals, assess_trace = self.assessor.assess(pr.title, pr.diff)
        for s in assess_trace:
            trace.append(s)
            audit.record(s)
        decision = self.policy.score(signals)
        step("orchestrator", "verdict",
             f"{decision.verdict.value} risk={decision.risk_score} "
             f"reasons={len(decision.reasons)}")
        if is_cancelled(run_id):
            step("orchestrator", "cancelled", "kill switch set after assessment")
            return self._finish(pr, run_id, trace, started, cancelled=True,
                                decision=decision, signals=signals)

        test_passed: bool | None = None
        fix_suggestion = ""
        escalation_pack = ""

        if decision.verdict is Verdict.BLOCK:
            step("orchestrator", "blocked",
                 "BLOCK: no further tools run (policy)")
        else:
            # TestRunner: fixture-owned tests only, sandboxed. The kill
            # switch is wired into the run: if it fires mid-test the child
            # process is killed at once instead of blocking until timeout.
            sig, tstep, test_passed = self.test_runner.run(
                pr.test_command,
                should_stop=lambda: is_cancelled(run_id),
            )
            trace.append(tstep)
            audit.record(tstep)
            if sig is not None:
                signals.append(sig)
                decision = self.policy.score(signals)
                step("orchestrator", "verdict_updated",
                     f"after tests: {decision.verdict.value} risk={decision.risk_score}")
            if is_cancelled(run_id):
                step("orchestrator", "cancelled", "kill switch set after tests")
                return self._finish(pr, run_id, trace, started, cancelled=True,
                                    decision=decision, signals=signals,
                                    test_passed=test_passed)

        if decision.verdict is Verdict.ALLOW_FIX:
            from .policy import Action
            from .tools import parse_diff
            # Gate on the REAL diff size — an earlier version hardcoded
            # changed_lines=10/files=1 here, so a 100-line "trivial" fix
            # sailed through the autofix limit check. The gate must see
            # the actual numbers.
            stats = parse_diff(pr.diff)
            ok, why = self.gate.check("safe_fixer", Action.WRITE_PATCH,
                                      {"fix_kinds": ["typo", "docs", "formatting"],
                                       "changed_lines": stats.changed_lines,
                                       "files": stats.file_count})
            if ok:
                fix_suggestion = self.fixer.suggest(pr.title, pr.diff)
                step("safe_fixer", "suggestion_ready", fix_suggestion[:120])
            else:
                step("safe_fixer", "gate_denied", why)
        if decision.verdict in (Verdict.ESCALATE, Verdict.BLOCK):
            escalation_pack = self.writer.write(
                pr.title, decision.verdict.value, decision.risk_score,
                signals, decision.reasons)
            step("escalation_writer", "pack_ready",
                 f"{len(escalation_pack)} chars of evidence")

        if is_cancelled(run_id):
            step("orchestrator", "cancelled", "kill switch set before summary")
            return self._finish(pr, run_id, trace, started, cancelled=True,
                                decision=decision, signals=signals,
                                test_passed=test_passed)

        summary, mode = summarise(pr.title, decision)
        step("orchestrator", "summarised", f"mode={mode}")
        return self._finish(pr, run_id, trace, started, decision=decision,
                            signals=signals, summary=summary, mode=mode,
                            escalation_pack=escalation_pack,
                            fix_suggestion=fix_suggestion,
                            test_passed=test_passed)

    def _finish(self, pr: PRInput, run_id: str, trace: list[AgentStep],
                started: float, decision=None, signals=None, summary: str = "",
                mode: str = "deterministic stub", escalation_pack: str = "",
                fix_suggestion: str = "", test_passed: bool | None = None,
                cancelled: bool = False) -> RunResult:
        from .policy import PolicyDecision
        decision = decision or PolicyDecision(verdict=Verdict.ESCALATE,
                                              risk_score=0, reasons=["cancelled"])
        signals = signals or []
        return RunResult(
            run_id=run_id,
            title=pr.title,
            source=pr.source,
            verdict="cancelled" if cancelled else decision.verdict.value,
            risk_score=decision.risk_score,
            reasons=decision.reasons,
            signals=[s.name for s in signals],
            trace=trace,
            summary=summary or ("Run cancelled by kill switch." if cancelled else ""),
            summary_mode=mode,
            escalation_pack=escalation_pack,
            fix_suggestion=fix_suggestion,
            test_passed=test_passed,
            cancelled=cancelled,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
