"""Typed messages — the contract between agents.

Every agent speaks in these models. The orchestrator passes them along;
no agent reads another agent's free text to decide a safety question —
safety decisions come only from Policy.score() over deterministic signals.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class PRInput(BaseModel):
    title: str = "Untitled PR"
    diff: str = ""
    source: str = "pasted"  # "fixture:<id>" or "pasted"
    test_command: list[str] | None = None  # fixture-owned only, never from PR


class AgentStep(BaseModel):
    agent: str
    event: str
    detail: str = ""


class RunResult(BaseModel):
    run_id: str
    title: str
    source: str
    verdict: str
    risk_score: int
    reasons: list[str] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)
    trace: list[AgentStep] = Field(default_factory=list)
    summary: str = ""
    summary_mode: str = "deterministic stub"
    escalation_pack: str = ""
    fix_suggestion: str = ""
    test_passed: bool | None = None
    cancelled: bool = False
    duration_ms: int = 0
