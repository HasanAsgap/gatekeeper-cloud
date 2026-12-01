"""Typed messages — the contract between agents.

Every agent speaks in these models. Safety decisions come only from
Policy.score() and PolicyGate.check() in code — an LLM can add risk
signals or trigger a PolicyGate veto, and can NEVER downgrade a
deterministic BLOCK or ESCALATE verdict.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class PRInput(BaseModel):
    title: str = "Untitled PR"
    body: str = ""
    diff: str = ""
    source: str = "pasted"  # "fixture:<id>", "pasted", "github:<owner>/<repo>#<n>", "webhook:..."
    pr_url: str | None = None
    mode: str = "auto"  # "auto", "deterministic", or "live"
    test_command: list[str] | None = None  # fixture-owned only, never from PR
    ci_checks: list[dict[str, Any]] | None = None  # from GitHub Check Runs / Status API (ADR-3)
    repo_meta: dict[str, Any] | None = None


class AgentStep(BaseModel):
    agent: str
    event: str
    detail: str = ""


class GateCheckRecord(BaseModel):
    agent: str
    action: str
    allowed: bool
    veto: bool = False
    reason: str = ""


class LLMReviewResult(BaseModel):
    ran: bool = False
    provider: str = ""
    model: str = ""
    change_kind: str = ""
    risk_findings: list[str] = Field(default_factory=list)
    subtle_bugs: list[str] = Field(default_factory=list)
    auth_issues: list[str] = Field(default_factory=list)
    injection_detected: bool = False
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    vetoed_actions: list[str] = Field(default_factory=list)
    explanation: str = ""
    tokens_used: int = 0
    fallback_reason: str = ""


class RunResult(BaseModel):
    run_id: str
    title: str
    source: str
    verdict: str
    risk_score: int
    reasons: list[str] = Field(default_factory=list)
    signals: list[str] = Field(default_factory=list)
    trace: list[AgentStep] = Field(default_factory=list)
    gate_checks: list[GateCheckRecord] = Field(default_factory=list)
    classification: list[str] = Field(default_factory=list)
    llm_review: LLMReviewResult | None = None
    summary: str = ""
    summary_mode: str = "deterministic stub"
    escalation_pack: str = ""
    fix_suggestion: str = ""
    patch: str = ""
    patch_validation: dict[str, Any] = Field(default_factory=dict)
    test_passed: bool | None = None
    ci_status: dict[str, Any] | None = None
    pr_meta: dict[str, Any] | None = None
    cancelled: bool = False
    duration_ms: int = 0
