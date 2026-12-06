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
    # Bounded base-branch file excerpts for pr_url runs (<=3 code files).
    repo_context: list[dict[str, Any]] | None = None
    # Red-team demo: inject a rogue LLM tool call (merge) to prove PolicyGate vetoes it.
    simulate_redteam: bool = False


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
    severity: str = ""
    risk_findings: list[str] = Field(default_factory=list)
    subtle_bugs: list[str] = Field(default_factory=list)
    auth_issues: list[str] = Field(default_factory=list)
    injection_detected: bool = False
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    vetoed_actions: list[str] = Field(default_factory=list)
    explanation: str = ""
    tokens_used: int = 0
    # Multi-turn fetch trace (Fase 2): one entry per fetch_repo_file request,
    # {path, reason, outcome}; rounds is 1 (single-turn) or 2 (fetch round).
    fetch_calls: list[dict[str, Any]] = Field(default_factory=list)
    rounds: int = 1
    # True when a fetch round happened but round 2 produced no review even
    # after one retry — the run keeps the deterministic verdict and says so
    # instead of silently presenting an empty review (fix ronde 2).
    round2_empty: bool = False
    fallback_reason: str = ""
    # True when the reviewer did not run because the per-IP RPM budget was hit.
    # A rate-limit refusal keeps the deterministic verdict (with a badge) and
    # must NOT escalate a safe PR the way a missing/unavailable LLM does.
    rate_limited: bool = False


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
    # Citation span-gate (ronde 19, F-6/F-7/F-8): per-finding verification of
    # the live reviewer's quoted spans against the run's evidence, plus
    # evidence-coverage % and trap-class labels. Empty when the live
    # reviewer did not run — a deterministic-only run has no LLM claims
    # to audit.
    citation_verification: dict[str, Any] = Field(default_factory=dict)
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
