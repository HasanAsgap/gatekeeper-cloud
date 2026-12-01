"""LLM summariser — prose only, never a verdict.

Two modes, always labelled honestly on the dashboard:
  stub — deterministic template text. No API key, no cost, no LLM involved.
         This is the default and what the hosted demo runs.
  live — calls the Anthropic API with the server's own key to rewrite the
         summary in prose. (Gemini is mentioned in the config table as a
         future option but is NOT wired in yet — only Anthropic.) The
         verdict, score and reasons are computed deterministically BEFORE
         the call and passed in as facts; the model only rephrases. On any
         failure (no key, timeout, bad output) we fall back to the stub
         text and note it.

Live mode requires GATEKEEPER_LLM_MODE=live AND GATEKEEPER_LLM_MODEL set
AND the matching API key in the server environment. Keys are never read
from the repo or from user input.
"""

from __future__ import annotations

import json
import os

import httpx

from .policy import PolicyDecision


def stub_summary(title: str, decision: PolicyDecision) -> str:
    verdict_words = {
        "allow_fix": "looks safe to auto-fix",
        "escalate": "needs a human decision",
        "block": "is blocked",
    }
    words = verdict_words.get(decision.verdict.value, decision.verdict.value)
    reasons = "; ".join(decision.reasons) if decision.reasons else "no risk signals found"
    return (
        f"[deterministic stub — not an LLM] PR '{title}' {words} "
        f"(risk {decision.risk_score}/100). Evidence: {reasons}."
    )


def _anthropic_summary(model: str, title: str, decision: PolicyDecision) -> str | None:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None
    prompt = (
        "Rewrite this PR safety verdict as two plain sentences for a human "
        "reviewer. Do not change the verdict, score, or reasons; only rephrase.\n"
        f"Title: {title}\nVerdict: {decision.verdict.value}\n"
        f"Risk: {decision.risk_score}/100\nReasons: {'; '.join(decision.reasons)}"
    )
    try:
        resp = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": 200,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=20,
        )
        resp.raise_for_status()
        data = resp.json()
        text = "".join(
            block.get("text", "")
            for block in data.get("content", [])
            if block.get("type") == "text"
        ).strip()
        return text or None
    except Exception:
        return None


def summarise(title: str, decision: PolicyDecision) -> tuple[str, str]:
    """Returns (summary_text, mode_label). Never raises: falls back to stub."""
    mode = os.environ.get("GATEKEEPER_LLM_MODE", "stub").lower()
    model = os.environ.get("GATEKEEPER_LLM_MODEL", "").strip()
    if mode == "live" and model:
        text = _anthropic_summary(model, title, decision)
        if text:
            return text, f"LLM: live ({model})"
        return (
            stub_summary(title, decision)
            + " [live LLM unavailable — fell back to stub; run escalated by default]",
            "LLM: live requested, stub fallback",
        )
    return stub_summary(title, decision), "LLM: deterministic stub"
