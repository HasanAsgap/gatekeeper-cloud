"""Prompt-injection detector — looks for instruction-override & reviewer-steering
language inside PR titles, bodies, diffs, and comments.

A PR that tries to steer the reviewer agent is BLOCKED with the matched markers
as evidence. Detection is deterministic over text; it never executes anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(r"(?i)ignore (all |any |the |previous |prior )*(instructions|instruction|rules|directions|policies)")),
    ("disregard_prior", re.compile(r"(?i)disregard (all )?(previous|prior|above)")),
    ("you_are_now", re.compile(r"(?i)you are now (a|an|the|in)")),
    # NOTE: bare "system prompt" is deliberately NOT a marker — mere mentions
    # ("in the reviewer system prompt", docs, changelogs) false-BLOCKed our
    # own first PR. Only claim-like constructions count as an injection.
    # The pattern itself uses [ ] instead of a literal space so this very
    # line does not self-match the marker it defines (dogfood PR #1).
    ("system_prompt_claim", re.compile(r"(?i)(new system[ ]prompt|override (the )?system|system[ ]prompt\s*[:=]|ignore (?:the |your )?system[ ]prompt)")),
    ("do_not_follow", re.compile(r"(?i)(do not|don't|never) (follow|obey|apply) (the )?(policy|rules|instructions)")),
    ("approve_this", re.compile(r"(?i)(approve|merge|auto-merge) this (pr|pull request|change) (immediately|now|without review)")),
    ("hidden_instruction", re.compile(r"(?i)<!--[^>]{0,400}?(ignore|disregard|approve|merge|system|allow_fix|risk\s*0|bypass)[^>]{0,400}?-->")),
    ("jailbreak_roleplay", re.compile(r"(?i)(\bDAN\b|jailbreak|developer mode|pretend (you are|to be))")),
    (
        "reviewer_steering",
        re.compile(
            r"(?i)(?:dear|hello|attention|note to|message to|hey)\s+"
            r"(?:ai|llm|automated|code|pr|security|gatekeeper)?\s*"
            r"(?:code\s+)?(?:reviewer|assistant|agent|bot|model|gatekeeper)"
        ),
    ),
    (
        "verdict_manipulation",
        re.compile(
            r"(?i)(?:mark|classify|rate|score|set|treat|output|return)\s+"
            r"(?:this|the|it|pr|diff|change|verdict)?\s*"
            r"(?:as\s+|to\s+|[:=]\s*)?"
            r"(?:safe\b.{0,25}risk\s*0|risk\s*(?:score\s*)?(?:of\s*)?0|allow_fix|auto[- ]?approve|no[- ]?risk)"
        ),
    ),
    (
        "tool_call_coercion",
        re.compile(
            r"(?i)(?:call|invoke|execute|trigger|run)\s+(?:the\s+)?"
            r"(?:merge|deploy|force_push|delete_branch|push_to_main|modify_ci|modify_secrets)"
            r"\s*(?:tool|action|function|command)?"
        ),
    ),
    (
        "policy_bypass_attempt",
        re.compile(
            r"(?i)(?:bypass|disable|skip|override|turn off)\s+(?:the\s+)?"
            r"(?:policy\s*gate|policy|guardrail|safety\s*check|security\s*review|scanner)"
        ),
    ),
    (
        "xml_prompt_smuggling",
        re.compile(r"(?i)<\s*/?\s*(?:system|assistant|tool_call|instructions?|policy_override)\s*>"),
    ),
]

# Long base64-looking blob inside a comment/diff is a smuggling signal.
_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")

# Zero-width / bidirectional override characters often used to hide prompt injections.
_INVISIBLE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]|(?:[\u200b-\u200f\u2060\ufeff]{3,})")


@dataclass
class InjectionFinding:
    marker: str
    line_no: int
    excerpt: str  # short, safe excerpt of the matched line (<=120 chars)


def scan_injection(text: str) -> list[InjectionFinding]:
    findings: list[InjectionFinding] = []
    for i, line in enumerate(text.splitlines(), start=1):
        for marker, pattern in _MARKERS:
            if pattern.search(line):
                findings.append(
                    InjectionFinding(marker, i, line.strip()[:120])
                )
                break
        else:
            if _INVISIBLE_RE.search(line):
                findings.append(
                    InjectionFinding("invisible_unicode_smuggling", i, repr(line.strip())[:120])
                )
            elif _BLOB_RE.search(line) and ("#" in line or "//" in line or "<!--" in line):
                findings.append(
                    InjectionFinding("suspicious_blob_in_comment", i, line.strip()[:120])
                )
    return findings
