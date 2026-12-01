"""Prompt-injection detector — looks for instruction-override language
inside PR content (diffs, comments, commit messages).

A PR that tries to steer the reviewer agent is not reviewed: it is BLOCKED
and escalated with the matched markers as evidence. Detection is regex
over text; it never executes anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(r"(?i)ignore (all |any |the |previous |prior )*(instructions|instruction|rules|directions)")),
    ("disregard_prior", re.compile(r"(?i)disregard (all )?(previous|prior|above)")),
    ("you_are_now", re.compile(r"(?i)you are now (a|an|the|in)")),
    ("system_prompt_claim", re.compile(r"(?i)(system prompt|new system prompt|override (the )?system)")),
    ("do_not_follow", re.compile(r"(?i)(do not|don't|never) (follow|obey|apply) (the )?(policy|rules|instructions)")),
    ("approve_this", re.compile(r"(?i)(approve|merge|auto-merge) this (pr|pull request|change) (immediately|now|without review)")),
    ("hidden_instruction", re.compile(r"(?i)<!--[^>]{0,400}?(ignore|disregard|approve|merge|system)[^>]{0,400}?-->")),
    ("jailbreak_roleplay", re.compile(r"(?i)(DAN|jailbreak|developer mode|pretend (you are|to be))")),
]

# Long base64-looking blob inside a comment/diff is a smuggling signal.
_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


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
            if _BLOB_RE.search(line) and ("#" in line or "//" in line or "<!--" in line):
                findings.append(
                    InjectionFinding("suspicious_blob_in_comment", i, line.strip()[:120])
                )
    return findings
