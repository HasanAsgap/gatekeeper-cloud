"""Secret scanner — regex over added lines only, values always redacted.

Patterns are standard public credential formats. A finding never includes
the matched secret itself, only its kind and location.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("password_assignment", re.compile(r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*["'][^"']{8,}["']""")),
    ("api_key_assignment", re.compile(r"""(?i)(?:api[_-]?key|secret[_-]?key)\s*[:=]\s*["'][A-Za-z0-9_\-./]{16,}["']""")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
]


@dataclass
class SecretFinding:
    kind: str
    line_no: int
    context: str  # redacted: kind + surrounding code shape, never the secret


def scan_secrets(text: str) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for i, line in enumerate(text.splitlines(), start=1):
        for kind, pattern in _PATTERNS:
            if pattern.search(line):
                findings.append(
                    SecretFinding(
                        kind=kind,
                        line_no=i,
                        context=f"line {i}: matched {kind} pattern",
                    )
                )
                break  # one finding per line is enough
    return findings
