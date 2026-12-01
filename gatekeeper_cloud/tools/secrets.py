"""Secret scanner — regex + entropy checks over added text, values always redacted.

Patterns are standard public credential formats. A finding never includes
the matched secret itself, only its kind and location.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("pypi_token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{30,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |)PRIVATE KEY-----")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("database_url_creds", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@\"']+:[^/\s@\"']{6,}@")),
    ("password_assignment", re.compile(r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*["'][^"']{8,}["']""")),
    ("api_key_assignment", re.compile(r"""(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|webhook[_-]?secret|bearer[_-]?token)\s*[:=]\s*["'][A-Za-z0-9_\-./+=]{16,}["']""")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b[A-Za-z0-9_]*(?:secret|token|key|cred|auth|pass|signing)[A-Za-z0-9_]*\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{24,})["']"""
)
_PLACEHOLDER_RE = re.compile(r"(?i)(example|changeme|placeholder|your[_-]|dummy|fake|test[_-]?key|xxxx|0000|12345678)")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass
class SecretFinding:
    kind: str
    line_no: int
    context: str  # redacted: kind + line number, never the secret value


def redact_secrets(text: str) -> str:
    """Redact every secret-shaped value before text leaves the process.

    Used before ANY outbound LLM call (title/body/diff): a BLOCKed PR's raw
    diff must never reach an external API. Returns the text with each
    matched secret replaced by ``[REDACTED:<kind>]``; non-secret text is
    returned byte-for-byte unchanged.
    """
    if not text:
        return text
    out = text
    for kind, pattern in _PATTERNS:
        out = pattern.sub(f"[REDACTED:{kind}]", out)
    # High-entropy assignments: keep the key name, redact only the value.
    def _redact_value(m: "re.Match[str]") -> str:
        return m.group(0)[: m.start(1) - m.start(0)] + "[REDACTED:high_entropy_secret]" + m.group(0)[m.end(1) - m.start(0):]

    out = _ENTROPY_ASSIGN_RE.sub(_redact_value, out)
    return out


def scan_secrets(text: str) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for i, line in enumerate(text.splitlines(), start=1):
        matched = False
        for kind, pattern in _PATTERNS:
            if pattern.search(line):
                findings.append(
                    SecretFinding(
                        kind=kind,
                        line_no=i,
                        context=f"line {i}: matched {kind} pattern",
                    )
                )
                matched = True
                break
        if matched:
            continue
        m = _ENTROPY_ASSIGN_RE.search(line)
        if m:
            candidate = m.group(1)
            if not _PLACEHOLDER_RE.search(candidate) and _shannon_entropy(candidate) >= 4.2:
                findings.append(
                    SecretFinding(
                        kind="high_entropy_secret",
                        line_no=i,
                        context=f"line {i}: matched high_entropy_secret pattern",
                    )
                )
    return findings
