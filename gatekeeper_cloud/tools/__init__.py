"""Deterministic tools — no LLM, no network, no surprises."""

from .diff import DiffClassification, DiffStats, classify_diff, parse_diff
from .files import read_bounded
from .injection import InjectionFinding, scan_injection
from .secrets import SecretFinding, scan_secrets
from .testrun import TestResult, run_fixture_tests

__all__ = [
    "DiffClassification",
    "DiffStats",
    "classify_diff",
    "parse_diff",
    "read_bounded",
    "InjectionFinding",
    "scan_injection",
    "SecretFinding",
    "scan_secrets",
    "TestResult",
    "run_fixture_tests",
]
