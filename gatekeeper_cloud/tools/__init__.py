"""Deterministic tools — no LLM, no network, no surprises."""

from .diff import DiffClassification, DiffStats, classify_diff, parse_diff
from .files import read_bounded
from .injection import InjectionFinding, scan_injection
from .retrieval import (
    Advisory,
    RetrievalResult,
    RetrievalTarget,
    extract_retrieval_targets,
    retrieve_advisories,
)
from .secrets import SecretFinding, redact_secrets, scan_secrets
from .testrun import TestResult, run_fixture_tests

__all__ = [
    "Advisory",
    "RetrievalResult",
    "RetrievalTarget",
    "DiffClassification",
    "DiffStats",
    "classify_diff",
    "extract_retrieval_targets",
    "parse_diff",
    "read_bounded",
    "retrieve_advisories",
    "InjectionFinding",
    "scan_injection",
    "SecretFinding",
    "redact_secrets",
    "scan_secrets",
    "TestResult",
    "run_fixture_tests",
]
