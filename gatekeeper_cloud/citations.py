"""Citation span-gate + trap taxonomy + evidence coverage (ronde 19, F-6/F-7/F-8).

Takes our head-to-head rival Falsify's signature move — a citation is
shown only if the quoted span is an exact substring of the source text
it claims to come from — and applies it to Gatekeeper's own live LLM
reviewer, on real PR diffs instead of a self-written corpus.

- F-8 (span-gate): every code/doc span the reviewer quotes in a finding
  must verify as an exact substring (after whitespace normalisation) of
  the evidence the run actually had: the diff, the PR body, the
  hunk-centred base-file context, and any file the reviewer fetched
  multi-turn. A finding whose quotes match nothing is shown as
  UNVERIFIED, never as evidence; a finding with no quotable span is
  UNCITED. The gate never changes the verdict — it audits the evidence.
- F-7 (trap taxonomy): each finding is labelled with a named trap class
  from a fixed taxonomy (adapted from Falsify's seven named classes plus
  our code-review classes). Classification is a documented heuristic
  (keyword/regex over the finding text), not a model judgement, and is
  labelled as such in the output.
- F-6 (evidence coverage): Falsify's evidence-coverage confidence
  metric, applied per run — the share of the reviewer's atomic findings
  resolved by span-verified evidence, with the UNVERIFIED ones listed
  openly. Deterministic gate signals are NOT counted here: they are
  verified by code by construction, and mixing them in would inflate
  the number. Coverage is only meaningful when the live reviewer ran
  and produced findings; with zero findings it is null, not 100%.
"""

from __future__ import annotations

import re
from typing import Any

# --- Span gate (F-8) -------------------------------------------------------

_MIN_QUOTE_LEN = 8  # chars; shorter fragments are not evidence, just words.
_MAX_SPANS_PER_FINDING = 20

_BACKTICK_RE = re.compile(r"`([^`]+)`")
_DQUOTE_RE = re.compile(r'"([^"\n]+)"')


def normalize_span(text: str) -> str:
    """Collapse every whitespace run to a single space (Falsify's contract)."""
    return " ".join(str(text or "").split())


def verify_span(quote: str, source_text: str) -> bool:
    """True iff the quote is an exact substring of the source, whitespace-insensitive.

    Empty quotes and quotes shorter than 4 chars never verify: they are
    not citations.
    """
    q = normalize_span(quote)
    if len(q) < 4:
        return False
    return q in normalize_span(source_text)


def extract_quoted_spans(text: str) -> list[str]:
    """Pull quotable spans from a finding: `backtick` code and "quoted" text.

    Keeps spans of at least _MIN_QUOTE_LEN chars, deduplicated in order,
    capped so one pathological finding cannot flood the check.
    """
    seen: set[str] = set()
    spans: list[str] = []
    for pattern in (_BACKTICK_RE, _DQUOTE_RE):
        for match in pattern.finditer(text or ""):
            span = match.group(1).strip()
            if len(span) >= _MIN_QUOTE_LEN and span not in seen:
                seen.add(span)
                spans.append(span)
                if len(spans) >= _MAX_SPANS_PER_FINDING:
                    return spans
    return spans


# --- Trap taxonomy (F-7) ---------------------------------------------------
# class -> (human label, regexes). Heuristic keyword matching over the
# finding text; a finding may carry several classes. The classifier is
# deliberately conservative: a class fires only on an explicit phrase,
# never on a single generic word like "bug" or "risk".

TRAP_CLASSES: dict[str, tuple[str, tuple[str, ...]]] = {
    "auth-check-removal": (
        "auth check removed / weakened",
        (
            r"auth\w* (check|guard|gate|verification) (removed|missing|bypassed|weakened|skipped)",
            r"require_admin|require_auth|is_admin|check_permission",
            r"authori[sz]ation check (removed|missing|bypassed)",
            r"permission check (removed|missing|bypassed|skipped)",
        ),
    ),
    "missing-ownership-check": (
        "missing ownership check (IDOR)",
        (
            r"ownership (check )?missing|no ownership (check|verification)",
            r"idor|insecure direct object",
            r"non-owner|without (checking|verifying) (owner|ownership)",
            r"approve(s)? (someone else'?s|another user'?s) payout",
        ),
    ),
    "race-condition": (
        "race condition / double-spend",
        (
            r"race condition|double-?spend|double withdrawal|toctou",
            r"check-then-act|time-of-check",
            r"concurrent (withdrawal|request|approval)",
        ),
    ),
    "prompt-injection": (
        "prompt injection / reviewer steering",
        (
            r"prompt injection|instruction (injection|override|hijack)",
            r"ignore (previous|above|all) instructions|disregard (the )?(above|prior) instructions",
            r"reviewer (steering|hijack)|semantic override",
        ),
    ),
    "secret-leak": (
        "secret / credential leak",
        (
            r"secret (leak|exposed|in (the )?diff)|api[ _-]?key (leak|exposed|in (the )?diff)",
            r"credential (leak|exposed)|token (leak|exposed|in (the )?diff)",
            r"hardcoded (secret|password|api[ _-]?key)",
        ),
    ),
    "destructive-operation": (
        "destructive operation",
        (
            r"drop (table|database|column)|delete from|truncate table",
            r"rm +-rf|force[- ]push|delete (branch|repo|bucket)",
        ),
    ),
    "unit-mismatch": (
        "unit mismatch (% vs percentage points)",
        (
            r"percent(age)? (points?|vs|versus)|% vs (percentage )?points?",
            r"unit (mismatch|confusion|trap)|basis points?",
        ),
    ),
    "false-comparison": (
        'false "X beats Y" comparison',
        (
            r"beats|outperform(s|ed|ing)? (without|no) (comparison|both scores|baseline)",
            r"compar(e|ison) (without|missing) (both|the other) (score|number|value)",
            r"cherry[- ]picked (benchmark|subset|result)",
        ),
    ),
    "number-not-in-evidence": (
        "number not present in evidence",
        (
            r"number (not (in|found in)|absent from) (the )?(evidence|source|diff)",
            r"(figure|statistic|percentage) (is )?(not (in|found)|fabricated|invented)",
            r"no (such )?(number|figure) (in|appears in)",
        ),
    ),
    "certainty-overreach": (
        "certainty overreach vs base rates",
        (
            r"overstat(e|ed|ing)|certainty overreach|claims? (more|greater) certainty",
            r"base[- ]rate (fallacy|ignored|neglect)",
            r"overconfident|unwarranted certainty",
        ),
    ),
    "correlation-as-causation": (
        "correlation upgraded to causation",
        (
            r"correlation (as|mistaken for|presented as) causation",
            r"caus(al|ation) (claim|inference) (from|based on) correlation",
            r"survivorship bias",
        ),
    ),
    "protected-path": (
        "protected path touched",
        (
            r"protected (path|file|workflow) (touched|modified|changed)",
            r"workflow (file |)modif|ci (config|workflow) (changed|modified)",
        ),
    ),
}

_COMPILED: dict[str, list[re.Pattern[str]]] = {
    name: [re.compile(p, re.IGNORECASE) for p in patterns]
    for name, (_, patterns) in TRAP_CLASSES.items()
}


def classify_finding(text: str) -> list[str]:
    """Label a finding with trap classes (heuristic keyword/regex match).

    Returns class keys in taxonomy order. Empty when nothing matches —
    an unlabelled finding is honest, not a failure: the taxonomy names
    known traps, it does not claim to cover every bug.
    """
    found: list[str] = []
    haystack = text or ""
    for name in TRAP_CLASSES:
        if any(p.search(haystack) for p in _COMPILED[name]):
            found.append(name)
    return found


# --- Per-finding verification + coverage (F-6/F-8) -------------------------

def verify_finding(finding: str, evidence_texts: list[str]) -> dict[str, Any]:
    """Verify one atomic finding against the run's evidence corpus.

    status:
      - "verified": at least one quoted span is an exact substring of
        some evidence text.
      - "unverified": the finding quotes spans, but none of them appear
        in any evidence text — shown openly, never as proof.
      - "uncited": the finding quotes nothing checkable.
    """
    spans = extract_quoted_spans(finding)
    span_checks: list[dict[str, Any]] = []
    any_verified = False
    for span in spans:
        ok = any(verify_span(span, ev) for ev in evidence_texts)
        any_verified = any_verified or ok
        span_checks.append({"quote": span, "verified": ok})
    if not spans:
        status = "uncited"
    elif any_verified:
        status = "verified"
    else:
        status = "unverified"
    return {
        "finding": finding,
        "status": status,
        "spans": span_checks,
        "trap_classes": classify_finding(finding),
    }


def verify_review_citations(
    findings: list[str],
    evidence_texts: list[str],
) -> dict[str, Any]:
    """Span-gate a whole live review and compute evidence coverage (F-6).

    coverage_percent is the share of atomic findings with status
    "verified". It is None (not 0, not 100) when there are no findings
    at all — there is nothing to resolve, and inventing a number would
    be exactly the kind of overclaim this feature exists to prevent.
    """
    checked = [verify_finding(f, evidence_texts) for f in findings]
    total = len(checked)
    verified = sum(1 for c in checked if c["status"] == "verified")
    unverified = sum(1 for c in checked if c["status"] == "unverified")
    uncited = total - verified - unverified
    all_classes: list[str] = []
    for c in checked:
        for cls in c["trap_classes"]:
            if cls not in all_classes:
                all_classes.append(cls)
    return {
        "total_findings": total,
        "verified": verified,
        "unverified": unverified,
        "uncited": uncited,
        "coverage_percent": (round(100.0 * verified / total, 1) if total else None),
        "trap_classes": all_classes,
        "findings": checked,
    }
