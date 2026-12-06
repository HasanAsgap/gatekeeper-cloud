"""Span-gate + evidence-coverage + trap taxonomy (ronde 19, F-6/F-7/F-8).

Adopts Falsify's signature mechanism inside Gatekeeper's reviewer, on top
of real PRs: every code/doc span a reviewer LLM quotes must be an exact
substring (after whitespace normalisation) of the diff or of a file
excerpt actually fetched for the run. A span that does not match is
marked UNVERIFIED and is never presented as evidence.

Rules (deliberately conservative, Falsify-style):
  - Verification is purely textual: ``verify_span`` checks the normalised
    span against normalised source text. No LLM judgement, no guessing.
  - A finding is "verified" when it carries at least one citation AND
    at least one of its citations verifies — Falsify's own definition
    of evidence coverage (a sub-claim resolved by verified evidence),
    with one deliberate tightening: citations that fail are NOT dropped
    silently the way Falsify drops them; they stay listed as UNVERIFIED
    on the run card, so a judge sees exactly which quotes failed. A
    finding with no citation at all carries no verified evidence, so it
    counts as UNVERIFIED. (An earlier stricter variant required EVERY
    citation to verify; live verification on the flagship fixture
    showed that rule false-negatives real evidence — the reviewer
    quoted six verifying spans plus one paraphrased signature,
    `check(user, permission)` for `def check(user: User, permission:
    str)`, and the whole finding scored UNVERIFIED. The evidence was
    real; the paraphrase is now visible as unverified instead.)
  - ``evidence_coverage`` = verified findings / total findings. A run
    with zero findings reports ``None`` (honest "nothing to verify"),
    never a fake 1.0.
  - Identical findings (same text in two categories) count ONCE: one
    atomic claim, one entry.
  - ``trap_class`` is taken ONLY from the reviewer's own label (a
    ``[trap-class]`` prefix, a ``trap:``/``trap_class:`` prefix, or a
    structured ``trap_class`` field). A label outside the allowed list,
    or no label at all, becomes ``unclassified`` — never guessed from
    the finding text.
  - The span gate ANNOTATES only. It never adds/removes signals and
    never changes a verdict; the deterministic gate is untouched.
"""

from __future__ import annotations

import re
from typing import Any

# Trap taxonomy: Falsify's 7 named classes, adapted to code review, plus
# code-security classes. A reviewer label is kept only when it is in this
# set (after normalisation); anything else is "unclassified".
TRAP_CLASSES: frozenset[str] = frozenset({
    # Falsify's 7 (adapted): explicit denials in the source; polarity
    # swaps; unit traps (% vs percentage points); false "X beats Y"
    # comparisons; numbers absent from the evidence; certainty overreach
    # vs base rates; correlation upgraded to causation.
    "explicit-denial",
    "polarity-swap",
    "unit-mismatch",
    "false-comparison",
    "number-not-in-evidence",
    "certainty-overreach",
    "correlation-as-causation",
    # Code-security classes (Gatekeeper's domain).
    "auth-check-removal",
    "injection-in-diff",
    "secret-in-diff",
    "privilege-escalation",
})

UNCLASSIFIED = "unclassified"

# Backtick-quoted and double-quoted spans are citations. Single quotes
# are deliberately NOT citations: they are ordinary English prose
# ("don't", 'the 'x' flag') and treating them as code spans would
# fabricate both verified and unverified citations.
_CITATION_RE = re.compile(r"`([^`]+)`|\"([^\"]+)\"")
_BRACKET_LABEL_RE = re.compile(r"^\s*\[([^\]\n]{1,60})\]")
_TRAP_PREFIX_RE = re.compile(
    r"^\s*trap(?:_class| class)?\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9_-]{0,60})",
    re.IGNORECASE,
)

# A quoted fragment this short is prose punctuation, not a code span
# (e.g. `"x"` as a variable name in passing is still a span, but a
# 1-char quote is noise). 2+ chars keeps real identifiers verifiable.
_MIN_CITATION_LEN = 2


def normalize_ws(text: str) -> str:
    """Collapse all whitespace runs to a single space (Falsify's rule)."""
    return re.sub(r"\s+", " ", text or "").strip()


def verify_span(span: str, sources: list[str]) -> bool:
    """True iff the normalised span is an exact substring of any source.

    ``sources`` are the real texts the reviewer could have quoted from:
    the diff and every file excerpt fetched for the run. A span from a
    file that was never fetched is not in any source, so it fails —
    exactly the "citation from an unfetched file is UNVERIFIED" rule.
    """
    needle = normalize_ws(span)
    if len(needle) < _MIN_CITATION_LEN:
        return False
    for source in sources:
        if needle and needle in normalize_ws(source):
            return True
    return False


def extract_citations(text: str) -> list[str]:
    """Quoted code/doc spans inside a finding, in order, de-duplicated.

    Models often emit multi-line quotes with literal ``\\n`` escapes
    (JSON string content leaking into the finding text); unescape those
    to real newlines/tabs before the span is checked, or every
    multi-line quote would fail verification as a formatting artifact
    rather than as fabricated evidence. The quote is still verified by
    exact substring after normalisation — only its escapes are undone.
    """
    seen: set[str] = set()
    out: list[str] = []
    for m in _CITATION_RE.finditer(text or ""):
        span = (m.group(1) if m.group(1) is not None else m.group(2) or "").strip()
        span = span.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"').strip()
        if len(span) >= _MIN_CITATION_LEN and span not in seen:
            seen.add(span)
            out.append(span)
    return out


def normalize_trap_class(label: str | None) -> str:
    """Map a reviewer-supplied label to the allowed list, else unclassified."""
    if not label:
        return UNCLASSIFIED
    cleaned = re.sub(r"[\s_]+", "-", str(label).strip().lower()).strip("-")
    return cleaned if cleaned in TRAP_CLASSES else UNCLASSIFIED


def parse_trap_label(text: str) -> str:
    """Read the reviewer's own trap label from a finding's prefix.

    Accepts ``[auth-check-removal] ...`` or ``trap: auth-check-removal
    ...`` at the start of the finding. Returns the normalised class, or
    ``unclassified`` when there is no label or the label is not allowed.
    The label is never inferred from the finding body.
    """
    if not text:
        return UNCLASSIFIED
    m = _BRACKET_LABEL_RE.match(text)
    if m:
        return normalize_trap_class(m.group(1))
    m = _TRAP_PREFIX_RE.match(text)
    if m:
        return normalize_trap_class(m.group(1))
    return UNCLASSIFIED


def coerce_finding(item: Any) -> dict[str, Any] | None:
    """Normalise one reviewer finding (string or structured dict).

    Returns ``{"text", "citation", "trap_class"}`` or ``None`` for
    placeholder entries ("None", "no issues", ...) that must never be
    scored as findings. A structured dict may carry its citation and
    trap label explicitly; a plain string carries them inline
    (backtick/double-quoted spans, ``[trap-class]`` prefix).
    """
    placeholders = {
        "none", "n/a", "na", "null", "no", "-", "--",
        "no issues", "no issue", "no findings", "no finding",
        "no bugs", "no bug", "no auth issues", "no auth issue",
        "no risk", "no risks", "nothing", "nothing found", "none found",
    }
    if isinstance(item, dict):
        text = str(
            item.get("text") or item.get("finding") or item.get("description") or ""
        ).strip()
        if not text or text.lower() in placeholders:
            return None
        explicit_citation = str(
            item.get("citation") or item.get("evidence") or item.get("span")
            or item.get("quote") or ""
        ).strip()
        label = (
            item.get("trap_class") or item.get("trap") or item.get("class") or ""
        )
        trap = normalize_trap_class(label) if label else parse_trap_label(text)
        return {"text": text, "citation": explicit_citation, "trap_class": trap}
    text = str(item or "").strip()
    if not text or text.lower() in placeholders:
        return None
    return {"text": text, "citation": "", "trap_class": parse_trap_label(text)}


def verify_findings(
    findings: list[dict[str, Any]], sources: list[str]
) -> tuple[list[dict[str, Any]], float | None]:
    """Span-gate every finding against the run's real source texts.

    Each returned entry is ``{"text", "category", "trap_class",
    "citations": [{"text", "span_verified"}], "span_verified"}`` where
    ``span_verified`` is True when the finding carries >= 1 citation and
    at least one of them verifies (Falsify's resolved-by-verified-
    evidence rule; failing spans stay listed as UNVERIFIED, never
    presented as evidence). Identical findings (same text in two
    categories) count once. Returns the entries plus the
    evidence-coverage share (verified / total), or ``None`` when there
    are no findings at all.
    """
    seen_texts: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for finding in findings:
        key = normalize_ws(str(finding.get("text", "") or ""))
        if not key or key in seen_texts:
            continue
        seen_texts.add(key)
        deduped.append(finding)
    verified_entries: list[dict[str, Any]] = []
    verified_count = 0
    for finding in deduped:
        text = str(finding.get("text", "") or "")
        spans = extract_citations(text)
        explicit = str(finding.get("citation", "") or "").strip()
        if explicit and explicit not in spans:
            spans.append(explicit)
        citations = [
            {"text": span, "span_verified": verify_span(span, sources)}
            for span in spans
        ]
        span_verified = bool(citations) and any(c["span_verified"] for c in citations)
        verified_count += 1 if span_verified else 0
        verified_entries.append({
            "text": text,
            "category": str(finding.get("category", "") or ""),
            "trap_class": str(
                finding.get("trap_class", "") or UNCLASSIFIED
            ),
            "citations": citations,
            "span_verified": span_verified,
        })
    if not verified_entries:
        return [], None
    return verified_entries, verified_count / len(verified_entries)


def coverage_label(coverage: float | None, total: int, verified: int) -> str:
    """Honest one-line rendering of a coverage value."""
    if coverage is None:
        return "evidence coverage: n/a — no LLM findings to verify"
    return f"evidence coverage: {coverage:.2f} ({verified}/{total} findings verified)"
