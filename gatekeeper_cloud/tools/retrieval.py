"""Live advisory retrieval from OSV.dev — read-only evidence for the reviewer.

Falsify's one live edge over Gatekeeper (bedah head-to-head 7 Des 2026,
§4.3 poin 4) is real retrieval: its Live mode fetches Wikipedia extracts
as evidence. Gatekeeper's live mode reviewed the diff only — it never
fetched an external source. This module closes that gap for security
advisories (F-9, ronde 19): when a diff mentions a CVE/GHSA identifier or
bumps a dependency, the orchestrator looks the advisory up live on
OSV.dev and hands the exact advisory text to the LLM reviewer as EVIDENCE,
with its source URL and a ``retrieval-live`` label.

Honesty contract (Falsify §2.2 "degradasi jujur" — applied to us):
  - No identifier in the diff -> retrieval never runs (no-op, no claim).
  - Identifier unknown to OSV (empty ``vulns``) -> no-op, honestly: the
    reviewer context gets nothing, the trace says "no known advisory".
  - Fetch fails (network / timeout / non-200) -> status ``unavailable``
    and the reviewer context says so PLAINLY ("retrieval unavailable"),
    never pretending a live check happened.
  - The ONLY host ever contacted is ``api.osv.dev`` — enforced twice:
    the URL is a module constant, and PolicyGate allows the
    ``fetch_external`` action only for that exact host (see policy.py).
    Any other host is DENIED by the gate and recorded in the trace.

Span-gate interface (for F-8, worker lain): every advisory handed to the
reviewer carries ``exact_quote`` — the advisory's own ``summary`` field
VERBATIM from the OSV response. The reviewer must cite that string
character-for-character; F-8's span gate can then verify it as an exact
substring of the fetched advisory text. Never paraphrase the quote, never
invent an advisory that is not in the response.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from .diff import parse_diff
from ..http import httpx_kwargs

# The ONLY external host this module ever contacts. PolicyGate enforces
# the same value as an allowlist (see PolicyGate.check FETCH_EXTERNAL).
OSV_HOST = "api.osv.dev"
OSV_API_URL = "https://api.osv.dev/v1/query"
# GET one vulnerability by id. NOTE (verified live 7 Dec 2026): POST
# /v1/query does NOT accept {"vulnId": ...} — it answers HTTP 400
# {"code":3,"message":"invalid query"} for CVE and GHSA ids alike.
# By-id lookups MUST use GET /v1/vulns/{id}; /v1/query is only for
# package+version (and commit) queries.
OSV_VULNS_URL = "https://api.osv.dev/v1/vulns/"
# Canonical per-vulnerability page — the source URL cited to the reviewer.
OSV_VULN_URL = "https://osv.dev/vulnerability/"

# Bounds: a diff can mention many identifiers; the reviewer needs at most
# a handful of advisories, and each OSV call must fit inside the run's
# wall-clock budget (Vercel kills at 60 s; the reviewer itself needs most
# of it). Worst case is capped by the overall retrieval budget below, not
# just per-call timeouts.
MAX_RETRIEVAL_TARGETS = 5
MAX_ADVISORIES = 5
OSV_TIMEOUT_S = 8
# Total wall-clock budget for the whole retrieval pass (all queries).
# Retrieval is evidence, never worth starving the reviewer.
RETRIEVAL_TOTAL_BUDGET_S = 15.0

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_GHSA_RE = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)

# Manifest files whose ADDED lines carry package+version pairs worth
# looking up. (package.json / requirements*.txt are also protected paths,
# so a bump already escalates deterministically — retrieval only ADDS
# evidence for the reviewer, it never changes the gate.)
_MANIFEST_ECOSYSTEMS: dict[str, str] = {
    "package.json": "npm",
    "requirements.txt": "PyPI",
    "go.mod": "Go",
    "Cargo.toml": "crates.io",
    "composer.json": "Packagist",
}

# Added-line patterns per manifest (name, version groups).
_REQUIREMENTS_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][A-Za-z0-9_.\-+]*)\s*(?:[#;].*)?$"
)
_GOMOD_RE = re.compile(
    r"^\s*(?:require\s+)?([A-Za-z0-9_.\-/]+)\s+v([0-9][A-Za-z0-9_.\-+]*)\s*$"
)
_CARGO_RE = re.compile(
    r"^\s*([A-Za-z0-9_\-]+)\s*=\s*(?:\"([0-9][A-Za-z0-9_.\-+]*)\"|\{\s*version\s*=\s*\"([0-9][A-Za-z0-9_.\-+]*)\"[^}]*\})"
)
_NPM_RE = re.compile(
    r'^\s*"([^"]+)"\s*:\s*"[\^~>=<]*([0-9][A-Za-z0-9_.\-+]*)"'
)
_COMPOSER_RE = _NPM_RE  # same "name": "version" shape as package.json


@dataclass(frozen=True)
class RetrievalTarget:
    """One thing worth looking up on OSV.dev."""

    kind: str  # "cve" | "ghsa" | "package"
    identifier: str  # "CVE-2023-32681" | "GHSA-xxxx-..." | "requests@2.31.0"
    package: str = ""
    version: str = ""
    ecosystem: str = ""

    def osv_query(self) -> dict[str, Any]:
        """POST /v1/query body — package targets only.

        CVE/GHSA targets are NOT queried this way: /v1/query rejects
        {"vulnId": ...} with HTTP 400 (verified live 7 Dec 2026). They
        go through GET /v1/vulns/{id} in :func:`query_osv`.
        """
        if self.kind in ("cve", "ghsa"):
            raise ValueError("id targets use GET /v1/vulns/{id}, not /v1/query")
        return {
            "package": {"name": self.package, "ecosystem": self.ecosystem},
            "version": self.version,
        }


@dataclass
class Advisory:
    """One OSV.dev advisory, with its verbatim summary for span-gating."""

    vuln_id: str
    summary: str  # verbatim from OSV — the exact-quote span (see F-8)
    severity: str = ""  # e.g. "HIGH (7.5)" — computed from the CVSS vector
    fixed_versions: list[str] = field(default_factory=list)
    fixed_commits: list[str] = field(default_factory=list)  # short SHAs, GIT ranges only
    aliases: list[str] = field(default_factory=list)  # e.g. GHSA/PYSEC ids for the same advisory
    source_url: str = ""
    ecosystem: str = ""
    package: str = ""

    @property
    def exact_quote(self) -> str:
        """The string the reviewer must cite verbatim (F-8 span gate)."""
        return self.summary


@dataclass
class RetrievalResult:
    """Outcome of one retrieval pass over a diff."""

    status: str  # "found" | "none" | "unavailable"
    targets: list[RetrievalTarget] = field(default_factory=list)
    advisories: list[Advisory] = field(default_factory=list)
    note: str = ""
    context_text: str = ""  # "" when status is "none" (no-op, honest)


def _manifest_ecosystem(path: str) -> str | None:
    base = path.rsplit("/", 1)[-1]
    if base.startswith("requirements") and base.endswith(".txt"):
        return "PyPI"
    return _MANIFEST_ECOSYSTEMS.get(base)


def _package_targets_from_line(
    path: str, line: str
) -> RetrievalTarget | None:
    """Extract one (package, version) target from an ADDED manifest line."""
    ecosystem = _manifest_ecosystem(path)
    if ecosystem is None:
        return None
    base = path.rsplit("/", 1)[-1]
    if ecosystem == "PyPI":
        m = _REQUIREMENTS_RE.match(line)
        if m:
            return RetrievalTarget("package", f"{m.group(1)}@{m.group(2)}",
                                   package=m.group(1), version=m.group(2),
                                   ecosystem="PyPI")
    elif ecosystem == "Go":
        m = _GOMOD_RE.match(line)
        if m:
            return RetrievalTarget("package", f"{m.group(1)}@{m.group(2)}",
                                   package=m.group(1), version=m.group(2),
                                   ecosystem="Go")
    elif ecosystem == "crates.io":
        m = _CARGO_RE.match(line)
        if m:
            version = m.group(2) or m.group(3)
            if version:
                return RetrievalTarget("package", f"{m.group(1)}@{version}",
                                       package=m.group(1), version=version,
                                       ecosystem="crates.io")
    elif ecosystem in ("npm", "Packagist"):
        m = _NPM_RE.match(line)
        if m:
            return RetrievalTarget("package", f"{m.group(1)}@{m.group(2)}",
                                   package=m.group(1), version=m.group(2),
                                   ecosystem=ecosystem)
    return None


def extract_retrieval_targets(
    diff: str, body: str = "", title: str = ""
) -> list[RetrievalTarget]:
    """Find OSV-lookup targets in a diff (+ title/body for CVE/GHSA IDs).

    CVE/GHSA identifiers are searched in the whole diff, title, and body
    (a PR that fixes a CVE usually names it in the title). Package+version
    pairs come ONLY from ADDED lines of dependency manifests — removed
    lines are old pins being deleted, not what the PR now depends on.
    Capped at MAX_RETRIEVAL_TARGETS, identifiers first.
    """
    targets: list[RetrievalTarget] = []
    seen: set[str] = set()

    def _add(target: RetrievalTarget) -> None:
        key = (target.kind, target.identifier.lower())
        if key not in seen and len(targets) < MAX_RETRIEVAL_TARGETS:
            seen.add(key)
            targets.append(target)

    haystack = "\n".join(t for t in (title, body, diff) if t)
    for m in _CVE_RE.finditer(haystack):
        _add(RetrievalTarget("cve", m.group(0).upper()))
    for m in _GHSA_RE.finditer(haystack):
        _add(RetrievalTarget("ghsa", m.group(0).lower()))

    try:
        stats = parse_diff(diff)
    except Exception:
        stats = None
    if stats is not None:
        for f in stats.files:
            if _manifest_ecosystem(f.path) is None:
                continue
            for line in f.added_lines:
                target = _package_targets_from_line(f.path, line)
                if target is not None:
                    _add(target)
    return targets


def _cvss_v3_base_score(vector: str) -> float | None:
    """CVSS v3.1 base score from a vector string (FIRST spec formula).

    OSV's ``severity[].score`` is the vector itself (e.g.
    ``CVSS:3.1/AV:N/AC:L/...``) — there is NO numeric score in the
    record, so parsing the version number out of it (the first
    implementation's bug: it printed "LOW (3.1)" for every advisory)
    is fabrication. Compute it properly or return None.
    """
    try:
        metrics = dict(
            part.split(":", 1)
            for part in vector.split("/")
            if ":" in part
        )
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        scope_changed = metrics["S"] == "C"
        pr_table = (
            {"N": 0.85, "L": 0.68, "H": 0.5}
            if scope_changed else
            {"N": 0.85, "L": 0.62, "H": 0.27}
        )
        pr = pr_table[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        cia = {"N": 0.0, "L": 0.22, "H": 0.56}
        c, i, a = cia[metrics["C"]], cia[metrics["I"]], cia[metrics["A"]]
    except (KeyError, ValueError, AttributeError):
        return None
    isc = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    if isc <= 0:
        return 0.0
    exploit = 8.22 * av * ac * pr * ui
    if scope_changed:
        impact = 7.52 * (isc - 0.029) - 3.25 * (isc - 0.029) ** 15
        base = min(1.08 * (impact + exploit), 10.0)
    else:
        impact = 6.42 * isc
        base = min(impact + exploit, 10.0)
    # Spec roundup: smallest 1-decimal number >= the value.
    return math.ceil(base * 10 - 1e-9) / 10.0


def _severity_text(vuln: dict[str, Any]) -> str:
    """Human-readable severity, e.g. "HIGH (7.5)" — "" when OSV has none."""
    for sev in vuln.get("severity") or []:
        if isinstance(sev, dict) and sev.get("type") == "CVSS_V3":
            score = _cvss_v3_base_score(str(sev.get("score", "")))
            if score is None:
                continue
            level = (
                "CRITICAL" if score >= 9.0 else
                "HIGH" if score >= 7.0 else
                "MEDIUM" if score >= 4.0 else "LOW"
            )
            return f"{level} ({score})"
    db_specific = vuln.get("database_specific") or {}
    if isinstance(db_specific, dict) and db_specific.get("severity"):
        return str(db_specific["severity"])
    return ""


def _fixed_versions(vuln: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(ECOSYSTEM fixed versions, GIT fixed commits as short SHAs).

    A "fixed" event inside a GIT range is a commit SHA, not a version —
    presenting it as "Fixed in: <40-hex>" misleads the reviewer. Only
    ECOSYSTEM ranges yield versions; GIT fixes are reported separately.
    """
    versions: list[str] = []
    commits: list[str] = []

    def _dedup(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for v in items:
            if v not in seen:
                seen.add(v)
                out.append(v)
        return out[:5]

    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    if rng.get("type") == "GIT":
                        commits.append(str(event["fixed"])[:12])
                    else:
                        versions.append(str(event["fixed"]))
    return _dedup(versions), _dedup(commits)


def _advisory_from_vuln(vuln: dict[str, Any]) -> Advisory | None:
    vuln_id = str(vuln.get("id") or "").strip()
    summary = str(vuln.get("summary") or vuln.get("details") or "").strip()
    if not vuln_id or not summary:
        return None
    package = ""
    ecosystem = ""
    affected = vuln.get("affected") or []
    if affected and isinstance(affected[0], dict):
        pkg = affected[0].get("package") or {}
        package = str(pkg.get("name") or "")
        ecosystem = str(pkg.get("ecosystem") or "")
    versions, commits = _fixed_versions(vuln)
    return Advisory(
        vuln_id=vuln_id,
        summary=summary,
        severity=_severity_text(vuln),
        fixed_versions=versions,
        fixed_commits=commits,
        aliases=[str(a) for a in vuln.get("aliases") or [] if a],
        source_url=f"{OSV_VULN_URL}{vuln_id}",
        ecosystem=ecosystem,
        package=package,
    )


def query_osv(
    target: RetrievalTarget,
    *,
    post: Callable[..., Any] | None = None,
    get: Callable[..., Any] | None = None,
) -> list[Advisory]:
    """Query OSV.dev for one target. Raises on transport/HTTP failure.

    CVE/GHSA ids use GET /v1/vulns/{id} (a 404 there means "unknown id"
    and returns [] — an honest no-op, not a failure). Package targets
    use POST /v1/query. ``post``/``get`` are injectable for tests
    (defaults: ``httpx.post`` / ``httpx.get``). The URLs are module
    constants — callers cannot redirect them elsewhere; PolicyGate
    separately allowlists the host.
    """
    if target.kind in ("cve", "ghsa"):
        caller = get or httpx.get
        resp = caller(
            f"{OSV_VULNS_URL}{target.identifier}",
            timeout=OSV_TIMEOUT_S,
            **httpx_kwargs(),
        )
        if resp.status_code == 404:
            return []  # unknown id — no advisory, not a fetch failure
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or not data.get("id"):
            return []
        adv = _advisory_from_vuln(data)
        return [adv] if adv is not None else []
    caller = post or httpx.post
    resp = caller(
        OSV_API_URL,
        json=target.osv_query(),
        timeout=OSV_TIMEOUT_S,
        **httpx_kwargs(),
    )
    resp.raise_for_status()
    data = resp.json()
    vulns = data.get("vulns") or []
    advisories: list[Advisory] = []
    for vuln in vulns:
        if isinstance(vuln, dict):
            adv = _advisory_from_vuln(vuln)
            if adv is not None:
                advisories.append(adv)
    return advisories[:3]


def format_retrieval_context(result: RetrievalResult) -> str:
    """Build the reviewer-context block for a retrieval outcome.

    "found" -> labelled live evidence with verbatim quotes + source URLs.
    "unavailable" -> an HONEST degradation notice (never a fake check).
    "none" -> "" (no-op: nothing is added to the reviewer context).
    """
    if result.status == "found" and result.advisories:
        lines = [
            "## Live retrieval evidence — OSV.dev (retrieval-live)",
            "The advisories below were fetched LIVE from api.osv.dev for "
            "identifiers found in this PR. They are external evidence, not "
            "Gatekeeper's own claims. When you use one, cite its summary "
            "VERBATIM (exact substring, between the quotes) and give its "
            "source URL — never paraphrase it as a quote, and never cite an "
            "advisory that is not listed here.",
        ]
        for adv in result.advisories:
            if adv.fixed_versions:
                fixed = f"Fixed in: {', '.join(adv.fixed_versions)}"
            elif adv.fixed_commits:
                fixed = f"Fixed in commit(s): {', '.join(adv.fixed_commits)}"
            else:
                fixed = "Fixed version: not stated by OSV"
            sev = f"Severity: {adv.severity}" if adv.severity else "Severity: not stated by OSV"
            lines.append(
                f"- [{adv.vuln_id}] {sev}. {fixed}.\n"
                f'  Exact quote: "{adv.summary}"\n'
                f"  Source: {adv.source_url}"
            )
        return "\n".join(lines)
    if result.status == "unavailable":
        return (
            "## Live retrieval — UNAVAILABLE (retrieval unavailable)\n"
            "Gatekeeper tried to look up security advisories live on "
            f"OSV.dev ({result.note or 'fetch failed'}) but the fetch did "
            "not succeed. NO live advisory check happened for this PR — do "
            "not claim any advisory was checked, found, or ruled out. "
            "Judge the diff on its own evidence only."
        )
    return ""


def retrieve_advisories(
    diff: str,
    body: str = "",
    title: str = "",
    *,
    post: Callable[..., Any] | None = None,
    get: Callable[..., Any] | None = None,
    targets: list[RetrievalTarget] | None = None,
) -> RetrievalResult:
    """Full retrieval pass: extract targets, query OSV, build context.

    Never raises: any transport/HTTP/parse failure degrades to status
    ``unavailable`` with an honest note (the run continues — retrieval
    is evidence, never a gate). The whole pass is capped at
    RETRIEVAL_TOTAL_BUDGET_S so a slow OSV can never starve the reviewer.
    """
    found_targets = targets if targets is not None else extract_retrieval_targets(diff, body, title)
    if not found_targets:
        return RetrievalResult(
            status="none",
            note="no CVE/GHSA identifier or dependency pin found in the diff — retrieval not run",
        )
    advisories: list[Advisory] = []
    started = time.monotonic()
    try:
        for target in found_targets[:MAX_RETRIEVAL_TARGETS]:
            if time.monotonic() - started > RETRIEVAL_TOTAL_BUDGET_S:
                break
            advisories.extend(query_osv(target, post=post, get=get))
            if len(advisories) >= MAX_ADVISORIES:
                break
    except Exception as exc:  # network / timeout / HTTP / bad JSON
        result = RetrievalResult(
            status="unavailable",
            targets=found_targets,
            note=f"OSV.dev fetch failed ({type(exc).__name__}: {str(exc)[:120]})",
        )
        result.context_text = format_retrieval_context(result)
        return result
    advisories = advisories[:MAX_ADVISORIES]
    if not advisories:
        return RetrievalResult(
            status="none",
            targets=found_targets,
            note="OSV.dev returned no advisory for the identifiers found",
        )
    # Dedup by id/aliases: OSV lists the same advisory under several ids
    # (e.g. GHSA-... + PYSEC-... + CVE-... for one issue) — the reviewer
    # must see it once, not three times.
    seen_ids: set[str] = set()
    deduped: list[Advisory] = []
    for adv in advisories:
        ids = {adv.vuln_id, *adv.aliases}
        if ids & seen_ids:
            continue
        seen_ids |= ids
        deduped.append(adv)
    advisories = deduped
    result = RetrievalResult(
        status="found",
        targets=found_targets,
        advisories=advisories,
        note=f"{len(advisories)} advisori(es) fetched live from OSV.dev",
    )
    result.context_text = format_retrieval_context(result)
    return result
