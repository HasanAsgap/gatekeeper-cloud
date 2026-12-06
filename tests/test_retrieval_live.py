"""Tests for live OSV.dev advisory retrieval for the reviewer (ronde 19 F-9).

Covers (HTTP mocked, no key, no real network):
  - target extraction: CVE/GHSA ids + package+version pins from manifests;
  - advisory found -> verbatim quote + severity + fixed version + osv.dev
    source URL in the reviewer context, labelled retrieval-live;
  - unknown CVE (empty vulns) -> honest no-op (no context, no claim);
  - fetch failure (network/timeout/HTTP error) -> "retrieval unavailable"
    label, never a fake live check;
  - PolicyGate: fetch_external allowed ONLY for api.osv.dev, any other
    host denied + recorded;
  - orchestrator wiring: advisory enters the reviewer's context (captured
    via a mocked call_llm_reviewer), no identifier -> no OSV call at all,
    fetch failure -> reviewer still runs with the unavailable label.

The one REAL network call in this feature lives outside the test suite:
see docs/evidence/retrieval-live-r19-20261207.md (recorded transcript).
"""

import json

import httpx
import pytest

import gatekeeper_cloud.agents as agents_mod
from gatekeeper_cloud.llm import RawLLMReview, budget_guard, call_llm_reviewer
from gatekeeper_cloud.messages import PRInput
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Action, Policy, PolicyGate
from gatekeeper_cloud.tools.retrieval import (
    OSV_API_URL,
    extract_retrieval_targets,
    format_retrieval_context,
    query_osv,
    retrieve_advisories,
)

# Canned OSV response for CVE-2023-32681 (requests): the summary below is
# the shape of the real advisory (see docs/evidence for the live transcript).
_OSV_VULN_32681 = {
    "id": "CVE-2023-32681",
    "summary": "Requests prior to 2.32.0 are vulnerable to unbounded urllib3 retries on redirect, which can lead to a denial of service.",
    "details": "Requests prior to 2.32.0 are vulnerable to unbounded urllib3 retries on redirect, which can lead to a denial of service.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    "affected": [{
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [
            {"introduced": "0"}, {"fixed": "2.32.0"},
        ]}],
    }],
}

_CVE_DIFF = """diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,2 +1,2 @@
-requests==2.31.0
+requests==2.32.0
"""

_CVE_TITLE_DIFF = """diff --git a/app/client.py b/app/client.py
--- a/app/client.py
+++ b/app/client.py
@@ -1,3 +1,4 @@
 import requests
+# Fix CVE-2023-32681: cap redirect retries (see OSV advisory)
 def get(url):
     return requests.get(url, timeout=5)
"""


class _FakeResp:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = json.dumps(payload)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"HTTP {self.status_code}",
                request=httpx.Request("POST", "https://example.invalid/x"),
                response=httpx.Response(
                    self.status_code,
                    request=httpx.Request("POST", "https://example.invalid/x"),
                ),
            )

    def json(self):
        return self._payload


def _osv_post(monkeypatch, payload, calls=None):
    """Mock httpx.post (POST /v1/query, package targets) AND httpx.get
    (GET /v1/vulns/{id}, CVE/GHSA targets); records every call.

    Mirrors reality: a query for the FIXED version (2.32.0) has no vulns,
    and a GET for an id with an empty vulns payload answers 404 (unknown id).
    """
    posted = [] if calls is None else calls

    def _post(url, **kwargs):
        posted.append({"url": url, "json": kwargs.get("json", {})})
        assert url == OSV_API_URL, f"retrieval must only call {OSV_API_URL}, got {url}"
        if isinstance(payload, Exception):
            raise payload
        if kwargs.get("json", {}).get("version") == "2.32.0":
            return _FakeResp({"vulns": []})  # fixed version: no advisories
        return _FakeResp(payload)

    def _get(url, **kwargs):
        posted.append({"url": url, "method": "GET"})
        assert url.startswith("https://api.osv.dev/v1/vulns/"), f"unexpected GET {url}"
        if isinstance(payload, Exception):
            raise payload
        if isinstance(payload, dict) and not payload.get("vulns"):
            return _FakeResp({"code": 5, "message": "not found"}, status_code=404)
        vuln = payload["vulns"][0] if isinstance(payload, dict) else payload
        return _FakeResp(vuln)

    monkeypatch.setattr(httpx, "post", _post)
    monkeypatch.setattr(httpx, "get", _get)
    return posted


# ---------------------------------------------------------------------------
# 1. Target extraction
# ---------------------------------------------------------------------------

def test_extract_cve_from_title_and_diff():
    targets = extract_retrieval_targets(_CVE_TITLE_DIFF, title="Fix CVE-2023-32681")
    assert any(t.kind == "cve" and t.identifier == "CVE-2023-32681" for t in targets)


def test_extract_ghsa_id():
    diff = "diff --git a/x.md b/x.md\n+See GHSA-8cf7-32bx-333g for details\n"
    targets = extract_retrieval_targets(diff)
    assert any(t.kind == "ghsa" and t.identifier == "ghsa-8cf7-32bx-333g" for t in targets)


def test_extract_package_pins_from_manifests():
    targets = extract_retrieval_targets(_CVE_DIFF)
    assert any(
        t.kind == "package" and t.package == "requests"
        and t.version == "2.32.0" and t.ecosystem == "PyPI"
        for t in targets
    )
    npm_diff = (
        'diff --git a/package.json b/package.json\n'
        '+    "lodash": "^4.17.20",\n'
    )
    targets = extract_retrieval_targets(npm_diff)
    assert any(
        t.kind == "package" and t.package == "lodash"
        and t.version == "4.17.20" and t.ecosystem == "npm"
        for t in targets
    )
    req_diff = "diff --git a/requirements.txt b/requirements.txt\n+flask==3.0.0\n"
    targets = extract_retrieval_targets(req_diff)
    assert any(t.package == "flask" and t.version == "3.0.0" for t in targets)


def test_no_targets_without_identifiers_or_pins():
    diff = "diff --git a/app/x.py b/app/x.py\n+print('hello')\n"
    assert extract_retrieval_targets(diff) == []


def test_removed_manifest_lines_are_not_targets():
    # A removed pin is old code being deleted, not what the PR now depends on.
    diff = "diff --git a/requirements.txt b/requirements.txt\n-requests==2.31.0\n"
    assert extract_retrieval_targets(diff) == []


# ---------------------------------------------------------------------------
# 2. Advisory found -> verbatim quote + source URL in reviewer context
# ---------------------------------------------------------------------------

def test_advisory_found_enters_context(monkeypatch):
    posted = _osv_post(monkeypatch, {"vulns": [_OSV_VULN_32681]})
    result = retrieve_advisories(_CVE_DIFF, body="Fixes CVE-2023-32681.",
                                 title="Bump requests to 2.32.0 (CVE-2023-32681)")
    assert result.status == "found"
    # Two OSV calls: GET /v1/vulns/{id} for the CVE, then POST /v1/query
    # for the requests@2.32.0 pin (fixed version -> no vulns).
    assert len(posted) == 2
    assert posted[0] == {
        "url": "https://api.osv.dev/v1/vulns/CVE-2023-32681",
        "method": "GET",
    }
    assert posted[1]["url"] == OSV_API_URL
    assert posted[1]["json"]["package"] == {"name": "requests", "ecosystem": "PyPI"}
    assert len(result.advisories) == 1
    adv = result.advisories[0]
    assert adv.vuln_id == "CVE-2023-32681"
    assert adv.severity == "HIGH (7.5)"  # CVSS vector computed, not the "3.1" version
    assert adv.fixed_versions == ["2.32.0"]
    assert adv.source_url == "https://osv.dev/vulnerability/CVE-2023-32681"
    # The exact quote is the advisory's own summary, verbatim — this is
    # what F-8's span gate verifies as an exact substring.
    assert adv.exact_quote == _OSV_VULN_32681["summary"]
    assert adv.exact_quote in result.context_text
    assert "retrieval-live" in result.context_text
    assert adv.source_url in result.context_text
    assert "2.32.0" in result.context_text


def test_query_osv_package_target(monkeypatch):
    _osv_post(monkeypatch, {"vulns": [_OSV_VULN_32681]})
    from gatekeeper_cloud.tools.retrieval import RetrievalTarget
    pkg = RetrievalTarget("package", "requests@2.31.0",
                          package="requests", version="2.31.0", ecosystem="PyPI")
    advisories = query_osv(pkg)
    assert advisories and advisories[0].vuln_id == "CVE-2023-32681"


def test_cvss_score_computed_from_vector_not_version():
    """Regression (found live 7 Dec 2026): the first implementation parsed
    the CVSS *version* ("3.1") out of the vector and printed "LOW (3.1)"
    for every advisory. The score must be computed from the vector."""
    from gatekeeper_cloud.tools.retrieval import _cvss_v3_base_score, _severity_text
    # Canned fixture vector: AV:N/AC:L/PR:N/UI:N/S:U/A:H -> 7.5 HIGH.
    assert _cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") == 7.5
    # Live CVE-2023-32681 vector (scope changed): 6.1 MEDIUM, not "3.1".
    assert _cvss_v3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N") == 6.1
    assert _severity_text({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}) == "HIGH (7.5)"
    assert _cvss_v3_base_score("garbage") is None
    assert _cvss_v3_base_score("") is None


def test_git_range_fixed_is_commit_not_version(monkeypatch):
    """A 'fixed' event inside a GIT range is a commit SHA, not a version —
    it must never be presented as 'Fixed in: <40-hex>'."""
    vuln = {
        "id": "CVE-2023-32681",
        "summary": "Unintended leak of Proxy-Authorization header in requests",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"}],
        "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                      "ranges": [{"type": "GIT", "events": [
                          {"introduced": "6366d3dd190a9e58ca582955cddf7e2ac5f32dcc"},
                          {"fixed": "147c8511ddbfa5e8f71bbf5c18ede0c4ceb3bba4"},
                      ]}]}],
    }
    _osv_post(monkeypatch, {"vulns": [vuln]})
    result = retrieve_advisories("Fix CVE-2023-32681", title="Fix CVE-2023-32681")
    assert result.status == "found"
    adv = result.advisories[0]
    assert adv.fixed_versions == []
    assert adv.fixed_commits == ["147c8511ddbf"]
    assert "Fixed in commit(s): 147c8511ddbf" in result.context_text
    assert "147c8511ddbfa5e8f71bbf5c18ede0c4ceb3bba4" not in result.context_text
    assert adv.severity == "MEDIUM (6.1)"


def test_same_advisory_under_alias_ids_deduped(monkeypatch):
    """OSV lists one issue under GHSA + PYSEC + CVE ids — the reviewer
    must see it once, not three times."""
    ghsa = dict(_OSV_VULN_32681)
    ghsa["id"] = "GHSA-9hjg-9r4m-mvj7"
    ghsa["aliases"] = ["CVE-2024-47081", "PYSEC-2026-1872"]
    pysec = dict(_OSV_VULN_32681)
    pysec["id"] = "PYSEC-2026-1872"
    pysec["aliases"] = ["CVE-2024-47081", "GHSA-9hjg-9r4m-mvj7"]
    _osv_post(monkeypatch, {"vulns": [ghsa, pysec]})
    from gatekeeper_cloud.tools.retrieval import RetrievalTarget
    result = retrieve_advisories(
        "", targets=[RetrievalTarget("package", "requests@2.31.0",
                                      package="requests", version="2.31.0",
                                      ecosystem="PyPI")],
    )
    assert result.status == "found"
    assert len(result.advisories) == 1
    assert result.advisories[0].vuln_id == "GHSA-9hjg-9r4m-mvj7"


# ---------------------------------------------------------------------------
# 3. Unknown CVE -> honest no-op
# ---------------------------------------------------------------------------

def test_unknown_cve_is_honest_noop(monkeypatch):
    _osv_post(monkeypatch, {"vulns": []})
    result = retrieve_advisories("Fix CVE-2099-99999", title="Fix CVE-2099-99999")
    assert result.status == "none"
    assert result.advisories == []
    assert result.context_text == ""  # nothing added to the reviewer context
    assert format_retrieval_context(result) == ""


# ---------------------------------------------------------------------------
# 4. Fetch failure -> "retrieval unavailable", never a fake live check
# ---------------------------------------------------------------------------

def test_fetch_failure_degrades_honestly(monkeypatch):
    _osv_post(monkeypatch, httpx.ConnectError("connection refused", request=httpx.Request("POST", OSV_API_URL)))
    result = retrieve_advisories(_CVE_TITLE_DIFF, title="Fix CVE-2023-32681")
    assert result.status == "unavailable"
    assert result.advisories == []
    assert "retrieval unavailable" in result.context_text
    assert "NO live advisory check happened" in result.context_text
    assert "CVE-2023-32681" not in result.context_text  # no advisory claimed


def test_http_error_degrades_honestly(monkeypatch):
    # 500 from OSV: raise_for_status inside query_osv -> unavailable
    def _post_500(url, **kwargs):
        return _FakeResp({"error": "boom"}, status_code=500)

    def _get_500(url, **kwargs):
        return _FakeResp({"error": "boom"}, status_code=500)

    monkeypatch.setattr(httpx, "post", _post_500)
    monkeypatch.setattr(httpx, "get", _get_500)
    result = retrieve_advisories(_CVE_TITLE_DIFF, title="Fix CVE-2023-32681")
    assert result.status == "unavailable"
    assert "retrieval unavailable" in result.context_text


# ---------------------------------------------------------------------------
# 5. PolicyGate: fetch_external allowlist
# ---------------------------------------------------------------------------

def test_gate_allows_only_osv_host():
    gate = PolicyGate(Policy.load())
    ok, why = gate.check("orchestrator", Action.FETCH_EXTERNAL, {"host": "api.osv.dev"})
    assert ok, why
    assert "api.osv.dev" in why


@pytest.mark.parametrize("host", ["evil.example.com", "api.github.com", "osv.dev", "", "API.OSV.DEV.evil.com"])
def test_gate_denies_other_hosts(host):
    gate = PolicyGate(Policy.load())
    ok, why = gate.check("orchestrator", Action.FETCH_EXTERNAL, {"host": host})
    assert not ok
    assert "allowlist" in why.lower() or "not allowlisted" in why


def test_gate_denies_fetch_external_for_unprivileged_agent():
    gate = PolicyGate(Policy.load())
    ok, _why = gate.check("safe_fixer", Action.FETCH_EXTERNAL, {"host": "api.osv.dev"})
    assert not ok  # least privilege: only the orchestrator fetches


# ---------------------------------------------------------------------------
# 6. Orchestrator wiring (reviewer call mocked, OSV mocked)
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _live_env(monkeypatch):
    monkeypatch.setenv("GATEKEEPER_LLM_MODE", "live")
    monkeypatch.setenv("GATEKEEPER_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GATEKEEPER_LLM_MODEL", "gemini-3.5-flash")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("GATEKEEPER_LLM_RPM_PER_IP", "1000")
    monkeypatch.setenv("GATEKEEPER_LLM_DAILY_TOKEN_BUDGET", "1000000")
    budget_guard.reset()
    yield
    budget_guard.reset()


def _mock_reviewer(monkeypatch, captured):
    """Replace the LLM call with a fake that records its kwargs and
    returns a clean security review (no findings)."""
    def _fake(*args, **kwargs):
        captured.update(kwargs)
        return RawLLMReview(
            ok=True,
            provider="gemini",
            model="gemini-3.5-flash",
            review={
                "change_kind": "security",
                "injection_detected": False,
                "risk_findings": [],
                "subtle_bugs": [],
                "auth_issues": [],
                "severity": "low",
                "explanation": "Dependency bump with a known advisory attached.",
            },
        )
    monkeypatch.setattr(agents_mod, "call_llm_reviewer", _fake)


def test_orchestrator_passes_advisory_to_reviewer(monkeypatch):
    _osv_post(monkeypatch, {"vulns": [_OSV_VULN_32681]})
    captured: dict = {}
    _mock_reviewer(monkeypatch, captured)
    result = Orchestrator().run(
        PRInput(
            title="Bump requests to 2.32.0 (CVE-2023-32681)",
            body="Fixes CVE-2023-32681.",
            diff=_CVE_DIFF,
            source="fixture:retrieval",
            mode="live",
        )
    )
    # Advisory reached the reviewer as context (verbatim quote + URL).
    assert captured["retrieval_status"] == "found"
    ctx = captured["retrieval_context"]
    assert _OSV_VULN_32681["summary"] in ctx
    assert "https://osv.dev/vulnerability/CVE-2023-32681" in ctx
    assert "retrieval-live" in ctx
    # The run result carries the retrieval status + context for the UI/audit.
    assert result.llm_review is not None
    assert result.llm_review.retrieval_status == "found"
    assert _OSV_VULN_32681["summary"] in result.llm_review.retrieval_context
    # Gate check for the fetch is recorded in the trace.
    assert any(
        g.action == "fetch_external" and g.allowed
        for g in result.gate_checks
    )
    assert any(
        s.agent == "retrieval" and s.event == "found" for s in result.trace
    )
    # Retrieval is evidence only: it must not change the deterministic verdict.
    assert "retrieval" not in result.signals


def test_orchestrator_no_identifier_no_osv_call(monkeypatch):
    posted = _osv_post(monkeypatch, {"vulns": [_OSV_VULN_32681]})
    captured: dict = {}
    _mock_reviewer(monkeypatch, captured)
    diff = "diff --git a/app/x.py b/app/x.py\n+print('hello')\n"
    result = Orchestrator().run(
        PRInput(title="Typo fix", diff=diff, source="fixture:retrieval", mode="live")
    )
    assert posted == []  # retrieval never ran — no HTTP at all
    assert captured.get("retrieval_context", "") == ""
    assert captured.get("retrieval_status", "") == ""
    assert result.llm_review is not None
    assert result.llm_review.retrieval_status == ""
    assert any(
        s.agent == "retrieval" and s.event == "skipped" for s in result.trace
    )


def test_orchestrator_fetch_failure_still_reviews_honestly(monkeypatch):
    _osv_post(monkeypatch, httpx.ConnectError("down", request=httpx.Request("POST", OSV_API_URL)))
    captured: dict = {}
    _mock_reviewer(monkeypatch, captured)
    result = Orchestrator().run(
        PRInput(
            title="Bump requests (CVE-2023-32681)",
            body="Fixes CVE-2023-32681.",
            diff=_CVE_DIFF,
            source="fixture:retrieval",
            mode="live",
        )
    )
    assert captured["retrieval_status"] == "unavailable"
    assert "retrieval unavailable" in captured["retrieval_context"]
    assert result.llm_review is not None and result.llm_review.ran
    assert result.llm_review.retrieval_status == "unavailable"


def test_reviewer_prompt_carries_retrieval_block(monkeypatch):
    """call_llm_reviewer (real prompt builder, mocked transport) puts the
    advisory block in the trusted section of the round-1 prompt."""
    posted_prompts = []

    def _post(url, **kwargs):
        posted_prompts.append(kwargs.get("json", {}))
        return _FakeResp({
            "candidates": [{"content": {"parts": [
                {"functionCall": {"name": "submit_security_review", "args": {
                    "change_kind": "security", "injection_detected": False,
                    "risk_findings": [], "subtle_bugs": [], "auth_issues": [],
                    "severity": "low", "explanation": "ok",
                }}}
            ]}}],
            "usageMetadata": {"totalTokenCount": 50},
        })

    monkeypatch.setattr(httpx, "post", _post)
    # Build the retrieval context directly from the canned advisory (the
    # transport above is the Gemini mock, not OSV).
    from gatekeeper_cloud.tools.retrieval import Advisory, RetrievalResult
    canned = RetrievalResult(
        status="found",
        advisories=[Advisory(
            vuln_id="CVE-2023-32681",
            summary=_OSV_VULN_32681["summary"],
            severity="HIGH (7.5)",
            fixed_versions=["2.32.0"],
            source_url="https://osv.dev/vulnerability/CVE-2023-32681",
        )],
    )
    canned.context_text = format_retrieval_context(canned)
    raw = call_llm_reviewer(
        "Fix CVE-2023-32681", "", _CVE_TITLE_DIFF, ["non_trivial_code_change"],
        requested_mode="live",
        retrieval_context=canned.context_text,
        retrieval_status="found",
    )
    assert raw.ok
    assert raw.retrieval_status == "found"
    assert posted_prompts, "LLM transport was never called"
    prompt = json.dumps(posted_prompts[0])
    assert "retrieval-live" in prompt
    assert _OSV_VULN_32681["summary"] in prompt
    assert "https://osv.dev/vulnerability/CVE-2023-32681" in prompt
    # Trusted section comes before the untrusted PR content.
    assert prompt.index("retrieval-live") < prompt.index("Untrusted PR content")
