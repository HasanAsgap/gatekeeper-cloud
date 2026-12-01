"""Tests for the GitHub integration (github.py) — SSRF-safe PR parsing,
HMAC webhook verification, and PR fetching with mocked HTTP (no network)."""

import hashlib
import hmac
import json

import httpx
import pytest

from gatekeeper_cloud.github import (
    GitHubError,
    fetch_github_pr,
    parse_github_pr_url,
    verify_webhook_signature,
)


# --- pr_url parsing (SSRF-safe allowlist) ---------------------------------

def test_parse_valid_pr_url():
    assert parse_github_pr_url("https://github.com/fastapi/fastapi/pull/123") == (
        "fastapi", "fastapi", 123,
    )


def test_parse_pr_url_allows_trailing_slash():
    assert parse_github_pr_url("https://github.com/o/r/pull/7/") == ("o", "r", 7)


@pytest.mark.parametrize("bad_url", [
    "http://github.com/o/r/pull/1",              # not HTTPS
    "https://github.com.evil.com/o/r/pull/1",  # lookalike host
    "https://evil.com/o/r/pull/1",              # wrong host
    "https://github.com/o/r/issues/1",          # not a PR
    "https://github.com/o/r/pull/abc",          # not a number
    "https://github.com/o/r/pull/0",            # not positive
    "https://github.com/../etc/pull/1",         # traversal in owner
    "https://localhost:8000/o/r/pull/1",        # localhost (SSRF)
    "https://169.254.169.254/latest/meta-data/",  # cloud metadata (SSRF)
    "https://github.com/o/r/pull/1?x=1",        # query string rejected
    "",
])
def test_parse_rejects_bad_pr_url(bad_url):
    with pytest.raises(GitHubError) as exc:
        parse_github_pr_url(bad_url)
    assert exc.value.status_code == 400


# --- webhook HMAC verification ----------------------------------------------

def _sig(secret: str, payload: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def test_webhook_signature_valid():
    payload = b'{"action":"opened"}'
    assert verify_webhook_signature("s3cret", payload, _sig("s3cret", payload))


def test_webhook_signature_wrong_secret():
    payload = b'{"action":"opened"}'
    assert not verify_webhook_signature("other", payload, _sig("s3cret", payload))


@pytest.mark.parametrize("bad_sig", ["", "sha1=abc", "sha256=deadbeef", "sha256="])
def test_webhook_signature_rejects_bad_header(bad_sig):
    assert not verify_webhook_signature("s3cret", b"{}", bad_sig)


def test_webhook_signature_rejects_empty_secret():
    assert not verify_webhook_signature("", b"{}", _sig("s3cret", b"{}"))


# --- fetch_github_pr (mocked httpx, no network) ------------------------------

class _FakeResp:
    def __init__(self, status_code=200, payload=None, content=b""):
        self.status_code = status_code
        self._payload = payload
        self.content = content
        self.headers = {}

    def json(self):
        return self._payload


def _fake_github_get(monkeypatch):
    def fake_get(url, headers=None, timeout=None, follow_redirects=False, **kwargs):
        accept = (headers or {}).get("Accept", "")
        if "v3.diff" in accept:
            return _FakeResp(200, content=(
                b"diff --git a/README.md b/README.md\n--- a/README.md\n"
                b"+++ b/README.md\n@@ -1 +1 @@\n-See the documenation.\n+See the documentation.\n"
            ))
        if url.endswith("/pulls/42"):
            return _FakeResp(200, {
                "title": "Fix typo in README",
                "body": "trivial docs fix",
                "head": {"sha": "abc123def456"},
                "state": "open",
                "user": {"login": "someone"},
                "html_url": "https://github.com/o/r/pull/42",
                "additions": 1, "deletions": 1, "changed_files": 1,
            })
        if url.endswith("/check-runs"):
            return _FakeResp(200, {"check_runs": [
                {"name": "ci", "status": "completed", "conclusion": "success",
                 "html_url": "https://github.com/o/r/runs/1"},
            ]})
        if url.endswith("/status"):
            return _FakeResp(200, {"statuses": []})
        return _FakeResp(404, {})
    monkeypatch.setattr(httpx, "get", fake_get)


def test_fetch_github_pr_returns_pr_input(monkeypatch):
    _fake_github_get(monkeypatch)
    pr = fetch_github_pr("https://github.com/o/r/pull/42")
    assert pr.title == "Fix typo in README"
    assert pr.body == "trivial docs fix"
    assert "documentation" in pr.diff
    assert pr.source == "github:o/r#42"
    assert pr.test_command is None  # ADR-3: never execute PR code
    assert pr.ci_checks and pr.ci_checks[0]["name"] == "ci"
    assert pr.ci_checks[0]["conclusion"] == "success"
    assert pr.repo_meta["owner"] == "o"
    assert pr.repo_meta["number"] == 42


def test_fetch_github_pr_404(monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeResp(404, {}))
    with pytest.raises(GitHubError) as exc:
        fetch_github_pr("https://github.com/o/r/pull/99")
    assert exc.value.status_code == 404


# --- bounded base-file context (Carbon fix #2) --------------------------------

def test_format_repo_context_renders_excerpts():
    from gatekeeper_cloud.github import format_repo_context

    assert format_repo_context(None) == ""
    assert format_repo_context([]) == ""
    out = format_repo_context([
        {"path": "src/app.py", "excerpt": "def price(x):\n    return x * 2\n"},
        {"path": "", "excerpt": "ignored"},
    ])
    assert "--- base file: src/app.py ---" in out
    assert "def price(x):" in out


def test_fetch_base_file_context_reads_bounded_excerpts(monkeypatch):
    import base64

    from gatekeeper_cloud.github import fetch_base_file_context

    def fake_get(url, headers=None, timeout=None, follow_redirects=False, **kwargs):
        if "/contents/src/app.py" in url:
            return _FakeResp(200, {
                "encoding": "base64",
                "size": 42,
                "content": base64.b64encode(b"def price(x):\n    return x * 2\n").decode(),
            })
        if "/contents/README.md" in url:
            return _FakeResp(200, {"encoding": "base64", "size": 9,
                                    "content": base64.b64encode(b"# Title\n").decode()})
        return _FakeResp(404, {})

    monkeypatch.setattr(httpx, "get", fake_get)
    ctx = fetch_base_file_context("o", "r", "base123", ["src/app.py", "README.md", "notes.txt"])
    assert [c["path"] for c in ctx] == ["src/app.py"]  # only code files, max 3
    assert "def price(x):" in ctx[0]["excerpt"]


def test_fetch_base_file_context_skips_oversized_files(monkeypatch):
    import base64

    from gatekeeper_cloud.github import fetch_base_file_context

    def fake_get(url, headers=None, timeout=None, follow_redirects=False, **kwargs):
        return _FakeResp(200, {
            "encoding": "base64",
            "size": 500_000,
            "content": base64.b64encode(b"x").decode(),
        })

    monkeypatch.setattr(httpx, "get", fake_get)
    assert fetch_base_file_context("o", "r", "base123", ["src/app.py"]) == []


def test_fetch_github_pr_rejects_non_github_url():
    with pytest.raises(GitHubError):
        fetch_github_pr("https://evil.com/o/r/pull/1")
