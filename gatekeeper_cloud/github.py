"""Real GitHub integration — SSRF-safe PR analyzer, CI status reader (ADR-3),
and HMAC-verified webhook handler helpers.

Safety contract:
  1. Only HTTPS URLs matching strict github.com/<owner>/<repo>/pull/<number> are accepted.
  2. Redirects are validated hop-by-hop against an explicit GitHub host allowlist
     (no SSRF to localhost, metadata IPs, or arbitrary domains).
  3. PR code is NEVER executed. Instead, Gatekeeper reads the target repo's
     GitHub Check Runs and Commit Statuses API (ADR-3).
  4. GITHUB_TOKEN and GITHUB_WEBHOOK_SECRET are read from server environment only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .http import httpx_kwargs
from .messages import PRInput
from .tools.diff import parse_diff

_PR_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/pull/(\d{1,10})/?$"
)

_ALLOWED_GITHUB_HOSTS: frozenset[str] = frozenset({
    "github.com",
    "api.github.com",
    "patch-diff.githubusercontent.com",
})

MAX_GITHUB_DIFF_BYTES = 1_000_000

# Code extensions eligible for bounded base-file context reads (<=3 files).
_CODE_CONTEXT_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rs", ".rb",
    ".php", ".c", ".cpp", ".h", ".cs",
})
_MAX_CONTEXT_FILES = 3
_MAX_CONTEXT_CHARS_PER_FILE = 6000
_MAX_CONTEXT_FILE_BYTES = 100_000


def format_repo_context(repo_context: list[dict[str, Any]] | None) -> str:
    """Render bounded base-branch excerpts for the LLM reviewer prompt."""
    if not repo_context:
        return ""
    parts: list[str] = []
    for item in repo_context:
        path = str(item.get("path", ""))
        excerpt = str(item.get("excerpt", ""))
        if not path or not excerpt:
            continue
        parts.append(f"--- base file: {path} ---\n{excerpt}")
    return "\n\n".join(parts)


def _centered_excerpt(text: str, start_line: int | None, max_chars: int) -> str:
    """Slice a bounded excerpt centred on ``start_line`` (1-based).

    Falls back to the first ``max_chars`` chars when no hunk line is known.
    The window is trimmed to whole lines so the LLM never sees a mid-line cut.
    """
    if not start_line or start_line <= 1:
        return text[:max_chars]
    lines = text.splitlines(keepends=True)
    if start_line > len(lines):
        return text[:max_chars]
    # Char offset of the hunk's first line; centre the window on it.
    offset = sum(len(ln) for ln in lines[: start_line - 1])
    half = max_chars // 2
    lo = max(0, offset - half)
    hi = min(len(text), offset + half)
    # Trim to whole-line boundaries.
    if lo > 0:
        nl = text.find("\n", lo)
        lo = nl + 1 if nl != -1 and nl < hi else lo
    if hi < len(text):
        nl = text.rfind("\n", 0, hi)
        hi = nl + 1 if nl > lo else hi
    excerpt = text[lo:hi]
    return excerpt if excerpt.strip() else text[:max_chars]


def fetch_base_file_context(
    owner: str,
    repo: str,
    base_sha: str,
    paths: list[str],
    hunk_starts: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Fetch bounded base-branch excerpts for up to 3 code files.

    Read-only GitHub Contents API calls, each size-capped; any failure
    degrades to "no context" for that file (never fails the whole run).
    When ``hunk_starts`` maps a path to its first changed line, the excerpt
    is centred on that hunk instead of the top of the file.
    """
    code_paths = []
    seen: set[str] = set()
    for path in paths:
        ext = os.path.splitext(path.lower())[1]
        if ext in _CODE_CONTEXT_EXTENSIONS and path not in seen:
            seen.add(path)
            code_paths.append(path)
        if len(code_paths) >= _MAX_CONTEXT_FILES:
            break
    context: list[dict[str, Any]] = []
    for path in code_paths:
        try:
            url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={base_sha}"
            resp = _safe_github_get(url, accept="application/vnd.github+json")
            if resp.status_code != 200:
                continue
            data = resp.json()
            if not isinstance(data, dict) or data.get("encoding") != "base64":
                continue
            if int(data.get("size", 0) or 0) > _MAX_CONTEXT_FILE_BYTES:
                continue
            raw = base64.b64decode(str(data.get("content", "")))
            text = raw.decode("utf-8", "replace")
            start = (hunk_starts or {}).get(path)
            excerpt = _centered_excerpt(text, start, _MAX_CONTEXT_CHARS_PER_FILE)
            context.append({"path": path, "excerpt": excerpt})
        except Exception:
            continue
    return context


class GitHubError(ValueError):
    """Raised when a GitHub PR URL is invalid or fetching fails."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_github_pr_url(url: str) -> tuple[str, str, int]:
    """Validate and parse a public GitHub PR URL (SSRF-safe allowlist)."""
    if not isinstance(url, str):
        raise GitHubError("pr_url must be a string", status_code=400)
    cleaned = url.strip()
    m = _PR_URL_RE.match(cleaned)
    if not m:
        raise GitHubError(
            "Invalid GitHub PR URL. Expected https://github.com/<owner>/<repo>/pull/<number>",
            status_code=400,
        )
    owner, repo, number_str = m.group(1), m.group(2), m.group(3)
    if ".." in owner or ".." in repo or owner in (".", "..") or repo in (".", ".."):
        raise GitHubError("Invalid owner or repository name in pr_url", status_code=400)
    number = int(number_str)
    if number <= 0:
        raise GitHubError("PR number must be positive", status_code=400)
    return owner, repo, number


def _github_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": "Gatekeeper-Cloud/0.2 (+https://github.com/HasanAsgap/gatekeeper-cloud)",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _safe_github_get(
    url: str,
    *,
    accept: str = "application/vnd.github+json",
    timeout: float = 15.0,
    max_hops: int = 3,
) -> httpx.Response:
    """GET a GitHub URL while enforcing strict host + HTTPS validation on every hop."""
    current = url
    headers = _github_headers(accept)
    for _ in range(max_hops + 1):
        parsed = urlparse(current)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _ALLOWED_GITHUB_HOSTS:
            raise GitHubError(f"Blocked non-GitHub host in request: {parsed.hostname}", status_code=400)
        # Explicit proxy (see gatekeeper_cloud.http): httpx's default
        # trust_env parsing breaks on IPv6 NO_PROXY entries in this sandbox.
        resp = httpx.get(current, headers=headers, timeout=timeout, follow_redirects=False, **httpx_kwargs())
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            current = resp.headers["location"]
            continue
        return resp
    raise GitHubError("Too many redirects while fetching GitHub PR", status_code=502)


def fetch_github_pr(
    pr_url: str,
    *,
    mode: str = "auto",
    max_diff_bytes: int = MAX_GITHUB_DIFF_BYTES,
) -> PRInput:
    """Fetch PR metadata, unified diff, and CI check runs / commit statuses from GitHub."""
    owner, repo, number = parse_github_pr_url(pr_url)
    base_api = f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}"

    try:
        meta_resp = _safe_github_get(base_api, accept="application/vnd.github+json")
    except GitHubError:
        raise
    except Exception as exc:
        raise GitHubError(f"Failed to reach GitHub API: {type(exc).__name__}", status_code=502) from exc

    if meta_resp.status_code == 404:
        raise GitHubError(f"GitHub PR not found or private: {owner}/{repo}#{number}", status_code=404)
    if meta_resp.status_code == 403:
        raise GitHubError(
            "GitHub API rate limit exceeded or access forbidden (set GITHUB_TOKEN in server env for higher quota)",
            status_code=502,
        )
    if meta_resp.status_code >= 400:
        raise GitHubError(f"GitHub API returned HTTP {meta_resp.status_code}", status_code=502)

    meta = meta_resp.json()
    title = str(meta.get("title") or f"{owner}/{repo}#{number}")
    body = str(meta.get("body") or "")
    head_sha = str((meta.get("head") or {}).get("sha") or "")
    base_sha = str((meta.get("base") or {}).get("sha") or "")

    # Fetch unified diff via GitHub API media type (falls back to .diff if needed).
    try:
        diff_resp = _safe_github_get(base_api, accept="application/vnd.github.v3.diff")
        if diff_resp.status_code >= 400:
            diff_resp = _safe_github_get(
                f"https://github.com/{owner}/{repo}/pull/{number}.diff",
                accept="text/plain",
            )
    except GitHubError:
        raise
    except Exception as exc:
        raise GitHubError(f"Failed to fetch PR diff: {type(exc).__name__}", status_code=502) from exc

    if diff_resp.status_code >= 400:
        raise GitHubError(f"Failed to fetch PR diff (HTTP {diff_resp.status_code})", status_code=502)

    raw_bytes = diff_resp.content[:max_diff_bytes]
    diff_text = raw_bytes.decode("utf-8", "replace")

    # Bounded base-branch context: for PRs touching <=3 code files, let the
    # LLM reviewer read surrounding definitions, not just the diff hunk.
    # Skipped entirely in deterministic/stub mode (the reviewer never runs
    # there, so the extra GitHub API calls are pure waste — Carbon re-judge
    # #3). Excerpts are centred on each file's first changed hunk.
    # (Checked via PolicyGate READ_FILE in the orchestrator before use.)
    repo_context: list[dict[str, Any]] = []
    if base_sha and mode not in ("deterministic", "stub"):
        try:
            stats = parse_diff(diff_text)
            diff_paths = stats.paths
        except Exception:
            stats = None
            diff_paths = []
        if diff_paths:
            hunk_starts = {
                f.path: f.hunk_starts[0]
                for f in (stats.files if stats else [])
                if f.hunk_starts
            }
            repo_context = fetch_base_file_context(
                owner, repo, base_sha, diff_paths, hunk_starts
            )

    # Fetch CI Check Runs and Commit Statuses (ADR-3: never run PR code).
    ci_checks: list[dict[str, Any]] = []
    if head_sha:
        try:
            cr_resp = _safe_github_get(
                f"https://api.github.com/repos/{owner}/{repo}/commits/{head_sha}/check-runs"
            )
            if cr_resp.status_code == 200:
                for run in cr_resp.json().get("check_runs", [])[:30]:
                    ci_checks.append({
                        "source": "check_run",
                        "name": run.get("name", "check"),
                        "status": run.get("status", "unknown"),
                        "conclusion": run.get("conclusion"),
                        "html_url": run.get("html_url", ""),
                    })
        except Exception:
            pass

        try:
            st_resp = _safe_github_get(
                f"https://api.github.com/repos/{owner}/{repo}/commits/{head_sha}/status"
            )
            if st_resp.status_code == 200:
                for st in st_resp.json().get("statuses", [])[:30]:
                    state = str(st.get("state", "pending")).lower()
                    ci_checks.append({
                        "source": "commit_status",
                        "name": st.get("context", "status"),
                        "status": "completed" if state in ("success", "failure", "error") else "pending",
                        "conclusion": state if state in ("success", "failure", "error") else None,
                        "html_url": st.get("target_url", ""),
                    })
        except Exception:
            pass

    repo_meta = {
        "owner": owner,
        "repo": repo,
        "number": number,
        "head_sha": head_sha[:12],
        "base_sha": base_sha,
        "state": meta.get("state", ""),
        "author": (meta.get("user") or {}).get("login", ""),
        "html_url": meta.get("html_url", f"https://github.com/{owner}/{repo}/pull/{number}"),
        "additions": meta.get("additions"),
        "deletions": meta.get("deletions"),
        "changed_files": meta.get("changed_files"),
    }

    return PRInput(
        title=title,
        body=body,
        diff=diff_text,
        source=f"github:{owner}/{repo}#{number}",
        pr_url=repo_meta["html_url"],
        mode=mode,
        test_command=None,  # ADR-3: never execute untrusted PR code
        ci_checks=ci_checks,
        repo_meta=repo_meta,
        repo_context=repo_context or None,
    )


def verify_webhook_signature(secret: str, payload: bytes, signature_header: str) -> bool:
    """Verify GitHub X-Hub-Signature-256 HMAC header in constant time."""
    if not secret or not signature_header:
        return False
    sig = signature_header.strip()
    if not sig.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, sig)


def post_pr_comment(
    owner: str,
    repo: str,
    number: int,
    comment_body: str,
    token: str,
) -> tuple[bool, str]:
    """Post an escalation/review comment on a GitHub PR (only when explicitly enabled)."""
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{number}/comments"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Gatekeeper-Cloud/0.2",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        resp = httpx.post(url, headers=headers, json={"body": comment_body}, timeout=15.0, **httpx_kwargs())
        if 200 <= resp.status_code < 300:
            return True, resp.json().get("html_url", "posted")
        return False, f"GitHub API HTTP {resp.status_code}"
    except Exception as exc:
        return False, f"GitHub comment error: {type(exc).__name__}"
