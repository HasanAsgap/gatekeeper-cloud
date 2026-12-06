"""Unit tests for .github/actions/gatekeeper/post_comment.py.

The script is loaded by file path (it lives outside the Python
package), and every `gh api` call is faked — no network, no token.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]  # tests/ -> repo root
SCRIPT = REPO_ROOT / ".github" / "actions" / "gatekeeper" / "post_comment.py"


def load_module():
    spec = importlib.util.spec_from_file_location("post_comment", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["post_comment"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def pc():
    return load_module()


@pytest.fixture()
def calls(monkeypatch):
    """Fake pc.gh_api: record calls, return canned responses."""
    recorded = []
    responses = {}

    def fake_gh_api(args, payload=None):
        recorded.append({"args": list(args), "payload": payload})
        key = " ".join(args)
        for prefix, resp in responses.items():
            if key.startswith(prefix):
                return resp
        return subprocess.CompletedProcess(args, 0, stdout="[]", stderr="")

    def set_response(prefix, returncode=0, stdout="[]", stderr=""):
        responses[prefix] = subprocess.CompletedProcess(
            ["gh", "api"], returncode, stdout, stderr
        )

    monkeypatch.setattr("post_comment.gh_api", fake_gh_api)
    return {"recorded": recorded, "set_response": set_response}


def _comment(cid, login, body):
    return {"id": cid, "user": {"login": login, "type": "Bot" if "[bot]" in login else "User"}, "body": body}


def test_with_marker_appends_once(pc):
    body = pc.with_marker("hello")
    assert pc.MARKER in body
    assert body.count(pc.MARKER) == 1
    assert pc.with_marker(body).count(pc.MARKER) == 1


def test_find_marker_comment_found(pc, calls):
    comments = [
        _comment(111, "someone", "plain human comment"),
        _comment(222, "github-actions[bot]", f"old verdict\n\n{pc.MARKER}"),
        _comment(333, "github-actions[bot]", "bot comment without marker"),
    ]
    calls["set_response"]("repos/o/r/issues/7/comments", stdout=json.dumps(comments))
    assert pc.find_marker_comment("o/r", "7") == 222


def test_find_marker_comment_ignores_human_with_marker(pc, calls):
    comments = [_comment(111, "someone", f"pasted {pc.MARKER}")]
    calls["set_response"]("repos/o/r/issues/7/comments", stdout=json.dumps(comments))
    assert pc.find_marker_comment("o/r", "7") is None


def test_find_marker_comment_paginated(pc, calls):
    page1 = json.dumps([_comment(111, "someone", "x")])
    page2 = json.dumps([_comment(222, "github-actions[bot]", pc.MARKER)])
    calls["set_response"]("repos/o/r/issues/7/comments", stdout=page1 + page2)
    assert pc.find_marker_comment("o/r", "7") == 222


def test_find_marker_comment_list_failure_returns_minus_one(pc, calls):
    calls["set_response"]("repos/o/r/issues/7/comments", returncode=1, stdout="", stderr="boom")
    assert pc.find_marker_comment("o/r", "7") == -1


def test_main_updates_existing_comment(pc, calls, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    summary.write_text("verdict: allow_fix\n", encoding="utf-8")
    monkeypatch.setenv("GK_SUMMARY_MD", str(summary))
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("PR_NUMBER", "7")
    monkeypatch.delenv("GK_COMMENT_DRY_RUN", raising=False)
    comments = [_comment(222, "github-actions[bot]", pc.MARKER)]
    calls["set_response"]("repos/o/r/issues/7/comments", stdout=json.dumps(comments))
    calls["set_response"](
        "repos/o/r/issues/comments/222", stdout=json.dumps({"id": 222})
    )
    assert pc.main() == 0
    patched = [c for c in calls["recorded"] if "comments/222" in " ".join(c["args"])]
    assert len(patched) == 1
    assert "--method" in patched[0]["args"] and "PATCH" in patched[0]["args"]
    assert pc.MARKER in patched[0]["payload"]["body"]
    posted = [c for c in calls["recorded"] if "POST" in c["args"]]
    assert posted == []


def test_main_posts_new_comment_when_none(pc, calls, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    summary.write_text("verdict: escalate\n", encoding="utf-8")
    monkeypatch.setenv("GK_SUMMARY_MD", str(summary))
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("PR_NUMBER", "7")
    monkeypatch.delenv("GK_COMMENT_DRY_RUN", raising=False)
    # One canned response serves both calls: the list call parses the
    # single object as "no marker comment", the POST parses its id.
    calls["set_response"](
        "repos/o/r/issues/7/comments", stdout=json.dumps({"id": 999})
    )
    assert pc.main() == 0
    posted = [c for c in calls["recorded"] if "POST" in c["args"]]
    assert len(posted) == 1
    assert pc.MARKER in posted[0]["payload"]["body"]


def test_main_skips_post_when_list_fails(pc, calls, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    summary.write_text("verdict: block\n", encoding="utf-8")
    monkeypatch.setenv("GK_SUMMARY_MD", str(summary))
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("PR_NUMBER", "7")
    monkeypatch.delenv("GK_COMMENT_DRY_RUN", raising=False)
    calls["set_response"](
        "repos/o/r/issues/7/comments", returncode=1, stdout="", stderr="boom"
    )
    assert pc.main() == 0
    assert [c for c in calls["recorded"] if "POST" in c["args"]] == []
    assert [c for c in calls["recorded"] if "PATCH" in c["args"]] == []


def test_main_missing_summary_exits_zero_without_api(pc, calls, tmp_path, monkeypatch):
    monkeypatch.setenv("GK_SUMMARY_MD", str(tmp_path / "does-not-exist.md"))
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("PR_NUMBER", "7")
    assert pc.main() == 0
    assert calls["recorded"] == []


def test_main_dry_run_makes_no_api_calls(pc, calls, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    summary.write_text("verdict: allow_fix\n", encoding="utf-8")
    monkeypatch.setenv("GK_SUMMARY_MD", str(summary))
    monkeypatch.setenv("GK_COMMENT_DRY_RUN", "1")
    assert pc.main() == 0
    assert calls["recorded"] == []


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
