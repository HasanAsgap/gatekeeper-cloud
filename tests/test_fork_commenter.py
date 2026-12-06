"""Tests for the fork-PR workflow_run commenter pattern (round 10).

Two layers:
1. YAML structure — the gate action uploads the verdict artifact on fork
   PRs only, skips its own bot steps there, and the commenter workflow
   downloads that artifact (same name) and posts from it.
2. Handoff simulation — the exact env contract the commenter workflow
   relies on (GK_SUMMARY_MD / GK_RESULT_JSON / GK_PR_DIFF + PR_NUMBER /
   HEAD_SHA), exercised in dry-run mode against the real bot scripts:
   post_comment.py must dry-run a POST, suggest_patch.py must dry-run
   one suggestion for a corrected typo line. No network, no token.

Honest limit: a LIVE fork-PR end-to-end run is NOT covered here — it
needs a second GitHub account, which this project does not have (see
docs/evidence/fork-pr-pattern-20261206.md).
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]  # tests/ -> repo root
ACTION_YML = REPO_ROOT / ".github" / "actions" / "gatekeeper" / "action.yml"
COMMENTER_YML = (
    REPO_ROOT / ".github" / "workflows" / "gatekeeper-fork-commenter.yml"
)
REUSABLE_YML = (
    REPO_ROOT / ".github" / "workflows" / "gatekeeper-reusable.yml"
)
POST_COMMENT = REPO_ROOT / ".github" / "actions" / "gatekeeper" / "post_comment.py"
SUGGEST_PATCH = (
    REPO_ROOT / ".github" / "actions" / "gatekeeper" / "suggest_patch.py"
)

FAKE_PR_DIFF = """diff --git a/notes.txt b/notes.txt
index 1111111..2222222 100644
--- a/notes.txt
+++ b/notes.txt
@@ -1,1 +1,2 @@
 context line
+libary is here
"""

FAKE_PATCH_DIFF = """diff --git a/notes.txt b/notes.txt
index 1111111..2222222 100644
--- a/notes.txt
+++ b/notes.txt
@@ -1,1 +1,2 @@
 context line
+library is here
"""

FAKE_SUMMARY = "## Gatekeeper Cloud — `ALLOW_FIX` (Risk 0/100)\n\nTest summary.\n"


def _load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _load_script(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _on(doc):
    # PyYAML parses the `on:` key as boolean True (YAML 1.1).
    return doc.get(True, doc.get("on"))


# --- 1. YAML structure -----------------------------------------------------


def test_action_uploads_verdict_artifact_on_fork_prs_only():
    doc = _load_yaml(ACTION_YML)
    steps = doc["runs"]["steps"]
    upload = [s for s in steps if s.get("name") == "Upload verdict artifact for fork PRs"]
    assert len(upload) == 1
    step = upload[0]
    assert "upload-artifact" in step["uses"]
    assert "fork == true" in step["if"]
    assert "post-comment" in step["if"]
    assert step["with"]["name"] == "gatekeeper-verdict"
    paths = step["with"]["path"]
    assert "/tmp/gk-result.json" in paths
    assert "/tmp/gk-summary.md" in paths
    assert "/tmp/gk-pr.diff" in paths
    assert step["with"]["if-no-files-found"] == "warn"


def test_action_bot_steps_skip_fork_prs():
    doc = _load_yaml(ACTION_YML)
    steps = doc["runs"]["steps"]
    bot = [
        s
        for s in steps
        if s.get("name")
        in (
            "Post PR comment with verdict",
            "Create Check Run with verdict",
            "Post Safe-Fixer patch as suggested change",
        )
    ]
    assert len(bot) == 3
    for step in bot:
        assert "fork != true" in step["if"], step["name"]
        assert "post-comment" in step["if"]


def test_action_and_reusable_document_escalate_high():
    action = _load_yaml(ACTION_YML)
    assert "escalate-high" in action["inputs"]["fail-on"]["description"]
    reusable = _load_yaml(REUSABLE_YML)
    assert "escalate-high" in _on(reusable)["workflow_call"]["inputs"]["fail-on"][
        "description"
    ]


def test_commenter_workflow_structure():
    doc = _load_yaml(COMMENTER_YML)
    on = _on(doc)
    run = on["workflow_run"]
    assert run["workflows"] == ["CI"]
    assert "completed" in run["types"]
    perms = doc["permissions"]
    assert perms["pull-requests"] == "write"
    assert perms["checks"] == "write"
    assert perms["actions"] == "read"
    job = doc["jobs"]["comment"]
    assert "workflow_run.event == 'pull_request'" in job["if"]
    steps = {s["name"]: s for s in job["steps"]}
    download = steps["Download gate verdict artifact"]
    assert "download-artifact" in download["uses"]
    assert download["with"]["name"] == "gatekeeper-verdict"
    assert "workflow_run.id" in download["with"]["run-id"]
    # The post steps read exactly the env vars the bot scripts honour.
    comment = steps["Post PR comment with verdict"]
    assert comment["env"]["GK_SUMMARY_MD"] == "/tmp/gk-summary.md"
    assert "pull_requests[0].number" in comment["env"]["PR_NUMBER"]
    suggest = steps["Post Safe-Fixer patch as suggested change"]
    assert suggest["env"]["GK_RESULT_JSON"] == "/tmp/gk-result.json"
    assert suggest["env"]["GK_PR_DIFF"] == "/tmp/gk-pr.diff"
    assert "pull_requests[0].head.sha" in suggest["env"]["HEAD_SHA"]


def test_commenter_never_checks_out_pr_head():
    text = COMMENTER_YML.read_text(encoding="utf-8")
    # The only checkout is the base repo (no ref: PR head anywhere).
    assert "ref:" not in text
    assert "github.event.pull_request" not in text


# --- 2. Handoff simulation (dry-run) --------------------------------------


@pytest.fixture()
def fake_artifact(tmp_path):
    result = {
        "verdict": "allow_fix",
        "risk_score": 0,
        "patch": FAKE_PATCH_DIFF,
    }
    result_path = tmp_path / "gk-result.json"
    result_path.write_text(json.dumps(result), encoding="utf-8")
    summary_path = tmp_path / "gk-summary.md"
    summary_path.write_text(FAKE_SUMMARY, encoding="utf-8")
    diff_path = tmp_path / "gk-pr.diff"
    diff_path.write_text(FAKE_PR_DIFF, encoding="utf-8")
    return result_path, summary_path, diff_path


def test_post_comment_dry_run_from_artifact(fake_artifact, monkeypatch, capsys):
    _, summary_path, _ = fake_artifact
    module = _load_script(POST_COMMENT, "post_comment_r10")
    monkeypatch.setenv("GK_COMMENT_DRY_RUN", "1")
    monkeypatch.setenv("GK_SUMMARY_MD", str(summary_path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "test/repo")
    monkeypatch.setenv("PR_NUMBER", "99")
    assert module.main() == 0
    assert "[dry-run] would POST new comment on #99" in capsys.readouterr().out


def test_suggest_patch_dry_run_from_artifact(fake_artifact, monkeypatch, capsys):
    result_path, _, diff_path = fake_artifact
    module = _load_script(SUGGEST_PATCH, "suggest_patch_r10")
    monkeypatch.setenv("GK_SUGGEST_DRY_RUN", "1")
    monkeypatch.setenv("GK_RESULT_JSON", str(result_path))
    monkeypatch.setenv("GK_PR_DIFF", str(diff_path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "test/repo")
    monkeypatch.setenv("PR_NUMBER", "99")
    monkeypatch.setenv("HEAD_SHA", "abc123")
    assert module.main() == 0
    out = capsys.readouterr().out
    assert "[dry-run] notes.txt:2-2" in out
    assert "library is here" in out
    assert "suggestion comments posted: 1, failed: 0" in out


def test_bot_scripts_skip_cleanly_without_artifact(monkeypatch, capsys):
    # The commenter relies on this: missing files -> exit 0, no crash.
    pc = _load_script(POST_COMMENT, "post_comment_r10b")
    monkeypatch.setenv("GK_COMMENT_DRY_RUN", "1")
    monkeypatch.setenv("GK_SUMMARY_MD", "/tmp/does-not-exist-r10.md")
    assert pc.main() == 0
    sp = _load_script(SUGGEST_PATCH, "suggest_patch_r10b")
    monkeypatch.setenv("GK_SUGGEST_DRY_RUN", "1")
    monkeypatch.setenv("GK_RESULT_JSON", "/tmp/does-not-exist-r10.json")
    monkeypatch.setenv("GK_PR_DIFF", "/tmp/does-not-exist-r10.diff")
    assert sp.main() == 0
