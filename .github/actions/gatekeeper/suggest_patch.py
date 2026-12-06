#!/usr/bin/env python3
"""Post Gatekeeper Cloud Safe-Fixer patches as GitHub suggested changes.

Reads the gate result JSON (``/tmp/gk-result.json``) and the original PR
diff (``/tmp/gk-pr.diff``). The Safe-Fixer patch is the PR's own diff with
deterministic hygiene fixes applied (leftover typo, trailing whitespace,
unsorted imports), so each corrected added line maps to an exact new-file
line number in the PR diff. For every hunk that contains a corrected
line, this posts ONE review comment with a `` ```suggestion `` block
covering the minimal new-file line range — the author can apply it with
one click in the GitHub UI.

Honest guards (never post a wrong suggestion):
- No patch, or verdict != allow_fix -> exit 0, post nothing.
- A hunk whose patch shape does not match the PR diff 1:1 -> skipped,
  with a stderr note; other hunks still post.
- At most 5 suggestion comments per run (avoid spam on pathological diffs).
- Requires env: GH_TOKEN (or GITHUB_TOKEN), GITHUB_REPOSITORY
  (owner/repo), PR_NUMBER, HEAD_SHA.
- Set GK_SUGGEST_DRY_RUN=1 to print what would be posted instead of
  calling the API (used by local tests).

Uses the ``gh`` CLI (preinstalled on ubuntu-latest runners), which reads
GH_TOKEN. No PAT needed: the workflow GITHUB_TOKEN with
``pull-requests: write`` can create review comments. Posts use
``gh api --input`` with a JSON payload file — ``-f line=36`` sends the
string "36" and GitHub rejects it with 422 ("not an integer").
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

MAX_SUGGESTIONS = 5

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")


def parse_diff(diff_text: str) -> dict[str, list[dict]]:
    """Parse a unified diff into {path: [hunks]}.

    Each hunk: {"old_start", "new_start", "lines": [(prefix, content)]}.
    Prefix is one of ' ', '+', '-'.
    """
    files: dict[str, list[dict]] = {}
    current_path: str | None = None
    current_hunk: dict | None = None
    for raw in diff_text.splitlines():
        m = DIFF_GIT_RE.match(raw)
        if m:
            current_path = m.group(2).strip()
            files.setdefault(current_path, [])
            current_hunk = None
            continue
        if raw.startswith("+++ "):
            target = raw[4:].split("\t", 1)[0].strip()
            current_path = target[2:] if target.startswith("b/") else target
            files.setdefault(current_path, [])
            continue
        hm = HUNK_RE.match(raw)
        if hm:
            current_hunk = {
                "old_start": int(hm.group(1)),
                "new_start": int(hm.group(3)),
                "lines": [],
            }
            if current_path is not None:
                files[current_path].append(current_hunk)
            continue
        if current_hunk is not None and raw[:1] in (" ", "+", "-"):
            current_hunk["lines"].append((raw[0], raw[1:]))
    return files


def hunk_suggestions(
    pr_hunk: dict, patch_hunk: dict
) -> tuple[int, int, list[str]] | None:
    """Compare one PR hunk with its patched twin.

    Returns (start_line, end_line, suggestion_lines) in new-file
    coordinates, or None when the hunk contains no corrected line or the
    two hunks do not line up 1:1 (line counts / prefixes differ).
    """
    pr_lines = pr_hunk["lines"]
    patch_lines = patch_hunk["lines"]
    if len(pr_lines) != len(patch_lines):
        return None
    # Walk both hunks in lockstep; track the new-file line number.
    new_line_no = pr_hunk["new_start"]
    # Map new-file line number -> content (from the PATCH hunk).
    new_file: dict[int, str] = {}
    changed: set[int] = set()
    for (pr_prefix, pr_text), (pa_prefix, pa_text) in zip(pr_lines, patch_lines):
        if pr_prefix != pa_prefix:
            return None  # shapes diverged; do not guess
        if pr_prefix in (" ", "+"):
            new_file[new_line_no] = pa_text
            if pr_prefix == "+" and pr_text != pa_text:
                changed.add(new_line_no)
            new_line_no += 1
    if not changed:
        return None
    start, end = min(changed), max(changed)
    return start, end, [new_file[n] for n in range(start, end + 1)]


def post_review_comment(
    repo: str,
    pr_number: str,
    head_sha: str,
    path: str,
    start: int,
    end: int,
    suggestion_lines: list[str],
    dry_run: bool,
) -> bool:
    """Post one suggestion review comment. Returns True on success.

    Uses ``gh api --input`` with a JSON payload file: ``-f line=36``
    sends the string "36" and GitHub rejects it with 422
    ("For 'properties/line', \"36\" is not an integer"). The JSON payload
    carries real integers.
    """
    body = (
        "```suggestion\n"
        + "\n".join(suggestion_lines)
        + "\n```\n\n"
        "<sub>Gatekeeper Cloud Safe-Fixer — deterministic hygiene fix "
        "(leftover typo / trailing whitespace / unsorted import) the PR "
        "left inside an allowlisted change. Validated by all 6 "
        "deterministic patch checks; nothing was pushed automatically.</sub>"
    )
    if dry_run:
        print(f"[dry-run] {path}:{start}-{end}\n{body}\n---")
        return True
    payload: dict[str, object] = {
        "body": body,
        "commit_id": head_sha,
        "path": path,
        "line": end,
        "side": "RIGHT",
    }
    if start != end:
        payload["start_line"] = start
        payload["start_side"] = "RIGHT"
    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    ) as fh:
        json.dump(payload, fh)
        payload_file = fh.name
    try:
        out = subprocess.run(
            [
                "gh", "api",
                f"repos/{repo}/pulls/{pr_number}/comments",
                "--method", "POST",
                "--input", payload_file,
            ],
            capture_output=True, text=True, check=False,
        )
        if out.returncode != 0:
            print(
                f"warning: failed to post suggestion for {path}:{start}-{end}: "
                f"{out.stderr.strip()[:300]}",
                file=sys.stderr,
            )
            return False
        print(f"posted suggestion: {path}:{start}-{end}")
        return True
    finally:
        os.unlink(payload_file)


def main() -> int:
    result_path = os.environ.get("GK_RESULT_JSON", "/tmp/gk-result.json")
    pr_diff_path = os.environ.get("GK_PR_DIFF", "/tmp/gk-pr.diff")
    dry_run = os.environ.get("GK_SUGGEST_DRY_RUN", "") == "1"

    try:
        result = json.load(open(result_path, encoding="utf-8"))
    except Exception as exc:
        print(f"no gate result JSON at {result_path}: {exc}; skipping", file=sys.stderr)
        return 0
    patch = (result.get("patch") or "").strip()
    if result.get("verdict") != "allow_fix" or not patch:
        print("no Safe-Fixer patch (verdict != allow_fix or clean diff); nothing to suggest")
        return 0
    try:
        pr_diff = open(pr_diff_path, encoding="utf-8", errors="replace").read()
    except Exception as exc:
        print(f"cannot read PR diff at {pr_diff_path}: {exc}; skipping", file=sys.stderr)
        return 0

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    pr_number = os.environ.get("PR_NUMBER", "")
    head_sha = os.environ.get("HEAD_SHA", "")
    if not dry_run and not (repo and pr_number and head_sha):
        print("missing GITHUB_REPOSITORY / PR_NUMBER / HEAD_SHA; skipping", file=sys.stderr)
        return 0

    pr_files = parse_diff(pr_diff)
    patch_files = parse_diff(patch)
    posted = 0
    failed = 0
    for path, patch_hunks in patch_files.items():
        pr_hunks = pr_files.get(path)
        if pr_hunks is None or len(pr_hunks) != len(patch_hunks):
            print(f"skip {path}: hunk shape mismatch with PR diff", file=sys.stderr)
            continue
        for pr_hunk, patch_hunk in zip(pr_hunks, patch_hunks):
            if posted + failed >= MAX_SUGGESTIONS:
                print(f"reached {MAX_SUGGESTIONS} suggestions; stopping", file=sys.stderr)
                return 0
            found = hunk_suggestions(pr_hunk, patch_hunk)
            if found is None:
                continue
            start, end, lines = found
            if post_review_comment(
                repo, pr_number, head_sha, path, start, end, lines, dry_run
            ):
                posted += 1
            else:
                failed += 1
    print(f"suggestion comments posted: {posted}, failed: {failed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
