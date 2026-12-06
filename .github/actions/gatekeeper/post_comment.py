#!/usr/bin/env python3
"""Post (or update) the Gatekeeper Cloud verdict as a PR comment.

One comment per PR, updated in place on every push — repeated pushes
must not pile up bot comments (PR #4 collected four before this fix).

Mechanism: the posted body carries a hidden HTML marker
``<!-- gatekeeper-cloud-pr-comment -->``. Each run lists the PR's issue
comments, finds the one posted by github-actions[bot] that carries the
marker, and PATCHes it; if none exists, it POSTs a new comment.

Honest guards (never hide the verdict, never spam):
- Missing summary file, token, repo or PR number -> print skip, exit 0.
- If the comment list cannot be read, posting is SKIPPED (fail-closed:
  a duplicate is worse than a missing comment — the verdict is still in
  the step summary and the Check Run).
- Comments posted before this change carry no marker and are NOT
  retro-updated (they stay as history; at most one new marker comment
  is ever created per PR from here on).
- Fork PRs: GITHUB_TOKEN is read-only there, so POST/PATCH fail; the
  step logs a warning and exits 0 (the step runs with continue-on-error).
- Set GK_COMMENT_DRY_RUN=1 to print what would happen instead of
  calling the API (used by local tests).

Uses the ``gh`` CLI (preinstalled on ubuntu-latest runners), which reads
GH_TOKEN. Calls use ``gh api --input`` with a JSON payload file — ``-f``
sends every value as a string (see suggest_patch.py and the 422 bug).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

MARKER = "<!-- gatekeeper-cloud-pr-comment -->"


def with_marker(body: str) -> str:
    """Append the dedup marker to the comment body (once)."""
    body = body.rstrip("\n")
    if MARKER in body:
        return body + "\n"
    return body + "\n\n" + MARKER + "\n"


def gh_api(args: list[str], payload: dict | None = None) -> subprocess.CompletedProcess:
    """Run one `gh api` call; payload (if any) goes via --input JSON file."""
    cmd = ["gh", "api"] + args
    payload_file = None
    if payload is not None:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as fh:
            json.dump(payload, fh)
            payload_file = fh.name
        cmd += ["--input", payload_file]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False)
    finally:
        if payload_file is not None:
            os.unlink(payload_file)


def _parse_paginated_json(text: str) -> list:
    """Parse `gh api --paginate` output: one JSON value per page, concatenated."""
    decoder = json.JSONDecoder()
    items: list = []
    idx = 0
    text = text.strip()
    while idx < len(text):
        value, end = decoder.raw_decode(text, idx)
        if isinstance(value, list):
            items.extend(value)
        else:
            items.append(value)
        idx = end
    return items


def find_marker_comment(repo: str, pr_number: str) -> int | None:
    """Return the id of the bot comment carrying MARKER, or None.

    Returns -1 when the comment list cannot be read at all (caller must
    skip posting rather than risk a duplicate).
    """
    out = gh_api(
        [f"repos/{repo}/issues/{pr_number}/comments", "--paginate"]
    )
    if out.returncode != 0:
        print(
            f"warning: could not list PR comments: {out.stderr.strip()[:300]}",
            file=sys.stderr,
        )
        return -1
    try:
        comments = _parse_paginated_json(out.stdout)
    except json.JSONDecodeError:
        print("warning: could not parse PR comments JSON", file=sys.stderr)
        return -1
    for comment in comments:
        user = comment.get("user") or {}
        body = comment.get("body") or ""
        if user.get("type") == "Bot" and MARKER in body:
            return int(comment["id"])
    return None


def post_new_comment(
    repo: str, pr_number: str, body: str, dry_run: bool
) -> int | None:
    """POST a new issue comment. Returns its id, or None on failure."""
    if dry_run:
        print(f"[dry-run] would POST new comment on #{pr_number}")
        return -1
    out = gh_api(
        [f"repos/{repo}/issues/{pr_number}/comments", "--method", "POST"],
        {"body": body},
    )
    if out.returncode != 0:
        print(
            f"warning: failed to post PR comment: {out.stderr.strip()[:300]}",
            file=sys.stderr,
        )
        return None
    try:
        return int(json.loads(out.stdout)["id"])
    except (json.JSONDecodeError, KeyError, TypeError):
        print(
            "warning: posted comment but could not parse its id",
            file=sys.stderr,
        )
        return None


def update_comment(
    repo: str, comment_id: int, body: str, dry_run: bool
) -> bool:
    """PATCH an existing issue comment in place. Returns True on success."""
    if dry_run:
        print(f"[dry-run] would PATCH comment {comment_id}")
        return True
    out = gh_api(
        [f"repos/{repo}/issues/comments/{comment_id}", "--method", "PATCH"],
        {"body": body},
    )
    if out.returncode != 0:
        print(
            f"warning: failed to update PR comment {comment_id}: "
            f"{out.stderr.strip()[:300]}",
            file=sys.stderr,
        )
        return False
    return True


def main() -> int:
    summary_path = os.environ.get("GK_SUMMARY_MD", "/tmp/gk-summary.md")
    dry_run = os.environ.get("GK_COMMENT_DRY_RUN", "") == "1"
    try:
        body = open(summary_path, encoding="utf-8").read()
    except Exception as exc:
        print(f"no gate summary at {summary_path}: {exc}; skipping", file=sys.stderr)
        return 0
    body = with_marker(body)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    pr_number = os.environ.get("PR_NUMBER", "")
    if not dry_run and not (repo and pr_number):
        print("missing GITHUB_REPOSITORY / PR_NUMBER; skipping", file=sys.stderr)
        return 0
    existing = None if dry_run else find_marker_comment(repo, pr_number)
    if existing == -1:
        print(
            "could not verify existing PR comments; skipping post to "
            "avoid a duplicate (verdict is in the step summary)",
            file=sys.stderr,
        )
        return 0
    if existing is not None:
        if update_comment(repo, existing, body, dry_run):
            print(f"updated PR comment {existing} on #{pr_number}")
        return 0
    new_id = post_new_comment(repo, pr_number, body, dry_run)
    if new_id is not None and new_id != -1:
        print(f"posted new PR comment {new_id} on #{pr_number}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
