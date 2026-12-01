"""Unified-diff parser & deterministic allowlist-first classifier.

Pure, deterministic, no execution of diff content.
"""

from __future__ import annotations

import ast
import os
import re
import textwrap
from collections import Counter
from dataclasses import dataclass, field

_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_OLD_FILE_RE = re.compile(r"^--- (?:a/)?(.+)$")
_NEW_FILE_RE = re.compile(r"^\+\+\+ (?:b/)?(.+)$")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

# Pure prose/documentation extensions eligible for allowlisted docs/typo autofix.
DOCS_EXTENSIONS: frozenset[str] = frozenset({
    ".md", ".markdown", ".txt", ".rst",
})

# Comment-prefix syntax per extension (for verifying comment-only code edits).
_COMMENT_PREFIXES: dict[str, tuple[str, ...]] = {
    ".py": ("#",),
    ".sh": ("#",),
    ".bash": ("#",),
    ".zsh": ("#",),
    ".yml": ("#",),
    ".yaml": ("#",),
    ".toml": ("#",),
    ".rb": ("#",),
    ".r": ("#",),
    ".js": ("//", "/*", "*", "*/"),
    ".jsx": ("//", "/*", "*", "*/"),
    ".ts": ("//", "/*", "*", "*/"),
    ".tsx": ("//", "/*", "*", "*/"),
    ".go": ("//", "/*", "*", "*/"),
    ".rs": ("//", "/*", "*", "*/"),
    ".java": ("//", "/*", "*", "*/"),
    ".c": ("//", "/*", "*", "*/"),
    ".cpp": ("//", "/*", "*", "*/"),
    ".h": ("//", "/*", "*", "*/"),
    ".cs": ("//", "/*", "*", "*/"),
    ".css": ("/*", "*", "*/"),
    ".sql": ("--", "/*", "*", "*/"),
}


def _clean_path(raw: str) -> str:
    cleaned = raw.strip().split("\t", 1)[0].strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


@dataclass
class FileDiff:
    path: str
    added_lines: list[str] = field(default_factory=list)
    removed_text_lines: list[str] = field(default_factory=list)
    removed_lines: int = 0
    is_new: bool = False
    is_deleted: bool = False
    raw_lines: list[str] = field(default_factory=list)
    # New-file line numbers where each @@ hunk starts (from "@@ -a,b +c,d @@").
    # Lets base-file context excerpts centre on the changed code instead of
    # always slicing the first 6000 chars (Carbon re-judge #3).
    hunk_starts: list[int] = field(default_factory=list)

    @property
    def added_count(self) -> int:
        return len(self.added_lines)

    @property
    def extension(self) -> str:
        return os.path.splitext(self.path.lower())[1]


@dataclass
class DiffStats:
    files: list[FileDiff] = field(default_factory=list)
    total_text: str = ""

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def changed_lines(self) -> int:
        return sum(f.added_count + f.removed_lines for f in self.files)

    @property
    def paths(self) -> list[str]:
        return [f.path for f in self.files]

    @property
    def added_text(self) -> str:
        return "\n".join(line for f in self.files for line in f.added_lines)

    @property
    def removed_text(self) -> str:
        return "\n".join(line for f in self.files for line in f.removed_text_lines)


@dataclass
class DiffClassification:
    """Result of deterministic allowlist-first diff classification."""

    trivial: bool
    kinds: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    non_trivial_files: list[str] = field(default_factory=list)


def parse_diff(text: str, max_bytes: int = 1_000_000) -> DiffStats:
    """Parse a unified diff. Oversized input is truncated, never executed."""
    if len(text.encode("utf-8", "ignore")) > max_bytes:
        text = text.encode("utf-8", "ignore")[:max_bytes].decode("utf-8", "ignore")
    stats = DiffStats(total_text=text)
    current: FileDiff | None = None
    pending_old_path: str | None = None

    for line in text.splitlines():
        m = _FILE_RE.match(line)
        if m:
            current = FileDiff(path=_clean_path(m.group(2)), raw_lines=[line])
            stats.files.append(current)
            pending_old_path = None
            continue

        if line.startswith("deleted file mode"):
            if current is not None:
                current.is_deleted = True
                current.raw_lines.append(line)
            continue

        if line.startswith("new file mode"):
            if current is not None:
                current.is_new = True
                current.raw_lines.append(line)
            continue

        m_old = _OLD_FILE_RE.match(line)
        if m_old:
            old_path = _clean_path(m_old.group(1))
            if current is None:
                pending_old_path = old_path
            else:
                current.raw_lines.append(line)
                if old_path == "/dev/null":
                    current.is_new = True
            continue

        m_new = _NEW_FILE_RE.match(line)
        if m_new:
            new_path = _clean_path(m_new.group(1))
            if current is None:
                chosen = pending_old_path if new_path == "/dev/null" and pending_old_path else new_path
                current = FileDiff(
                    path=chosen,
                    is_new=(pending_old_path == "/dev/null"),
                    is_deleted=(new_path == "/dev/null"),
                    raw_lines=[f"--- a/{pending_old_path}" if pending_old_path else "--- /dev/null", line],
                )
                stats.files.append(current)
                pending_old_path = None
            else:
                current.raw_lines.append(line)
                if new_path == "/dev/null":
                    current.is_deleted = True
                elif current.path == "":
                    current.path = new_path
            continue

        if line.startswith("@@"):
            if current is not None:
                current.raw_lines.append(line)
                m_hunk = _HUNK_RE.match(line)
                if m_hunk:
                    current.hunk_starts.append(int(m_hunk.group(1)))
            continue

        if line.startswith(("index ", "similarity index", "rename from", "rename to", "old mode", "new mode")):
            if current is not None:
                current.raw_lines.append(line)
            continue

        if current is None:
            if not line.strip():
                continue
            current = FileDiff(path="(unparsed)", raw_lines=[])
            stats.files.append(current)

        current.raw_lines.append(line)
        if line.startswith("+") and not line.startswith("+++"):
            current.added_lines.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            current.removed_text_lines.append(line[1:])
            current.removed_lines += 1

    return stats


def _is_comment_only(f: FileDiff) -> bool:
    prefixes = _COMMENT_PREFIXES.get(f.extension)
    if not prefixes:
        return False
    lines = [ln.strip() for ln in (f.added_lines + f.removed_text_lines) if ln.strip()]
    if not lines:
        return False
    return all(any(ln.startswith(p) for p in prefixes) for ln in lines)


def _is_python_docstring_only(f: FileDiff) -> bool:
    if f.extension != ".py":
        return False
    changed = [ln for ln in (f.added_lines + f.removed_text_lines) if ln.strip()]
    if not changed:
        return False
    # Every non-blank added or removed chunk must parse solely as string literal Exprs.
    # Strip each line first: docstrings added at different indent levels
    # (e.g. module-level + function-level) must still parse as string Exprs.
    for group in (f.added_lines, f.removed_text_lines):
        non_blank = [ln.strip() for ln in group if ln.strip()]
        if not non_blank:
            continue
        snippet = "\n".join(non_blank)
        try:
            tree = ast.parse(snippet)
        except SyntaxError:
            return False
        if not tree.body:
            return False
        for node in tree.body:
            if not (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                return False
    return True


def _is_python_import_reorder_only(f: FileDiff) -> bool:
    """True only when every added/removed line is an import AND the set of imports is unchanged."""
    if f.extension != ".py":
        return False
    added = [ln.strip() for ln in f.added_lines if ln.strip()]
    removed = [ln.strip() for ln in f.removed_text_lines if ln.strip()]
    if not added or not removed:
        return False
    if Counter(added) != Counter(removed):
        return False
    try:
        tree = ast.parse("\n".join(added))
    except SyntaxError:
        return False
    return bool(tree.body) and all(
        isinstance(node, (ast.Import, ast.ImportFrom)) for node in tree.body
    )


def _is_whitespace_formatting_only(f: FileDiff) -> bool:
    """True when non-whitespace characters of added and removed lines are identical."""
    if not f.added_lines and not f.removed_text_lines:
        return False
    if f.is_deleted or f.is_new:
        return False
    added_compact = ["".join(ln.split()) for ln in f.added_lines if ln.strip()]
    removed_compact = ["".join(ln.split()) for ln in f.removed_text_lines if ln.strip()]
    if not added_compact and not removed_compact:
        # Pure blank-line insertion/removal.
        return True
    return added_compact == removed_compact


def _is_single_word_typo_in_docs(f: FileDiff) -> bool:
    if f.extension not in DOCS_EXTENSIONS:
        return False
    if len(f.added_lines) == 1 and len(f.removed_text_lines) == 1:
        a_words = f.added_lines[0].split()
        r_words = f.removed_text_lines[0].split()
        if len(a_words) == len(r_words):
            diffs = sum(1 for a, r in zip(a_words, r_words) if a != r)
            return diffs <= 2
    return False


def classify_diff(stats: DiffStats) -> DiffClassification:
    """Allowlist-first deterministic change classifier.

    A diff is classified as ``trivial=True`` ONLY if EVERY touched file is
    positively verified as one of the safe allowlisted kinds:
      - pure docs/text file (.md, .markdown, .txt, .rst) -> docs / typo
      - comment-only edit in code -> docs / typo
      - Python docstring-only edit -> docs
      - Python import-order-only edit (identical import multiset) -> import_order
      - whitespace/formatting-only edit -> formatting

    Any other edit (production code logic, unknown file type, deleted file,
    unparsed diff) yields ``trivial=False`` and ``non_trivial_files`` so the
    assessor emits ``non_trivial_code_change`` (fail-closed -> ESCALATE).
    """
    if stats.file_count == 0 or stats.changed_lines == 0:
        # Empty diff: nothing changed, so there is nothing risky to verify.
        # Positively verifiable as a no-op (0 changed lines = 0 risk). The
        # orchestrator skips the Safe-Fixer gate for no-op diffs, so no
        # autofix is ever proposed for them.
        return DiffClassification(
            trivial=True,
            kinds=["no-op"],
            reasons=["empty diff — no changes, nothing risky"],
            non_trivial_files=[],
        )

    kinds: set[str] = set()
    reasons: list[str] = []
    non_trivial: list[str] = []

    for f in stats.files:
        if f.path == "(unparsed)" or not f.path:
            non_trivial.append(f.path or "(unparsed)")
            reasons.append("unparsed diff without file headers cannot be verified as trivial")
            continue

        if f.is_deleted:
            non_trivial.append(f.path)
            reasons.append(f"file deletion ({f.path}) requires human review")
            continue

        ext = f.extension
        if ext in DOCS_EXTENSIONS:
            if _is_single_word_typo_in_docs(f):
                kinds.add("typo")
                kinds.add("docs")
                reasons.append(f"{f.path}: verified docs typo fix")
            else:
                kinds.add("docs")
                reasons.append(f"{f.path}: verified pure documentation/text edit")
            continue

        if _is_comment_only(f):
            kinds.add("docs")
            if len(f.added_lines) <= 2 and len(f.removed_text_lines) <= 2:
                kinds.add("typo")
            reasons.append(f"{f.path}: verified comment-only edit")
            continue

        if _is_python_docstring_only(f):
            kinds.add("docs")
            reasons.append(f"{f.path}: verified Python docstring-only edit")
            continue

        if _is_python_import_reorder_only(f):
            kinds.add("import_order")
            reasons.append(f"{f.path}: verified Python import-order-only edit")
            continue

        if _is_whitespace_formatting_only(f):
            kinds.add("formatting")
            reasons.append(f"{f.path}: verified whitespace/formatting-only edit")
            continue

        non_trivial.append(f.path)
        reasons.append(f"{f.path}: unverified code/config change (not in trivial allowlist)")

    if non_trivial:
        kinds.add("code_change")
        return DiffClassification(
            trivial=False,
            kinds=sorted(kinds),
            reasons=reasons,
            non_trivial_files=non_trivial,
        )

    return DiffClassification(
        trivial=bool(kinds),
        kinds=sorted(kinds),
        reasons=reasons,
        non_trivial_files=[],
    )
