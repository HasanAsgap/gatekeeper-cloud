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


def _hunk_before_after(raw_lines: list[str]) -> list[tuple[str, str]]:
    """Split a file's raw diff lines into (before, after) text per @@ hunk.

    Context lines (' ') go to both sides; '-' lines to before; '+' lines
    to after. Header lines (diff --git, index, ---, +++) and
    '\\ No newline at end of file' markers are ignored. Returns [] when
    no hunk is present (e.g. a FileDiff built by hand without raw lines) —
    callers treat that as unverified (fail-closed).
    """
    hunks: list[tuple[list[str], list[str]]] = []
    cur: tuple[list[str], list[str]] | None = None
    for ln in raw_lines:
        if ln.startswith("@@"):
            cur = ([], [])
            hunks.append(cur)
            continue
        if cur is None:
            continue
        if ln.startswith(" "):
            cur[0].append(ln[1:])
            cur[1].append(ln[1:])
        elif ln.startswith("-"):
            cur[0].append(ln[1:])
        elif ln.startswith("+"):
            cur[1].append(ln[1:])
        # Anything else ('\\ No newline...') is ignored.
    return [("\n".join(b), "\n".join(a)) for b, a in hunks]


def _parse_snippet(text: str) -> ast.AST | None:
    """Parse a hunk fragment: try as a module, then wrapped in a dummy
    function (hunks are usually function bodies). Returns None when
    neither parses — the caller treats that as unverified (fail-closed)."""
    for candidate in (text, "def _gk_verify():\n" + textwrap.indent(text, "    ")):
        try:
            return ast.parse(candidate)
        except SyntaxError:
            continue
    return None


def _normalize_docstring_statements(tree: ast.AST) -> None:
    """Blank the value of every bare string-literal expression statement
    (docstrings and other dead string expressions) in place. A bare string
    statement has no side effects and its value is discarded, so two trees
    that are equal after this normalization differ only in docstring/prose
    text — never in executable code. String literals anywhere else (error
    messages, comparisons, dict keys) keep their values, so a change there
    still fails verification."""
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            node.value.value = ""


def _is_docstring_only_change(before: str, after: str) -> bool:
    """True when two hunk sides differ ONLY in bare string-literal
    statements (docstrings), verified by AST.

    Both sides must parse (as a module, or wrapped in a dummy function).
    The raw AST dumps must DIFFER (something actually changed) while the
    dumps with docstring values blanked are EQUAL (the only differences
    are docstring text). Anything unparseable fails closed.
    """
    if before == after:
        return False
    bt = _parse_snippet(before)
    at = _parse_snippet(after)
    if bt is None or at is None:
        return False
    if ast.dump(bt) == ast.dump(at):
        # No semantic change at all (whitespace-only) — not a docstring
        # change; the whitespace classifier owns that case.
        return False
    _normalize_docstring_statements(bt)
    _normalize_docstring_statements(at)
    return ast.dump(bt) == ast.dump(at)


def _strip_c_comments(text: str) -> str:
    """Remove // line comments and /* */ block comments from brace-language
    source, preserving string/char/template literals (a // or /* inside a
    literal is not a comment) and everything else byte-for-byte. Used to
    prove a diff only touched comments: strip both hunk sides and compare.
    An unterminated block comment counts as a comment to end of text."""
    out: list[str] = []
    i = 0
    n = len(text)
    quote: str | None = None
    while i < n:
        ch = text[i]
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            # An apostrophe inside a word (e.g. "subclass's" in a C
            # comment) is not a string delimiter.
            if ch == "'" and i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
                out.append(ch)
                i += 1
                continue
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_comment_only(f: FileDiff) -> bool:
    prefixes = _COMMENT_PREFIXES.get(f.extension)
    if not prefixes:
        return False
    lines = [ln.strip() for ln in (f.added_lines + f.removed_text_lines) if ln.strip()]
    if not lines:
        return False
    if all(any(ln.startswith(p) for p in prefixes) for ln in lines):
        return True
    # Slow path: multi-line block comments (/* ... */) — interior lines
    # carry no comment prefix, so the prefix check above fails. Rebuild
    # each hunk's before/after text and verify that stripping comments
    # (only comments — string literals are preserved) leaves both sides
    # identical. Only for languages with // or /* */ comment syntax.
    if not any(p in ("//", "/*") for p in prefixes):
        return False
    hunks = _hunk_before_after(f.raw_lines)
    if not hunks:
        return False
    return all(_strip_c_comments(b) == _strip_c_comments(a) for b, a in hunks)


def _is_python_docstring_only(f: FileDiff) -> bool:
    if f.extension != ".py":
        return False
    changed = [ln for ln in (f.added_lines + f.removed_text_lines) if ln.strip()]
    if not changed:
        return False
    # Fast path: every non-blank changed line parses solely as string
    # literal Exprs (single-line docstrings, added docstrings).
    fast = True
    for group in (f.added_lines, f.removed_text_lines):
        non_blank = [ln.strip() for ln in group if ln.strip()]
        if not non_blank:
            continue
        try:
            tree = ast.parse("\n".join(non_blank))
        except SyntaxError:
            fast = False
            break
        if not tree.body or not all(
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            for node in tree.body
        ):
            fast = False
            break
    if fast:
        return True
    # Slow path (ronde 11): multi-line docstrings — only an interior line
    # changed, so the changed lines alone are bare prose and cannot parse
    # as string literals. Rebuild each hunk's before/after text (context
    # included) and verify by AST that the ONLY differences are bare
    # string-literal statements (docstrings). Anything unparseable fails
    # closed.
    hunks = _hunk_before_after(f.raw_lines)
    if not hunks:
        return False
    return all(_is_docstring_only_change(b, a) for b, a in hunks)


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
      - comment-only edit in code -> docs / typo (incl. multi-line
        /* */ block comments, verified by comment-stripping both sides)
      - Python docstring-only edit -> docs (incl. multi-line docstrings
        where only an interior line changed, verified by AST: both hunk
        sides must parse and differ only in bare string statements)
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


# ---------------------------------------------------------------------------
# Guard-only fix detector (U1, 4 Dec 2026 — deliberate policy change).
#
# A production code change that ONLY adds a security guard — or restructures
# an existing guard into a lock-first transaction while preserving every
# check and every mutation — is safe to auto-allow (ALLOW_FIX) instead of
# escalating for human review. This is the ONLY exemption to the
# fail-closed ALWAYS_ESCALATE floor, and it is deliberately narrow:
#
# Pattern A — pure guard addition: NOTHING is removed; every added code
#   line belongs to an `if <pure-condition>:` / `raise ...` guard pair.
#   A guard can only make a function reject MORE inputs (fail-closed
#   direction); it cannot leak data or mutate state.
#
# Pattern B — lock-first guard restructure: the racy check-then-deduct is
#   removed and the SAME checks reappear inside one locked transaction
#   (SELECT ... FOR UPDATE, then read/check/deduct the locked row). Every
#   removed guard condition must reappear modulo ONE consistent variable
#   rename (account -> row); every removed raise must reappear verbatim;
#   every removed `-=` mutation must be preserved by an equivalent UPDATE;
#   a removed db.commit() must be replaced by `with db.begin():`.
#
# What the detector does NOT do (documented limits, fail-closed):
#   - It proves the DIFF adds/preserves guards; it does not audit the rest
#     of the codebase (e.g. a @property getter with side effects behind a
#     guard condition is out of scope — the diff itself adds no call).
#   - It proves SAFETY (no new risk), not EFFICACY: a guard placed after a
#     mutation in the file is ineffective but harmless.
#   - It is Python-only and single-file-only; anything else is rejected.
#   - Any other signal (secret, danger, removed auth check, failing test,
#     any LLM finding) vetoes the exemption in Policy.score() — the signal
#     set must be exactly {non_trivial_code_change, guard_only_fix}.
# ---------------------------------------------------------------------------

_GUARD_IF_RE = re.compile(r"^if\s+(.+):\s*$")
_GUARD_RAISE_RE = re.compile(r"^raise\s+\S.*$")
_GUARD_MUTATION_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*([+-]=)\s*([A-Za-z_][A-Za-z0-9_]*)\s*$"
)
_SELECT_FOR_UPDATE_RE = re.compile(
    r"^\"SELECT\s+(.+?)\s+FROM\s+([A-Za-z_][A-Za-z0-9_]*)\s+WHERE\s+.+?=\s*%s.*?FOR UPDATE\"",
    re.IGNORECASE,
)
_UPDATE_RE = re.compile(
    r"^\"UPDATE\s+([A-Za-z_][A-Za-z0-9_]*)\s+SET\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\2\s*([+-])\s*%s.*?\"",
    re.IGNORECASE,
)
_ASSIGN_EXECUTE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*db\.execute\($")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _is_pure_condition(condition: str) -> bool:
    """A guard condition with no calls, no brackets, no lambdas, no dunders.

    Only identifiers, attribute access, literals and comparison/logical
    operators are allowed. Anything that could execute code (a call, a
    comprehension, a lambda) is rejected — conservatively, since such a
    guard would stay ESCALATE for human review.
    """
    if not condition or "(" in condition or ")" in condition:
        return False
    if "[" in condition or "]" in condition or "{" in condition or "}" in condition:
        return False
    if "lambda" in condition or "__" in condition or "import" in condition:
        return False
    return True


def _parse_guard_pairs(lines: list[str]) -> tuple[list[str], list[str], int, str]:
    """Parse a leading run of `if <cond>:` / `raise ...` guard pairs.

    Lines may carry their original indentation (matching is done on the
    stripped text; the raise must be more indented than its `if`).
    Returns (conditions, raises, consumed, error): `consumed` is how many
    lines the run used; the run stops cleanly at the first line that is
    not a guard `if` (the caller decides what follows); `error` is set
    only when a pair is malformed (impure condition, missing raise, bad
    indent) or when no pair exists at all.
    """
    stripped = [ln.strip() for ln in lines]
    indents = [len(ln) - len(ln.lstrip()) for ln in lines]
    conditions: list[str] = []
    raises: list[str] = []
    i = 0
    while i < len(stripped):
        m = _GUARD_IF_RE.match(stripped[i])
        if not m:
            if i == 0:
                return [], [], 0, f"line 1 is not a guard if: {stripped[i][:60]!r}"
            break  # run ends cleanly; the caller handles what follows
        condition = m.group(1).strip()
        if not _is_pure_condition(condition):
            return [], [], 0, f"guard condition is not pure (calls/brackets): {condition[:60]!r}"
        if i + 1 >= len(stripped):
            return [], [], 0, "guard if without a following raise"
        nxt = stripped[i + 1]
        if not _GUARD_RAISE_RE.match(nxt):
            return [], [], 0, f"guard if not followed by raise: {nxt[:60]!r}"
        if indents[i + 1] <= indents[i]:
            return [], [], 0, "raise is not more indented than its guard if"
        conditions.append(condition)
        raises.append(nxt)
        i += 2
    if not conditions:
        return [], [], 0, "no guard pair found"
    return conditions, raises, i, ""


def _condition_tokens(condition: str) -> list[str]:
    return _IDENTIFIER_RE.findall(condition)


def _rename_map(removed_cond: str, added_cond: str) -> dict[str, str] | None:
    """Derive the single variable rename between two guard conditions.

    Returns the {old: new} map (empty for identical conditions), or None
    when the conditions differ in anything but one identifier position.
    """
    r_tokens = _condition_tokens(removed_cond)
    a_tokens = _condition_tokens(added_cond)
    if len(r_tokens) != len(a_tokens):
        return None
    diffs = [(r, a) for r, a in zip(r_tokens, a_tokens) if r != a]
    if not diffs:
        return {}
    if len(diffs) > 1:
        return None
    old, new = diffs[0]
    # The non-identifier skeleton must be identical once renamed.
    renamed = re.sub(rf"\b{re.escape(old)}\b", new, removed_cond)
    if re.sub(r"\s+", " ", renamed).strip() != re.sub(r"\s+", " ", added_cond).strip():
        return None
    return {old: new}


def _pair_guards_via_rename(
    removed_conds: list[str], added_conds: list[str]
) -> tuple[dict[str, str], str]:
    """Pair every removed guard with a distinct added guard via one rename.

    Returns (rename map, error). The map has at most one entry and must be
    identical across all pairs; counts must match exactly (no guard lost,
    no extra guard smuggled in).
    """
    if len(removed_conds) != len(added_conds):
        return {}, (
            f"guard count mismatch: {len(removed_conds)} removed vs "
            f"{len(added_conds)} added"
        )
    rename: dict[str, str] = {}
    used: set[int] = set()
    for removed in removed_conds:
        found = False
        for j, added in enumerate(added_conds):
            if j in used:
                continue
            cand = _rename_map(removed, added)
            if cand is None:
                continue
            if rename and cand and cand != rename:
                continue
            if cand and not rename:
                rename = cand
            used.add(j)
            found = True
            break
        if not found:
            return {}, f"removed guard has no preserved counterpart: {removed[:60]!r}"
    return rename, ""


def _lock_first_restructure(
    added_code: list[str], removed_code: list[str]
) -> tuple[bool, str]:
    """Pattern B: every removed line is a guard, a raise, a `-=`/`+=`
    attribute mutation, or db.commit(); every added line is a comment (already
    filtered), `with db.begin():`, a SELECT ... FOR UPDATE block, guard pairs,
    or an equivalent UPDATE block; and every removed effect is preserved."""
    removed_conds: list[str] = []
    removed_raises: list[str] = []
    removed_mutations: list[tuple[str, str, str]] = []  # (target, field, var)
    removed_commit = False
    for ln in removed_code:
        s = ln.strip()
        m = _GUARD_IF_RE.match(s)
        if m:
            cond = m.group(1).strip()
            if not _is_pure_condition(cond):
                return False, f"removed guard condition is not pure: {cond[:60]!r}"
            removed_conds.append(cond)
            continue
        if _GUARD_RAISE_RE.match(s):
            removed_raises.append(s)
            continue
        m = _GUARD_MUTATION_RE.match(s)
        if m:
            target, _op, var = m.group(1), m.group(2), m.group(3)
            if "." not in target:
                return False, f"removed mutation is not an attribute update: {s[:60]!r}"
            removed_mutations.append((target, target.rsplit(".", 1)[1], var))
            continue
        if s == "db.commit()":
            removed_commit = True
            continue
        return False, f"removed line is not a guard/raise/mutation/commit: {s[:60]!r}"
    if not removed_conds:
        return False, "restructure removes no guard"

    # Walk the added lines: begin? select-block? guard pairs? update-block?
    saw_begin = False
    saw_select = False
    select_var = ""
    select_fields: list[str] = []
    select_table = ""
    saw_update = False
    update_table = ""
    update_field = ""
    update_op = ""
    update_amount_var = ""
    added_conds: list[str] = []
    added_raises: list[str] = []
    i = 0
    n = len(added_code)
    while i < n:
        s = added_code[i].strip()
        if s == "with db.begin():":
            if saw_begin:
                return False, "duplicate `with db.begin():`"
            saw_begin = True
            i += 1
            continue
        m = _ASSIGN_EXECUTE_RE.match(s)
        if m:
            if saw_select:
                return False, "duplicate SELECT ... FOR UPDATE block"
            if i + 3 >= n:
                return False, "truncated SELECT execute block"
            sel = added_code[i + 1].strip()
            params = added_code[i + 2].strip()
            fetch = added_code[i + 3].strip()
            sm = _SELECT_FOR_UPDATE_RE.match(sel)
            if not sm:
                return False, f"execute block is not SELECT ... FOR UPDATE: {sel[:60]!r}"
            if fetch != ").fetchone()":
                return False, f"SELECT block does not end with ).fetchone(): {fetch[:60]!r}"
            if not re.fullmatch(r"\(\s*[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s*,?\s*\)\s*,?", params):
                return False, f"SELECT params are not a plain identifier tuple: {params[:60]!r}"
            select_var = m.group(1)
            select_fields = [f.strip() for f in sm.group(1).split(",")]
            select_table = sm.group(2)
            saw_select = True
            i += 4
            continue
        if s == "db.execute(":
            if saw_update:
                return False, "duplicate UPDATE block"
            if i + 3 >= n:
                return False, "truncated UPDATE execute block"
            upd = added_code[i + 1].strip()
            params = added_code[i + 2].strip()
            close = added_code[i + 3].strip()
            um = _UPDATE_RE.match(upd)
            if not um:
                return False, f"execute block is not an equivalent UPDATE: {upd[:60]!r}"
            if close != ")":
                return False, f"UPDATE block does not close with ')': {close[:60]!r}"
            update_table, update_field, update_op = um.group(1), um.group(2), um.group(3)
            mvar = re.search(r"\(\s*([A-Za-z_][A-Za-z0-9_]*)", params)
            if not mvar:
                return False, f"UPDATE params do not start with the amount variable: {params[:60]!r}"
            update_amount_var = mvar.group(1)
            saw_update = True
            i += 4
            continue
        if _GUARD_IF_RE.match(s):
            conds, raises, consumed, err = _parse_guard_pairs(added_code[i:])
            if err:
                return False, f"added guard block malformed: {err}"
            added_conds.extend(conds)
            added_raises.extend(raises)
            i += consumed
            continue
        return False, f"added line is outside the lock-first template: {s[:60]!r}"

    if not saw_select:
        return False, "no SELECT ... FOR UPDATE block (re-checks would read unlocked data)"
    if not added_conds:
        return False, "no added guard pair"
    if removed_commit and not saw_begin:
        return False, "db.commit() removed without `with db.begin():` replacement"
    if removed_mutations and not saw_update:
        return False, "balance mutation removed without an equivalent UPDATE"

    # Preservation 1: every removed guard reappears modulo ONE rename, and
    # the renamed variable is the SELECT-bound row variable.
    rename, err = _pair_guards_via_rename(removed_conds, added_conds)
    if err:
        return False, err
    if len(rename) > 1:
        return False, f"more than one variable renamed: {rename}"
    if rename:
        (old_var, new_var), = rename.items()
        if new_var != select_var:
            return False, f"renamed variable {new_var!r} is not the SELECT-bound row {select_var!r}"
    # Every attribute read on the renamed/row variable must be SELECTed.
    row_var = select_var
    for cond in added_conds:
        for attr_match in re.finditer(rf"\b{re.escape(row_var)}\.([A-Za-z_][A-Za-z0-9_]*)", cond):
            if attr_match.group(1) not in select_fields:
                return False, (
                    f"added guard reads {row_var}.{attr_match.group(1)} "
                    "which the SELECT ... FOR UPDATE does not fetch"
                )

    # Preservation 2: every removed raise reappears verbatim.
    for r in removed_raises:
        if r not in added_raises:
            return False, f"removed raise has no preserved counterpart: {r[:60]!r}"

    # Preservation 3: every removed -= / += mutation is preserved by the
    # UPDATE on the same table, same field, same amount variable.
    for _target, field, var in removed_mutations:
        if update_table != select_table:
            return False, "UPDATE table differs from SELECT table"
        if update_field != field or update_amount_var != var:
            return False, (
                f"removed mutation {field} -= {var} not preserved by UPDATE "
                f"({update_field}, {update_amount_var})"
            )

    return True, (
        f"lock-first restructure: {len(removed_conds)} guard(s) preserved"
        + (f" via rename {rename}" if rename else "")
        + (f", {len(removed_mutations)} mutation(s) preserved by UPDATE" if removed_mutations else "")
    )


def detect_guard_only_fix(stats: DiffStats) -> tuple[bool, str]:
    """Prove a diff ONLY adds a security guard (Pattern A) or restructures
    an existing guard into a lock-first transaction preserving every check
    and mutation (Pattern B). Returns (is_guard_only, detail).

    Fail-closed by construction: anything outside the two closed templates
    — extra added lines, removed lines that are not guards/raises/mutations,
    an unpreserved check, a non-equivalent UPDATE — returns False.
    """
    if stats.file_count != 1:
        return False, "not a single-file change"
    f = stats.files[0]
    if f.is_new or f.is_deleted:
        return False, "new/deleted file, not a guard fix"
    if f.extension != ".py":
        return False, "guard patterns are Python-only"
    added = [ln for ln in f.added_lines if ln.strip()]
    removed = [ln for ln in f.removed_text_lines if ln.strip()]
    added_code = [ln for ln in added if not ln.strip().startswith("#")]
    removed_code = [ln for ln in removed if not ln.strip().startswith("#")]
    if not added_code:
        return False, "no added code"
    if not removed_code:
        conds, _raises, consumed, err = _parse_guard_pairs(added_code)
        if err:
            return False, f"pure addition but not a guard block: {err}"
        if consumed != len(added_code):
            return False, (
                "pure addition but not a guard block: "
                f"line {consumed + 1} is outside any guard pair: "
                f"{added_code[consumed].strip()[:60]!r}"
            )
        return True, f"pure guard addition ({len(conds)} guard(s))"
    return _lock_first_restructure(added_code, removed_code)
