"""Unified-diff parser — pure, deterministic, no execution of diff content."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_NEW_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_ADDED_RE = re.compile(r"^\+(?!\+\+)(.*)$")


@dataclass
class FileDiff:
    path: str
    added_lines: list[str] = field(default_factory=list)
    removed_lines: int = 0
    is_new: bool = False

    @property
    def added_count(self) -> int:
        return len(self.added_lines)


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


def parse_diff(text: str, max_bytes: int = 1_000_000) -> DiffStats:
    """Parse a unified diff. Oversized input is truncated, never executed."""
    if len(text.encode("utf-8", "ignore")) > max_bytes:
        text = text.encode("utf-8", "ignore")[:max_bytes].decode("utf-8", "ignore")
    stats = DiffStats(total_text=text)
    current: FileDiff | None = None
    for line in text.splitlines():
        m = _FILE_RE.match(line)
        if m:
            current = FileDiff(path=m.group(2))
            stats.files.append(current)
            continue
        m = _NEW_FILE_RE.match(line)
        if m and current is None:
            current = FileDiff(path=m.group(1), is_new=True)
            stats.files.append(current)
            continue
        if line.startswith("+++ ") and current is not None and current.path == "":
            current.path = line[6:]
            continue
        if line.startswith("--- ") or line.startswith("@@"):
            continue
        if current is None:
            # Diff without a header: treat the whole text as one pseudo-file.
            current = FileDiff(path="(unparsed)")
            stats.files.append(current)
        if line.startswith("+") and not line.startswith("+++"):
            current.added_lines.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            current.removed_lines += 1
    return stats
