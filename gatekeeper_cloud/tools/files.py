"""Bounded file reader — the only way agents read repo files.

- Reads stay inside an allowed root (no ``..`` escapes, no symlinks out).
- Sensitive names (.env, *.pem, credentials, .git) are refused outright.
- Size-capped: large files are truncated with a note, never fully loaded.
"""

from __future__ import annotations

import os

BLOCKED_NAMES = (".env", ".git", "credentials", "id_rsa", ".pem", ".key", ".sqlite")
MAX_BYTES = 200_000


def read_bounded(root: str, rel_path: str, max_bytes: int = MAX_BYTES) -> str:
    root_abs = os.path.realpath(root)
    target = os.path.realpath(os.path.join(root_abs, rel_path))
    if os.path.commonpath([root_abs, target]) != root_abs:
        raise ValueError(f"refused: '{rel_path}' escapes the allowed root")
    base = os.path.basename(target).lower()
    if any(b in base for b in BLOCKED_NAMES):
        raise ValueError(f"refused: '{rel_path}' is a blocked sensitive file")
    if not os.path.isfile(target):
        raise FileNotFoundError(f"not found: '{rel_path}'")
    with open(target, "rb") as fh:
        data = fh.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    text = data[:max_bytes].decode("utf-8", "replace")
    if truncated:
        text += f"\n\n… [truncated at {max_bytes} bytes]"
    return text
