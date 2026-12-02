"""Fixture loader — reads fixtures/manifest.json (labelled PRs)."""

from __future__ import annotations

import json
import os

from .messages import PRInput


def fixtures_path() -> str:
    return os.path.join(os.path.dirname(__file__), "..", "fixtures", "manifest.json")


def load_fixtures() -> list[dict]:
    with open(fixtures_path(), encoding="utf-8") as fh:
        return json.load(fh)["fixtures"]


def fixture_to_pr(fixture: dict) -> PRInput:
    return PRInput(
        title=fixture["title"],
        diff=fixture["diff"],
        source=f"fixture:{fixture['id']}",
        test_command=fixture.get("test_command"),
        simulate_redteam=bool(fixture.get("simulate_redteam", False)),
        # Fase 2: a fixture may carry its own repo context (list of
        # {path, excerpt}) so the multi-turn demo can fetch a second file.
        repo_context=fixture.get("repo_context"),
    )
