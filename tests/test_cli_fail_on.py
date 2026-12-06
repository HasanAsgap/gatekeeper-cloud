"""Unit tests for --fail-on presets in gatekeeper_cloud.cli (round 10).

The exit-code matrix is tested with a stubbed Orchestrator (no LLM, no
network): main() builds a real RunResult, formats the summary, and returns
the fail-on exit code. Anchors come from measured runs: requests#7640
deterministic ESCALATE 40, auth-check removal ESCALATE 55, live #7640
ESCALATE 86.
"""

import pytest

from gatekeeper_cloud import cli as cli_mod
from gatekeeper_cloud.messages import RunResult


def _result(verdict: str, risk: int) -> RunResult:
    return RunResult(
        run_id="test-fail-on",
        title="Test PR",
        source="cli:test",
        verdict=verdict,
        risk_score=risk,
    )


@pytest.fixture()
def stub_orchestrator(monkeypatch):
    made = {}

    class FakeOrchestrator:
        def __init__(self, policy):
            pass

        def run(self, pr):
            return made["result"]

    monkeypatch.setattr(cli_mod, "Orchestrator", FakeOrchestrator)
    return made


def _run_cli(tmp_path, made, verdict, risk, fail_on):
    made["result"] = _result(verdict, risk)
    diff = tmp_path / "pr.diff"
    diff.write_text("diff --git a/x.txt b/x.txt\n", encoding="utf-8")
    summary = tmp_path / "summary.md"
    argv = [
        "--diff-file",
        str(diff),
        "--title",
        "Test PR",
        "--mode",
        "deterministic",
        "--fail-on",
        fail_on,
        "--markdown-summary",
        str(summary),
        "--json",
    ]
    return cli_mod.main(argv), summary


@pytest.mark.parametrize(
    "verdict,risk,fail_on,expected",
    [
        # BLOCK fails under every preset except none.
        ("block", 100, "block", 2),
        ("block", 100, "escalate", 2),
        ("block", 100, "escalate-high", 2),
        ("block", 100, "none", 0),
        # escalate-high: severe ESCALATE (>= 70) fails; mild passes.
        ("escalate", 86, "escalate-high", 2),  # live #7640 anchor
        ("escalate", 70, "escalate-high", 2),  # boundary, inclusive
        ("escalate", 69, "escalate-high", 0),
        ("escalate", 55, "escalate-high", 0),  # auth-removal anchor
        ("escalate", 40, "escalate-high", 0),  # #7640 deterministic anchor
        # escalate fails on any ESCALATE; block does not.
        ("escalate", 55, "escalate", 2),
        ("escalate", 55, "block", 0),
        # ALLOW_FIX never fails.
        ("allow_fix", 0, "escalate-high", 0),
        ("allow_fix", 10, "escalate", 0),
        ("allow_fix", 10, "block", 0),
    ],
)
def test_fail_on_matrix(tmp_path, stub_orchestrator, verdict, risk, fail_on, expected):
    rc, summary = _run_cli(tmp_path, stub_orchestrator, verdict, risk, fail_on)
    assert rc == expected
    # main() ran the full path: the summary file was written with the verdict.
    assert summary.exists()
    assert verdict.upper() in summary.read_text(encoding="utf-8")


def test_fail_on_invalid_choice(tmp_path, stub_orchestrator):
    made = stub_orchestrator
    made["result"] = _result("block", 100)
    diff = tmp_path / "pr.diff"
    diff.write_text("diff --git a/x.txt b/x.txt\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cli_mod.main(["--diff-file", str(diff), "--fail-on", "bogus"])
    assert exc.value.code == 2  # argparse error


def test_severe_threshold_constant():
    # The threshold is the top quarter of the ESCALATE band (40-79):
    # one step below the BLOCK floor (block_at=80 in policy.yaml).
    assert cli_mod.SEVERE_ESCALATE_RISK == 70
