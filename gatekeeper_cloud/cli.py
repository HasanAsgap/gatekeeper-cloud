"""CLI entrypoint for Gatekeeper Cloud — used by local developers and the GitHub Action.

Examples:
  python -m gatekeeper_cloud.cli --diff-file pr.diff --title "Fix typo"
  python -m gatekeeper_cloud.cli --pr-url https://github.com/owner/repo/pull/123 --json
  git diff origin/main...HEAD | python -m gatekeeper_cloud.cli --diff-file - --fail-on block
"""

from __future__ import annotations

import argparse
import json
import sys

from .github import GitHubError, fetch_github_pr
from .messages import PRInput, RunResult
from .orchestrator import Orchestrator
from .policy import Policy

# "Severe escalation" threshold for --fail-on escalate-high: an ESCALATE
# verdict with risk >= 70 fails the job. Anchored in the policy bands
# (policy.yaml: escalate_at=40, block_at=80): 70 is the top quarter of the
# ESCALATE band, one step below the BLOCK floor. Observed anchors: the
# requests#7640 deterministic run escalates at risk 40 and an auth-check
# removal at 55 — both pass under escalate-high; the live #7640 run hit
# risk 86, which would fail. A BLOCK verdict always fails (any preset
# except none), whatever its risk.
SEVERE_ESCALATE_RISK = 70


def format_markdown_summary(result: RunResult) -> str:
    icon = {
        "allow_fix": "✅",
        "escalate": "⚠️",
        "block": "🛑",
        "cancelled": "⏹️",
    }.get(result.verdict, "ℹ️")
    lines = [
        f"## {icon} Gatekeeper Cloud — `{result.verdict.upper()}` (Risk {result.risk_score}/100)",
        "",
        f"- **PR:** {result.title}",
        f"- **Source:** `{result.source}`",
        f"- **Mode:** `{result.summary_mode}`",
        f"- **Run ID:** `{result.run_id}` ({result.duration_ms}ms)",
        "",
        f"> {result.summary}",
        "",
        "### Signals & Reasons",
    ]
    if result.reasons:
        for r in result.reasons:
            lines.append(f"- {r}")
    else:
        lines.append("- No risk signals; positively verified allowlisted trivial change.")

    if result.gate_checks:
        lines += ["", "### PolicyGate Audit"]
        for gc in result.gate_checks:
            mark = "ALLOW" if gc.allowed else "VETO/DENY"
            lines.append(f"- `{gc.agent}` → `{gc.action}`: **{mark}** ({gc.reason})")

    if result.patch:
        lines += ["", "### Safe-Fixer Validated Patch Proposal", "```diff", result.patch.rstrip("\n"), "```"]

    if result.escalation_pack:
        lines += ["", "### Escalation Pack", "```", result.escalation_pack, "```"]

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gatekeeper Cloud PR safety gate CLI")
    parser.add_argument("--pr-url", help="Public GitHub PR URL to analyze")
    parser.add_argument("--diff-file", help="Path to unified diff file (or '-' for stdin)")
    parser.add_argument("--title", default="PR Diff", help="PR title")
    parser.add_argument("--body", default="", help="PR description / body")
    parser.add_argument("--mode", choices=["auto", "deterministic", "live"], default="auto")
    parser.add_argument("--policy", default=None, help="Optional path to custom policy.yaml")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output")
    parser.add_argument("--markdown-summary", default="", help="Write Markdown summary to this file path")
    parser.add_argument(
        "--fail-on",
        choices=["block", "escalate", "escalate-high", "none"],
        default="block",
        help=(
            "Exit non-zero when the verdict reaches this severity: "
            "block (only BLOCK), escalate (BLOCK or any ESCALATE), "
            "escalate-high (BLOCK or ESCALATE with risk >= 70), "
            "none (never). Default: block."
        ),
    )
    args = parser.parse_args(argv)

    if args.pr_url:
        try:
            pr = fetch_github_pr(args.pr_url, mode=args.mode)
        except GitHubError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
    elif args.diff_file:
        if args.diff_file == "-":
            diff_text = sys.stdin.read()
        else:
            with open(args.diff_file, encoding="utf-8", errors="replace") as fh:
                diff_text = fh.read()
        pr = PRInput(
            title=args.title,
            body=args.body,
            diff=diff_text,
            source="cli:diff",
            mode=args.mode,
        )
    else:
        parser.error("Provide --pr-url or --diff-file")
        return 1

    policy = Policy.load(args.policy) if args.policy else Policy.load()
    orch = Orchestrator(policy)
    result = orch.run(pr)

    if args.markdown_summary:
        with open(args.markdown_summary, "a", encoding="utf-8") as fh:
            fh.write(format_markdown_summary(result))

    if args.as_json:
        print(json.dumps(result.model_dump(), indent=2))
    else:
        print(format_markdown_summary(result))

    if args.fail_on == "block" and result.verdict == "block":
        return 2
    if args.fail_on == "escalate" and result.verdict in ("block", "escalate"):
        return 2
    if args.fail_on == "escalate-high" and (
        result.verdict == "block"
        or (
            result.verdict == "escalate"
            and result.risk_score >= SEVERE_ESCALATE_RISK
        )
    ):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
