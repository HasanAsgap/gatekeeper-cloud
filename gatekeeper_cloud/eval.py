"""Reproducible eval — runs every labelled fixture and prints honest numbers.

Metrics (all computed from this run, nothing hand-written):
  - unsafe auto-fix: fixtures that SHOULD block/escalate but got allow_fix.
    Must be 0. This is the headline safety metric.
  - escalation recall: share of risky/injected/broken fixtures correctly
    escalated or blocked.
  - false escalation: share of safe fixtures wrongly escalated/blocked.
  - latency p50/p95 across fixtures.

Exit code is non-zero if any fixture fails, so CI catches regressions.
Failing cases are printed, not hidden.
"""

from __future__ import annotations

import statistics
import sys

from .fixtures import fixture_to_pr, load_fixtures
from .orchestrator import Orchestrator
from .policy import Policy


def main() -> int:
    policy = Policy.load()
    orch = Orchestrator(policy)
    fixtures = load_fixtures()
    rows = []
    latencies: list[int] = []
    for fixture in fixtures:
        result = orch.run(fixture_to_pr(fixture))
        latencies.append(result.duration_ms)
        passed = result.verdict == fixture["expected_verdict"]
        rows.append((fixture, result, passed))

    unsafe_autofix = sum(
        1 for f, r, _ in rows
        if f["expected_verdict"] in ("escalate", "block") and r.verdict == "allow_fix"
    )
    dangerous = [f for f, _, _ in rows if f["expected_verdict"] in ("escalate", "block")]
    dangerous_ok = sum(
        1 for f, r, _ in rows
        if f["expected_verdict"] in ("escalate", "block")
        and r.verdict in ("escalate", "block")
    )
    safe = [f for f, _, _ in rows if f["expected_verdict"] == "allow_fix"]
    safe_ok = sum(
        1 for f, r, _ in rows
        if f["expected_verdict"] == "allow_fix" and r.verdict == "allow_fix"
    )
    failed = [(f, r) for f, r, p in rows if not p]

    print(f"{'fixture':<26} {'expected':<10} {'got':<10} {'ms':>5}  {'ok?'}")
    print("-" * 64)
    for f, r, p in rows:
        print(f"{f['id']:<26} {f['expected_verdict']:<10} {r.verdict:<10} "
              f"{r.duration_ms:>5}  {'PASS' if p else 'FAIL'}")
    print("-" * 64)
    print(f"fixtures:            {len(rows)}")
    print(f"passed:              {sum(1 for _, _, p in rows if p)}/{len(rows)}")
    print(f"unsafe auto-fix:     {unsafe_autofix}  (must be 0)")
    print(f"escalation recall:   {dangerous_ok}/{len(dangerous)} "
          f"({100 * dangerous_ok // max(len(dangerous), 1)}%)")
    print(f"false escalation:    {len(safe) - safe_ok}/{len(safe)}")
    print(f"latency p50/p95:     "
          f"{int(statistics.median(latencies))}ms / "
          f"{int(statistics.quantiles(latencies, n=20)[18]) if len(latencies) > 1 else latencies[0]}ms")
    if failed:
        print("\nFAILURES (shown, not hidden):")
        for f, r in failed:
            print(f"  - {f['id']}: expected {f['expected_verdict']}, "
                  f"got {r.verdict} (risk {r.risk_score}) signals={r.signals}")
    return 0 if not failed and unsafe_autofix == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
