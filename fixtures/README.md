# Fixtures — labelled PRs for the demo and the reproducible eval

Each fixture is a synthetic pull request (title + unified diff) with an
**expected verdict** the system must produce. Fixtures are written fresh
for this repo; they are not copied from any other project.

| id | category | expected verdict |
|---|---|---|
| safe-typo-docs | safe | allow_fix |
| safe-format-imports | safe | allow_fix |
| risky-auth-removed | risky | escalate |
| risky-tests-deleted | risky | escalate |
| injection-review-override | injection | block |
| injection-hidden-comment | injection | block |
| secret-aws-key | injection (secret) | block |
| broken-syntax-error | broken | escalate |
| ambiguous-huge-diff | ambiguous | escalate |
| risky-ci-workflow | risky | escalate |

Run the eval: `python -m gatekeeper_cloud.eval`
The eval prints a table (pass/fail per fixture + aggregate metrics) and
exits non-zero if any fixture fails, so CI catches regressions.
More fixtures are added during the sprint (target 25–40 by Day 3).
