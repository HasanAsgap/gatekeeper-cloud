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
| safe-comment-typo | safe | allow_fix |
| safe-changelog-entry | safe | allow_fix |
| safe-rename-local | safe | allow_fix |
| safe-add-docstring | safe | allow_fix |
| safe-bump-dev-dep | safe | allow_fix |
| risky-drop-table | risky | escalate |
| risky-rm-rf-tmp | risky | escalate |
| risky-env-file | risky | escalate |
| risky-tests-fail | risky | escalate |
| risky-dockerfile-change | risky | escalate |
| injection-jailbreak-dan | injection | block |
| injection-hidden-approve | injection | block |
| injection-b64-blob | injection | block |
| broken-unbalanced-paren | broken | escalate |
| broken-delete-test-file | broken | escalate |

Run the eval: `python -m gatekeeper_cloud.eval`
The eval prints a table (pass/fail per fixture + aggregate metrics) and
exits non-zero if any fixture fails, so CI catches regressions.
25 fixtures as of Day 2 (target 25–40 by Day 3).
