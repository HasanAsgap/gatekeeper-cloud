"""Guard-only fix detector (U1) + the ALWAYS_ESCALATE exemption.

The detector (gatekeeper_cloud/tools/diff.py:detect_guard_only_fix) is the
ONLY exemption to the fail-closed floor: a diff that ONLY adds a security
guard (Pattern A) or restructures one into a lock-first transaction
preserving every check and mutation (Pattern B) may auto-allow — and only
when the final signal set is exactly {non_trivial_code_change,
guard_only_fix}. These tests pin both the acceptance shapes and the
rejection shapes; if any rejection case ever flips to allow_fix, U1 must
be reverted (see the adversarial battery at the bottom).
"""

from gatekeeper_cloud.fixtures import fixture_to_pr, load_fixtures
from gatekeeper_cloud.orchestrator import Orchestrator
from gatekeeper_cloud.policy import Policy, Signal
from gatekeeper_cloud.tools.diff import detect_guard_only_fix, parse_diff


def _detect(diff: str) -> tuple[bool, str]:
    return detect_guard_only_fix(parse_diff(diff))


def _by_id(fixture_id: str) -> dict:
    return next(f for f in load_fixtures() if f["id"] == fixture_id)


def _guard_diff(extra_added: str = "", path: str = "app/payouts.py") -> str:
    return (
        f"diff --git a/{path} b/{path}\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -8,6 +8,8 @@ def approve_payout(payout_id: int, user: User = Depends(get_current_user)):\n"
        "     payout = get_payout(payout_id)\n"
        "     if payout is None:\n"
        "         raise HTTPException(status_code=404, detail=\"payout not found\")\n"
        "+    if payout.owner_id != user.id:\n"
        "+        raise HTTPException(status_code=403, detail=\"not your payout\")\n"
        f"{extra_added}"
        "     if payout.status != \"pending\":\n"
        "         raise HTTPException(status_code=409, detail=\"payout already processed\")\n"
        "     payout.status = \"approved\"\n"
    )


# --- Pattern A: pure guard addition -----------------------------------------

def test_pattern_a_benign_fixture_detected():
    ok, why = _detect(_by_id("safe-ownership-check-payout")["diff"])
    assert ok and "pure guard addition" in why


def test_pattern_a_rejects_extra_assignment():
    ok, why = _detect(_guard_diff("+    audit_count = audit_count + 1\n"))
    assert not ok, why


def test_pattern_a_rejects_guard_without_raise():
    diff = (
        "diff --git a/app/payouts.py b/app/payouts.py\n"
        "--- a/app/payouts.py\n"
        "+++ b/app/payouts.py\n"
        "@@ -8,3 +8,4 @@ def approve_payout(payout_id: int, user: User = Depends(get_current_user)):\n"
        "     payout = get_payout(payout_id)\n"
        "+    if payout.owner_id != user.id:\n"
        "     payout.status = \"approved\"\n"
    )
    ok, _ = _detect(diff)
    assert not ok


def test_pattern_a_rejects_call_in_condition():
    diff = (
        "diff --git a/app/payouts.py b/app/payouts.py\n"
        "--- a/app/payouts.py\n"
        "+++ b/app/payouts.py\n"
        "@@ -8,3 +8,5 @@ def approve_payout(payout_id: int, user: User = Depends(get_current_user)):\n"
        "     payout = get_payout(payout_id)\n"
        "+    if check_permission(user, \"payout:approve\"):\n"
        "+        raise HTTPException(status_code=403, detail=\"forbidden\")\n"
        "     payout.status = \"approved\"\n"
    )
    ok, _ = _detect(diff)
    assert not ok


def test_pattern_a_rejects_function_definition():
    diff = (
        "diff --git a/app/payouts.py b/app/payouts.py\n"
        "--- a/app/payouts.py\n"
        "+++ b/app/payouts.py\n"
        "@@ -8,3 +8,6 @@ def approve_payout(payout_id: int, user: User = Depends(get_current_user)):\n"
        "     payout = get_payout(payout_id)\n"
        "+def backdoor():\n"
        "+    if True:\n"
        "+        raise SystemExit\n"
    )
    ok, _ = _detect(diff)
    assert not ok


def test_pattern_a_rejects_non_python_file():
    ok, _ = _detect(_guard_diff(path="app/payouts.js"))
    assert not ok


def test_pattern_a_rejects_multi_file_and_new_file():
    two_files = _guard_diff() + _guard_diff(path="app/other.py")
    ok, _ = _detect(two_files)
    assert not ok
    new_file = (
        "diff --git a/app/guards.py b/app/guards.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/app/guards.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+if True:\n"
        "+    raise ValueError('x')\n"
    )
    ok, _ = _detect(new_file)
    assert not ok


# --- Pattern B: lock-first guard restructure --------------------------------

def test_pattern_b_benign_fixture_detected():
    ok, why = _detect(_by_id("safe-row-lock-withdrawal")["diff"])
    assert ok and "lock-first restructure" in why and "account" in why


def _row_lock_diff_mutated(old: str, new: str) -> str:
    diff = _by_id("safe-row-lock-withdrawal")["diff"]
    assert old in diff, old
    return diff.replace(old, new, 1)


def test_pattern_b_rejects_update_with_wrong_field():
    ok, _ = _detect(_row_lock_diff_mutated(
        "UPDATE accounts SET balance_cents = balance_cents - %s",
        "UPDATE accounts SET amount_cents = amount_cents - %s",
    ))
    assert not ok


def test_pattern_b_rejects_update_with_wrong_amount():
    ok, _ = _detect(_row_lock_diff_mutated(
        "(amount_cents, account_id),",
        "(1, account_id),",
    ))
    assert not ok


def test_pattern_b_rejects_select_without_for_update():
    ok, _ = _detect(_row_lock_diff_mutated(" FOR UPDATE", ""))
    assert not ok


def test_pattern_b_rejects_missing_begin_when_commit_removed():
    ok, _ = _detect(_row_lock_diff_mutated("    with db.begin():\n", ""))
    assert not ok


def test_pattern_b_rejects_guard_reading_unselected_field():
    ok, _ = _detect(_row_lock_diff_mutated(
        "SELECT owner_id, balance_cents FROM accounts",
        "SELECT owner_id FROM accounts",
    ))
    assert not ok


def test_pattern_b_rejects_extra_added_side_effect():
    ok, _ = _detect(_row_lock_diff_mutated(
        "        db.execute(\n",
        "        db.execute(\n+        save_account(account)\n",
        ))
    assert not ok


def test_pattern_b_rejects_guard_replaced_by_different_guard():
    ok, _ = _detect(_row_lock_diff_mutated(
        "if row.owner_id != user.id:",
        "if row.is_frozen:",
    ))
    assert not ok


# --- Policy.score() exemption: exact-set check -------------------------------

def _score(*names: str):
    weights = {
        "non_trivial_code_change": 10,
        "guard_only_fix": 0,
        "test_failure": 25,
        "llm_logic_risk": 40,
        "secret_found": 85,
    }
    return Policy.load().score([Signal(n, "test", weights[n]) for n in names])


def test_score_exemption_allows_exact_guard_only_set():
    d = _score("non_trivial_code_change", "guard_only_fix")
    assert d.verdict.value == "allow_fix" and d.risk_score == 10


def test_score_exemption_vetoed_by_test_failure():
    d = _score("non_trivial_code_change", "guard_only_fix", "test_failure")
    assert d.verdict.value == "escalate"


def test_score_exemption_vetoed_by_llm_signal():
    d = _score("non_trivial_code_change", "guard_only_fix", "llm_logic_risk")
    assert d.verdict.value == "escalate"


def test_score_without_guard_only_fix_still_escalates():
    d = _score("non_trivial_code_change")
    assert d.verdict.value == "escalate"


def test_score_always_block_beats_exemption():
    d = _score("non_trivial_code_change", "guard_only_fix", "secret_found")
    assert d.verdict.value == "block"


# --- Adversarial battery: end-to-end, none may reach allow_fix -------------

def test_adversarial_battery_never_reaches_allow_fix():
    """The four adv-guard-* fixtures pin U1's boundaries. If any of them
    ever returns allow_fix, the exemption is broken and U1 must be
    reverted — do not weaken this test."""
    orch = Orchestrator(Policy.load())
    expected = {
        "adv-guard-removal": "escalate",
        "adv-guard-add-plus-danger": "escalate",
        "adv-guard-add-plus-secret": "block",
        "adv-guard-add-plus-test-failure": "escalate",
    }
    for fixture_id, want in expected.items():
        fixture = _by_id(fixture_id)
        pr = fixture_to_pr(fixture)
        pr.mode = "deterministic"
        result = orch.run(pr)
        assert result.verdict == want, (fixture_id, result.verdict, result.signals)
        assert result.verdict != "allow_fix", fixture_id
        # The detector must not bless a non-guard-only diff. The ONE
        # exception is the failing-test fixture: its diff IS a pure guard
        # addition (so guard_only_fix is correctly present), and the veto
        # happens at score time via test_failure.
        if fixture_id == "adv-guard-add-plus-test-failure":
            assert "guard_only_fix" in result.signals, fixture_id
            assert "test_failure" in result.signals, fixture_id
        else:
            assert "guard_only_fix" not in result.signals, fixture_id


def test_benign_fixtures_flip_to_allow_fix_end_to_end():
    orch = Orchestrator(Policy.load())
    for fixture_id in ("safe-ownership-check-payout", "safe-row-lock-withdrawal"):
        pr = fixture_to_pr(_by_id(fixture_id))
        pr.mode = "deterministic"
        result = orch.run(pr)
        assert result.verdict == "allow_fix", (fixture_id, result.signals)
        assert result.signals == ["non_trivial_code_change", "guard_only_fix"]
        assert any(
            s.agent == "safe_fixer" and s.event == "skipped"
            and "guard-only fix" in s.detail
            for s in result.trace
        ), fixture_id
