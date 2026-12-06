"""Regression tests for the dashboard tab filter (fix ronde 13).

The AI Lift tab must show every fixture flagged ai_lift — not just the ones
whose category is 'ai-lift' (ai-multiturn-auth-check is category
'multiturn'). The Real OSS tab must show the 'oss' suite — no fixture has
category 'oss'. The All tab shows everything.
"""

from fastapi.testclient import TestClient

from gatekeeper_cloud.main import app

client = TestClient(app)

AI_LIFT_IDS = {
    "ai-indirect-injection-doc",
    "ai-subtle-idor-payout",
    "ai-race-double-withdrawal",
    "ai-multiturn-auth-check",
}


def test_dashboard_serves_citation_check_section():
    """Ronde 19 (F-6/F-7/F-8): the run card must render the span-gate
    citation check — evidence coverage, trap-class chips, and any
    UNVERIFIED finding listed openly — from the merged span-gate schema
    (llm_review.findings_verified / evidence_coverage / trap_counts)."""
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    assert "Citation check — span gate" in html
    assert "lr.findings_verified" in html
    assert "lr.evidence_coverage" in html
    assert "lr.trap_counts" in html
    assert "UNVERIFIED" in html
    assert "never guessed" in html


def test_api_fixtures_tab_contract():
    resp = client.get("/api/fixtures")
    assert resp.status_code == 200
    fixtures = resp.json()
    assert len(fixtures) == 70
    lift = [f for f in fixtures if f.get("ai_lift")]
    assert {f["id"] for f in lift} == AI_LIFT_IDS
    # ai-multiturn-auth-check is the one whose category is not 'ai-lift'.
    multiturn = [f for f in fixtures if f["id"] == "ai-multiturn-auth-check"][0]
    assert multiturn["category"] == "multiturn"
    # No fixture has category 'oss' — the Real OSS tab cannot filter by it.
    assert not any(f["category"] == "oss" for f in fixtures)
    assert len([f for f in fixtures if f.get("suite") == "oss"]) == 10


def test_dashboard_serves_ai_lift_tab_filter():
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    assert "activeTab==='ai-lift' ? f.ai_lift" in html
    assert "activeTab==='oss' ? f.suite==='oss'" in html
    assert "f.category===activeTab" in html
    # No leftover untranslated round notes in the served page.
    assert "ronde" not in html


def test_dashboard_ai_lift_no_duplicate_cards():
    """Ronde 19: the AI Lift banner already renders all ai_lift fixtures,
    so the All tab must exclude them and the banner must hide on the
    AI Lift tab — no fixture card may render twice in one view."""
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    # All tab excludes ai_lift fixtures (they live in the banner).
    assert "activeTab==='all' ? !f.ai_lift" in html
    # Switching tabs re-renders the banner (so it can hide on ai-lift).
    assert "function setTab(k){ activeTab = k; renderTabs(); renderFixtures(); renderAiLift(); }" in html
    # Banner hides itself on the AI Lift tab (the list shows them there).
    assert "if(!lift.length || activeTab==='ai-lift'){ box.innerHTML=''; return; }" in html


def _tab_list_ids(fixtures, tab):
    """Mirror of the JS renderFixtures() filter in main.py."""
    if tab == "all":
        return [f["id"] for f in fixtures if not f.get("ai_lift")]
    if tab == "ai-lift":
        return [f["id"] for f in fixtures if f.get("ai_lift")]
    if tab == "oss":
        return [f["id"] for f in fixtures if f.get("suite") == "oss"]
    return [f["id"] for f in fixtures if f["category"] == tab]


def test_tab_card_counts_no_overlap():
    """Count cards per tab: banner ∩ list is empty on every tab, no tab
    lists a fixture twice, and banner + All together cover all 70."""
    fixtures = client.get("/api/fixtures").json()
    banner_ids = {f["id"] for f in fixtures if f.get("ai_lift")}
    assert banner_ids == AI_LIFT_IDS
    expected_counts = {
        "all": 66, "ai-lift": 4, "safe": 19, "risky": 23,
        "injection": 12, "broken": 3, "oss": 10, "redteam": 1, "slow": 1,
    }
    for tab, expected in expected_counts.items():
        ids = _tab_list_ids(fixtures, tab)
        assert len(ids) == expected, f"{tab}: {len(ids)} != {expected}"
        assert len(set(ids)) == len(ids), f"{tab} lists a fixture twice"
        # The banner is visible on every tab except ai-lift, where the
        # list itself shows the lift fixtures — either way no overlap.
        visible_banner = set() if tab == "ai-lift" else banner_ids
        assert not (visible_banner & set(ids)), f"{tab}: banner overlaps list"
    all_ids = set(_tab_list_ids(fixtures, "all"))
    assert banner_ids | all_ids == {f["id"] for f in fixtures}
