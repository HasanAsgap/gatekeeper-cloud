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
