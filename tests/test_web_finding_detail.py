from fastapi.testclient import TestClient

from patchwise import services
from patchwise.web.app import create_app
from tests.test_web_helpers import load_everything


def make(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    client = TestClient(create_app(db))
    client.post("/matching/run", follow_redirects=True)
    return db, client


def first_id(db):
    return services.findings_view(db)["rows"][0]["match_id"]


def test_findings_page_filters_by_query_string(tmp_path):
    db, client = make(tmp_path)
    page = client.get("/findings?kev=yes&status=confirmed").text
    assert "Showing" in page and "Details" in page
    assert "No findings match" in client.get("/findings?q=zzzzzz").text


def test_findings_page_survives_hostile_query_values(tmp_path):
    db, client = make(tmp_path)
    r = client.get("/findings", params={"status": "<script>", "q": "<script>alert(1)</script>", "sort": "x"})
    assert r.status_code == 200 and "<script>alert(1)</script>" not in r.text


def test_finding_detail_page_shows_score_evidence_and_decision_form(tmp_path):
    db, client = make(tmp_path)
    page = client.get(f"/findings/{first_id(db)}")
    assert page.status_code == 200
    for text in ("Why this score", "Match evidence", "Analyst decision", "Explanation", "PatchWise rank"):
        assert text in page.text


def test_finding_detail_unknown_id_is_404(tmp_path):
    db, client = make(tmp_path)
    assert client.get("/findings/987654").status_code == 404
    assert client.get("/findings/abc").status_code == 422


def test_decision_made_on_the_detail_page_returns_to_it(tmp_path):
    db, client = make(tmp_path)
    f = services.findings_view(db)["rows"][0]
    r = client.post("/review/decide", data={
        "component_id": f["component_id"], "cve_id": f["cve_id"], "action": "accept",
        "reason": "checked", "analyst": "insha", "back": f"/findings/{f['match_id']}"},
        follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/findings/{f['match_id']}"
    assert "accept" in client.get(r.headers["location"]).text


def test_back_field_cannot_send_the_user_to_another_site(tmp_path):
    db, client = make(tmp_path)
    f = services.findings_view(db)["rows"][0]
    for evil in ("https://example.com", "//example.com", "/audit"):
        r = client.post("/review/decide", data={
            "component_id": f["component_id"], "cve_id": f["cve_id"], "action": "defer",
            "reason": "x", "analyst": "insha", "back": evil}, follow_redirects=False)
        assert r.headers["location"] == "/queue"


def test_detail_page_needs_login_when_login_is_required(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    r = TestClient(create_app(db, require_login=True)).get("/findings/1", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")