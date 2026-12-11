from fastapi.testclient import TestClient

from patchwise.web.app import create_app
from tests.test_web_helpers import load_everything


def test_dashboard_page_shows_the_charts(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    client = TestClient(create_app(db))
    client.post("/matching/run", follow_redirects=True)
    page = client.get("/dashboard")
    assert page.status_code == 200
    for text in ("Top 10 by PatchWise score", "Findings by match status", "Analyst decisions", "In CISA KEV"):
        assert text in page.text


def test_dashboard_is_empty_but_works_before_matching(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    page = TestClient(create_app(db)).get("/dashboard")
    assert page.status_code == 200 and "No findings yet" in page.text


def test_dashboard_needs_login_when_login_is_required(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    client = TestClient(create_app(db, require_login=True))
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_dashboard_page_draws_donut_charts(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    client = TestClient(create_app(db))
    client.post("/matching/run", follow_redirects=True)
    text = client.get("/dashboard").text
    assert "stroke-dasharray" in text and "Findings by score band" in text


def test_sidebar_links_to_every_page_for_logged_in_pages(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    text = TestClient(create_app(db)).get("/dashboard").text
    for link in ('href="/dashboard"', 'href="/findings"', 'href="/ranking"', 'href="/queue"',
                 'href="/audit"', 'href="/upload"'):
        assert link in text