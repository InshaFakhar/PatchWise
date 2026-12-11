from fastapi.testclient import TestClient

from patchwise.web.app import PUBLIC_PATHS, create_app
from tests.test_web_helpers import load_everything


def test_landing_page_opens_without_login_and_holds_no_stored_data(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    client = TestClient(create_app(db, require_login=True))
    page = client.get("/welcome", follow_redirects=False)
    assert page.status_code == 200
    for text in ("Fix the right vulnerability first", "AI explains, never scores", "not a vulnerability scanner"):
        assert text in page.text
    assert 'href="/login"' in page.text
    assert 'href="/queue"' not in page.text and "examplelib" not in page.text   # no menu, no data


def test_landing_page_is_the_only_new_public_page():
    assert PUBLIC_PATHS == {"/login", "/health", "/welcome"}


def test_landing_page_accepts_no_form_posts(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    client = TestClient(create_app(db, require_login=True))
    assert client.post("/welcome").status_code in (403, 405)


def test_login_page_links_back_to_the_landing_page(tmp_path):
    db = tmp_path / "w.db"
    load_everything(db)
    assert 'href="/welcome"' in TestClient(create_app(db, require_login=True)).get("/login").text