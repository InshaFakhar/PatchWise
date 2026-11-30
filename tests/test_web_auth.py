import inspect

import pytest
from fastapi.testclient import TestClient

from patchwise.auth import login, users
from patchwise.web.app import PUBLIC_PATHS, create_app

PW = "a long enough password"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "web_auth.db"
    users.create_user(path, "insha", PW, "analyst")
    users.create_user(path, "vera", PW, "viewer")
    return path


@pytest.fixture
def app(db):
    return create_app(db, require_login=True)      # always explicit: auth is ON in these tests


def log_in(app, username="insha", password=PW):
    client = TestClient(app)
    response = client.post("/login", data={"username": username, "password": password},
                           follow_redirects=False)
    return client, response


def csrf_of(client):
    """The token the page embeds, exactly as a browser would read it."""
    import re
    page = client.get("/queue").text
    return re.search(r'name="csrf-token" content="([0-9a-f]{64})"', page).group(1)


def test_the_real_default_of_create_app_is_login_required():
    # conftest wraps create_app for the page tests; the real one must default to True
    import patchwise.web.app as webapp
    real = getattr(webapp.create_app, "__wrapped__", webapp.create_app)
    assert inspect.signature(real).parameters["require_login"].default is True


def test_every_route_except_login_and_health_redirects_to_login(app):
    client = TestClient(app)
    checked = 0
    for route in app.routes:
        methods = getattr(route, "methods", None)
        path = getattr(route, "path", None)
        if not methods or path in PUBLIC_PATHS:
            continue
        url = path.replace("{asset_id}", "A001")
        for method in methods - {"HEAD", "OPTIONS"}:
            response = client.request(method, url, follow_redirects=False)
            assert response.status_code == 303, f"{method} {path} is not protected"
            assert response.headers["location"].startswith("/login"), f"{method} {path}"
            checked += 1
    assert checked >= 12            # we really did walk the routes


def test_health_and_login_page_are_public_and_api_docs_are_off(app):
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/login").status_code == 200
    for hidden in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(hidden, follow_redirects=False).status_code in (303, 404)


def test_login_page_shows_no_navigation_links(app):
    text = TestClient(app).get("/login").text
    assert 'href="/queue"' not in text and "Log in" in text


def test_successful_login_sets_a_safe_cookie_and_opens_the_pages(app):
    client, response = log_in(app)
    assert response.status_code == 303 and response.headers["location"] == "/"
    cookie = response.headers["set-cookie"].lower()
    assert "pw_session=" in cookie and "httponly" in cookie and "samesite=lax" in cookie
    assert client.get("/queue", follow_redirects=False).status_code == 200
    assert "insha (analyst)" in client.get("/").text


def test_wrong_password_and_unknown_user_get_the_same_generic_message(app):
    _, wrong = log_in(app, "insha", "wrong-password-123")
    _, unknown = log_in(app, "ghost", "wrong-password-123")
    assert wrong.status_code == unknown.status_code == 401
    assert "Invalid username or password." in wrong.text
    assert "Invalid username or password." in unknown.text
    assert "set-cookie" not in wrong.headers


def test_account_is_paused_after_five_wrong_passwords(app):
    for _ in range(login.MAX_FAILURES):
        log_in(app, "insha", "wrong-password-123")
    _, response = log_in(app, "insha", PW)          # right password, but paused
    assert response.status_code == 401


def test_next_cannot_send_you_to_another_site(app):
    client = TestClient(app)
    response = client.post("/login", data={"username": "insha", "password": PW,
                                           "next": "https://evil.example"},
                           follow_redirects=False)
    assert response.headers["location"] == "/"
    client2 = TestClient(app)
    response = client2.post("/login", data={"username": "insha", "password": PW, "next": "/audit"},
                            follow_redirects=False)
    assert response.headers["location"] == "/audit"


def test_asking_for_a_page_while_logged_out_returns_you_there_after_login(app):
    client = TestClient(app)
    first = client.get("/queue", follow_redirects=False)
    assert first.status_code == 303 and "next=" in first.headers["location"]
    page = client.get(first.headers["location"])
    assert 'value="/queue"' in page.text


def test_logout_kills_the_session_on_the_server(app):
    client, _ = log_in(app)
    old_cookie = client.cookies.get("pw_session")
    token = csrf_of(client)
    assert client.post("/logout", data={"csrf_token": token}, follow_redirects=False).status_code == 303
    stolen = TestClient(app)
    stolen.cookies.set("pw_session", old_cookie)
    assert stolen.get("/queue", follow_redirects=False).status_code == 303


def test_made_up_cookie_is_rejected(app):
    client = TestClient(app)
    client.cookies.set("pw_session", "not-a-real-token")
    assert client.get("/queue", follow_redirects=False).status_code == 303


def test_viewer_can_read_but_not_decide_upload_or_run_matching(app):
    client, _ = log_in(app, "vera")
    assert client.get("/queue", follow_redirects=False).status_code == 200
    assert client.get("/audit", follow_redirects=False).status_code == 200
    for path in ("/review/decide", "/matching/run", "/upload/inventory", "/upload/sbom"):
        assert client.post(path, data={}, follow_redirects=False).status_code == 403, path
    token = csrf_of(client)
    assert client.post("/logout", data={"csrf_token": token}, follow_redirects=False).status_code == 303   # may still log out


def test_analyst_is_allowed_through_the_write_gate(app):
    client, _ = log_in(app)
    response = client.post("/matching/run", data={"csrf_token": csrf_of(client)}, follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/findings"


# ---------- CSRF ----------

def test_post_without_a_csrf_token_is_refused_even_when_logged_in(app):
    client, _ = log_in(app)
    for path in ("/matching/run", "/review/decide", "/logout"):
        response = client.post(path, data={}, follow_redirects=False)
        assert response.status_code == 403, path
    assert client.get("/queue", follow_redirects=False).status_code == 200   # still logged in


def test_wrong_csrf_token_is_refused(app):
    client, _ = log_in(app)
    for bad in ("0" * 64, "abc", ""):
        response = client.post("/matching/run", data={"csrf_token": bad}, follow_redirects=False)
        assert response.status_code == 403


def test_token_from_another_users_session_does_not_work(app):
    insha, _ = log_in(app)
    other, _ = log_in(app, "vera")
    assert insha.post("/matching/run", data={"csrf_token": csrf_of(other)},
                      follow_redirects=False).status_code == 403


def test_token_can_also_be_sent_as_a_header(app):
    client, _ = log_in(app)
    response = client.post("/matching/run", headers={"X-CSRF-Token": csrf_of(client)},
                           follow_redirects=False)
    assert response.status_code == 303


def test_pages_carry_the_token_and_the_script_that_adds_it_to_forms(app):
    client, _ = log_in(app)
    text = client.get("/findings").text
    assert 'name="csrf-token"' in text
    assert 'field.name = "csrf_token"' in text
    assert 'name="csrf-token"' not in TestClient(app).get("/login").text   # no token for strangers


def test_login_form_still_works_without_a_csrf_token(app):
    _, response = log_in(app)       # there is no session yet, so nothing to forge
    assert response.status_code == 303