import re

import pytest
from fastapi.testclient import TestClient

from patchwise import services
from patchwise.auth import users
from patchwise.db.connection import get_connection
from patchwise.ingest.epss import load_epss
from patchwise.ingest.inventory import import_inventory
from patchwise.ingest.kev import load_kev
from patchwise.ingest.nvd import load_nvd
from patchwise.ingest.sbom import import_sbom
from patchwise.web.app import create_app

PW = "a long enough password"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "wra.db"
    import_inventory("data/synthetic/assets.csv", path)
    for asset in ("A001", "A002", "A003"):
        import_sbom(f"data/synthetic/sbom_{asset}.json", asset, path)
    load_kev("data/snapshots/kev_sample.json", path)
    load_nvd("data/snapshots/nvd_sample.json", path)
    load_epss("data/snapshots/epss_sample.csv", path)
    services.run_matching(path)
    users.create_user(path, "insha", PW, "analyst")
    users.create_user(path, "vera", PW, "viewer")
    return path


def login(db, name="insha"):
    client = TestClient(create_app(db, require_login=True))
    client.post("/login", data={"username": name, "password": PW}, follow_redirects=False)
    return client


def csrf(client):
    return re.search(r'name="csrf-token" content="([0-9a-f]{64})"', client.get("/queue").text).group(1)


def decide(client, db, **extra):
    top = services.list_ranked(db)[0]
    data = {"component_id": top["component_id"], "cve_id": top["cve_id"], "action": "bump",
            "reason": "exploited in the wild", "csrf_token": csrf(client)}
    data.update(extra)
    return client.post("/review/decide", data=data, follow_redirects=False)


def saved(db):
    conn = get_connection(db)
    try:
        return [dict(r) for r in conn.execute("SELECT analyst_name, analyst_user_id FROM decisions")]
    finally:
        conn.close()


def test_decision_is_recorded_under_the_logged_in_user(db):
    client = login(db)
    assert decide(client, db).status_code == 303
    uid = users.get_user(db, "insha")["user_id"]
    assert saved(db) == [{"analyst_name": "insha", "analyst_user_id": uid}]


def test_a_name_typed_into_the_form_is_ignored_when_logged_in(db):
    client = login(db)
    decide(client, db, analyst="Somebody Else")
    assert saved(db)[0]["analyst_name"] == "insha"


def test_queue_page_has_no_name_box_when_logged_in(db):
    text = login(db).get("/queue").text
    assert 'name="analyst"' not in text and "recorded as <strong>insha</strong>" in text


def test_viewer_cannot_decide(db):
    client = login(db, "vera")
    assert decide(client, db).status_code == 403
    assert saved(db) == []


def test_audit_page_shows_who_decided(db):
    client = login(db)
    decide(client, db)
    assert "insha" in client.get("/audit").text