import sqlite3

import pytest

from patchwise import services
from patchwise.auth import users
from patchwise.db.connection import get_connection, init_db
from patchwise.ingest.epss import load_epss
from patchwise.ingest.inventory import import_inventory
from patchwise.ingest.kev import load_kev
from patchwise.ingest.nvd import load_nvd
from patchwise.ingest.sbom import import_sbom

OLD_DECISIONS_TABLE = """
CREATE TABLE decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    component_id INTEGER NOT NULL, cve_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('accept', 'bump', 'defer')),
    reason TEXT NOT NULL, analyst_name TEXT NOT NULL, decided_at TEXT NOT NULL,
    rank_at_decision INTEGER, score_at_decision REAL);
CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;
"""


def columns(db):
    conn = get_connection(db)
    try:
        return [r["name"] for r in conn.execute("PRAGMA table_info(decisions)")]
    finally:
        conn.close()


def test_new_database_has_the_user_column(tmp_path):
    init_db(tmp_path / "n.db")
    assert "analyst_user_id" in columns(tmp_path / "n.db")


def test_old_database_gets_the_column_and_old_rows_are_untouched(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.executescript(OLD_DECISIONS_TABLE)
    conn.execute("INSERT INTO decisions (component_id, cve_id, action, reason, analyst_name, decided_at) "
                 "VALUES (1, 'CVE-2099-0001', 'bump', 'old reason', 'Insha', '2026-11-01T10:00:00+00:00')")
    conn.commit()
    conn.close()

    init_db(db)
    init_db(db)                                     # running twice is safe
    assert columns(db).count("analyst_user_id") == 1
    conn = get_connection(db)
    try:
        row = conn.execute("SELECT * FROM decisions").fetchone()
        assert (row["reason"], row["analyst_name"], row["analyst_user_id"]) == ("old reason", "Insha", None)
        with pytest.raises(sqlite3.DatabaseError):  # still append-only
            conn.execute("UPDATE decisions SET reason = 'changed'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM decisions")
    finally:
        conn.close()


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "ru.db"
    import_inventory("data/synthetic/assets.csv", path)
    for asset in ("A001", "A002", "A003"):
        import_sbom(f"data/synthetic/sbom_{asset}.json", asset, path)
    load_kev("data/snapshots/kev_sample.json", path)
    load_nvd("data/snapshots/nvd_sample.json", path)
    load_epss("data/snapshots/epss_sample.csv", path)
    services.run_matching(path)
    return path


def test_decision_stores_the_logged_in_user_id(db):
    uid = users.create_user(db, "insha", "a long enough password", "analyst")
    top = services.list_ranked(db)[0]
    services.record_decision(top["component_id"], top["cve_id"], "bump", "in the wild", "insha",
                             db, user_id=uid)
    conn = get_connection(db)
    try:
        row = conn.execute("SELECT analyst_name, analyst_user_id FROM decisions").fetchone()
        assert (row["analyst_name"], row["analyst_user_id"]) == ("insha", uid)
    finally:
        conn.close()


def test_decision_without_a_user_id_still_works_and_stores_null(db):
    top = services.list_ranked(db)[0]
    services.record_decision(top["component_id"], top["cve_id"], "accept", "fine", "Insha", db)
    conn = get_connection(db)
    try:
        assert conn.execute("SELECT analyst_user_id FROM decisions").fetchone()[0] is None
    finally:
        conn.close()


def test_a_user_id_that_does_not_exist_is_refused(db):
    top = services.list_ranked(db)[0]
    with pytest.raises(sqlite3.IntegrityError):
        services.record_decision(top["component_id"], top["cve_id"], "accept", "x", "ghost", db,
                                 user_id=9999)