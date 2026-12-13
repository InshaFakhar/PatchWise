import sqlite3

import pytest

from patchwise.auth import users
from patchwise.auth.__main__ import main
from patchwise.auth.passwords import PasswordError, verify_password
from patchwise.db.connection import get_connection, init_db, list_tables

PW = "a long enough password"


@pytest.fixture
def db(tmp_path):
    return tmp_path / "auth.db"


def test_users_table_is_created_empty_by_init_db(db):
    init_db(db)
    conn = get_connection(db)
    try:
        assert "users" in list_tables(conn)
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0   # no default accounts
    finally:
        conn.close()


def test_create_user_stores_a_hash_not_the_password(db):
    users.create_user(db, "insha", PW, "analyst")
    user = users.get_user(db, "insha")
    assert user["role"] == "analyst" and user["is_active"] == 1
    assert PW not in user["password_hash"]
    assert verify_password(PW, user["password_hash"])
    raw = open(db, "rb").read()
    assert PW.encode() not in raw                      # not anywhere in the database file


def test_username_is_case_insensitive_and_unique(db):
    users.create_user(db, "Insha", PW)
    with pytest.raises(users.UserError):
        users.create_user(db, "insha", PW)
    assert users.get_user(db, "INSHA")["username"] == "Insha"


def test_bad_username_role_or_password_is_refused(db):
    with pytest.raises(users.UserError):
        users.create_user(db, "a", PW)
    with pytest.raises(users.UserError):
        users.create_user(db, "bad name!", PW)
    with pytest.raises(users.UserError):
        users.create_user(db, "insha", PW, "admin")
    with pytest.raises(PasswordError):
        users.create_user(db, "insha", "short")
    assert users.list_users(db) == []


def test_database_itself_rejects_an_unknown_role(db):
    init_db(db)
    conn = get_connection(db)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO users (username, password_hash, role) VALUES ('x','h','root')")
    finally:
        conn.close()


def test_list_users_never_exposes_hashes(db):
    users.create_user(db, "insha", PW, "analyst")
    users.create_user(db, "anza", PW, "viewer")
    rows = users.list_users(db)
    assert [r["username"] for r in rows] == ["insha", "anza"]
    assert all("password_hash" not in r for r in rows)


def test_deactivate_and_set_password(db):
    users.create_user(db, "insha", PW)
    old_hash = users.get_user(db, "insha")["password_hash"]
    users.set_password(db, "insha", "another long password")
    new = users.get_user(db, "insha")["password_hash"]
    assert new != old_hash and verify_password("another long password", new)
    users.deactivate_user(db, "insha")
    assert users.get_user(db, "insha")["is_active"] == 0
    with pytest.raises(users.UserError):
        users.deactivate_user(db, "nobody")
    with pytest.raises(users.UserError):
        users.set_password(db, "nobody", PW)


def test_cli_creates_and_lists_users(db, capsys):
    answers = iter([PW, PW])
    code = main(["--db", str(db), "create-user", "--username", "insha", "--role", "analyst"],
                password_reader=lambda prompt: next(answers))
    assert code == 0
    assert main(["--db", str(db), "list-users"]) == 0
    out = capsys.readouterr().out
    assert "insha" in out and "analyst" in out and PW not in out


def test_cli_refuses_mismatched_or_weak_passwords(db, capsys):
    answers = iter([PW, PW + "x"])
    assert main(["--db", str(db), "create-user", "--username", "insha"],
                password_reader=lambda p: next(answers)) == 1
    weak = iter(["short", "short"])
    assert main(["--db", str(db), "create-user", "--username", "insha"],
                password_reader=lambda p: next(weak)) == 1
    assert users.list_users(db) == []


def test_cli_says_so_when_there_are_no_users(db, capsys):
    assert main(["--db", str(db), "list-users"]) == 0
    assert "No users yet" in capsys.readouterr().out