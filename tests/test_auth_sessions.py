import pytest

from patchwise.auth import login, sessions, users
from patchwise.db.connection import get_connection

PW = "a long enough password"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "s.db"
    users.create_user(path, "insha", PW, "analyst")
    return path


def test_session_token_works_and_only_its_hash_is_stored(db):
    uid = users.get_user(db, "insha")["user_id"]
    token = sessions.create_session(db, uid, now=1000)
    assert sessions.get_session_user(db, token, now=1001)["username"] == "insha"
    conn = get_connection(db)
    try:
        stored = conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
    finally:
        conn.close()
    assert stored != token and token not in stored


def test_session_expires_and_logout_ends_it(db):
    uid = users.get_user(db, "insha")["user_id"]
    token = sessions.create_session(db, uid, now=1000)
    assert sessions.get_session_user(db, token, now=1000 + sessions.SESSION_SECONDS - 1)
    assert sessions.get_session_user(db, token, now=1000 + sessions.SESSION_SECONDS) is None
    token2 = sessions.create_session(db, uid, now=5000)
    sessions.delete_session(db, token2)
    assert sessions.get_session_user(db, token2, now=5001) is None


def test_wrong_or_missing_tokens_are_refused(db):
    for bad in [None, "", "nope", "x" * 500, 123]:
        assert sessions.get_session_user(db, bad) is None


def test_deactivated_user_session_stops_working(db):
    uid = users.get_user(db, "insha")["user_id"]
    token = sessions.create_session(db, uid, now=1000)
    users.deactivate_user(db, "insha")
    assert sessions.get_session_user(db, token, now=1001) is None


def test_correct_password_logs_in_wrong_does_not(db):
    assert login.authenticate(db, "insha", PW)["role"] == "analyst"
    assert login.authenticate(db, "INSHA", PW)["username"] == "insha"
    assert login.authenticate(db, "insha", PW + "x") is None
    assert login.authenticate(db, "nobody", PW) is None
    assert login.authenticate(db, "insha", None) is None
    assert login.authenticate(db, None, PW) is None


def test_deactivated_user_cannot_log_in(db):
    users.deactivate_user(db, "insha")
    assert login.authenticate(db, "insha", PW) is None


def test_five_wrong_passwords_lock_the_username_even_for_the_right_password(db):
    for i in range(login.MAX_FAILURES):
        assert login.authenticate(db, "insha", "wrong-password-" + str(i), now=1000 + i) is None
    assert login.is_locked(db, "insha", now=1100)
    assert login.authenticate(db, "insha", PW, now=1100) is None       # locked
    later = 1000 + login.WINDOW_SECONDS + login.MAX_FAILURES + 1
    assert login.authenticate(db, "insha", PW, now=later)["username"] == "insha"   # lock expired


def test_success_clears_earlier_failures(db):
    for i in range(login.MAX_FAILURES - 1):
        login.authenticate(db, "insha", "wrong-password", now=1000 + i)
    assert login.authenticate(db, "insha", PW, now=1010)
    for i in range(login.MAX_FAILURES - 1):
        login.authenticate(db, "insha", "wrong-password", now=1020 + i)
    assert not login.is_locked(db, "insha", now=1030)


def test_unknown_usernames_are_counted_too(db):
    for i in range(login.MAX_FAILURES):
        login.authenticate(db, "ghost", "whatever-password", now=1000 + i)
    assert login.is_locked(db, "ghost", now=1010)


def test_redirect_target_only_allows_paths_on_this_site():
    ok = login.safe_redirect_target
    assert ok("/queue") == "/queue" and ok("/findings?x=1") == "/findings?x=1"
    for bad in ["//evil.com", "https://evil.com", "http://x", "/\\evil.com", "evil.com",
                "", None, "/a\r\nSet-Cookie: x=1", "/" + "a" * 400, "javascript:alert(1)"]:
        assert ok(bad) == "/", bad