from patchwise.auth import login, users
from patchwise.auth.__main__ import main


def reader(*answers):
    it = iter(answers)
    return lambda prompt: next(it)


def test_set_password_cli_changes_the_password(tmp_path):
    db = str(tmp_path / "a.db")
    users.create_user(db, "insha", "old-password-123", "analyst")
    code = main(["--db", db, "set-password", "--username", "insha"],
                password_reader=reader("new-password-456", "new-password-456"))
    assert code == 0
    assert login.authenticate(db, "insha", "new-password-456") is not None
    assert login.authenticate(db, "insha", "old-password-123") is None


def test_set_password_lifts_a_login_lock(tmp_path):
    db = str(tmp_path / "a.db")
    users.create_user(db, "insha", "old-password-123", "analyst")
    for _ in range(login.MAX_FAILURES):
        login.authenticate(db, "insha", "wrong-password-000")
    assert login.is_locked(db, "insha")
    main(["--db", db, "set-password", "--username", "insha"],
         password_reader=reader("new-password-456", "new-password-456"))
    assert not login.is_locked(db, "insha")
    assert login.authenticate(db, "insha", "new-password-456") is not None


def test_set_password_mismatch_saves_nothing(tmp_path):
    db = str(tmp_path / "a.db")
    users.create_user(db, "insha", "old-password-123", "analyst")
    code = main(["--db", db, "set-password", "--username", "insha"],
                password_reader=reader("new-password-456", "different-password-9"))
    assert code == 1
    assert login.authenticate(db, "insha", "old-password-123") is not None


def test_set_password_for_unknown_user_is_an_error(tmp_path):
    db = str(tmp_path / "a.db")
    users.create_user(db, "insha", "old-password-123", "analyst")
    code = main(["--db", db, "set-password", "--username", "nobody"],
                password_reader=reader("new-password-456", "new-password-456"))
    assert code == 1