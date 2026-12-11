"""Checking a username + password, with a limit on wrong guesses."""

import time

from patchwise.auth.passwords import hash_password, verify_password
from patchwise.db.connection import get_connection, init_db

MAX_FAILURES = 5
WINDOW_SECONDS = 15 * 60       # 5 wrong tries within 15 minutes -> paused until old ones age out

_dummy_hash = None


def _dummy():
    """A hash we check against when the username does not exist, so a missing user
    takes as long to reject as a real user with a wrong password (no timing clue)."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("not-a-real-password-just-for-timing")
    return _dummy_hash


def is_locked(db_path, username, now=None):
    now = int(time.time()) if now is None else int(now)
    conn = get_connection(db_path)
    try:
        n = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND attempted_at > ?",
            (str(username).strip(), now - WINDOW_SECONDS)).fetchone()[0]
        return n >= MAX_FAILURES
    finally:
        conn.close()


def authenticate(db_path, username, password, now=None):
    """Return the user (dict without password_hash) or None.

    None is returned for: unknown user, wrong password, deactivated user, or a locked
    username. The caller shows ONE generic message for all of them, so an attacker
    cannot learn which usernames exist.
    """
    now = int(time.time()) if now is None else int(now)
    username = str(username or "").strip()[:64]
    password = password if isinstance(password, str) else ""
    init_db(db_path)

    if is_locked(db_path, username, now):
        return None            # locked: do not even check the password, do not extend the lock

    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        stored = row["password_hash"] if row else _dummy()
        password_ok = verify_password(password, stored)
        if row and password_ok and row["is_active"]:
            conn.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
            conn.commit()
            return {"user_id": row["user_id"], "username": row["username"], "role": row["role"]}
        conn.execute("INSERT INTO login_attempts (username, attempted_at) VALUES (?, ?)",
                     (username, now))
        conn.commit()
        return None
    finally:
        conn.close()


def safe_redirect_target(value):
    """Where to go after login. Only a path on THIS site is allowed, never another site
    (stops 'open redirect': /login?next=https://evil.example)."""
    if (isinstance(value, str) and value.startswith("/") and not value.startswith("//")
            and "\\" not in value and len(value) <= 300
            and all(32 <= ord(c) < 127 for c in value)):
        return value
    return "/"