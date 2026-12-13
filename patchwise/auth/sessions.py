"""Server-side login sessions.

After a correct password we create a random token, give the browser the token
(in a cookie) and keep only sha256(token) in the database. On every request we
hash the cookie value and look it up. Logging out deletes the row, so the cookie
stops working at once (a purely client-side "logged in" flag could not do that).
"""

import hashlib
import secrets
import time

from patchwise.db.connection import get_connection, init_db

SESSION_HOURS = 8
SESSION_SECONDS = SESSION_HOURS * 3600


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(db_path, user_id, now=None):
    """Start a session. Returns the token to put in the cookie."""
    now = int(time.time()) if now is None else int(now)
    token = secrets.token_urlsafe(32)          # 256 random bits, impossible to guess
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))   # tidy old rows
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (_hash(token), user_id, now, now + SESSION_SECONDS))
        conn.commit()
    finally:
        conn.close()
    return token


def get_session_user(db_path, token, now=None):
    """The logged-in user (dict without password_hash) for this token, or None."""
    if not token or not isinstance(token, str) or len(token) > 200:
        return None
    now = int(time.time()) if now is None else int(now)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT u.user_id, u.username, u.role FROM sessions s "
            "JOIN users u ON u.user_id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_active = 1",
            (_hash(token), now)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_session(db_path, token):
    """Log out: remove the session so the cookie no longer works."""
    if not token or not isinstance(token, str):
        return
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash(token),))
        conn.commit()
    finally:
        conn.close()