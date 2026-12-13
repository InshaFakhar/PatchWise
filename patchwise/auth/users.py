"""The users table. Every function takes the database path, like the other modules."""

import re

from patchwise.auth.passwords import hash_password
from patchwise.db.connection import get_connection, init_db

ROLES = ("analyst", "viewer")      # analyst can decide Accept/Bump/Defer, viewer only reads
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")


class UserError(ValueError):
    """Bad username/role, or the user already exists / does not exist."""


def _clean_username(username):
    if not isinstance(username, str):
        raise UserError("Username must be text.")
    username = username.strip()
    if not USERNAME_RE.match(username):
        raise UserError("Username must be 3-32 characters: letters, digits, dot, dash, underscore.")
    return username


def create_user(db_path, username, password, role="viewer"):
    """Add a user. Returns the new user_id. Password is hashed before it touches the database."""
    username = _clean_username(username)
    if role not in ROLES:
        raise UserError(f"Role must be one of: {', '.join(ROLES)}.")
    password_hash = hash_password(password)      # raises PasswordError if too weak
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise UserError(f"User '{username}' already exists.")
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, password_hash, role))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_user(db_path, username):
    """Return the user as a dict (including password_hash) or None."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM users WHERE username = ?",
                           (str(username).strip(),)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(db_path, user_id):
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_users(db_path):
    """All users WITHOUT the password hash (safe to print or show)."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT user_id, username, role, is_active, created_at FROM users ORDER BY user_id"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _require_user(conn, username):
    row = conn.execute("SELECT user_id FROM users WHERE username = ?", (username.strip(),)).fetchone()
    if row is None:
        raise UserError(f"User '{username}' does not exist.")


def deactivate_user(db_path, username):
    """Block a user from logging in. The row stays (history keeps pointing at it)."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        _require_user(conn, username)
        conn.execute("UPDATE users SET is_active = 0 WHERE username = ?", (username.strip(),))
        conn.commit()
    finally:
        conn.close()


def set_password(db_path, username, new_password):
    new_hash = hash_password(new_password)
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        _require_user(conn, username)
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                     (new_hash, username.strip()))
        # A new password also lifts a login lock (the failed attempts belonged to the old one).
        conn.execute("DELETE FROM login_attempts WHERE username = ?", (username.strip(),))
        conn.commit()
    finally:
        conn.close()