"""SQLite connection helpers for PatchWise.

Only this package talks to the database file directly. Other modules call
these helpers, so the database rules live in one place.
"""

import os
import sqlite3
from pathlib import Path

# .../PatchWise/patchwise/db/connection.py -> parents[2] is the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
# PATCHWISE_DB (environment variable) lets the web app and the commands use another database file,
# for example the demo database, without changing any code.
DEFAULT_DB_PATH = Path(os.environ.get("PATCHWISE_DB") or PROJECT_ROOT / "data" / "patchwise.db")
SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def get_connection(db_path=None):
    """Open the database file and return a connection."""
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row            # read columns by name: row["hostname"]
    conn.execute("PRAGMA foreign_keys = ON")  # make SQLite enforce table links
    return conn


def _add_missing_columns(conn):
    """Small migrations for databases created before a column existed.

    decisions.analyst_user_id: which logged-in user made the decision. Old rows keep it
    empty (NULL) because they were saved with a typed name only. ALTER TABLE ... ADD COLUMN
    does not change any existing row, so the append-only audit history stays untouched.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(decisions)")}
    if columns and "analyst_user_id" not in columns:
        conn.execute("ALTER TABLE decisions ADD COLUMN analyst_user_id INTEGER REFERENCES users (user_id)")


def init_db(db_path=None):
    """Create the tables (safe to run repeatedly).

    schema.sql is the base schema. Every extra file named schema_*.sql in this
    folder (for example schema_review.sql) is applied after it, in alphabetical
    order, so a new feature can add its tables without editing schema.sql.
    """
    schema_files = [SCHEMA_PATH] + sorted(SCHEMA_PATH.parent.glob("schema_*.sql"))
    conn = get_connection(db_path)
    try:
        for schema_file in schema_files:
            conn.executescript(schema_file.read_text(encoding="utf-8"))
        _add_missing_columns(conn)
        conn.commit()
    finally:
        conn.close()
    return Path(db_path) if db_path is not None else DEFAULT_DB_PATH


def list_tables(conn):
    """Return the names of all user tables in the database."""
    rows = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    return [row["name"] for row in rows]


if __name__ == "__main__":
    db_file = init_db()
    conn = get_connection(db_file)
    try:
        print(f"Database ready at: {db_file}")
        print(f"Tables: {list_tables(conn)}")
    finally:
        conn.close()