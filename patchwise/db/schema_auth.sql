-- Users who may log in to PatchWise (authentication, supervisor-approved).
-- Loaded automatically by init_db() because the file name starts with schema_.
-- The table starts EMPTY: there are no default accounts and no default passwords.
-- Only the password HASH is stored, never the password.
CREATE TABLE IF NOT EXISTS users (
    user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL COLLATE NOCASE UNIQUE,   -- "Insha" and "insha" are the same user
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('analyst', 'viewer')),
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);