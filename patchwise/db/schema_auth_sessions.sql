-- Login sessions and failed-login records (authentication, supervisor-approved).
-- Loaded automatically by init_db() (file name starts with schema_).

-- A session = "this browser is logged in as this user until expires_at".
-- We store only a HASH of the random token. If the database leaks, the hashes
-- cannot be used as cookies. Times are Unix seconds.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (user_id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

-- One row per FAILED login (a successful login clears that username's rows).
-- Used to pause logins after too many wrong passwords.
CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL COLLATE NOCASE,
    attempted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user ON login_attempts (username, attempted_at);