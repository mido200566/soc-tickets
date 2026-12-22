"""SQLite schema and connection helpers.

All SQL in this project uses ? placeholders, so alert text is never
interpreted as SQL.
"""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    name TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    host TEXT NOT NULL,
    username TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    source_severity TEXT NOT NULL,
    critical_asset INTEGER NOT NULL,
    privileged_user INTEGER NOT NULL,
    synthetic INTEGER NOT NULL,
    severity TEXT NOT NULL,
    severity_reasons TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    assignee TEXT,
    event_count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acknowledged_at TEXT,
    closed_at TEXT,
    decision TEXT,
    close_reason TEXT
);
CREATE INDEX IF NOT EXISTS alerts_fingerprint ON alerts(fingerprint, status);
CREATE TABLE IF NOT EXISTS events (
    source TEXT NOT NULL,
    event_key TEXT NOT NULL,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    event_time TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (source, event_key)
);
CREATE INDEX IF NOT EXISTS events_alert ON events(alert_id);
CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit trail is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit trail is append-only'); END;
"""

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def to_text(moment: datetime) -> str:
    """Store every time as UTC text; this format also sorts correctly."""
    return moment.astimezone(timezone.utc).strftime(TIME_FORMAT)


def from_text(text: str) -> datetime:
    return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=timezone.utc)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def connect(path) -> sqlite3.Connection:
    # isolation_level=None: we start transactions ourselves (see transaction()).
    # check_same_thread=False: the web server may use one request's connection
    # from two worker threads, one after the other, never at the same time.
    conn = sqlite3.connect(path, timeout=10, isolation_level=None,
                           check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init(path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SCHEMA)
    conn.close()


@contextmanager
def transaction(conn):
    """Take the write lock first, so two requests cannot both create one alert."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def backup(source_path, target_path) -> None:
    """Consistent copy that is safe while the server is running."""
    source_path, target_path = Path(source_path), Path(target_path)
    if not source_path.exists():
        raise FileNotFoundError(f"no database at {source_path}")
    if target_path.exists():
        raise FileExistsError(f"{target_path} already exists; choose a new name")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    source = connect(source_path)
    target = sqlite3.connect(target_path)
    copied = False
    try:
        source.backup(target)
        copied = True
    finally:
        target.close()
        source.close()
        if not copied:
            target_path.unlink(missing_ok=True)
