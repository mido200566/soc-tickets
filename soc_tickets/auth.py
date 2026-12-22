"""Users, sessions and API tokens, using only the Python standard library."""
import hashlib
import hmac
import secrets
import threading
import time
from datetime import timedelta

from .db import to_text, transaction, utcnow
from .ingest import log

MIN_PASSWORD_LENGTH = 12
SESSION_HOURS = 8
MAX_FAILURES = 5
LOCK_SECONDS = 300
# Recent login attempts per username. In memory: cleared on restart.
_attempts: dict[str, list[float]] = {}
_attempts_lock = threading.Lock()


def reserve_attempt(key: str) -> bool:
    """Count this attempt before checking the password, or refuse it.

    Counting first, under a lock, means parallel requests cannot all slip in
    while the slow password hash of the earlier ones is still running.
    """
    with _attempts_lock:
        oldest = time.monotonic() - LOCK_SECONDS
        for name in [n for n, times in _attempts.items() if times[-1] < oldest]:
            del _attempts[name]
        recent = [t for t in _attempts.get(key, []) if t >= oldest]
        if len(recent) >= MAX_FAILURES:
            return False
        _attempts[key] = recent + [time.monotonic()]
        return True


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${key.hex()}"


def check_password(password: str, stored: str) -> bool:
    salt_hex = stored.split("$")[0]
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)


# Used when the username does not exist, so both cases take the same time.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def token_hash(token: str) -> str:
    """Only hashes of tokens are stored, so a stolen database holds no usable token."""
    return hashlib.sha256(token.encode()).hexdigest()


def set_password(conn, username: str, password: str) -> str:
    """Create the user, or change the password and re-enable it."""
    username = username.strip()
    if not username or len(username) > 50 or not username.isprintable():
        raise ValueError("username must be 1 to 50 printable characters")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password needs at least {MIN_PASSWORD_LENGTH} characters")
    now = to_text(utcnow())
    with transaction(conn):
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, "
            "active = 1", (username, hash_password(password), now))
        conn.execute("DELETE FROM sessions WHERE user_id = "
                     "(SELECT id FROM users WHERE username = ?)", (username,))
        log(conn, None, "command-line", "user", f"password set for {username}", now)
    return username


def disable_user(conn, username: str) -> None:
    with transaction(conn):
        cursor = conn.execute("UPDATE users SET active = 0 WHERE username = ?",
                              (username,))
        if cursor.rowcount == 0:
            raise ValueError("no such user")
        conn.execute("DELETE FROM sessions WHERE user_id = "
                     "(SELECT id FROM users WHERE username = ?)", (username,))
        log(conn, None, "command-line", "user", f"disabled {username}", to_text(utcnow()))


def login(conn, username: str, password: str) -> str | None:
    """Return a new session token, or None if the login is refused."""
    username = username.strip()
    if len(username) > 50 or not reserve_attempt(username.lower()):
        return None
    user = conn.execute("SELECT * FROM users WHERE username = ? AND active = 1",
                        (username,)).fetchone()
    stored = user["password_hash"] if user else _DUMMY_HASH
    if not check_password(password, stored) or user is None:
        return None
    with _attempts_lock:
        _attempts.pop(username.lower(), None)
    token = secrets.token_urlsafe(32)
    now = utcnow()
    with transaction(conn):
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (to_text(now),))
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) "
            "VALUES (?, ?, ?, ?)",
            (token_hash(token), user["id"], secrets.token_urlsafe(32),
             to_text(now + timedelta(hours=SESSION_HOURS))))
    return token


def session(conn, token: str | None):
    """Return the logged in user's username and CSRF token, or None."""
    if not token:
        return None
    return conn.execute(
        "SELECT users.username, sessions.csrf_token FROM sessions "
        "JOIN users ON users.id = sessions.user_id "
        "WHERE token_hash = ? AND expires_at > ? AND users.active = 1",
        (token_hash(token), to_text(utcnow()))).fetchone()


def logout(conn, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))


def create_api_token(conn, name: str) -> str:
    """Return the token once. Creating the same name again replaces the old one."""
    token = secrets.token_urlsafe(32)
    now = to_text(utcnow())
    with transaction(conn):
        conn.execute(
            "INSERT OR REPLACE INTO api_tokens (name, token_hash, created_at) "
            "VALUES (?, ?, ?)", (name, token_hash(token), now))
        log(conn, None, "command-line", "api-token", f"created {name}", now)
    return token


def revoke_api_token(conn, name: str) -> None:
    with transaction(conn):
        if conn.execute("DELETE FROM api_tokens WHERE name = ?", (name,)).rowcount == 0:
            raise ValueError("no such token")
        log(conn, None, "command-line", "api-token", f"revoked {name}", to_text(utcnow()))


def api_client(conn, header: str | None) -> str | None:
    """Return the token name for an 'Authorization: Bearer ...' header."""
    scheme, _, token = (header or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    row = conn.execute("SELECT name FROM api_tokens WHERE token_hash = ?",
                       (token_hash(token.strip()),)).fetchone()
    return row["name"] if row else None
