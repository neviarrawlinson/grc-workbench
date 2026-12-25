"""Local accounts: hashed passwords, server-side sessions and a sign-in throttle."""

import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone

SESSION_HOURS = 12
MIN_PASSWORD = 12
_attempts: dict[str, list[float]] = {}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return f"{salt.hex()}:{digest.hex()}"


def check_password(password: str, stored: str) -> bool:
    salt, digest = stored.split(":")
    candidate = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return hmac.compare_digest(candidate.hex(), digest)


_DUMMY = hash_password("no such account")


def throttled(username: str) -> bool:
    recent = [t for t in _attempts.get(username.lower(), []) if t > time.time() - 300]
    _attempts[username.lower()] = recent
    return len(recent) >= 5


def sign_in(db, username: str, password: str) -> str | None:
    """Return a new session token, or None when the details are wrong."""
    user = db.execute("SELECT * FROM users WHERE username = ? AND active = 1", (username,)).fetchone()
    if not check_password(password, user["password"] if user else _DUMMY) or not user:
        _attempts.setdefault(username.lower(), []).append(time.time())
        return None
    _attempts.pop(username.lower(), None)
    return start_session(db, user["id"])


def start_session(db, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    db.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(),))
    db.execute(
        "INSERT INTO sessions VALUES (?,?,?,?)",
        (_digest(token), user_id, secrets.token_urlsafe(24), (now + timedelta(hours=SESSION_HOURS)).isoformat()),
    )
    return token


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def session_user(db, token: str | None):
    if not token:
        return None
    return db.execute(
        "SELECT u.id, u.username, u.name, u.role, s.csrf FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ? AND u.active = 1",
        (_digest(token), datetime.now(timezone.utc).isoformat()),
    ).fetchone()


def sign_out(db, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (_digest(token),))


def create_user(db, username: str, name: str, role: str, password: str) -> int:
    username, name = username.strip(), name.strip()
    if not username or not name:
        raise ValueError("Enter a username and a name.")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Use a password of at least {MIN_PASSWORD} characters.")
    if role not in ("admin", "contributor", "auditor"):
        raise ValueError("Choose a role.")
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise ValueError(f"The username {username} is taken.")
    return db.execute(
        "INSERT INTO users (username, name, role, password) VALUES (?,?,?,?)", (username, name, role, hash_password(password))
    ).lastrowid


def set_password(db, user_id: int, password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Use a password of at least {MIN_PASSWORD} characters.")
    db.execute("UPDATE users SET password = ? WHERE id = ?", (hash_password(password), user_id))
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
