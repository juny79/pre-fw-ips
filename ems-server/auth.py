# -*- coding: utf-8 -*-
"""
관제 서버 로그인: 비밀번호 해시, 세션, 로그인 시도 제한.

- 비밀번호는 scrypt 해시로만 DB(admin_users)에 저장한다. 기본 계정과 기본 비밀번호는 없다.
- 세션은 메모리에만 두므로 서버를 다시 켜면 모두 로그아웃된다.
"""

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from typing import Dict, Optional

SESSION_COOKIE = "ems_session"
SESSION_TTL_SECONDS = 8 * 3600
MIN_PASSWORD_LENGTH = 12
MAX_FAILURES = 5
LOCKOUT_SECONDS = 60

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1

_lock = threading.Lock()
_sessions: Dict[str, dict] = {}
_attempts = {"count": 0, "locked_until": 0.0}


def init_schema(conn: sqlite3.Connection):
    conn.execute("""
    CREATE TABLE IF NOT EXISTS admin_users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """)
    conn.commit()


# ---------------------------------------------------------------------
# 비밀번호
# ---------------------------------------------------------------------
def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${_scrypt(password, salt).hex()}"


def set_password(conn: sqlite3.Connection, username: str, password: str, updated_at: str):
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"비밀번호는 {MIN_PASSWORD_LENGTH}자 이상이어야 합니다.")
    conn.execute(
        "INSERT INTO admin_users VALUES (?, ?, ?) "
        "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at",
        (username, hash_password(password), updated_at)
    )
    conn.commit()


def has_admin(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM admin_users LIMIT 1").fetchone() is not None


def _stored_hash(conn: sqlite3.Connection, username: str) -> Optional[str]:
    row = conn.execute("SELECT password_hash FROM admin_users WHERE username = ?", (username,)).fetchone()
    return row[0] if row else None


# 없는 계정도 같은 시간이 걸리게 해서 계정 존재 여부가 드러나지 않게 한다.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def verify_password(conn: sqlite3.Connection, username: str, password: str) -> Optional[str]:
    """맞으면 저장된 해시를, 틀리면 None을 돌려준다."""
    stored = _stored_hash(conn, username)
    salt_hex, digest_hex = (stored or _DUMMY_HASH).split("$")
    matches = hmac.compare_digest(_scrypt(password, bytes.fromhex(salt_hex)), bytes.fromhex(digest_hex))
    return stored if stored and matches else None


# ---------------------------------------------------------------------
# 로그인 시도 제한 (관리자 화면 하나이므로 서버 전체에 적용)
# ---------------------------------------------------------------------
def begin_attempt() -> int:
    """시도를 먼저 센다. 잠겨 있으면 남은 초를, 시도할 수 있으면 0을 돌려준다."""
    now = time.monotonic()
    with _lock:
        if now < _attempts["locked_until"]:
            return int(_attempts["locked_until"] - now) + 1
        _attempts["count"] += 1
        if _attempts["count"] >= MAX_FAILURES:
            _attempts.update(count=0, locked_until=now + LOCKOUT_SECONDS)
        return 0


def reset_attempts():
    with _lock:
        _attempts.update(count=0, locked_until=0.0)


# ---------------------------------------------------------------------
# 세션
# ---------------------------------------------------------------------
def create_session(username: str, password_hash: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _lock:
        for old in [t for t, s in _sessions.items() if s["expires"] <= now]:
            del _sessions[old]
        _sessions[token] = {"username": username, "password_hash": password_hash, "expires": now + SESSION_TTL_SECONDS}
    return token


def session_user(conn: sqlite3.Connection, token: Optional[str]) -> Optional[str]:
    """유효한 세션의 사용자 이름. 비밀번호가 바뀌면 이전 세션은 무효가 된다."""
    session = _sessions.get(token) if token else None
    if not session:
        return None
    if session["expires"] <= time.monotonic() or _stored_hash(conn, session["username"]) != session["password_hash"]:
        end_session(token)
        return None
    return session["username"]


def end_session(token: Optional[str]):
    with _lock:
        _sessions.pop(token, None)
