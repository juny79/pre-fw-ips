# -*- coding: utf-8 -*-
"""
관제 서버 로그인: 비밀번호 해시, 2단계 인증, 세션, 로그인 시도 제한.

- 비밀번호는 scrypt 해시로만 DB(admin_users)에 저장한다. 기본 계정과 기본 비밀번호는 없다.
- 2단계 인증은 인증 앱의 6자리 코드(TOTP, RFC 6238)다. 등록은 서버 PC의 명령줄에서만 한다. 웹에서
  등록하게 하면 비밀번호를 훔친 사람이 먼저 등록할 수 있기 때문이다.
- 세션은 메모리에만 두므로 서버를 다시 켜면 모두 로그아웃된다.
"""

import base64
import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from typing import Dict, Optional
from urllib.parse import quote

import audit

SESSION_COOKIE = "ems_session"
SESSION_TTL_SECONDS = 8 * 3600
MIN_PASSWORD_LENGTH = 12
MAX_FAILURES = 5
LOCKOUT_SECONDS = 60
# 비밀번호까지 맞힌 사람이 6자리 코드를 차례로 넣어 보지 못하게 더 오래 잠근다.
OTP_LOCKOUT_SECONDS = 15 * 60
OTP_STEP_SECONDS = 30
OTP_WINDOW = 1   # 시계 차이와 입력 시간을 고려해 앞뒤 한 칸(30초)까지 받는다
OTP_ISSUER = "Pre-FW IPS"

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1

_lock = threading.Lock()
_sessions: Dict[str, dict] = {}
_attempts: Dict[str, dict] = {}


def init_schema(conn: sqlite3.Connection):
    conn.execute("""
    CREATE TABLE IF NOT EXISTS admin_users (
        username TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """)
    if "otp_nonce" not in [c[1] for c in conn.execute("PRAGMA table_info(admin_users)")]:
        conn.execute("ALTER TABLE admin_users ADD COLUMN otp_nonce TEXT")
        conn.execute("ALTER TABLE admin_users ADD COLUMN otp_last_step INTEGER NOT NULL DEFAULT 0")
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
        "INSERT INTO admin_users (username, password_hash, updated_at) VALUES (?, ?, ?) "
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
# 2단계 인증 (TOTP)
# ---------------------------------------------------------------------
def otp_secret(username: str, nonce: str) -> bytes:
    """DB에는 무작위 값만 두고 실제 비밀은 DB 밖의 키로 계산한다. DB만 유출되면 코드를 만들 수 없다."""
    return audit.derive_secret(f"admin-otp\0{username}\0{nonce}")[:20]


def otp_key_text(secret: bytes) -> str:
    return base64.b32encode(secret).decode("ascii")


def otp_uri(username: str, secret: bytes) -> str:
    issuer = quote(OTP_ISSUER)
    return f"otpauth://totp/{issuer}:{quote(username, safe='')}?secret={otp_key_text(secret)}&issuer={issuer}"


def otp_step() -> int:
    return int(time.time()) // OTP_STEP_SECONDS


def otp_code(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000:06d}"


def _matching_step(secret: bytes, code: str) -> Optional[int]:
    now = otp_step()
    for step in range(now - OTP_WINDOW, now + OTP_WINDOW + 1):
        if hmac.compare_digest(otp_code(secret, step).encode(), code.encode("utf-8")):
            return step
    return None


def otp_nonce(conn: sqlite3.Connection, username: str) -> Optional[str]:
    """등록한 2단계 인증의 식별값. 등록하지 않았으면 None."""
    row = conn.execute("SELECT otp_nonce FROM admin_users WHERE username = ?", (username,)).fetchone()
    return row[0] if row else None


def enroll_otp(conn: sqlite3.Connection, username: str, nonce: str, code: str) -> bool:
    """인증 앱의 코드가 맞을 때만 저장한다. 다시 등록하면 이전 휴대폰의 코드와 세션은 무효가 된다."""
    if _matching_step(otp_secret(username, nonce), code) is None:
        return False
    conn.execute("UPDATE admin_users SET otp_nonce = ?, otp_last_step = 0 WHERE username = ?", (nonce, username))
    conn.commit()
    return True


def use_otp(conn: sqlite3.Connection, username: str, nonce: str, code: str) -> bool:
    """코드가 맞으면 사용 처리한다. 한 번 쓴 코드와 그 이전 코드는 다시 받지 않는다."""
    step = _matching_step(otp_secret(username, nonce), code)
    if step is None:
        return False
    used = conn.execute("UPDATE admin_users SET otp_last_step = ? WHERE username = ? AND otp_nonce = ? AND otp_last_step < ?",
                        (step, username, nonce, step)).rowcount
    conn.commit()
    return used == 1


# ---------------------------------------------------------------------
# 시도 제한 (비밀번호는 서버 전체에, 2단계 인증 코드는 계정마다 적용)
# ---------------------------------------------------------------------
def begin_attempt(key: str = "login", lockout: int = LOCKOUT_SECONDS) -> int:
    """시도를 먼저 센다. 잠겨 있으면 남은 초를, 시도할 수 있으면 0을 돌려준다."""
    now = time.monotonic()
    with _lock:
        state = _attempts.setdefault(key, {"count": 0, "locked_until": 0.0})
        if now < state["locked_until"]:
            return int(state["locked_until"] - now) + 1
        state["count"] += 1
        if state["count"] >= MAX_FAILURES:
            state.update(count=0, locked_until=now + lockout)
        return 0


def begin_otp_attempt(username: str) -> int:
    return begin_attempt(f"otp:{username}", OTP_LOCKOUT_SECONDS)


def reset_attempts(username: str):
    with _lock:
        _attempts.pop("login", None)
        _attempts.pop(f"otp:{username}", None)


# ---------------------------------------------------------------------
# 세션
# ---------------------------------------------------------------------
def create_session(username: str, password_hash: str, nonce: str) -> str:
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _lock:
        for old in [t for t, s in _sessions.items() if s["expires"] <= now]:
            del _sessions[old]
        _sessions[token] = {"username": username, "credentials": (password_hash, nonce), "expires": now + SESSION_TTL_SECONDS}
    return token


def session_user(conn: sqlite3.Connection, token: Optional[str]) -> Optional[str]:
    """유효한 세션의 사용자 이름. 비밀번호나 2단계 인증이 바뀌면 이전 세션은 무효가 된다."""
    session = _sessions.get(token) if token else None
    if not session:
        return None
    username = session["username"]
    if session["expires"] <= time.monotonic() or (_stored_hash(conn, username), otp_nonce(conn, username)) != session["credentials"]:
        end_session(token)
        return None
    return username


def end_session(token: Optional[str]):
    with _lock:
        _sessions.pop(token, None)
