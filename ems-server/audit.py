# -*- coding: utf-8 -*-
"""
감사 로그: 기록마다 앞 기록의 서명을 포함해 서명하고, 바뀌거나 지워진 기록을 찾아낸다.

- 서명 키와 '마지막 기록 위치'(기준점)는 DB와 다른 폴더에 둔다. 기본값은 사용자 폴더의
  .pre-fw-ips 이고, 환경 변수 EMS_DATA_DIR로 바꿀 수 있다.
- 기준점이 DB 밖에 있어야 마지막 기록 몇 개를 지우거나 DB를 통째로 지운 것도 알 수 있다.
- 막을 수 있는 것은 DB만 고칠 수 있는 사람이다. 키 폴더까지 읽고 쓸 수 있으면 위조할 수 있다.
- sig_ver 1은 서명 키가 소스 코드에 있던 시절의 기록이라 서명을 믿을 수 없다. 새 키로 처음
  서명할 때 당시 내용을 요약값으로 묶어, 그 뒤에 바뀌는 것만 찾아낸다.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
from contextlib import contextmanager
from typing import Optional

SIG_VER = 2
KEY_BYTES = 32
GENESIS = "GENESIS"
FIELDS = ("audit_id", "actor_role", "actor_ip", "action_type", "target_resource", "detail_json", "result", "created_at")
_COLUMNS = ", ".join(FIELDS)

_log = logging.getLogger("ems.audit")


class AuditKeyError(RuntimeError):
    """서명 키가 없거나 손상됐다."""


@contextmanager
def _exclusive(conn: sqlite3.Connection):
    """DB 쓰기 잠금. 서버의 여러 요청과 명령줄 도구가 동시에 기록과 기준점을 다루지 못하게 한다."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


# ---------------------------------------------------------------------
# 키와 기준점 (DB 밖에 저장)
# ---------------------------------------------------------------------
def data_dir() -> str:
    return os.environ.get("EMS_DATA_DIR") or os.path.join(os.path.expanduser("~"), ".pre-fw-ips")


def key_path() -> str:
    return os.path.join(data_dir(), "audit.key")


def anchor_path(conn: sqlite3.Connection) -> str:
    db_file = conn.execute("PRAGMA database_list").fetchone()[2]
    name = hashlib.sha256(os.path.normcase(os.path.realpath(db_file)).encode("utf-8")).hexdigest()[:16]
    return os.path.join(data_dir(), f"audit-anchor-{name}.json")


def _load_key(create: bool) -> bytes:
    path = key_path()
    if create:
        os.makedirs(data_dir(), mode=0o700, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(KEY_BYTES))
    try:
        with open(path) as f:
            key = bytes.fromhex(f.read().strip())
    except FileNotFoundError:
        raise AuditKeyError(f"감사 로그 서명 키가 없습니다: {path}\n백업한 키를 이 위치에 되돌려 놓으세요.") from None
    except ValueError:
        key = b""
    if len(key) != KEY_BYTES:
        raise AuditKeyError(f"감사 로그 서명 키가 손상됐습니다: {path}\n백업한 키로 바꾸세요.")
    return key


def derive_secret(purpose: str) -> bytes:
    """같은 키에서 다른 용도의 비밀을 만든다. 서명할 내용은 항상 '['로 시작하므로 purpose와 겹치지 않는다."""
    return hmac.new(_load_key(create=False), purpose.encode("utf-8"), hashlib.sha256).digest()


def _read_anchor(conn: sqlite3.Connection) -> Optional[dict]:
    """기준점 {audit_id, hmac}. 파일이 없으면 None, 읽을 수 없으면 어떤 기록과도 맞지 않는 값."""
    try:
        with open(anchor_path(conn), encoding="utf-8") as f:
            data = json.load(f)
        return {"audit_id": int(data["audit_id"]), "hmac": str(data["hmac"])}
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError):
        return {"audit_id": 0, "hmac": ""}


def _write_anchor(conn: sqlite3.Connection, audit_id: int, digest: str):
    path = anchor_path(conn)
    try:
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump({"audit_id": audit_id, "hmac": digest}, f)
        os.replace(path + ".tmp", path)
    except OSError:
        # 이전 기준점도 여전히 유효하므로 기록은 계속한다. 다음 기록 때 다시 시도한다.
        _log.warning("감사 로그 기준점을 저장하지 못했습니다: %s", path, exc_info=True)


def _anchor_matches(conn: sqlite3.Connection, anchor: dict) -> bool:
    row = conn.execute("SELECT kcmvp_hmac FROM audit_trails WHERE audit_id = ?", (anchor["audit_id"],)).fetchone()
    return row is not None and row[0] == anchor["hmac"]


# ---------------------------------------------------------------------
# 서명
# ---------------------------------------------------------------------
def _sign(key: bytes, prev: str, values) -> str:
    message = json.dumps([SIG_VER, prev, *values], ensure_ascii=False, separators=(",", ":"))
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _legacy_summary(conn: sqlite3.Connection) -> dict:
    rows = conn.execute(f"SELECT {_COLUMNS}, kcmvp_hmac FROM audit_trails WHERE sig_ver = 1 ORDER BY audit_id").fetchall()
    text = json.dumps([list(r) for r in rows], ensure_ascii=False, separators=(",", ":"))
    return {"legacy_records": len(rows), "legacy_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def _has_signed(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM audit_trails WHERE sig_ver <> 1 LIMIT 1").fetchone() is not None


def init(conn: sqlite3.Connection, now: str):
    """테이블과 키를 준비하고, 새 키로 서명한 기록이 없으면 첫 기록을 남긴다."""
    conn.execute("""
    CREATE TABLE IF NOT EXISTS audit_trails (
        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor_role TEXT NOT NULL,
        actor_ip TEXT NOT NULL,
        action_type TEXT NOT NULL,
        target_resource TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        result TEXT NOT NULL,
        kcmvp_hmac TEXT NOT NULL,
        created_at TEXT NOT NULL,
        sig_ver INTEGER NOT NULL DEFAULT 1
    )
    """)
    if "sig_ver" not in [c[1] for c in conn.execute("PRAGMA table_info(audit_trails)")]:
        conn.execute("ALTER TABLE audit_trails ADD COLUMN sig_ver INTEGER NOT NULL DEFAULT 1")
    conn.commit()

    signed = _has_signed(conn)
    # 서명한 흔적이 있는데 키가 없으면 새로 만들지 않는다. 새 키로는 이전 기록을 확인할 수 없다.
    _load_key(create=not signed and _read_anchor(conn) is None)
    if not signed:
        append(conn, now, "SYSTEM", "AUDIT_LOG_STARTED", "audit_trails", json.dumps(_legacy_summary(conn)))


def append(conn: sqlite3.Connection, now: str, actor_role: str, action_type: str, target: str, detail: str,
           actor_ip: str = "local", result: str = "SUCCESS", force_anchor: bool = False):
    key = _load_key(create=False)
    with _exclusive(conn):
        anchor = _read_anchor(conn)
        intact = _anchor_matches(conn, anchor) if anchor else not _has_signed(conn)
        last = conn.execute("SELECT audit_id, kcmvp_hmac FROM audit_trails ORDER BY audit_id DESC LIMIT 1").fetchone()
        audit_id, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
        values = (audit_id, actor_role, actor_ip, action_type, target, detail, result, now)
        digest = _sign(key, prev, values)
        conn.execute(
            f"INSERT INTO audit_trails ({_COLUMNS}, kcmvp_hmac, sig_ver) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*values, digest, SIG_VER)
        )
    # 기록이 확실히 저장된 뒤에 기준점을 옮긴다. 기준점이 이미 어긋났으면 지워진 흔적이 남도록 덮어쓰지 않는다.
    if intact or force_anchor:
        with _exclusive(conn):
            _write_anchor(conn, audit_id, digest)


# ---------------------------------------------------------------------
# 검사
# ---------------------------------------------------------------------
def _check_chain(conn: sqlite3.Connection, key: bytes) -> dict:
    prev, legacy, checked = GENESIS, 0, 0
    for row in conn.execute(f"SELECT {_COLUMNS}, kcmvp_hmac, sig_ver FROM audit_trails ORDER BY audit_id"):
        values, digest, sig_ver = tuple(row)[:len(FIELDS)], row[len(FIELDS)], row[len(FIELDS) + 1]
        broken = None
        if sig_ver == 1 and checked == 0:
            legacy += 1
        elif sig_ver != SIG_VER or not hmac.compare_digest(_sign(key, prev, values).encode(), str(digest).encode()):
            broken = f"{values[0]}번 기록 또는 그 앞의 기록이 바뀌었거나 지워졌습니다."
        else:
            if checked == 0 and values[5] != json.dumps(_legacy_summary(conn)):
                broken = "서명 키를 바꾸기 전의 기록이 바뀌었거나 지워졌습니다."
            checked += 1
        if broken:
            return {"ok": False, "checked": checked, "legacy": legacy, "broken_id": values[0], "message": broken}
        prev = digest
    if checked == 0:
        return {"ok": False, "checked": 0, "legacy": legacy, "broken_id": None, "message": "서명된 기록이 없습니다."}
    return {"ok": True, "checked": checked, "legacy": legacy, "broken_id": None, "message": f"기록 {checked}건 확인"}


def verify(conn: sqlite3.Connection, check_anchor: bool = True) -> dict:
    """모든 기록을 처음부터 다시 계산한다. 결과의 ok가 False면 message에 이유가 있다."""
    key = _load_key(create=False)
    with _exclusive(conn):
        anchor = _read_anchor(conn)   # 기록보다 먼저 읽어야 검사 중에 추가된 기록을 오류로 보지 않는다.
    result = _check_chain(conn, key)
    if result["ok"] and check_anchor:
        if anchor is None:
            result.update(ok=False, message="마지막 기록 위치를 저장한 파일이 없어 삭제 여부를 확인할 수 없습니다.")
        elif not _anchor_matches(conn, anchor):
            result.update(ok=False, message="이전에 저장한 마지막 기록이 없습니다. 기록이 지워졌을 수 있습니다.")
    return result


def accept_current(conn: sqlite3.Connection, now: str):
    """DB를 옮기거나 새로 만든 뒤 현재 기록을 새 기준으로 삼는다. 서명이 틀린 기록이 있으면 거부한다."""
    result = verify(conn, check_anchor=False)
    if not result["ok"]:
        raise ValueError(result["message"])
    append(conn, now, "SYSTEM", "AUDIT_ANCHOR_RESET", "audit_trails", json.dumps({"checked": result["checked"]}),
           force_anchor=True)
