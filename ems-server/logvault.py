# -*- coding: utf-8 -*-
"""
로그 보관소: 서버와 PC가 보낸 운영체제 로그를 따로 모아 두고, 고치거나 지운 흔적을 찾아낸다.

- 원본 서버의 로그가 지워져도 여기에 남는다. 관제 DB와 다른 파일(log_vault.db)에 저장한다.
- 받은 묶음마다 내용의 요약값을 앞 묶음의 서명과 함께 서명한다. 한 줄만 바뀌어도 그 묶음의 서명이 맞지 않는다.
- 기준점(보관 중인 첫 묶음의 바로 앞과 마지막 묶음)은 DB 밖에 둔다. 앞이나 뒤를 통째로 지운 것도 알 수 있다.
- 로그 내용에는 공격자가 쓴 글이 들어온다. 화면에는 반드시 textContent로 표시한다.
"""

import hashlib
import hmac
import itertools
import json
import logging
import os
import shutil
import sqlite3
import threading
from typing import List, Optional

from pydantic import BaseModel, Field

import audit

GENESIS = "GENESIS"
RETENTION_DAYS = 400              # 1년 이상 보관. EMS_LOG_DAYS로 바꿀 수 있다
DAILY_LIMIT = 500_000             # 에이전트 한 대가 하루에 저장할 수 있는 로그 수
MIN_FREE_BYTES = 1 << 30          # 디스크가 이보다 적게 남으면 받지 않는다. 에이전트가 나중에 다시 보낸다
DAY = 86400

_CONTENT = ("agent_id", "record_id", "occurred_at", "source", "program", "severity", "code", "message", "tag")
_lock = threading.Lock()          # DB와 기준점 파일을 함께 바꾸는 동안 잡는다
_log = logging.getLogger("ems.logs")


class VaultFull(RuntimeError):
    """지금은 더 받을 수 없다. 에이전트는 로그를 지우지 않고 나중에 다시 보낸다."""


class LogRecord(BaseModel):
    record_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    occurred_at: int = Field(ge=0, lt=2 ** 40)
    source: str = Field(max_length=128)
    program: str = Field(max_length=128)
    severity: int = Field(ge=0, le=7)      # syslog 기준. 0이 가장 심각하다
    code: str = Field(default="", max_length=16)
    message: str = Field(max_length=4096)


class LogBatch(BaseModel):
    records: List[LogRecord] = Field(max_length=500)


# ---------------------------------------------------------------- 사고 조사에서 먼저 볼 로그

_WINDOWS_TAGS = {
    ("Security", "4625"): "로그인 실패", ("Security", "1102"): "로그 삭제", ("System", "104"): "로그 삭제",
    ("Security", "4720"): "계정 생성", ("Security", "4728"): "권한 그룹에 추가", ("Security", "4732"): "권한 그룹에 추가",
    ("System", "7045"): "서비스 설치", ("Security", "4697"): "서비스 설치", ("Security", "4698"): "예약 작업 등록",
}
# 프로그램 이름은 커널이 확인한 값(_COMM)이라 일반 사용자가 logger 명령으로 흉내 낼 수 없다.
_LINUX_TAGS = [
    (("sshd", "sshd-session"), ("Failed password", "Invalid user"), "로그인 실패"),
    (("sshd", "sshd-session"), ("Accepted ",), "로그인"),
    (("useradd",), ("new user",), "계정 생성"),
    (("usermod", "gpasswd"), ("add ", "added"), "권한 그룹에 추가"),
    (("sudo",), ("COMMAND=",), "관리자 명령"),
    (("crontab",), ("REPLACE",), "예약 작업 등록"),
]


def tag_of(r: LogRecord) -> str:
    if r.source == "pfw-av":
        return "로그 초기화"           # 에이전트가 로그 번호가 되돌아간 것을 발견했을 때만 보낸다
    if r.source == "journal":
        return next((tag for programs, words, tag in _LINUX_TAGS
                     if r.program in programs and any(w in r.message for w in words)), "")
    if (r.source, r.code) == ("Security", "4624"):
        # 사람이 직접 하거나 원격 데스크톱으로 한 로그인만. 서비스와 파일 공유의 로그인은 너무 많다.
        return "로그인" if any(f"LogonType={n};" in r.message for n in (2, 7, 10, 11)) else ""
    if r.source.endswith("PowerShell/Operational") and r.code == "4104" and r.severity <= 4:
        # 긴 스크립트는 여러 조각으로 나뉘어 기록된다. 첫 조각만 표시한다.
        return "의심 스크립트" if r.message.startswith("MessageNumber=1;") else ""
    return _WINDOWS_TAGS.get((r.source, r.code), "")


# ---------------------------------------------------------------- 저장소

def path_for(main_db: str) -> str:
    return os.environ.get("EMS_LOG_DB") or os.path.join(os.path.dirname(os.path.abspath(main_db)), "log_vault.db")


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn: sqlite3.Connection):
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS batches (
        batch_id INTEGER PRIMARY KEY,
        agent_id TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        count INTEGER NOT NULL,
        digest TEXT NOT NULL,
        prev TEXT NOT NULL,
        hmac TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS batches_agent ON batches (agent_id, received_at);
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        batch_id INTEGER NOT NULL,
        agent_id TEXT NOT NULL,
        record_id TEXT NOT NULL,
        occurred_at INTEGER NOT NULL,
        source TEXT NOT NULL,
        program TEXT NOT NULL,
        severity INTEGER NOT NULL,
        code TEXT NOT NULL,
        message TEXT NOT NULL,
        tag TEXT NOT NULL,
        UNIQUE (agent_id, record_id)
    );
    CREATE INDEX IF NOT EXISTS logs_batch ON logs (batch_id);
    CREATE INDEX IF NOT EXISTS logs_time ON logs (occurred_at);
    CREATE INDEX IF NOT EXISTS logs_agent_time ON logs (agent_id, occurred_at);
    CREATE INDEX IF NOT EXISTS logs_tag_time ON logs (occurred_at) WHERE tag <> '';
    """)
    conn.commit()


# ---------------------------------------------------------------- 서명과 기준점

def _digest(rows) -> str:
    h = hashlib.sha256()
    for row in rows:
        h.update(json.dumps(list(row), ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
    return h.hexdigest()


def _sign(key: bytes, batch) -> str:
    message = json.dumps(list(batch), ensure_ascii=False, separators=(",", ":"))
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _read_anchor(conn: sqlite3.Connection) -> Optional[dict]:
    """{"base": [번호, 서명], "last": [번호, 서명]}. 없으면 None, 읽을 수 없으면 어떤 기록과도 맞지 않는 값."""
    try:
        with open(audit.anchor_path(conn), encoding="utf-8") as f:
            data = json.load(f)
        return {k: (int(data[k][0]), str(data[k][1])) for k in ("base", "last")}
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError, IndexError):
        return {"base": (-1, ""), "last": (-1, "")}


def _write_anchor(conn: sqlite3.Connection, base, last):
    path = audit.anchor_path(conn)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"base": list(base), "last": list(last)}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def _last_batch(conn: sqlite3.Connection):
    row = conn.execute("SELECT batch_id, hmac FROM batches ORDER BY batch_id DESC LIMIT 1").fetchone()
    return (row[0], row[1]) if row else None


def _first_base(conn: sqlite3.Connection):
    """보관 중인 첫 묶음의 바로 앞."""
    row = conn.execute("SELECT batch_id, prev FROM batches ORDER BY batch_id LIMIT 1").fetchone()
    return (row[0] - 1, row[1]) if row else (0, GENESIS)


def _intact(conn: sqlite3.Connection, anchor: Optional[dict]) -> bool:
    if anchor is None:
        return _last_batch(conn) is None
    if anchor["last"] == anchor["base"]:
        return anchor["base"][0] >= 0
    row = conn.execute("SELECT hmac FROM batches WHERE batch_id = ?", (anchor["last"][0],)).fetchone()
    return row is not None and row[0] == anchor["last"][1]


# ---------------------------------------------------------------- 받기와 보관 기간

def append(conn: sqlite3.Connection, agent_id: str, records: List[LogRecord], now: int) -> int:
    """새 로그만 한 묶음으로 저장한다. 같은 로그를 다시 받으면 무시한다."""
    db_file = conn.execute("PRAGMA database_list").fetchone()[2]
    if shutil.disk_usage(os.path.dirname(db_file)).free < MIN_FREE_BYTES:
        raise VaultFull("관제 서버의 디스크가 부족합니다.")
    used = conn.execute("SELECT COALESCE(SUM(count), 0) FROM batches WHERE agent_id = ? AND received_at > ?",
                        (agent_id, now - DAY)).fetchone()[0]
    if used >= DAILY_LIMIT:
        raise VaultFull("이 장비가 하루에 보낼 수 있는 로그 수를 넘었습니다.")
    key = audit.derive_secret("log-vault")
    with _lock:
        with audit.exclusive(conn):
            anchor = _read_anchor(conn)
            intact = _intact(conn, anchor)
            base = anchor["base"] if anchor else (0, GENESIS)
            prev = _last_batch(conn) or base
            batch_id = prev[0] + 1
            rows = []
            for r in records:
                row = (agent_id, r.record_id, r.occurred_at, r.source, r.program, r.severity, r.code, r.message, tag_of(r))
                if conn.execute(
                        f"INSERT INTO logs (batch_id, {', '.join(_CONTENT)}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT (agent_id, record_id) DO NOTHING", (batch_id, *row)).rowcount:
                    rows.append(row)
            if not rows:
                return 0
            batch = (batch_id, agent_id, now, len(rows), _digest(rows), prev[1])
            signature = _sign(key, batch)
            conn.execute("INSERT INTO batches VALUES (?, ?, ?, ?, ?, ?, ?)", (*batch, signature))
        # 이미 어긋나 있으면 지워진 흔적이 남도록 기준점을 옮기지 않는다.
        if intact:
            try:
                _write_anchor(conn, base, (batch_id, signature))
            except OSError:
                _log.warning("로그 보관소의 기준점을 저장하지 못했습니다. 다음에 다시 시도합니다.", exc_info=True)
    return len(rows)


def purge(conn: sqlite3.Connection, now: int) -> int:
    """보관 기간이 지난 묶음을 앞에서부터 지운다. 변조가 의심되면 증거를 남기려고 지우지 않는다."""
    cutoff = now - int(os.environ.get("EMS_LOG_DAYS") or RETENTION_DAYS) * DAY
    with _lock:
        anchor = _read_anchor(conn)
        old = conn.execute(
            "SELECT batch_id, hmac FROM batches WHERE batch_id < COALESCE((SELECT MIN(batch_id) FROM batches "
            "WHERE received_at >= ?), 9223372036854775807) ORDER BY batch_id DESC LIMIT 1", (cutoff,)).fetchone()
        if old is None or anchor is None or not _intact(conn, anchor):
            return 0
        # 기준점을 먼저 옮긴다. 지우다가 꺼지면 남은 옛 묶음은 검사에서 빠지고 다음에 지워진다.
        base = (old[0], old[1])
        _write_anchor(conn, base, base if anchor["last"][0] <= base[0] else anchor["last"])
        with audit.exclusive(conn):
            conn.execute("DELETE FROM logs WHERE batch_id <= ?", (base[0],))
            return conn.execute("DELETE FROM batches WHERE batch_id <= ?", (base[0],)).rowcount


# ---------------------------------------------------------------- 검사

def verify(conn: sqlite3.Connection, use_anchor: bool = True) -> dict:
    """처음부터 끝까지 다시 계산한다. 로그가 많으면 오래 걸린다."""
    key = audit.derive_secret("log-vault")
    with _lock:
        anchor = _read_anchor(conn)
        conn.execute("BEGIN")          # 검사하는 동안 새로 들어온 묶음은 보지 않는다
        intact = _intact(conn, anchor)
    try:
        def result(ok, message):
            return {"ok": ok, "message": message, "batches": batches, "logs": logs}
        batches = logs = 0
        if use_anchor and not intact:
            return result(False, "이전에 저장한 마지막 묶음이 없습니다. 로그가 지워졌거나 DB가 바뀌었습니다.")
        if use_anchor:
            base = anchor["base"] if anchor else (0, GENESIS)
        else:
            base = _first_base(conn)
        prev_id, prev = base
        contents = itertools.groupby(
            conn.execute(f"SELECT batch_id, {', '.join(_CONTENT)} FROM logs WHERE batch_id > ? ORDER BY batch_id, id",
                         (prev_id,)), key=lambda r: r[0])
        for b in conn.execute("SELECT * FROM batches WHERE batch_id > ? ORDER BY batch_id", (prev_id,)):
            group = next(contents, None)
            rows = [tuple(r)[1:] for r in group[1]] if group else []
            if b["batch_id"] != prev_id + 1:
                return result(False, f"{prev_id + 1}번 묶음이 없습니다. 로그가 지워졌습니다.")
            if (group is None or group[0] != b["batch_id"] or len(rows) != b["count"] or _digest(rows) != b["digest"]
                    or b["prev"] != prev or not hmac.compare_digest(_sign(key, tuple(b)[:6]), b["hmac"])):
                return result(False, f"{b['batch_id']}번 묶음의 내용이 바뀌었거나 일부가 지워졌습니다.")
            prev_id, prev = b["batch_id"], b["hmac"]
            batches, logs = batches + 1, logs + len(rows)
        if next(contents, None) is not None:
            return result(False, "받은 기록이 없는 로그가 끼어 있습니다.")
        return result(True, f"묶음 {batches}개, 로그 {logs}개의 서명이 모두 맞습니다.")
    finally:
        conn.rollback()


def accept_current(conn: sqlite3.Connection) -> dict:
    """DB를 옮기거나 새로 만든 뒤 지금 내용을 새 기준으로 삼는다. 서명이 틀린 묶음이 있으면 거부한다."""
    result = verify(conn, use_anchor=False)
    if not result["ok"]:
        raise ValueError(result["message"])
    with _lock:
        base = _first_base(conn)
        _write_anchor(conn, base, _last_batch(conn) or base)
    return result


# ---------------------------------------------------------------- 조회

def search(conn: sqlite3.Connection, start: int, end: int, agent_id: str = "", text: str = "",
           notable: bool = False, limit: int = 500) -> List[dict]:
    """조건에 맞는 로그를 최근 것부터 돌려준다."""
    where, args = ["l.occurred_at BETWEEN ? AND ?"], [start, end]
    if agent_id:
        where.append("l.agent_id = ?")
        args.append(agent_id)
    if notable:
        where.append("l.tag <> ''")
    if text:
        like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(l.message LIKE ? ESCAPE '\\' OR l.program LIKE ? ESCAPE '\\' OR l.code = ? OR l.tag LIKE ? ESCAPE '\\')")
        args += [like, like, text, like]
    return [dict(r) for r in conn.execute(
        "SELECT l.agent_id, l.occurred_at, l.source, l.program, l.severity, l.code, l.message, l.tag, b.received_at "
        f"FROM logs l JOIN batches b USING (batch_id) WHERE {' AND '.join(where)} "
        "ORDER BY l.occurred_at DESC, l.id DESC LIMIT ?", (*args, limit))]


def last_received(conn: sqlite3.Connection) -> dict:
    return {r[0]: r[1] for r in conn.execute("SELECT agent_id, MAX(received_at) FROM batches GROUP BY agent_id")}
