# -*- coding: utf-8 -*-
"""
엔드포인트 백신 에이전트 관리: 등록, 토큰 인증, 상태와 탐지 보고 저장.

- 토큰은 등록할 때 한 번만 보여 주고 DB에는 SHA-256 해시만 둔다. (임의의 256비트 값이라 느린 해시가 필요 없다)
- 에이전트가 보내는 파일 경로에는 공격자가 정한 문자가 들어올 수 있다. 화면에는 반드시 textContent로 표시한다.
"""

import hashlib
import secrets
import sqlite3
from typing import List, Literal, Optional

from pydantic import BaseModel, Field

AGENT_PREFIX = "/api/v1/agent/"


class EnrollReq(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class Heartbeat(BaseModel):
    hostname: str = Field(max_length=128)
    os: str = Field(max_length=32)
    agent_version: str = Field(max_length=32)
    signature_version: int = Field(ge=0, lt=2 ** 63)
    # 서비스로 실시간 감시 중일 때만 참. 네트워크 접근 허용의 근거가 된다.
    realtime: bool = False


class AgentEvent(BaseModel):
    event_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    occurred_at: int = Field(ge=0, lt=2 ** 40)
    kind: Literal["detection", "ransomware"]
    severity: Literal["suspicious", "malicious"]
    rule: str = Field(max_length=128)
    description: str = Field(max_length=512)
    path: str = Field(max_length=1024)
    sha256: str = Field(pattern=r"^([0-9a-f]{64})?$")
    action: Literal["none", "quarantined", "quarantine_failed"]


class EventBatch(BaseModel):
    events: List[AgentEvent] = Field(max_length=100)


def init_schema(conn: sqlite3.Connection):
    conn.execute("""
    CREATE TABLE IF NOT EXISTS endpoints (
        agent_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        token_hash TEXT UNIQUE NOT NULL,
        enrolled_at TEXT NOT NULL,
        last_seen TEXT,
        hostname TEXT,
        os TEXT,
        agent_version TEXT,
        signature_version INTEGER,
        protected_at INTEGER,
        last_ip TEXT,
        revoked INTEGER NOT NULL DEFAULT 0
    )
    """)
    conn.execute("""
    CREATE TABLE IF NOT EXISTS endpoint_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT NOT NULL REFERENCES endpoints(agent_id),
        event_id TEXT NOT NULL,
        received_at TEXT NOT NULL,
        occurred_at INTEGER NOT NULL,
        kind TEXT NOT NULL,
        severity TEXT NOT NULL,
        rule TEXT NOT NULL,
        description TEXT NOT NULL,
        path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        action TEXT NOT NULL,
        UNIQUE (agent_id, event_id)
    )
    """)
    conn.commit()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer_token(header: Optional[str]) -> Optional[str]:
    scheme, _, token = (header or "").partition(" ")
    return token if scheme == "Bearer" and token else None


def enroll(conn: sqlite3.Connection, name: str, now: str) -> dict:
    agent_id, token = "ep-" + secrets.token_hex(6), secrets.token_urlsafe(32)
    conn.execute("INSERT INTO endpoints (agent_id, name, token_hash, enrolled_at) VALUES (?, ?, ?, ?)",
                 (agent_id, name, token_hash(token), now))
    conn.commit()
    return {"agent_id": agent_id, "token": token}


def authenticate(conn: sqlite3.Connection, header: Optional[str]) -> Optional[str]:
    """Authorization 헤더가 유효하면 에이전트 ID를 돌려준다."""
    token = bearer_token(header)
    row = token and conn.execute("SELECT agent_id FROM endpoints WHERE token_hash = ? AND revoked = 0",
                                 (token_hash(token),)).fetchone()
    return row[0] if row else None


def revoke(conn: sqlite3.Connection, agent_id: str) -> bool:
    """토큰을 못 쓰게 한다. 이미 받은 탐지 기록은 남긴다."""
    changed = conn.execute("UPDATE endpoints SET revoked = 1 WHERE agent_id = ? AND revoked = 0", (agent_id,)).rowcount
    conn.commit()
    return changed > 0


def heartbeat(conn: sqlite3.Connection, agent_id: str, beat: Heartbeat, now: str, ip: str, epoch: int):
    conn.execute(
        "UPDATE endpoints SET last_seen = ?, hostname = ?, os = ?, agent_version = ?, signature_version = ? WHERE agent_id = ?",
        (now, beat.hostname, beat.os, beat.agent_version, beat.signature_version, agent_id))
    if beat.realtime:
        conn.execute("UPDATE endpoints SET protected_at = ?, last_ip = ? WHERE agent_id = ?", (epoch, ip, agent_id))
    conn.commit()


def save_events(conn: sqlite3.Connection, agent_id: str, events: List[AgentEvent], now: str) -> List[AgentEvent]:
    """새로 저장한 보고만 돌려준다. 같은 보고를 다시 받으면 무시한다."""
    saved = [e for e in events if conn.execute(
        "INSERT INTO endpoint_events (agent_id, event_id, received_at, occurred_at, kind, severity, rule, description, "
        "path, sha256, action) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (agent_id, event_id) DO NOTHING",
        (agent_id, e.event_id, now, e.occurred_at, e.kind, e.severity, e.rule, e.description, e.path, e.sha256, e.action)
    ).rowcount]
    conn.commit()
    return saved


def overview(conn: sqlite3.Connection) -> dict:
    agents = conn.execute(
        "SELECT agent_id, name, enrolled_at, last_seen, hostname, os, agent_version, signature_version, revoked "
        "FROM endpoints ORDER BY revoked, enrolled_at DESC").fetchall()
    events = conn.execute(
        "SELECT e.*, p.name AS endpoint_name FROM endpoint_events e JOIN endpoints p USING (agent_id) "
        "ORDER BY e.id DESC LIMIT 100").fetchall()
    return {"endpoints": [dict(r) for r in agents], "events": [dict(r) for r in events]}
