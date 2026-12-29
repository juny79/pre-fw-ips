# -*- coding: utf-8 -*-
"""
보안망 관리: 장비 등록, 상태 판정, 격리, 구역 사이의 통신 규칙, 게이트웨이용 정책 생성.

원칙
- 기본 차단. 등록했고, 백신이 살아 있고, 격리되지 않은 장비만 정책에 넣는다.
- 자동 격리는 개수를 제한한다. 잘못된 탐지 규칙 하나가 회사 전체를 멈추지 못하게 하기 위해서다.
- 격리 해제는 언제나 관리자가 한다.
- 관제 서버가 꺼져 있던 동안 보고를 못 받은 것을 장비 탓으로 돌리지 않는다.
"""

import hashlib
import ipaddress
import json
import re
import secrets
import sqlite3
import time
from typing import List, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

import endpoints

GATEWAY_PREFIX = "/api/v1/gateway/"

Zone = Literal["mgmt", "server", "client", "device"]

# 백신은 60초마다 상태를 보낸다. 세 번 놓치면 보호가 꺼진 것으로 본다.
STALE_SECONDS = 180
# 게이트웨이는 몇 초마다 정책을 가져간다. 이보다 오래 뜸하면 관제망이 끊겼던 것으로 본다.
GAP_SECONDS = 60
AUTO_ISOLATE_LIMIT = 5
AUTO_ISOLATE_WINDOW = 3600


def _ipv4(value: str) -> str:
    ip = ipaddress.IPv4Address(value.strip())
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or int(ip) == 2 ** 32 - 1:
        raise ValueError("장비에 쓸 수 없는 주소입니다.")
    return str(ip)


class DeviceReq(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    zone: Zone
    ip: str = Field(max_length=15)
    mac: str = Field(max_length=17)
    # 비우면 백신을 설치할 수 없는 장비(프린터, CCTV 등)로 등록한다.
    agent_id: Optional[str] = Field(default=None, max_length=32)
    # 비우면 서버는 승인 후 격리, 나머지는 자동 격리로 정한다.
    auto_isolate: Optional[bool] = None

    @field_validator("ip")
    @classmethod
    def check_ip(cls, value):
        return _ipv4(value)

    @field_validator("mac")
    @classmethod
    def check_mac(cls, value):
        value = value.strip().lower().replace("-", ":")
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", value):
            raise ValueError("MAC 주소 형식이 아닙니다.")
        if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
            raise ValueError("장비 하나를 가리키는 MAC 주소가 아닙니다.")
        return value


class RuleReq(BaseModel):
    src_zone: Zone
    src_ip: Optional[str] = Field(default=None, max_length=15)
    dst_zone: Literal["mgmt", "server", "client", "device", "internet"]
    dst_ip: Optional[str] = Field(default=None, max_length=15)
    proto: Literal["tcp", "udp"]
    port: int = Field(ge=1, le=65535)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def check_ip(cls, value):
        return _ipv4(value) if value else None

    @model_validator(mode="after")
    def check_zones(self):
        if self.src_zone == self.dst_zone:
            raise ValueError("같은 구역 안의 통신은 게이트웨이를 지나지 않습니다. 스위치에서 막으세요.")
        return self


class IsolateReq(BaseModel):
    reason: str = Field(min_length=1, max_length=200)


class Seen(BaseModel):
    """게이트웨이가 랜에서 본 장비."""
    zone: Zone
    ip: str = Field(max_length=15)
    mac: str = Field(pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")

    @field_validator("ip")
    @classmethod
    def check_ip(cls, value):
        return _ipv4(value)


class GatewayStatus(BaseModel):
    applied: str = Field(pattern=r"^[0-9a-f]{0,16}$")
    error: str = Field(default="", max_length=500)
    skipped: List[str] = Field(default=[], max_length=20)
    dropped: int = Field(default=0, ge=0, lt=2 ** 63)
    # 이중화한 게이트웨이만 보낸다. active가 지금 통신을 맡은 쪽이다.
    role: Literal["", "active", "standby"] = ""
    # 가끔씩만 보낸다.
    seen: List[Seen] = Field(default=[], max_length=1000)


# 최소한의 업무 통신. 서버에서 인터넷으로 나가는 길은 일부러 열지 않는다 (자료 유출과 원격 조종 경로).
DEFAULT_RULES = [
    ("mgmt", "server", "tcp", 22), ("mgmt", "server", "tcp", 3389),
    ("client", "server", "tcp", 443), ("client", "server", "tcp", 53), ("client", "server", "udp", 53),
    ("client", "device", "tcp", 9100),
    ("client", "internet", "tcp", 80), ("client", "internet", "tcp", 443),
    ("mgmt", "internet", "tcp", 443),
]


def init_schema(conn: sqlite3.Connection):
    fresh = conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'network_rules'").fetchone() is None
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS network_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        zone TEXT NOT NULL,
        ip TEXT UNIQUE NOT NULL,
        mac TEXT UNIQUE NOT NULL,
        agent_id TEXT UNIQUE REFERENCES endpoints(agent_id),
        auto_isolate INTEGER NOT NULL,
        isolated_at INTEGER,
        isolated_by TEXT,
        isolated_reason TEXT,
        pending_reason TEXT
    );
    CREATE TABLE IF NOT EXISTS network_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        src_zone TEXT NOT NULL,
        src_ip TEXT,
        dst_zone TEXT NOT NULL,
        dst_ip TEXT,
        proto TEXT NOT NULL,
        port INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS network_gateways (
        gateway_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        token_hash TEXT UNIQUE NOT NULL,
        last_seen INTEGER,
        applied TEXT,
        error TEXT,
        skipped TEXT,
        dropped INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        role TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS network_clock (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        last_poll INTEGER NOT NULL,
        grace_until INTEGER NOT NULL,
        grace_from INTEGER NOT NULL
    );
    """)
    if "role" not in [c[1] for c in conn.execute("PRAGMA table_info(network_gateways)")]:
        conn.execute("ALTER TABLE network_gateways ADD COLUMN role TEXT NOT NULL DEFAULT ''")
    if fresh:
        conn.executemany("INSERT INTO network_rules (src_zone, dst_zone, proto, port) VALUES (?, ?, ?, ?)", DEFAULT_RULES)
    conn.commit()


# ---------------------------------------------------------------- 상태 판정

def tick(conn: sqlite3.Connection, now: int):
    """게이트웨이가 정책을 가져갈 때마다 부른다. 공백이 있었으면 장비들에게 다시 보고할 시간을 준다."""
    row = conn.execute("SELECT * FROM network_clock").fetchone()
    if row is None:
        conn.execute("INSERT INTO network_clock VALUES (1, ?, 0, 0)", (now,))
    elif now - row["last_poll"] > GAP_SECONDS:
        # 공백 직전에 정상이던 장비만 유예한다.
        conn.execute("UPDATE network_clock SET last_poll = ?, grace_until = ?, grace_from = ?",
                     (now, now + STALE_SECONDS, row["last_poll"] - STALE_SECONDS))
    else:
        conn.execute("UPDATE network_clock SET last_poll = ?", (now,))
    conn.commit()


def _devices(conn: sqlite3.Connection, now: int) -> List[dict]:
    clock = conn.execute("SELECT * FROM network_clock").fetchone()
    oldest = now - STALE_SECONDS
    if clock and now < clock["grace_until"]:
        oldest = min(oldest, clock["grace_from"])
    rows = conn.execute(
        "SELECT d.*, e.protected_at, e.last_ip, e.revoked FROM network_devices d LEFT JOIN endpoints e USING (agent_id) "
        "ORDER BY d.zone, d.id").fetchall()
    result = []
    for row in rows:
        d = dict(row)
        protected_at, last_ip, revoked = d.pop("protected_at"), d.pop("last_ip"), d.pop("revoked")
        if d["isolated_at"] is not None:
            d["state"], d["why"] = "isolated", d["isolated_reason"]
        elif d["agent_id"] is None:
            d["state"], d["why"] = "exempt", "백신을 설치할 수 없는 장비"
        elif revoked:
            d["state"], d["why"] = "unprotected", "백신 연결이 해지됨"
        elif protected_at is None or protected_at < oldest:
            d["state"], d["why"] = "unprotected", "실시간 감시 보고가 없음"
        elif last_ip != d["ip"]:
            d["state"], d["why"] = "unprotected", "등록한 주소가 아닌 곳에서 보고함"
        else:
            d["state"], d["why"] = "allowed", ""
        result.append(d)
    return result


def policy(conn: sqlite3.Connection, now: int) -> dict:
    """게이트웨이에 보낼 정책. 여기에 없는 장비는 관제 서버 말고는 통신하지 못한다."""
    body = {
        "devices": [{"zone": d["zone"], "ip": d["ip"], "mac": d["mac"]}
                    for d in _devices(conn, now) if d["state"] in ("allowed", "exempt")],
        "rules": [dict(r) for r in conn.execute(
            "SELECT src_zone, src_ip, dst_zone, dst_ip, proto, port FROM network_rules ORDER BY id")],
    }
    text = json.dumps(body, sort_keys=True)
    return {"version": hashlib.sha256(text.encode()).hexdigest()[:16], **body}


# ---------------------------------------------------------------- 장비와 격리

def add_device(conn: sqlite3.Connection, req: DeviceReq) -> int:
    if req.agent_id and not conn.execute(
            "SELECT 1 FROM endpoints WHERE agent_id = ? AND revoked = 0", (req.agent_id,)).fetchone():
        raise ValueError("사용 중인 백신 에이전트가 아닙니다.")
    auto = req.zone != "server" if req.auto_isolate is None else req.auto_isolate
    try:
        device_id = conn.execute(
            "INSERT INTO network_devices (name, zone, ip, mac, agent_id, auto_isolate) VALUES (?, ?, ?, ?, ?, ?)",
            (req.name, req.zone, req.ip, req.mac, req.agent_id or None, auto)).lastrowid
    except sqlite3.IntegrityError:
        raise ValueError("이미 등록한 주소, MAC 또는 에이전트입니다.")
    conn.commit()
    return device_id


def remove_device(conn: sqlite3.Connection, device_id: int) -> bool:
    changed = conn.execute("DELETE FROM network_devices WHERE id = ?", (device_id,)).rowcount
    conn.commit()
    return changed > 0


def isolate(conn: sqlite3.Connection, device_id: int, reason: str, by: str, now: int) -> bool:
    changed = conn.execute(
        "UPDATE network_devices SET isolated_at = ?, isolated_by = ?, isolated_reason = ?, pending_reason = NULL "
        "WHERE id = ? AND isolated_at IS NULL", (now, by, reason, device_id)).rowcount
    conn.commit()
    return changed > 0


def release(conn: sqlite3.Connection, device_id: int) -> bool:
    """격리를 풀거나, 격리 요청을 기각한다."""
    changed = conn.execute(
        "UPDATE network_devices SET isolated_at = NULL, isolated_by = NULL, isolated_reason = NULL, pending_reason = NULL "
        "WHERE id = ? AND (isolated_at IS NOT NULL OR pending_reason IS NOT NULL)", (device_id,)).rowcount
    conn.commit()
    return changed > 0


def needs_isolation(event: endpoints.AgentEvent) -> bool:
    """백신이 스스로 처리하지 못한 위협만 격리 대상이다."""
    return event.kind == "ransomware" or (event.severity == "malicious" and event.action != "quarantined")


def respond(conn: sqlite3.Connection, agent_id: str, events: List[endpoints.AgentEvent], now: int) -> Optional[dict]:
    """새로 받은 탐지 보고에 따라 격리하거나 승인을 요청한다."""
    threat = next((e for e in events if needs_isolation(e)), None)
    device = conn.execute(
        "SELECT id, auto_isolate, isolated_at FROM network_devices WHERE agent_id = ?", (agent_id,)).fetchone()
    if threat is None or device is None or device["isolated_at"] is not None:
        return None
    # 여러 보고가 동시에 와도 제한을 넘지 않도록 세는 일과 격리를 한 문장으로 처리한다.
    done = device["auto_isolate"] and conn.execute(
        "UPDATE network_devices SET isolated_at = ?, isolated_by = 'auto', isolated_reason = ?, pending_reason = NULL "
        "WHERE id = ? AND isolated_at IS NULL AND "
        "(SELECT COUNT(*) FROM network_devices WHERE isolated_by = 'auto' AND isolated_at > ?) < ?",
        (now, threat.rule, device["id"], now - AUTO_ISOLATE_WINDOW, AUTO_ISOLATE_LIMIT)).rowcount
    if not done:
        conn.execute("UPDATE network_devices SET pending_reason = ? WHERE id = ? AND isolated_at IS NULL",
                     (threat.rule, device["id"]))
    conn.commit()
    return {"device_id": device["id"], "action": "ISOLATED" if done else "APPROVAL_REQUESTED"}


# ---------------------------------------------------------------- 규칙과 게이트웨이

def add_rule(conn: sqlite3.Connection, req: RuleReq) -> int:
    rule_id = conn.execute(
        "INSERT INTO network_rules (src_zone, src_ip, dst_zone, dst_ip, proto, port) VALUES (?, ?, ?, ?, ?, ?)",
        (req.src_zone, req.src_ip, req.dst_zone, req.dst_ip, req.proto, req.port)).lastrowid
    conn.commit()
    return rule_id


def remove_rule(conn: sqlite3.Connection, rule_id: int) -> bool:
    changed = conn.execute("DELETE FROM network_rules WHERE id = ?", (rule_id,)).rowcount
    conn.commit()
    return changed > 0


def enroll_gateway(conn: sqlite3.Connection, name: str) -> dict:
    gateway_id, token = "gw-" + secrets.token_hex(6), secrets.token_urlsafe(32)
    conn.execute("INSERT INTO network_gateways (gateway_id, name, token_hash) VALUES (?, ?, ?)",
                 (gateway_id, name, endpoints.token_hash(token)))
    conn.commit()
    return {"gateway_id": gateway_id, "token": token}


def authenticate_gateway(conn: sqlite3.Connection, header: Optional[str]) -> Optional[str]:
    token = endpoints.bearer_token(header)
    row = token and conn.execute("SELECT gateway_id FROM network_gateways WHERE token_hash = ? AND revoked = 0",
                                 (endpoints.token_hash(token),)).fetchone()
    return row[0] if row else None


def revoke_gateway(conn: sqlite3.Connection, gateway_id: str) -> bool:
    changed = conn.execute("UPDATE network_gateways SET revoked = 1 WHERE gateway_id = ? AND revoked = 0",
                           (gateway_id,)).rowcount
    conn.commit()
    return changed > 0


def save_gateway_status(conn: sqlite3.Connection, gateway_id: str, status: GatewayStatus, now: int):
    conn.execute("UPDATE network_gateways SET last_seen = ?, applied = ?, error = ?, skipped = ?, dropped = ?, role = ? "
                 "WHERE gateway_id = ?",
                 (now, status.applied, status.error, "\n".join(s[:200] for s in status.skipped), status.dropped,
                  status.role, gateway_id))
    conn.commit()


def overview(conn: sqlite3.Connection, now: Optional[int] = None) -> dict:
    now = int(time.time()) if now is None else now
    return {
        "devices": _devices(conn, now),
        "rules": [dict(r) for r in conn.execute("SELECT * FROM network_rules ORDER BY id")],
        "gateways": [dict(r) for r in conn.execute(
            "SELECT gateway_id, name, last_seen, applied, error, skipped, dropped, role FROM network_gateways "
            "WHERE revoked = 0 ORDER BY rowid")],
        "policy_version": policy(conn, now)["version"],
        "now": now,
    }
