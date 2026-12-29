# -*- coding: utf-8 -*-
"""
자산 목록: 에이전트가 보낸 운영체제, 설치 프로그램, 열린 포트와 게이트웨이가 망에서 본 장비를 모은다.

- 사람이 적는 목록은 실제와 달라진다. 여기에는 장비가 직접 보고한 값만 넣는다.
- 게이트웨이가 본 장비 중 등록하지 않은 것은 따로 보여 준다. 잊힌 서버와 몰래 꽂은 장비를 찾기 위해서다.
- 새로 열린 포트와 설치된 프로그램은 변경 기록으로 남겨 사고 시간표에 함께 표시한다.
"""

import ipaddress
import json
import sqlite3
from typing import List

from pydantic import BaseModel, Field

MAX_CHANGES = 200          # 한 번의 보고에서 남길 변경 수
MAX_SEEN = 5000            # 가짜 주소를 쏟아부어 DB를 채우지 못하게 한다
SEEN_KEEP = 90 * 86400
EPHEMERAL = 49152          # 이 위의 포트는 켤 때마다 바뀌므로 변경으로 보지 않는다


class Port(BaseModel):
    address: str = Field(max_length=64)
    port: int = Field(ge=1, le=65535)
    program: str = Field(max_length=128)


class Software(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(max_length=128)


class Inventory(BaseModel):
    os_name: str = Field(max_length=128)
    kernel: str = Field(max_length=128)
    addresses: List[str] = Field(max_length=64)
    ports: List[Port] = Field(max_length=2000)
    software: List[Software] = Field(max_length=10000)


def init_schema(conn: sqlite3.Connection):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS asset_inventory (
        agent_id TEXT PRIMARY KEY REFERENCES endpoints(agent_id),
        collected_at INTEGER NOT NULL,
        os_name TEXT NOT NULL,
        kernel TEXT NOT NULL,
        addresses TEXT NOT NULL,
        ports TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS asset_software (
        agent_id TEXT NOT NULL REFERENCES endpoints(agent_id),
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        PRIMARY KEY (agent_id, name, version)
    );
    CREATE TABLE IF NOT EXISTS asset_changes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT NOT NULL REFERENCES endpoints(agent_id),
        found_at INTEGER NOT NULL,
        kind TEXT NOT NULL,
        detail TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS asset_changes_time ON asset_changes (found_at);
    CREATE TABLE IF NOT EXISTS network_seen (
        ip TEXT NOT NULL,
        mac TEXT NOT NULL,
        zone TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY (ip, mac)
    );
    """)
    conn.commit()


def _exposed(address: str) -> bool:
    try:
        return not ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return True


def _changes(old_ports, new_ports, old_software, new_software) -> List[tuple]:
    def ports(items):
        return {(p["port"], p["program"]) for p in items if p["exposed"] and p["port"] < EPHEMERAL}
    before, after = ports(old_ports), ports(new_ports)
    result = [("포트 열림", f"{port} ({program or '알 수 없음'})") for port, program in sorted(after - before)]
    result += [("포트 닫힘", f"{port} ({program or '알 수 없음'})") for port, program in sorted(before - after)]
    names_before, names_after = {n for n, _ in old_software}, {n for n, _ in new_software}
    for name, version in sorted(new_software - old_software):
        result.append(("프로그램 변경" if name in names_before else "프로그램 설치", f"{name} {version}"))
    result += [("프로그램 제거", f"{n} {v}") for n, v in sorted(old_software - new_software) if n not in names_after]
    return result


def save(conn: sqlite3.Connection, agent_id: str, inventory: Inventory, now: int) -> int:
    """목록을 새것으로 바꾸고 달라진 점을 남긴다. 첫 보고는 비교할 것이 없어 변경으로 보지 않는다."""
    ports = [{**p.model_dump(), "exposed": _exposed(p.address)} for p in inventory.ports]
    software = {(s.name, s.version) for s in inventory.software}
    old = conn.execute("SELECT ports FROM asset_inventory WHERE agent_id = ?", (agent_id,)).fetchone()
    changes = []
    if old:
        before = {tuple(r) for r in conn.execute("SELECT name, version FROM asset_software WHERE agent_id = ?", (agent_id,))}
        changes = _changes(json.loads(old["ports"]), ports, before, software)
    conn.executemany("INSERT INTO asset_changes (agent_id, found_at, kind, detail) VALUES (?, ?, ?, ?)",
                     [(agent_id, now, *c) for c in changes[:MAX_CHANGES]])
    if len(changes) > MAX_CHANGES:
        conn.execute("INSERT INTO asset_changes (agent_id, found_at, kind, detail) VALUES (?, ?, '변경 많음', ?)",
                     (agent_id, now, f"{len(changes) - MAX_CHANGES}건은 생략함"))
    conn.execute("INSERT OR REPLACE INTO asset_inventory VALUES (?, ?, ?, ?, ?, ?)",
                 (agent_id, now, inventory.os_name, inventory.kernel, json.dumps(inventory.addresses), json.dumps(ports)))
    conn.execute("DELETE FROM asset_software WHERE agent_id = ?", (agent_id,))
    conn.executemany("INSERT INTO asset_software VALUES (?, ?, ?)", [(agent_id, *s) for s in software])
    conn.commit()
    return len(changes)


def save_seen(conn: sqlite3.Connection, seen: list, now: int):
    """게이트웨이가 망에서 본 장비. 1분 안에 다시 본 것은 쓰지 않아 DB 부담을 줄인다."""
    conn.execute("DELETE FROM network_seen WHERE last_seen < ?", (now - SEEN_KEEP,))
    room = MAX_SEEN - conn.execute("SELECT COUNT(*) FROM network_seen").fetchone()[0]
    for s in seen:
        known = conn.execute("SELECT last_seen FROM network_seen WHERE ip = ? AND mac = ?", (s.ip, s.mac)).fetchone()
        if known is None and room > 0:
            conn.execute("INSERT INTO network_seen VALUES (?, ?, ?, ?, ?)", (s.ip, s.mac, s.zone, now, now))
            room -= 1
        elif known and known["last_seen"] < now - 60:
            conn.execute("UPDATE network_seen SET last_seen = ?, zone = ? WHERE ip = ? AND mac = ?", (now, s.zone, s.ip, s.mac))
    conn.commit()


def unregistered(conn: sqlite3.Connection) -> List[dict]:
    """등록하지 않은 장비. 등록한 주소를 다른 MAC이 쓰면 주소 도용일 수 있다."""
    return [dict(r) for r in conn.execute(
        "SELECT s.*, EXISTS (SELECT 1 FROM network_devices d WHERE d.ip = s.ip) AS ip_taken FROM network_seen s "
        "WHERE NOT EXISTS (SELECT 1 FROM network_devices d WHERE d.ip = s.ip AND d.mac = s.mac) "
        "ORDER BY s.last_seen DESC LIMIT 200")]


def overview(conn: sqlite3.Connection, last_logs: dict) -> dict:
    items = []
    for row in conn.execute(
            "SELECT e.agent_id, e.name, e.hostname, e.last_seen, i.collected_at, i.os_name, i.kernel, i.addresses, i.ports, "
            "(SELECT COUNT(*) FROM asset_software s WHERE s.agent_id = e.agent_id) AS software_count "
            "FROM endpoints e LEFT JOIN asset_inventory i USING (agent_id) WHERE e.revoked = 0 ORDER BY e.name"):
        item = dict(row)
        ports = json.loads(item.pop("ports") or "[]")
        item["addresses"] = json.loads(item["addresses"] or "[]")
        item["open_ports"] = sorted({(p["port"], p["program"]) for p in ports if p["exposed"] and p["port"] < EPHEMERAL})
        item["last_log_at"] = last_logs.get(item["agent_id"])
        items.append(item)
    return {"assets": items, "unregistered": unregistered(conn)}


def find_software(conn: sqlite3.Connection, text: str) -> List[dict]:
    """취약한 프로그램이 어느 장비에 있는지 찾는다."""
    like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return [dict(r) for r in conn.execute(
        "SELECT e.name AS asset, s.name, s.version FROM asset_software s JOIN endpoints e USING (agent_id) "
        "WHERE e.revoked = 0 AND s.name LIKE ? ESCAPE '\\' ORDER BY s.name, e.name LIMIT 500", (like,))]
