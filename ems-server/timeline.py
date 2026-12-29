# -*- coding: utf-8 -*-
"""사고 시간표: 서버 로그, 백신 탐지, 자산 변경, 미등록 장비, 관제 서버의 조치를 시간순으로 합친다."""

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import List

import logvault

KST = timezone(timedelta(hours=9))


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, KST).isoformat()


def build(conn: sqlite3.Connection, logs: sqlite3.Connection, start: int, end: int, agent_id: str = "",
          text: str = "", notable: bool = True, limit: int = 500) -> dict:
    """오래된 것부터. 너무 많으면 최근 것만 남기고 truncated로 알린다."""
    names = {r[0]: r[1] for r in conn.execute("SELECT agent_id, name FROM endpoints")}
    one = " AND agent_id = ?" if agent_id else ""
    args = (start, end, agent_id) if agent_id else (start, end)
    more = limit + 1

    items: List[dict] = [
        {"at": r["occurred_at"], "kind": "log", "host": names.get(r["agent_id"], r["agent_id"]),
         "title": r["tag"] or r["program"] or r["source"],
         "detail": " ".join(filter(None, (r["source"], r["code"], r["program"] + ":" if r["program"] else "", r["message"]))),
         "received_at": r["received_at"]}
        for r in logvault.search(logs, start, end, agent_id, text, notable, more)]
    # 검색어는 로그에서는 DB가, 나머지에서는 아래의 _matches가 거른다.
    other = [
        {"at": r["occurred_at"], "kind": "detection", "host": names.get(r["agent_id"], r["agent_id"]),
         "title": "랜섬웨어 의심" if r["kind"] == "ransomware" else "악성 파일" if r["severity"] == "malicious" else "의심 파일",
         "detail": f"{r['rule']}: {r['path']} ({r['action']})"}
        for r in conn.execute(f"SELECT * FROM endpoint_events WHERE occurred_at BETWEEN ? AND ?{one} "
                              "ORDER BY occurred_at DESC LIMIT ?", (*args, more))]
    other += [
        {"at": r["found_at"], "kind": "asset", "host": names.get(r["agent_id"], r["agent_id"]), "title": r["kind"], "detail": r["detail"]}
        for r in conn.execute(f"SELECT * FROM asset_changes WHERE found_at BETWEEN ? AND ?{one} ORDER BY id DESC LIMIT ?",
                              (*args, more))]
    if agent_id:
        device = conn.execute("SELECT id FROM network_devices WHERE agent_id = ?", (agent_id,)).fetchone()
        targets = [agent_id] + ([f"device {device[0]}"] if device else [])
    else:
        targets = []
        other += [
            {"at": r["first_seen"], "kind": "network", "host": r["ip"], "title": "처음 본 장비", "detail": f"{r['mac']} ({r['zone']})"}
            for r in conn.execute("SELECT * FROM network_seen WHERE first_seen BETWEEN ? AND ? ORDER BY first_seen DESC LIMIT ?",
                                  (start, end, more))]
    marks = f" AND target_resource IN ({','.join('?' * len(targets))})" if targets else ""
    other += [
        {"at": int(datetime.fromisoformat(r["created_at"]).timestamp()), "kind": "action", "host": "관제 서버",
         "title": r["action_type"], "detail": f"{r['target_resource']} ({r['actor_role']}, {r['actor_ip']}, {r['result']})"}
        for r in conn.execute(f"SELECT * FROM audit_trails WHERE created_at >= ? AND created_at < ?{marks} "
                              "ORDER BY audit_id DESC LIMIT ?", (_iso(start), _iso(end + 1), *targets, more))]
    word = text.lower()
    items += [i for i in other if word in f"{i['title']} {i['detail']} {i['host']}".lower()]
    items.sort(key=lambda i: i["at"])
    return {"items": items[-limit:], "truncated": len(items) > limit}
