"""로그 보관소, 자산 목록, 사고 시간표 테스트."""

import hashlib
import os
import time

import pytest

import app as ems
import assets
import audit
import logvault
from test_auth import admin, anon  # noqa: F401  (fixture)
from test_endpoints import agent, event, send  # noqa: F401  (fixture)

NOW = int(time.time())
VERIFY = "/api/v1/logs/verify"


def record(n, message="hello", **changes):
    return {"record_id": hashlib.md5(str(n).encode()).hexdigest(), "occurred_at": NOW - 100 + n, "source": "journal",
            "program": "app", "severity": 6, "code": "", "message": message, **changes}


def push(client, headers, *records):
    return client.post("/api/v1/agent/logs", json={"records": list(records)}, headers=headers)


def items(client, **params):
    query = {"start": NOW - 3600, "end": NOW + 3600, **params}
    return client.get("/api/v1/timeline", params=query).json()["items"]


def change_db(sql, *args):
    with ems.open_logs() as logs:
        logs.execute(sql, args)
        logs.commit()


@pytest.fixture
def three(admin, agent):  # noqa: F811
    """묶음 3개, 로그 6개."""
    for n in range(3):
        assert push(admin, agent[1], record(2 * n), record(2 * n + 1)).json() == {"saved": 2}
    assert admin.get(VERIFY).json() == {"ok": True, "message": "묶음 3개, 로그 6개의 서명이 모두 맞습니다.", "batches": 3, "logs": 6}
    return admin


def test_same_log_is_saved_once(admin, agent):  # noqa: F811
    assert push(admin, agent[1], record(1), record(2)).json() == {"saved": 2}
    assert push(admin, agent[1], record(2), record(3), record(3)).json() == {"saved": 1}
    assert push(admin, agent[1], record(1)).json() == {"saved": 0}
    assert push(admin, agent[1]).json() == {"saved": 0}
    assert admin.get(VERIFY).json()["logs"] == 3


def test_only_agents_can_send_and_only_admins_can_read(admin, agent):  # noqa: F811
    assert push(admin, {}, record(1)).status_code == 401
    admin.cookies.clear()
    for path in ("/api/v1/timeline?start=0&end=1", VERIFY, "/api/v1/assets"):
        assert admin.get(path, headers=agent[1]).status_code == 401


@pytest.mark.parametrize("sql", [
    "UPDATE logs SET message = 'x' WHERE id = 3",
    "UPDATE logs SET occurred_at = 1 WHERE id = 1",
    "DELETE FROM logs WHERE id = 6",
    "DELETE FROM batches WHERE batch_id = 2",
    "UPDATE batches SET received_at = 1 WHERE batch_id = 3",
    "INSERT INTO logs SELECT 99, 77, agent_id, 'z', occurred_at, source, program, severity, code, message, tag FROM logs WHERE id = 1",
    "INSERT INTO logs SELECT 99, 2, agent_id, 'z', occurred_at, source, program, severity, code, message, tag FROM logs WHERE id = 1",
])
def test_any_change_is_found(three, sql):
    change_db(sql)
    assert three.get(VERIFY).json()["ok"] is False


@pytest.mark.parametrize("where", ["batch_id = 1", "batch_id = 3", "batch_id > 0"])
def test_removing_whole_batches_is_found(three, agent, where):  # noqa: F811
    """처음, 마지막, 전부를 깨끗하게 지워도 DB 밖의 기준점으로 알아낸다. 그 뒤 새 로그가 와도 흔적이 남는다."""
    change_db(f"DELETE FROM logs WHERE {where}")
    change_db(f"DELETE FROM batches WHERE {where}")
    assert three.get(VERIFY).json()["ok"] is False
    push(three, agent[1], record(50))
    assert three.get(VERIFY).json()["ok"] is False


def test_old_logs_are_purged_without_alarm(three, agent, monkeypatch):  # noqa: F811
    with ems.open_logs() as logs:
        assert logvault.purge(logs, NOW + 300 * logvault.DAY) == 0
        records = [logvault.LogRecord(**record(100))]
        assert logvault.append(logs, agent[0], records, NOW + 390 * logvault.DAY) == 1
        assert logvault.purge(logs, NOW + 401 * logvault.DAY) == 3
        assert logvault.verify(logs)["logs"] == 1
        assert logvault.purge(logs, NOW + 900 * logvault.DAY) == 1      # 모두 지워도 이어진다
        assert logvault.verify(logs)["ok"]
        logvault.append(logs, agent[0], [logvault.LogRecord(**record(101))], NOW + 900 * logvault.DAY)
        assert logvault.verify(logs)["logs"] == 1


def test_tampered_vault_is_not_purged(three):
    change_db("DELETE FROM batches WHERE batch_id = 3")
    with ems.open_logs() as logs:
        assert logvault.purge(logs, NOW + 900 * logvault.DAY) == 0


def test_moved_vault_can_be_accepted_but_forged_cannot(three, monkeypatch, tmp_path):
    with ems.open_logs() as logs:
        logvault.purge(logs, NOW)
        logs.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    os.rename(logvault.path_for(ems.DB_PATH), tmp_path / "moved.db")
    monkeypatch.setenv("EMS_LOG_DB", str(tmp_path / "moved.db"))
    assert three.get(VERIFY).json()["ok"] is False
    with ems.open_logs() as logs:
        logvault.accept_current(logs)
        assert logvault.verify(logs)["logs"] == 6
        logs.execute("UPDATE logs SET message = 'x' WHERE id = 1")
        logs.commit()
        with pytest.raises(ValueError):
            logvault.accept_current(logs)


def test_flooding_is_refused_but_not_lost(admin, agent, monkeypatch):  # noqa: F811
    monkeypatch.setattr(logvault, "DAILY_LIMIT", 2)
    assert push(admin, agent[1], record(1), record(2)).status_code == 200
    assert push(admin, agent[1], record(3)).status_code == 503
    monkeypatch.setattr(logvault, "DAILY_LIMIT", 100)
    monkeypatch.setattr(logvault, "MIN_FREE_BYTES", 1 << 62)
    assert push(admin, agent[1], record(3)).status_code == 503


@pytest.mark.parametrize("fields, tag", [
    ({"program": "sshd", "message": "Failed password for root from 1.2.3.4"}, "로그인 실패"),
    ({"program": "?sshd", "message": "Accepted password for root"}, ""),           # 이름을 꾸민 로그
    ({"program": "logger", "message": "Accepted password for root"}, ""),
    ({"source": "Security", "code": "1102", "message": ""}, "로그 삭제"),
    ({"source": "Security", "code": "4624", "message": "LogonType=10; IpAddress=1.2.3.4;"}, "로그인"),
    ({"source": "Security", "code": "4624", "message": "LogonType=3;"}, ""),
    ({"source": "Microsoft-Windows-PowerShell/Operational", "code": "4104", "severity": 4, "message": "MessageNumber=1; x"}, "의심 스크립트"),
    ({"source": "Microsoft-Windows-PowerShell/Operational", "code": "4104", "severity": 4, "message": "MessageNumber=2; x"}, ""),
    ({"source": "Microsoft-Windows-PowerShell/Operational", "code": "4104", "message": "MessageNumber=1; x"}, ""),
    ({"source": "Application", "code": "1102", "message": ""}, ""),
    ({"source": "pfw-av", "program": "pfw-av"}, "로그 초기화"),
])
def test_important_logs_are_marked(fields, tag):
    assert logvault.tag_of(logvault.LogRecord(**record(1, **fields))) == tag


def test_timeline_joins_everything_in_order(admin, agent):  # noqa: F811
    agent_id, headers = agent
    push(admin, headers, record(1, "Failed password for root from 1.2.3.4", program="sshd"), record(2, "100%_done"), record(3, "100 done"))
    send(admin, headers, event(1, occurred_at=NOW - 50, path="/var/www/shell.php"))
    shown = [(i["kind"], i["title"]) for i in items(admin, agent_id=agent_id)]
    assert shown == [("log", "로그인 실패"), ("detection", "악성 파일"), ("action", "ENDPOINT_ENROLL")]
    assert [i["host"] for i in items(admin, agent_id=agent_id)][:2] == ["회계팀 PC"] * 2
    # 전체 로그와 검색. %와 _는 글자 그대로 찾는다.
    assert len([i for i in items(admin, notable=False) if i["kind"] == "log"]) == 3
    assert [i["detail"] for i in items(admin, notable=False, q="100%_")] == ["journal app: 100%_done"]
    assert [i["kind"] for i in items(admin, q="shell.PHP")] == ["detection"]
    assert items(admin, start=0, end=1) == []


INVENTORY = {"os_name": "Ubuntu 24.04", "kernel": "6.8", "addresses": ["10.77.20.10"],
             "ports": [{"address": "0.0.0.0", "port": 443, "program": "nginx"}, {"address": "127.0.0.1", "port": 5432, "program": "postgres"}],
             "software": [{"name": "openssl", "version": "3.0.13"}, {"name": "nginx", "version": "1.24"}]}


def test_inventory_and_changes(admin, agent):  # noqa: F811
    def report(**changes):
        return admin.post("/api/v1/agent/inventory", json={**INVENTORY, **changes}, headers=agent[1]).json()["changes"]
    assert report() == 0 and report() == 0
    asset = admin.get("/api/v1/assets").json()["assets"][0]
    assert (asset["os_name"], asset["open_ports"], asset["software_count"]) == ("Ubuntu 24.04", [[443, "nginx"]], 2)
    assert admin.get("/api/v1/assets/software", params={"q": "SSL"}).json()["found"] == [
        {"asset": "회계팀 PC", "name": "openssl", "version": "3.0.13"}]
    # 새 포트(뒷문), 버전 변경, 제거, 설치. 켤 때마다 바뀌는 포트는 무시한다.
    assert report(ports=INVENTORY["ports"] + [{"address": "::", "port": 4444, "program": "nc"}, {"address": "::", "port": 50001, "program": "x"}],
                  software=[{"name": "openssl", "version": "3.0.14"}, {"name": "nmap", "version": "7"}]) == 4
    assert {(i["title"], i["detail"]) for i in items(admin) if i["kind"] == "asset"} == {
        ("포트 열림", "4444 (nc)"), ("프로그램 변경", "openssl 3.0.14"), ("프로그램 설치", "nmap 7"), ("프로그램 제거", "nginx 1.24")}


def test_gateway_finds_unregistered_devices(admin):  # noqa: F811
    token = admin.post("/api/v1/network/gateways", json={"name": "gw"}).json()["token"]
    printer = {"zone": "device", "ip": "10.77.40.10", "mac": "02:00:00:00:00:06"}
    admin.post("/api/v1/network/devices", json={"name": "프린터", **printer})

    def sync(*seen):
        return admin.post("/api/v1/gateway/sync", json={"applied": "", "seen": list(seen)}, headers={"Authorization": f"Bearer {token}"})
    hidden = {"zone": "server", "ip": "10.77.20.99", "mac": "02:00:00:00:00:99"}
    assert sync(printer, hidden, {**printer, "mac": "02:00:00:00:00:77"}).status_code == 200
    assert sync().status_code == 200
    found = {(d["ip"], d["mac"], d["ip_taken"]) for d in admin.get("/api/v1/assets").json()["unregistered"]}
    assert found == {("10.77.20.99", "02:00:00:00:00:99", 0), ("10.77.40.10", "02:00:00:00:00:77", 1)}
    assert "10.77.20.99" in [i["host"] for i in items(admin) if i["title"] == "처음 본 장비"]
    assert sync({**hidden, "mac": "<b>"}).status_code == 422


def test_seen_devices_are_limited(monkeypatch):
    ems.init_db()
    monkeypatch.setattr(assets, "MAX_SEEN", 3)
    conn = ems.get_db()
    seen = [ems.network.Seen(zone="client", ip=f"10.77.30.{n}", mac=f"02:00:00:00:00:{n:02x}") for n in range(1, 9)]
    assets.save_seen(conn, seen, NOW)
    assert len(assets.unregistered(conn)) == 3
    assets.save_seen(conn, [], NOW + assets.SEEN_KEEP + 1)
    assert assets.unregistered(conn) == []
    conn.close()


def test_log_key_is_not_the_audit_key():
    ems.init_db()
    assert audit.derive_secret("log-vault") != audit.derive_secret("other")
