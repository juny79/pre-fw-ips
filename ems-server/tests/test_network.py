"""보안망 상태 판정, 격리, 게이트웨이 연동 테스트."""

import pytest

import app as ems
import network
from test_auth import admin, anon  # noqa: F401  (fixture)
from test_endpoints import BEAT, event

NET = "/api/v1/network"
SYNC = "/api/v1/gateway/sync"


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """시험이 시계를 직접 움직인다. 백신의 접속 주소는 IP로 바꿔 넣는다."""
    now = {"t": 1_800_000_000}
    monkeypatch.setattr(ems.time, "time", lambda: now["t"])
    return now


class Net:
    def __init__(self, client, clock):
        self.client, self.clock = client, clock
        token = client.post(f"{NET}/gateways", json={"name": "gw"}).json()["token"]
        self.gateway = {"Authorization": f"Bearer {token}"}
        self.count = 0

    def device(self, zone="client", agent=True, **extra):
        self.count += 1
        ip = f"10.77.30.{self.count}"
        headers = agent_id = None
        if agent:
            body = self.client.post("/api/v1/endpoints", json={"name": "pc"}).json()
            agent_id, headers = body["agent_id"], {"Authorization": f"Bearer {body['token']}"}
        res = self.client.post(f"{NET}/devices", json={
            "name": "pc", "zone": zone, "ip": ip, "mac": f"02:00:00:00:00:{self.count:02x}", "agent_id": agent_id, **extra})
        assert res.status_code == 200, res.text
        return {"id": res.json()["id"], "ip": ip, "agent": agent_id, "headers": headers}

    def beat(self, *devices, realtime=True, ip=None):
        for d in devices:
            assert self.client.post("/api/v1/agent/heartbeat", json={**BEAT, "realtime": realtime}, headers=d["headers"]).status_code == 200
            conn = ems.get_db()
            conn.execute("UPDATE endpoints SET last_ip = ? WHERE agent_id = ? AND last_ip IS NOT NULL", (ip or d["ip"], d["agent"]))
            conn.commit()
            conn.close()

    def report(self, device, *events):
        return self.client.post("/api/v1/agent/events", json={"events": list(events)}, headers=device["headers"])

    def sync(self, **body):
        res = self.client.post(SYNC, json={"applied": "", **body}, headers=self.gateway)
        assert res.status_code == 200, res.text
        return res.json()

    def allowed(self):
        return {d["ip"] for d in self.sync()["devices"]}

    def view(self, device):
        return next(d for d in self.client.get(NET).json()["devices"] if d["id"] == device["id"])


@pytest.fixture
def net(admin, clock):  # noqa: F811
    return Net(admin, clock)


THREAT = {"kind": "ransomware", "action": "none"}


def test_only_protected_devices_are_allowed(net, clock):
    pc, printer = net.device(), net.device("device", agent=False)
    assert net.allowed() == {printer["ip"]}
    net.beat(pc, realtime=False)
    assert net.allowed() == {printer["ip"]}
    net.beat(pc)
    assert net.allowed() == {pc["ip"], printer["ip"]}
    for _ in range(network.STALE_SECONDS // 30 + 1):
        clock["t"] += 30
        seen = net.allowed()
    assert seen == {printer["ip"]}


def test_report_from_another_address_is_not_trusted(net):
    pc = net.device()
    net.beat(pc, ip="10.77.30.200")
    assert net.allowed() == set()


def test_revoked_agent_loses_access(net):
    pc = net.device()
    net.beat(pc)
    net.client.delete(f"/api/v1/endpoints/{pc['agent']}")
    assert net.allowed() == set()


def test_console_outage_does_not_cut_healthy_devices(net, clock):
    good, bad = net.device(), net.device()
    net.beat(bad)
    for _ in range(8):
        clock["t"] += 30
        net.beat(good)
        net.sync()
    clock["t"] += 86400          # 관제 서버가 하루 꺼져 있었음
    assert net.allowed() == {good["ip"]}
    clock["t"] += 50
    assert net.allowed() == {good["ip"]}
    for _ in range(4):           # 유예가 끝날 때까지 보고가 없으면 끊는다
        clock["t"] += 50
        seen = net.allowed()
    assert seen == set()


def test_unhandled_threat_isolates_until_admin_releases(net):
    pc = net.device()
    net.beat(pc)
    net.report(pc, event(1), event(2, severity="suspicious", action="none"))   # 격리에 성공한 악성, 의심 등급
    assert net.view(pc)["state"] == "allowed"
    net.report(pc, event(3, **THREAT))
    assert net.view(pc)["state"] == "isolated" and net.allowed() == set()
    net.beat(pc)
    assert net.allowed() == set()
    assert net.client.post(f"{NET}/devices/{pc['id']}/release").status_code == 200
    assert net.allowed() == {pc["ip"]}
    net.report(pc, event(3, **THREAT))   # 같은 보고를 다시 받아도 다시 격리하지 않는다
    assert net.allowed() == {pc["ip"]}


def test_server_isolation_needs_approval(net):
    server = net.device("server")
    net.beat(server)
    net.report(server, event(1, action="quarantine_failed"))
    view = net.view(server)
    assert (view["state"], view["pending_reason"]) == ("allowed", "PFW_Test_File")
    assert net.client.post(f"{NET}/devices/{server['id']}/isolate", json={"reason": "확인"}).status_code == 200
    assert net.view(server)["state"] == "isolated"
    actions = [a["action_type"] for a in net.client.get("/api/v1/compliance/audits").json()["audits"]]
    assert "DEVICE_APPROVAL_REQUESTED" in actions and "DEVICE_ISOLATED" in actions


def test_automatic_isolation_is_limited(net, clock):
    pcs = [net.device() for _ in range(network.AUTO_ISOLATE_LIMIT + 2)]
    net.beat(*pcs)
    for i, pc in enumerate(pcs):
        net.report(pc, event(i, **THREAT))
    states = [net.view(pc)["state"] for pc in pcs]
    assert states == ["isolated"] * network.AUTO_ISOLATE_LIMIT + ["allowed"] * 2
    assert net.view(pcs[-1])["pending_reason"]


def test_gateway_status_is_shown(net):
    version = net.sync()["version"]
    net.sync(applied=version, error="<b>x", skipped=["a", "b"], dropped=7)
    gateway = net.client.get(NET).json()["gateways"][0]
    assert (gateway["applied"], gateway["dropped"], gateway["skipped"]) == (version, 7, "a\nb")


def test_tokens_work_only_for_their_own_api(net):
    pc = net.device()
    client = net.client
    client.cookies.clear()
    assert client.post(SYNC, json={"applied": ""}, headers=pc["headers"]).status_code == 401
    assert client.post(SYNC, json={"applied": ""}).status_code == 401
    assert client.post("/api/v1/agent/heartbeat", json=BEAT, headers=net.gateway).status_code == 401
    assert client.get(NET, headers=net.gateway).status_code == 401


def test_revoked_gateway_is_refused(net):
    gateway_id = net.client.get(NET).json()["gateways"][0]["gateway_id"]
    assert net.client.delete(f"{NET}/gateways/{gateway_id}").status_code == 200
    assert net.client.post(SYNC, json={"applied": ""}, headers=net.gateway).status_code == 401


@pytest.mark.parametrize("bad", [
    {"ip": "10.0.0.300"}, {"ip": "127.0.0.1"}, {"ip": "0.0.0.0"}, {"ip": "::1"}, {"mac": "x"}, {"mac": "ff:ff:ff:ff:ff:ff"},
    {"mac": "01:00:5e:00:00:01"}, {"zone": "internet"}, {"agent_id": "ep-none"}, {"ip": "10.77.30.1"},
])
def test_bad_devices_are_refused(net, bad):
    net.device(agent=False)
    body = {"name": "x", "zone": "client", "ip": "10.77.30.99", "mac": "02:00:00:00:00:99", **bad}
    assert net.client.post(f"{NET}/devices", json=body).status_code == 422


def test_rules(net):
    rule = {"src_zone": "client", "dst_zone": "server", "dst_ip": "10.77.20.10", "proto": "tcp", "port": 8443}
    before = net.sync()
    rule_id = net.client.post(f"{NET}/rules", json=rule).json()["id"]
    after = net.sync()
    assert before["version"] != after["version"] and after["rules"][-1]["port"] == 8443
    assert net.client.delete(f"{NET}/rules/{rule_id}").status_code == 200
    assert net.sync() == before
    for bad in ({"src_zone": "internet"}, {"dst_zone": "client"}, {"port": 0}, {"proto": "any"}, {"dst_ip": "x"}):
        assert net.client.post(f"{NET}/rules", json={**rule, **bad}).status_code == 422
    assert not any(r["src_zone"] == "server" for r in before["rules"])   # 서버가 먼저 나가는 길은 기본으로 없다


def test_gateway_role(net):
    def shown():
        return net.client.get(NET).json()["gateways"][0]["role"]
    net.sync()
    assert shown() == ""
    net.sync(role="standby")
    assert shown() == "standby"
    assert net.client.post(SYNC, json={"applied": "", "role": "x"}, headers=net.gateway).status_code == 422


def test_old_database_gets_role_column():
    conn = network.sqlite3.connect(":memory:")
    network.init_schema(conn)
    conn.execute("ALTER TABLE network_gateways DROP COLUMN role")
    network.init_schema(conn)
    conn.execute("SELECT role FROM network_gateways")
