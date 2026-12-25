"""엔드포인트 백신 에이전트 등록, 인증, 보고 테스트."""

import pytest

import app as ems
from test_auth import admin, anon  # noqa: F401  (fixture)

BEAT = {"hostname": "PC-1", "os": "windows", "agent_version": "0.1.0", "signature_version": 1}


def event(n=0, **changes):
    return {"event_id": f"{n:032x}", "occurred_at": 1798000000, "kind": "detection", "severity": "malicious",
            "rule": "PFW_Test_File", "description": "d", "path": "C:\\a.txt", "sha256": "0" * 64,
            "action": "quarantined", **changes}


@pytest.fixture
def agent(admin):  # noqa: F811
    body = admin.post("/api/v1/endpoints", json={"name": "회계팀 PC"}).json()
    return body["agent_id"], {"Authorization": f"Bearer {body['token']}"}


def send(client, headers, *events):
    return client.post("/api/v1/agent/events", json={"events": list(events)}, headers=headers)


def test_report_reaches_console_once(admin, agent):  # noqa: F811
    agent_id, headers = agent
    assert admin.post("/api/v1/agent/heartbeat", json=BEAT, headers=headers).status_code == 200
    assert send(admin, headers, event(1), event(2)).json() == {"saved": 2}
    assert send(admin, headers, event(2), event(3)).json() == {"saved": 1}
    data = admin.get("/api/v1/endpoints").json()
    assert (data["endpoints"][0]["agent_id"], data["endpoints"][0]["hostname"]) == (agent_id, "PC-1")
    assert [e["endpoint_name"] for e in data["events"]] == ["회계팀 PC"] * 3


def test_login_session_is_not_an_agent_token(admin):  # noqa: F811
    for headers in ({}, {"Authorization": "Bearer "}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic x"}):
        assert send(admin, headers, event()).status_code == 401


def test_agent_token_cannot_use_console(admin, agent):  # noqa: F811
    admin.cookies.clear()
    for method, path in (("GET", "/api/v1/endpoints"), ("POST", "/api/v1/endpoints"), ("GET", "/api/v1/alerts")):
        assert admin.request(method, path, headers=agent[1]).status_code == 401


def test_revoked_token_stops_working_but_events_remain(admin, agent):  # noqa: F811
    agent_id, headers = agent
    send(admin, headers, event(1))
    assert admin.delete(f"/api/v1/endpoints/{agent_id}").status_code == 200
    assert admin.delete(f"/api/v1/endpoints/{agent_id}").status_code == 404
    assert send(admin, headers, event(2)).status_code == 401
    assert len(admin.get("/api/v1/endpoints").json()["events"]) == 1


def test_token_is_not_stored_or_listed(admin, agent):  # noqa: F811
    token = agent[1]["Authorization"].split()[1]
    conn = ems.get_db()
    dump = "\n".join(conn.iterdump())
    conn.close()
    assert token not in dump and token not in admin.get("/api/v1/endpoints").text
    assert "회계팀 PC" not in admin.get("/api/v1/compliance/audits").text


@pytest.mark.parametrize("bad", [{"severity": "x"}, {"event_id": "<b>"}, {"path": "a" * 1025}, {"sha256": "zz"}])
def test_malformed_events_are_rejected(admin, agent, bad):  # noqa: F811
    assert send(admin, agent[1], event(**bad)).status_code == 422


def test_remote_access_requires_https(monkeypatch):
    for key in ("EMS_HOST", "EMS_TLS_CERT", "EMS_TLS_KEY", "EMS_PORT"):
        monkeypatch.delenv(key, raising=False)
    assert ems.server_options()["host"] == "127.0.0.1"
    monkeypatch.setenv("EMS_HOST", "0.0.0.0")
    with pytest.raises(SystemExit):
        ems.server_options()
    monkeypatch.setenv("EMS_TLS_CERT", "c.pem")
    with pytest.raises(SystemExit):
        ems.server_options()
    monkeypatch.setenv("EMS_TLS_KEY", "k.pem")
    assert ems.server_options()["ssl_certfile"] == "c.pem"
