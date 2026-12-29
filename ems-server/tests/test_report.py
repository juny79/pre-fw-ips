"""점검 보고서 테스트."""

import time
from datetime import date

import pytest

import app as ems
import report
from test_auth import admin, anon  # noqa: F401  (fixture)
from test_endpoints import agent, event, send  # noqa: F401  (fixture)
from test_logs import change_db, push, record

NOW = int(time.time())


def make(client, **changes):
    return client.post("/api/v1/report", json={"start": NOW - 30 * 86400, "end": NOW + 3600, **changes})


def inventory(client, headers, os_name="Ubuntu 24.04.1 LTS", ports=()):
    body = {"os_name": os_name, "kernel": "k", "addresses": ["10.0.0.1"], "software": [{"name": "nginx", "version": "1"}],
            "ports": [{"address": a, "port": p, "program": "x"} for a, p in ports]}
    assert client.post("/api/v1/agent/inventory", json=body, headers=headers).status_code == 200


def failures(count, address="203.0.113.9", start=0):
    return [record(start + n, f"Failed password for root from {address} port 1 ssh2", program="sshd") for n in range(count)]


def test_quiet_server_is_not_called_safe(admin, agent):  # noqa: F811
    push(admin, agent[1], record(1))
    inventory(admin, agent[1], ports=[("0.0.0.0", 443), ("127.0.0.1", 3306)])
    page = make(admin, customer="가나 상사").text
    assert "가나 상사" in page and "문제를 찾지 못했습니다" in page and "침해가 없었다는 뜻은 아닙니다" in page
    assert "게이트웨이가 없어" in page and "예시 보고서" not in page
    assert "1일 / 1일" in page and "REPORT_CREATE" in admin.get("/api/v1/compliance/audits").text


def test_guessed_password_is_urgent(admin, agent):  # noqa: F811
    login = record(50, "Accepted password for root from 203.0.113.9 port 1 ssh2", program="sshd")
    push(admin, agent[1], *failures(9), login)
    assert "여러 번 실패한 뒤" not in make(admin).text
    push(admin, agent[1], *failures(1, start=20))
    page = make(admin).text
    assert "여러 번 실패한 뒤 로그인 성공" in page and "203.0.113.9에서 10번 실패한 뒤" in page


def test_success_from_another_address_or_before_failures_is_not_linked(admin, agent):  # noqa: F811
    push(admin, agent[1], record(0, "Accepted password for a from 203.0.113.9 port 1", program="sshd"),
         *failures(20, start=1), record(60, "Accepted password for a from 10.0.0.2 port 1", program="sshd"))
    assert "여러 번 실패한 뒤" not in make(admin).text


def test_account_name_cannot_fake_the_address(admin, agent):  # noqa: F811
    fake = [record(n, "Failed password for invalid user x from 10.0.0.2 port 1 from 203.0.113.9 port 1 ssh2", program="sshd")
            for n in range(12)]
    push(admin, agent[1], *fake, record(60, "Accepted password for a from 10.0.0.2 port 1 ssh2", program="sshd"))
    assert "여러 번 실패한 뒤" not in make(admin).text


def test_windows_logons_are_linked_by_address(admin, agent):  # noqa: F811
    bad = [record(n, "TargetUserName=a; LogonType=10; IpAddress=203.0.113.9; IpPort=0;", source="Security", code="4625") for n in range(10)]
    good = record(20, "TargetUserName=a; LogonType=10; IpAddress=203.0.113.9; IpPort=0;", source="Security", code="4624")
    push(admin, agent[1], *bad, good)
    assert "여러 번 실패한 뒤" in make(admin).text


def test_old_system_and_open_ports(admin, agent):  # noqa: F811
    push(admin, agent[1], record(1))
    inventory(admin, agent[1], "Ubuntu 18.04.6 LTS", [("0.0.0.0", 23), ("::", 3306), ("127.0.0.1", 6379)])
    page = make(admin).text
    assert "2023-05-31에 무료 지원이 끝났습니다" in page and "23번(Telnet)" in page and "3306번" in page
    assert "6379번" not in page


@pytest.mark.parametrize("name,today,title", [
    ("Microsoft Windows Server 2016 Standard", date(2026, 12, 29), "곧 보안 업데이트가 끝나는 운영체제"),
    ("Microsoft Windows Server 2016 Standard", date(2027, 1, 13), "보안 업데이트가 끝난 운영체제"),
    ("Microsoft Windows Server 2016 Standard", date(2026, 9, 1), None),
    ("Microsoft Windows 10 Enterprise LTSC 2021", date(2026, 12, 29), None),
    ("CentOS Stream 9", date(2026, 12, 29), None),
    ("CentOS Linux 7 (Core)", date(2026, 12, 29), "보안 업데이트가 끝난 운영체제"),
])
def test_support_dates(name, today, title):
    now = int(time.mktime(today.timetuple())) + 43200
    host = {"name": "s", "last_log_at": now, "collected_at": now, "os_name": name, "open_ports": []}
    assert [f["title"] for f in report._asset_findings(host, now)] == ([title] if title else [])


def test_missing_and_stopped_logs(admin, agent):  # noqa: F811
    assert "로그가 보관되지 않음" in make(admin).text
    push(admin, agent[1], record(1))
    assert "로그가 끊김" not in make(admin).text
    host = {"name": "s", "last_log_at": NOW - 90000, "collected_at": None, "os_name": None, "open_ports": []}
    assert report._asset_findings(host, NOW)[0]["title"] == "로그가 끊김"


def test_tampering_and_detections(admin, agent):  # noqa: F811
    push(admin, agent[1], record(1), record(2, source="Security", code="1102"))
    send(admin, agent[1], {**event(1), "occurred_at": NOW}, {**event(2), "occurred_at": NOW, "kind": "ransomware"})
    page = make(admin).text
    assert "로그 삭제 흔적" in page and "악성 파일" in page and "랜섬웨어 의심" in page and "이상 발견" not in page
    change_db("UPDATE logs SET message = 'x' WHERE id = 1")
    page = make(admin).text
    assert "이상 발견" in page and page.index("위변조 검사 실패") < page.index("악성 파일")


def test_names_are_escaped_and_raw_logs_stay_inside(admin):  # noqa: F811
    body = admin.post("/api/v1/endpoints", json={"name": "<script>x</script>"}).json()
    headers = {"Authorization": f"Bearer {body['token']}"}
    push(admin, headers, record(1, "secret-user : COMMAND=/bin/mysql -psecret", program="sudo"))
    inventory(admin, headers, "<img src=x>")
    page = make(admin, customer="<b>회사</b>").text
    assert "<script" not in page and "<img" not in page and "<b>회사" not in page
    assert "secret" not in page and "관리자 명령" in page


@pytest.mark.parametrize("period", [{"end": NOW - 40 * 86400}, {"start": NOW - 500 * 86400}, {"start": NOW + 600}, {"customer": "a" * 101}])
def test_bad_period_is_rejected(admin, period):  # noqa: F811
    assert make(admin, **period).status_code == 422


def test_report_needs_login(admin, agent):  # noqa: F811
    admin.cookies.clear()
    assert make(admin).status_code == 401
    assert admin.post("/api/v1/report", json={"start": 0, "end": 1}, headers=agent[1]).status_code == 401
