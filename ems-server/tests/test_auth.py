"""로그인과 요청 출처 검사 테스트. 실행: python -m pytest ems-server/tests"""

import secrets

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import app as ems
import auth

BASE = "http://127.0.0.1:8090"
CONTROL = "/api/v1/architecture/control"
TELEMETRY = "/api/v1/architecture/telemetry"
LOGIN = "/api/v1/auth/login"
PASSWORD = secrets.token_urlsafe(16)


def save_password(password):
    conn = ems.get_db()
    auth.set_password(conn, "admin", password, "2026-01-01T00:00:00+09:00")
    conn.close()


@pytest.fixture
def anon(monkeypatch):
    """임시 DB를 쓰는, 로그인하지 않은 클라이언트."""
    monkeypatch.setitem(ems.RUNTIME_STATE, "ips_enabled", True)
    auth._sessions.clear()
    auth.reset_attempts()
    with TestClient(ems.app, base_url=BASE) as client:
        yield client


@pytest.fixture
def admin(anon):
    save_password(PASSWORD)
    assert login(anon).status_code == 200
    return anon


def login(client, password=PASSWORD, username="admin", **kw):
    return client.post(LOGIN, json={"username": username, "password": password}, **kw)


def test_every_route_requires_login(anon):
    checked = 0
    for route in ems.app.routes:
        if route.path in ems.PUBLIC_PATHS:
            continue
        for method in route.methods:
            assert anon.request(method, route.path).status_code == 401, f"{method} {route.path}"
            checked += 1
    assert checked >= len([r for r in ems.app.routes if isinstance(r, APIRoute)]) - len(ems.PUBLIC_PATHS)


def test_root_shows_login_page_until_logged_in(anon):
    assert 'id="login-form"' in anon.get("/").text
    save_password(PASSWORD)
    login(anon)
    page = anon.get("/")
    assert 'id="login-form"' not in page.text and "apiLogout()" in page.text
    assert page.headers["cache-control"] == "no-store"


def test_login_page_loads_no_external_resource(anon):
    assert "http://" not in anon.get("/").text and "https://" not in anon.get("/").text


def test_admin_can_control(admin):
    res = admin.post(CONTROL, json={"ips_enabled": False}, headers={"Origin": BASE})
    assert res.status_code == 200 and res.json()["runtime"]["ips_enabled"] is False


def test_session_cookie_flags(anon):
    save_password(PASSWORD)
    cookie = login(anon).headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://127.0.0.1:3000", "http://localhost:8090"])
def test_other_origins_cannot_change_state_even_with_session(admin, origin):
    res = admin.post(CONTROL, json={"ips_enabled": False}, headers={"Origin": origin})
    assert res.status_code == 403
    assert ems.RUNTIME_STATE["ips_enabled"] is True


def test_no_cors_headers(admin):
    res = admin.get(TELEMETRY, headers={"Origin": "https://evil.example"})
    assert not [h for h in res.headers if h.startswith("access-control-")]
    preflight = admin.options(CONTROL, headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert preflight.status_code == 403


def test_unknown_host_is_rejected(admin):
    assert admin.get(TELEMETRY, headers={"Host": "rebind.example:8090"}).status_code == 400


def test_no_account_means_no_login(anon):
    res = login(anon, "")
    assert res.status_code == 503 and "set-password" in res.json()["detail"]


def test_wrong_credentials(anon):
    save_password(PASSWORD)
    wrong_password, wrong_user = login(anon, "x" * 16), login(anon, username="nobody")
    assert wrong_password.status_code == wrong_user.status_code == 401
    assert wrong_password.json() == wrong_user.json()
    assert anon.get(TELEMETRY).status_code == 401


def test_lockout_after_repeated_failures(anon, monkeypatch):
    save_password(PASSWORD)
    for _ in range(auth.MAX_FAILURES):
        assert login(anon, "wrong-password").status_code == 401
    locked = login(anon)
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0
    now = auth.time.monotonic()
    monkeypatch.setattr(auth.time, "monotonic", lambda: now + auth.LOCKOUT_SECONDS + 1)
    assert login(anon).status_code == 200


def test_logout_invalidates_token(admin):
    token = admin.cookies[auth.SESSION_COOKIE]
    assert admin.post("/api/v1/auth/logout").status_code == 200
    admin.cookies.set(auth.SESSION_COOKIE, token)
    assert admin.get(TELEMETRY).status_code == 401


def test_session_expires(admin, monkeypatch):
    now = auth.time.monotonic()
    monkeypatch.setattr(auth.time, "monotonic", lambda: now + auth.SESSION_TTL_SECONDS + 1)
    assert admin.get(TELEMETRY).status_code == 401


def test_password_change_ends_old_sessions(admin):
    save_password(PASSWORD + "-new")
    assert admin.get(TELEMETRY).status_code == 401


def test_password_is_hashed_and_length_checked(admin):
    conn = ems.get_db()
    stored = conn.execute("SELECT password_hash FROM admin_users").fetchone()[0]
    assert PASSWORD not in stored
    with pytest.raises(ValueError):
        auth.set_password(conn, "admin", "short", "2026-01-01T00:00:00+09:00")
    conn.close()


def test_audit_log_records_logins_without_submitted_name(admin):
    login(admin, "wrong-password", username="<img src=x onerror=alert(1)>")
    audits = admin.get("/api/v1/compliance/audits").json()["audits"]
    assert [(a["action_type"], a["result"]) for a in audits[:2]] == [("LOGIN_FAILED", "FAILURE"), ("LOGIN", "SUCCESS")]
    assert "onerror" not in str(audits)


def test_audit_verify_endpoint_reports_tampering(admin):
    url = "/api/v1/compliance/audits/verify"
    assert admin.get(url).json()["ok"] is True
    conn = ems.get_db()
    conn.execute("UPDATE audit_trails SET detail_json = 'x' WHERE audit_id = 1")
    conn.commit()
    conn.close()
    assert admin.get(url).json()["ok"] is False
