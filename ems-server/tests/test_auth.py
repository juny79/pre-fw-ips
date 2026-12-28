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
    if auth.otp_nonce(conn, "admin") is None:
        enroll(conn, "first")
    conn.close()


def enroll(conn, nonce):
    assert auth.enroll_otp(conn, "admin", nonce, auth.otp_code(auth.otp_secret("admin", nonce), auth.otp_step()))


def otp(offset=0, nonce="first"):
    return auth.otp_code(auth.otp_secret("admin", nonce), auth.otp_step() + offset)


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """코드가 시험 도중에 바뀌지 않게 시각을 고정한다. clock["now"]를 바꾸면 시간이 흐른다."""
    now = {"now": 1_800_000_000}
    monkeypatch.setattr(auth, "otp_step", lambda: now["now"] // auth.OTP_STEP_SECONDS)
    return now


@pytest.fixture
def anon(monkeypatch):
    """임시 DB를 쓰는, 로그인하지 않은 클라이언트."""
    monkeypatch.setitem(ems.RUNTIME_STATE, "ips_enabled", True)
    auth._sessions.clear()
    auth._attempts.clear()
    with TestClient(ems.app, base_url=BASE) as client:
        yield client


@pytest.fixture
def admin(anon):
    save_password(PASSWORD)
    assert login(anon).status_code == 200
    return anon


def login(client, password=PASSWORD, username="admin", code=None, **kw):
    return client.post(LOGIN, json={"username": username, "password": password, "otp": otp() if code is None else code}, **kw)


def audit_actions():
    conn = ems.get_db()
    rows = conn.execute("SELECT action_type FROM audit_trails ORDER BY audit_id").fetchall()
    conn.close()
    return [r[0] for r in rows]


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


# ---------------------------------------------------------------------
# 2단계 인증
# ---------------------------------------------------------------------
def test_totp_matches_rfc6238_vectors():
    secret = b"12345678901234567890"
    for seconds, code in [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")]:
        assert auth.otp_code(secret, seconds // 30) == code


def test_password_alone_is_not_enough(anon):
    save_password(PASSWORD)
    without_code, wrong_code = login(anon, code=""), login(anon, code=otp(5))
    assert without_code.status_code == wrong_code.status_code == 401
    assert without_code.json() == wrong_code.json() == login(anon, "wrong-password").json()   # 비밀번호가 맞았는지 알려 주지 않는다
    assert anon.get(TELEMETRY).status_code == 401
    assert audit_actions()[-3:] == ["LOGIN_OTP_FAILED", "LOGIN_OTP_FAILED", "LOGIN_FAILED"]


def test_account_without_otp_cannot_log_in(anon):
    conn = ems.get_db()
    auth.set_password(conn, "admin", PASSWORD, "2026-01-01T00:00:00+09:00")
    conn.close()
    res = login(anon)
    assert res.status_code == 403 and "set-otp" in res.json()["detail"]
    assert login(anon, "wrong-password").status_code == 401   # 비밀번호를 모르면 등록 여부도 알 수 없다


@pytest.mark.parametrize("offset, status", [(-2, 401), (-1, 200), (0, 200), (1, 200), (2, 401)])
def test_only_nearby_codes_are_accepted(anon, offset, status):
    save_password(PASSWORD)
    assert login(anon, code=otp(offset)).status_code == status


def test_code_works_once(anon, clock):
    save_password(PASSWORD)
    code = otp()
    assert login(anon, code=code).status_code == 200
    assert login(anon, code=code).status_code == 401
    assert login(anon, code=otp(-1)).status_code == 401
    clock["now"] += auth.OTP_STEP_SECONDS
    assert login(anon).status_code == 200


def test_malformed_codes_are_rejected(anon):
    save_password(PASSWORD)
    for code in ["12345", "1234567", "abcdef", "１２３４５６"]:
        assert login(anon, code=code).status_code == 422


def test_code_guessing_is_locked_longer(anon, monkeypatch):
    save_password(PASSWORD)
    for _ in range(auth.MAX_FAILURES):
        assert login(anon, code=otp(5)).status_code == 401
    now = auth.time.monotonic()
    monkeypatch.setattr(auth.time, "monotonic", lambda: now + auth.LOCKOUT_SECONDS + 1)
    locked = login(anon)
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 600
    monkeypatch.setattr(auth.time, "monotonic", lambda: now + auth.OTP_LOCKOUT_SECONDS + 1)
    assert login(anon).status_code == 200


def test_new_enrollment_ends_sessions_and_old_codes(admin, clock):
    conn = ems.get_db()
    enroll(conn, "second")
    conn.close()
    assert admin.get(TELEMETRY).status_code == 401
    clock["now"] += auth.OTP_STEP_SECONDS
    assert login(admin).status_code == 401
    assert login(admin, code=otp(nonce="second")).status_code == 200


def test_database_does_not_reveal_the_secret(admin, monkeypatch, tmp_path):
    conn = ems.get_db()
    dump = "\n".join(conn.iterdump())
    conn.close()
    secret = auth.otp_secret("admin", "first")
    assert secret.hex() not in dump and auth.otp_key_text(secret) not in dump
    # 다른 키를 가진 서버에서는 같은 DB로도 다른 비밀이 나온다.
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "audit.key").write_text("ab" * 32)
    monkeypatch.setenv("EMS_DATA_DIR", str(tmp_path / "other"))
    assert auth.otp_secret("admin", "first") != secret


def test_old_database_is_upgraded():
    conn = ems.get_db()
    conn.execute("CREATE TABLE admin_users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, updated_at TEXT NOT NULL)")
    conn.execute("INSERT INTO admin_users VALUES ('admin', 'a$b', 'x')")
    auth.init_schema(conn)
    auth.init_schema(conn)
    assert auth.has_admin(conn) and auth.otp_nonce(conn, "admin") is None
    conn.close()


def answer(monkeypatch, codes):
    """명령줄에서 비밀번호와 코드를 입력하는 것을 흉내 낸다. 코드는 화면에 나온 키로 만든다."""
    import base64
    import getpass
    shown = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: shown.append(" ".join(map(str, a))))
    monkeypatch.setattr(getpass, "getpass", lambda prompt: PASSWORD)
    replies = iter(codes)

    def reply(prompt):
        key = next(line for line in shown if "이 키를 입력하세요" in line).split()[-1]
        return next(replies) or auth.otp_code(base64.b32decode(key), auth.otp_step())
    monkeypatch.setattr("builtins.input", reply)


def test_set_password_command_enrolls_otp(monkeypatch):
    answer(monkeypatch, ["000000", None])
    ems.set_password_command("admin")
    conn = ems.get_db()
    first = auth.otp_nonce(conn, "admin")
    assert first and audit_actions()[-1] == "OTP_ENROLLED"
    ems.set_password_command("admin")   # 비밀번호만 바꿀 때는 다시 묻지 않는다
    assert auth.otp_nonce(conn, "admin") == first
    conn.close()


def test_failed_enrollment_keeps_the_old_one(monkeypatch):
    save = ems.get_db()
    ems.init_db()
    auth.set_password(save, "admin", PASSWORD, "x")
    enroll(save, "first")
    answer(monkeypatch, ["000000", "x", "１"])
    with pytest.raises(SystemExit):
        ems.set_otp_command("admin")
    assert auth.otp_nonce(save, "admin") == "first"
    save.close()
    with pytest.raises(SystemExit):
        ems.set_otp_command("nobody")
