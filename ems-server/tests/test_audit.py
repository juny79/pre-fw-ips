"""감사 로그 위변조 검사 테스트. 실행: python -m pytest ems-server/tests"""

import json
import os
import sqlite3
import threading

import pytest

import app as ems
import audit

NOW = "2026-01-01T00:00:00+09:00"


@pytest.fixture
def db():
    """시작 기록 1건과 일반 기록 3건이 있는 감사 로그."""
    ems.init_db()
    conn = ems.get_db()
    for i in range(3):
        audit.append(conn, NOW, "SYS_ADMIN", "TEST", f"target-{i}", "{}")
    yield conn
    conn.close()


def run(conn, sql, *args):
    conn.execute(sql, args)
    conn.commit()


def test_intact_log_passes(db):
    assert audit.verify(db) == {"ok": True, "checked": 4, "legacy": 0, "broken_id": None, "message": "기록 4건 확인"}


@pytest.mark.parametrize("column", [f for f in audit.FIELDS if f != "audit_id"] + ["kcmvp_hmac"])
def test_changing_any_column_is_detected(db, column):
    run(db, f"UPDATE audit_trails SET {column} = 'x' WHERE audit_id = 2")
    result = audit.verify(db)
    assert result["ok"] is False and result["broken_id"] == 2


@pytest.mark.parametrize("where", ["audit_id = 1", "audit_id = 2", "audit_id = 4", "audit_id >= 3", "1 = 1"])
def test_deleting_records_is_detected(db, where):
    run(db, f"DELETE FROM audit_trails WHERE {where}")
    assert audit.verify(db)["ok"] is False


def test_downgrading_signature_version_is_detected(db):
    run(db, "UPDATE audit_trails SET sig_ver = 1 WHERE audit_id = 1")
    assert audit.verify(db)["ok"] is False
    run(db, "UPDATE audit_trails SET sig_ver = 1")
    assert audit.verify(db)["ok"] is False


@pytest.mark.parametrize("where", ["audit_id = 4", "1 = 1"])
def test_new_records_and_restart_do_not_hide_deletion(db, where):
    run(db, f"DELETE FROM audit_trails WHERE {where}")
    ems.init_db()
    for _ in range(5):
        audit.append(db, NOW, "SYS_ADMIN", "TEST", "later", "{}")
    assert audit.verify(db)["ok"] is False


def test_deleting_whole_database_is_detected(db):
    db.close()
    os.remove(ems.DB_PATH)
    ems.init_db()
    conn = ems.get_db()
    assert audit.verify(conn)["ok"] is False
    audit.accept_current(conn, NOW)
    assert audit.verify(conn)["ok"] is True
    conn.close()


def test_accept_refuses_tampered_log(db):
    run(db, "UPDATE audit_trails SET detail_json = 'x' WHERE audit_id = 2")
    with pytest.raises(ValueError):
        audit.accept_current(db, NOW)


def test_missing_or_broken_anchor_is_reported(db):
    path = audit.anchor_path(db)
    with open(path, "w") as f:
        f.write("broken")
    assert audit.verify(db)["ok"] is False
    os.remove(path)
    assert audit.verify(db)["ok"] is False
    audit.append(db, NOW, "SYS_ADMIN", "TEST", "later", "{}")
    assert not os.path.exists(path)


def test_key_is_random_private_and_kept(db):
    with open(audit.key_path()) as f:
        key = f.read()
    assert len(bytes.fromhex(key)) == audit.KEY_BYTES
    if os.name == "posix":
        assert os.stat(audit.key_path()).st_mode & 0o077 == 0
    ems.init_db()
    with open(audit.key_path()) as f:
        assert f.read() == key


@pytest.mark.parametrize("damage", ["remove", "truncate"])
def test_lost_key_is_never_replaced(db, damage):
    if damage == "remove":
        os.remove(audit.key_path())
    else:
        open(audit.key_path(), "w").close()
    with pytest.raises(audit.AuditKeyError):
        ems.init_db()
    with pytest.raises(audit.AuditKeyError):
        audit.append(db, NOW, "SYS_ADMIN", "TEST", "x", "{}")


def test_old_database_is_upgraded_and_sealed():
    conn = sqlite3.connect(ems.DB_PATH)
    conn.execute("""CREATE TABLE audit_trails (audit_id INTEGER PRIMARY KEY AUTOINCREMENT, actor_role TEXT NOT NULL,
        actor_ip TEXT NOT NULL, action_type TEXT NOT NULL, target_resource TEXT NOT NULL, detail_json TEXT NOT NULL,
        result TEXT NOT NULL, kcmvp_hmac TEXT NOT NULL, created_at TEXT NOT NULL)""")
    for i in (1, 2):
        run(conn, "INSERT INTO audit_trails VALUES (?, 'A', 'ip', 'OLD', 't', '{}', 'SUCCESS', 'old', ?)", i, NOW)
    ems.init_db()
    result = audit.verify(conn)
    assert (result["ok"], result["checked"], result["legacy"]) == (True, 1, 2)
    first = conn.execute("SELECT detail_json FROM audit_trails WHERE sig_ver = 2").fetchone()[0]
    assert json.loads(first)["legacy_records"] == 2
    run(conn, "UPDATE audit_trails SET detail_json = 'x' WHERE audit_id = 1")
    assert audit.verify(conn)["ok"] is False
    conn.close()


def test_concurrent_records_keep_one_chain(db):
    errors = []

    def work():
        conn = ems.get_db()
        try:
            for _ in range(10):
                audit.append(conn, NOW, "SYS_ADMIN", "TEST", "parallel", "{}")
        except Exception as e:
            errors.append(e)
        finally:
            conn.close()

    threads = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    assert audit.verify(db)["checked"] == 84 and audit.verify(db)["ok"] is True


def test_verify_command_exit_codes(db, capsys):
    with pytest.raises(SystemExit) as ok:
        ems.audit_command(accept=False)
    assert not ok.value.code and "정상" in capsys.readouterr().out
    run(db, "DELETE FROM audit_trails WHERE audit_id = 4")
    with pytest.raises(SystemExit) as bad:
        ems.audit_command(accept=False)
    assert "이상 발견" in bad.value.code
