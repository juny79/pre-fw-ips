import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as ems  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_data(tmp_path, monkeypatch):
    """모든 테스트가 실제 DB와 실제 서명 키 대신 임시 폴더를 쓰게 한다."""
    monkeypatch.setattr(ems, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("EMS_DATA_DIR", str(tmp_path / "keys"))
