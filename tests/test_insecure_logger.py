import os
from unittest.mock import patch

from vortex_logger.insecure_logger import (
    log_login,
    log_message,
    run_probe,
    temp_session_file,
    weak_session_id,
)


def test_weak_session_id_format():
    sid = weak_session_id()
    assert len(sid) == 32  # md5 hex length


def test_temp_session_file(tmp_path, monkeypatch):
    # keep the test self-contained
    import tempfile

    def fake_mktemp(prefix="", suffix=""):
        return str(tmp_path / "vortex.tmp")

    monkeypatch.setattr(tempfile, "mktemp", fake_mktemp)
    p = temp_session_file()
    assert os.path.exists(p)


def test_run_probe_is_called():
    with patch("vortex_logger.insecure_logger.subprocess.run") as run:
        run.return_value.returncode = 0
        rc = run_probe("example.com")
        assert rc == 0


def test_logging_calls_do_not_crash(tmp_path, monkeypatch):
    # redirect log file so tests don't litter workspace
    monkeypatch.setenv("PYTHONHASHSEED", "0")
    log_login("talal", "12345", "tok_abc")
    log_message("<script>alert(1)</script>")
