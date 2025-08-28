from pathlib import Path
from vortex_logger import secure_logger as s

def test_log_login_redacts_and_appends(tmp_path, monkeypatch):
    # send logs to a temp file
    monkeypatch.setattr(s, "LOG_PATH", tmp_path / "vortex.jsonl", raising=False)

    # call secure API (no password param anymore)
    s.log_login("talal", True)

    p = tmp_path / "vortex.jsonl"
    assert p.exists()
    text = p.read_text(encoding="utf-8")
    # sanity checks
    assert '"type": "login"' in text
    assert '"username": "talal"' in text
    # nothing that looks like a secret
    assert "password" not in text.lower()

def test_get_master_key_env(monkeypatch):
    monkeypatch.setenv("VORTEX_MASTER_KEY", "test-123")
    assert s.get_master_key() == "test-123"
