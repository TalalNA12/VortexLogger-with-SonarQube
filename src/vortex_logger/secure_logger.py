from __future__ import annotations
import json
import os
import re
import time
from pathlib import Path

# One JSON object per line → easy to parse/grep
LOG_PATH = Path("logs") / "vortex.jsonl"
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

# Secrets/PII to redact
_SECRET_KEYS = re.compile(r"(?i)(password|passwd|secret|apikey|api_key|token|credential|otp)")

def get_master_key() -> str:
    """
    Secrets must come from the environment, not the codebase.
    """
    key = os.getenv("VORTEX_MASTER_KEY")
    if not key:
        raise RuntimeError("VORTEX_MASTER_KEY is not set")
    return key

def sanitize(value: str) -> str:
    """Redact obvious secrets & normalize whitespace."""
    if not isinstance(value, str):
        return str(value)
    if _SECRET_KEYS.search(value):
        return "[REDACTED]"
    # remove control chars that can break logs
    return re.sub(r"[\r\n\t]", " ", value)

def _write_event(event: dict) -> None:
    # Append with UTF-8, create if missing
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    # Best-effort, cross-platform restrictive perms (won’t hurt on Windows)
    try:
        os.chmod(LOG_PATH, 0o600)
    except Exception:
        pass

# ---- public API -------------------------------------------------------------

def log_login(username: str, ok: bool) -> None:
    """
    Secure login logging: NO raw password parameter here.
    """
    event = {
        "ts": int(time.time() * 1000),
        "type": "login",
        "username": sanitize(username),
        "success": bool(ok),
    }
    _write_event(event)
