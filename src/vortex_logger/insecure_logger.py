"""
Vortex Logger (insecure v1)
Intentionally contains bad practices so SonarQube flags them.
DO NOT use in production.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import random
import subprocess
import tempfile
from dataclasses import dataclass

# ❌ hardcoded secret (Sonar: hardcoded credentials)
MASTER_KEY = "vortex-master-12345"

LOG_FILE = "logs.txt"
logging.basicConfig(filename=LOG_FILE, level=logging.INFO)


@dataclass
class Event:
    kind: str
    data: str


def set_world_writable() -> None:
    """❌ overly permissive file perms (mostly meaningful on POSIX)."""
    try:
        os.chmod(LOG_FILE, 0o666)
    except Exception:
        # ignore on platforms or FS that don't support this
        pass


def log_login(username: str, password: str, token: str) -> None:
    """❌ logs sensitive data in clear (Sonar: 'Sensitive data should not be logged')."""
    logging.info("User login: %s, password: %s, token: %s", username, password, token)


def log_message(raw: str) -> None:
    """❌ no sanitization of untrusted input before writing to logs."""
    logging.info("Message: %s", raw)


def run_probe(host: str) -> int:
    """❌ command executed with shell=True (Sonar: Command Injection)."""
    cmd = f"ping -n 1 {host}"  # '-n' for Windows
    return subprocess.run(cmd, shell=True).returncode  # noqa: S602


def temp_session_file() -> str:
    """❌ insecure tmp file creation (Sonar: 'mktemp is insecure')."""
    path = tempfile.mktemp(prefix="vortex_", suffix=".tmp")  # noqa: S5445
    with open(path, "w", encoding="utf-8") as f:
        f.write("session\n")
    return path


def weak_session_id() -> str:
    """❌ weak randomness + MD5 (Sonar: insecure hashing / randomness)."""
    data = f"{random.random()}:{MASTER_KEY}".encode()
    return hashlib.md5(data).hexdigest()  # noqa: S303


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vortex-logger", description="(insecure) Vortex Logger")
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--message", default="")
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args(argv)

    set_world_writable()
    log_login(args.user, args.password, args.token)
    log_message(args.message)
    run_probe(args.host)
    temp_session_file()
    sid = weak_session_id()
    logging.info("Session id: %s", sid)

    print(f"Vortex Logger wrote to {LOG_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
