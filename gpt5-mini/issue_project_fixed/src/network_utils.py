"""Safe network utilities for pinging hosts.

This module provides a secure `ping_host` function that avoids shell
interpretation and validates input to prevent command injection.
"""
from __future__ import annotations

import platform
import re
import shlex
import subprocess
from typing import Dict

# Allow only letters, digits, dot and hyphen in hostnames/IPs (simple, strict)
_HOST_RE = re.compile(r"^[A-Za-z0-9\.-]+$")


def validate_host(host: str) -> None:
    """Validate the provided host string.

    Raises ValueError if the host contains disallowed characters.
    This defends against command injection vectors such as `;`, `|`, `&`,
    or spaces. We intentionally use a conservative whitelist.
    """
    if not isinstance(host, str) or not host:
        raise ValueError("Host must be a non-empty string")
    if not _HOST_RE.fullmatch(host):
        raise ValueError("Invalid host: contains disallowed characters")


def _build_ping_command(host: str, count: int) -> list:
    system = platform.system().lower()
    if system == "windows":
        flag = "-n"
    else:
        flag = "-c"
    return ["ping", flag, str(count), host]


def ping_host(host: str, count: int = 4, timeout: int = 10) -> Dict[str, object]:
    """Ping the given host securely and return a result dict.

    - Validates the `host` with a strict whitelist.
    - Uses `subprocess.run` without a shell to avoid shell interpretation.
    - Limits `count` to a reasonable range.
    """
    validate_host(host)

    try:
        count = int(count)
    except (TypeError, ValueError):
        raise ValueError("Count must be an integer")

    if not (1 <= count <= 20):
        raise ValueError("Count must be between 1 and 20")

    cmd = _build_ping_command(host, count)

    # subprocess.run with a list avoids shell=True and prevents injection
    try:
        completed = subprocess.run(
            cmd, capture_output=True, text=True, shell=False, timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        return {"output": "", "error": "timeout", "returncode": 1}

    output = (completed.stdout or "") + (completed.stderr or "")
    return {"output": output, "returncode": completed.returncode}
