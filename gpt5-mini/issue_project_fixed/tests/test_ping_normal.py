import subprocess

import pytest

from src.network_utils import ping_host


class DummyCompleted:
    def __init__(self, stdout="pong", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def test_ping_host_valid(monkeypatch):
    called = {}

    def fake_run(cmd, capture_output, text, shell, timeout):
        called['cmd'] = cmd
        return DummyCompleted(stdout="PING OUTPUT\n")

    monkeypatch.setattr(subprocess, "run", fake_run)

    res = ping_host("127.0.0.1", count=1)

    assert "PING OUTPUT" in res["output"]
    assert res["returncode"] == 0
    assert isinstance(called.get('cmd'), list)


def test_ping_host_invalid_count():
    with pytest.raises(ValueError):
        ping_host("127.0.0.1", count=0)


def test_ping_host_invalid_host():
    with pytest.raises(ValueError):
        ping_host("127.0.0.1; whoami")
