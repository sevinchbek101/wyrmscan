"""dirb va gobuster URL'dan query qismini olib tashlashi testi."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import wyrmscan as w  # noqa: E402


@pytest.fixture
def capture_cmd(monkeypatch):
    calls = []

    def fake_run(cmd, *a, **k):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(w.subprocess, "run", fake_run)
    return calls


def _url_arg(cmd):
    # dirb: ["timeout", "300", "dirb", URL, ...]
    # gobuster: ["timeout", "300", "gobuster", "dir", "-u", URL, ...]
    for i, part in enumerate(cmd):
        if part == "-u":
            return cmd[i + 1]
    return cmd[3]


def test_dirb_strips_query(capture_cmd):
    w.run_dirb("127.0.0.1", 8080, "http", "/shop/item.php?id=5&x=1")
    url = _url_arg(capture_cmd[0])
    assert "?" not in url
    assert url == "http://127.0.0.1:8080/shop/item.php"


def test_gobuster_strips_query(capture_cmd, monkeypatch):
    monkeypatch.setattr(w.os.path, "exists", lambda p: True)
    w.run_gobuster("127.0.0.1", 8080, "http", "/shop/item.php?id=5&x=1")
    url = _url_arg(capture_cmd[0])
    assert "?" not in url
    assert url == "http://127.0.0.1:8080/shop/item.php"


def test_strip_query_keeps_path_when_no_query():
    assert w._strip_query("http://example.com/dir/") == "http://example.com/dir/"
    assert w._strip_query("http://example.com/a/b?c=d") == "http://example.com/a/b"
