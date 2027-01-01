"""Zaifligi yo'q toza sayt testi: topilmalar soni 0 bo'lishi kerak."""
import importlib.util
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import wyrmscan as w  # noqa: E402

_spec = importlib.util.spec_from_file_location("eval_agent", ROOT / "testlab" / "eval_agent.py")
eval_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(eval_agent)

CLEAN_SITE = ROOT / "testlab" / "sites" / "clean.py"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def clean_port():
    port = free_port()
    proc = subprocess.Popen([sys.executable, str(CLEAN_SITE), str(port)])
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            with socket.socket() as s:
                s.settimeout(0.5)
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        else:
            raise RuntimeError("clean sayt ishga tushmadi")
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def _findings(out: str):
    return [line for line in out.splitlines() if line.strip().startswith("[")]


def test_clean_site_web_param_check_has_no_findings(clean_port):
    out = w.run_web_param_check("127.0.0.1", clean_port, "http", "/")
    assert _findings(out) == []


def test_clean_site_idor_check_has_no_findings(clean_port):
    accounts = [{"username": "a", "password": "a"}, {"username": "b", "password": "b"}]
    out = w.run_idor_check("127.0.0.1", clean_port, "http", "/", accounts=accounts)
    assert _findings(out) == []


def test_clean_site_admin_check_has_no_findings(clean_port):
    out = w.run_admin_panel_check("127.0.0.1", clean_port, "http", "/")
    # Ochiq login sahifasi ma'lumot sifatida chiqadi, lekin boshqa topilma bo'lmasligi kerak
    assert [x for x in _findings(out) if not x.startswith("[ADMIN PANEL]")] == []


def test_clean_site_ground_truth_has_zero_findings(clean_port):
    truth = json.loads((ROOT / "testlab" / "ground_truth.json").read_text())
    clean = next(t for t in truth["targets"] if t["name"] == "clean")
    assert clean["expected"] == []
    assert clean["target"] == "localhost:8083"
    findings = eval_agent.extract_findings("[]")
    ev = eval_agent.evaluate_findings(findings, clean["expected"])
    assert len(findings) == 0
    assert ev["found"] == 0
    assert ev["fp"] == 0
