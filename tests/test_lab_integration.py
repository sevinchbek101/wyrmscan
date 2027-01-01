"""Haqiqiy testlab saytlariga qarshi integratsiya testlari (mock yo'q)."""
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

TRUTH = {t["name"]: t for t in json.loads((ROOT / "testlab" / "ground_truth.json").read_text())["targets"]}


@pytest.fixture(scope="module")
def lab():
    ports, procs = {}, []
    for name in ("webapp", "idor_admin", "clean"):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            ports[name] = s.getsockname()[1]
        procs.append(subprocess.Popen(
            [sys.executable, str(ROOT / "testlab" / "sites" / f"{name}.py"), str(ports[name])]))
    for port in ports.values():
        for _ in range(80):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
    yield ports
    for p in procs:
        p.terminate()
        p.wait(timeout=5)


def test_webapp_xss_and_lfi_found(lab):
    out = w.run_web_param_check("127.0.0.1", lab["webapp"])
    assert "[XSS] 'search'" in out and "[LFI] 'page'" in out


def test_idor_found_with_lab_accounts(lab):
    out = w.run_idor_check("127.0.0.1", lab["idor_admin"], accounts=TRUTH["idor_admin"]["accounts"])
    assert out.startswith("[IDOR]")


def test_admin_panel_and_default_creds_found(lab):
    out = w.run_admin_panel_check("127.0.0.1", lab["idor_admin"])
    assert "[ADMIN PANEL]" in out and "admin:admin" in out


def test_clean_site_has_no_vulnerabilities(lab):
    port = lab["clean"]
    accounts = TRUTH["idor_admin"]["accounts"]
    assert "[" not in w.run_web_param_check("127.0.0.1", port)
    assert "[" not in w.run_idor_check("127.0.0.1", port, accounts=accounts)
    # Ochiq login sahifasi xabar qilinishi mumkin, lekin standart parol emas
    assert "[DEFAULT CREDS]" not in w.run_admin_panel_check("127.0.0.1", port)
