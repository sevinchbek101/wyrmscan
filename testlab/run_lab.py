#!/usr/bin/env python3
"""Barcha zaif test saytlarni ishga tushiradi.

Ishlatish:
    python3 run_lab.py          # 8081, 8082, 8443 portlarda ishga tushadi (Ctrl+C to'xtatadi)
"""
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SITES = [
    ("webapp (SQLi/XSS/LFI)", "sites/webapp.py", 8081),
    ("idor_admin (IDOR/admin)", "sites/idor_admin.py", 8082),
    ("clean (zaifliksiz)", "sites/clean.py", 8083),
    ("tls (self-signed)", "sites/tls_site.py", 8443),
]


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def port_in_use(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def main():
    procs = []
    for name, script, port in SITES:
        if port_in_use(port):
            print(f"[BAND] localhost:{port} allaqachon ishlayapti ({name}) - o'tkazib yuborildi.")
            continue
        p = subprocess.Popen([sys.executable, str(ROOT / script), str(port)])
        procs.append((name, port, p))
    for name, port, p in procs:
        ok = wait_port(port)
        print(f"[{'OK' if ok else 'XATO'}] {name} -> localhost:{port}")
    if not procs:
        print("\nBarcha portlar band. Avval eski test saytlarni to'xtating (Ctrl+C yoki pkill).")
        return
    print("\nTest saytlar ishlayapti. To'xtatish uchun Ctrl+C.")
    try:
        while any(p.poll() is None for _, _, p in procs):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for _, _, p in procs:
            if p.poll() is None:
                p.terminate()
        print("\nTo'xtatildi.")


if __name__ == "__main__":
    main()
