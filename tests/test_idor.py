"""IDOR tekshiruvi testi: ikki test akkaunti bilan, '@' belgisiga tayanmasdan."""
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import wyrmscan as w  # noqa: E402

USERS = {
    "alice": {"id": 1, "password": "alicepw", "note": "alice-secret-note"},
    "bob": {"id": 2, "password": "bobpw", "note": "bob-secret-note"},
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def idor_server():
    port = free_port()
    state = {"mode": "vulnerable"}

    class Handler(BaseHTTPRequestHandler):
        def _session_user(self):
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == "session" and value.startswith("token-"):
                    user = value[len("token-"):]
                    if user in USERS:
                        return user
            return None

        def _send(self, code, html, headers=None):
            data = html.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/":
                links = "".join(
                    f'<li><a href="/profile?id={u["id"]}">Profil {name}</a></li>'
                    for name, u in USERS.items()
                )
                self._send(200, f'<html><body><ul>{links}</ul></body></html>')
            elif parsed.path == "/login":
                self._send(200,
                           '<html><body><form method="POST" action="/login">'
                           '<input name="username"><input name="password" type="password">'
                           '<button name="login">Kirish</button></form></body></html>')
            elif parsed.path == "/profile":
                user = self._session_user()
                if not user:
                    self._send(403, "<html><body>Access denied</body></html>")
                    return
                uid = int(parse_qs(parsed.query).get("id", ["0"])[0] or 0)
                target = next((n for n, u in USERS.items() if u["id"] == uid), None)
                if target is None:
                    self._send(404, "<html><body>Not found</body></html>")
                    return
                if state["mode"] == "safe" and target != user:
                    self._send(403, "<html><body>Access denied</body></html>")
                    return
                u = USERS[target]
                self._send(200, f"<html><body><h1>Profil: {target}</h1>"
                                f"<p>Maxfiy eslatma: {u['note']}</p></body></html>")
            else:
                self._send(404, "<html><body>Not found</body></html>")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            form = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
            if urlparse(self.path).path != "/login":
                self._send(404, "<html><body>Not found</body></html>")
                return
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            if user in USERS and USERS[user]["password"] == pw:
                uid = USERS[user]["id"]
                self._send(302, "", {"Location": f"/profile?id={uid}",
                                     "Set-Cookie": f"session=token-{user}; Path=/"})
            else:
                self._send(200, "<html><body>Login failed: invalid credentials</body></html>")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"port": port, "state": state}
    srv.shutdown()
    srv.server_close()


ACCOUNTS = [
    {"username": "alice", "password": "alicepw"},
    {"username": "bob", "password": "bobpw"},
]


def test_idor_detected_with_two_accounts_and_no_at_sign(idor_server):
    idor_server["state"]["mode"] = "vulnerable"
    out = w.run_idor_check("127.0.0.1", idor_server["port"], "http", "", accounts=ACCOUNTS)
    assert "[IDOR]" in out
    assert "'id' parametri" in out
    assert "bob" in out
    assert "/profile?id=2" in out


def test_idor_not_reported_when_access_denied(idor_server):
    idor_server["state"]["mode"] = "safe"
    out = w.run_idor_check("127.0.0.1", idor_server["port"], "http", "", accounts=ACCOUNTS)
    assert "[IDOR]" not in out
    assert "topilmadi" in out


def test_idor_without_accounts_is_unconfirmed(idor_server, monkeypatch):
    monkeypatch.delenv("WYRMSCAN_IDOR_ACCOUNTS", raising=False)
    out = w.run_idor_check("127.0.0.1", idor_server["port"], "http", "")
    assert "tasdiqlanmagan" in out
    assert "[IDOR]" not in out


def test_idor_accounts_from_env(idor_server, monkeypatch):
    idor_server["state"]["mode"] = "vulnerable"
    monkeypatch.setenv("WYRMSCAN_IDOR_ACCOUNTS", json.dumps(ACCOUNTS))
    out = w.run_idor_check("127.0.0.1", idor_server["port"], "http", "")
    assert "[IDOR]" in out
    assert "tasdiqlanmagan" not in out


def test_idor_bad_credentials_are_unconfirmed(idor_server):
    bad = [{"username": "alice", "password": "wrong"}, {"username": "bob", "password": "bobpw"}]
    out = w.run_idor_check("127.0.0.1", idor_server["port"], "http", "", accounts=bad)
    assert "tasdiqlanmagan" in out
    assert "[IDOR]" not in out
