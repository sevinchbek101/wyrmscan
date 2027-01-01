"""Standart parol tekshiruvi testi: faqat aniq kirish belgisida xabar beradi."""
import socket
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import wyrmscan as w  # noqa: E402

LOGIN_PAGE = (
    '<html><body><h1>Admin panel login</h1>'
    '<form method="POST" action="/admin">'
    '<input name="username"><input name="password" type="password">'
    '<button name="login">Kirish</button></form></body></html>'
)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def admin_server():
    port = free_port()
    state = {"mode": "real"}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, html, headers=None):
            data = html.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _logged_in(self):
            return "session=ok" in self.headers.get("Cookie", "")

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/admin":
                self._send(200, LOGIN_PAGE)
            elif parsed.path == "/admin/panel":
                if not self._logged_in():
                    self._send(403, "<html><body>Access denied</body></html>")
                else:
                    self._send(200, "<html><body><h1>Admin panel</h1>"
                                    "<a href='/logout'>Chiqish</a></body></html>")
            else:
                self._send(404, "<html><body>Not found</body></html>")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            form = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
            if urlparse(self.path).path != "/admin":
                self._send(404, "<html><body>Not found</body></html>")
                return
            user = form.get("username", [""])[0]
            pw = form.get("password", [""])[0]
            mode = state["mode"]
            if mode == "token_page":
                # Sessiya yo'q, faqat tasodifiy tokenli sahifa
                self._send(200, f"<html><body>Random token: {uuid.uuid4().hex}</body></html>")
                return
            if mode == "cookie_only":
                # Cookie o'rnatiladi, lekin himoyalangan sahifa ochilmaydi (login formasi qoladi)
                self._send(200, LOGIN_PAGE,
                           {"Set-Cookie": f"session=bad-{uuid.uuid4().hex}; Path=/"})
                return
            if user == "admin" and pw == "admin":
                self._send(302, "", {"Location": "/admin/panel",
                                     "Set-Cookie": "session=ok; Path=/"})
            else:
                self._send(200, "<html><body>Kirish rad etildi</body></html>")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"port": port, "state": state}
    srv.shutdown()
    srv.server_close()


def test_default_creds_reported_when_session_and_protected_page_open(admin_server):
    admin_server["state"]["mode"] = "real"
    out = w.run_admin_panel_check("127.0.0.1", admin_server["port"], "http", "/admin")
    assert "[ADMIN PANEL]" in out
    assert "[DEFAULT CREDS]" in out
    assert "admin:admin" in out


def test_random_token_page_is_not_a_finding(admin_server):
    admin_server["state"]["mode"] = "token_page"
    out = w.run_admin_panel_check("127.0.0.1", admin_server["port"], "http", "/admin")
    assert "[DEFAULT CREDS]" not in out


def test_cookie_without_protected_page_is_not_a_finding(admin_server):
    admin_server["state"]["mode"] = "cookie_only"
    out = w.run_admin_panel_check("127.0.0.1", admin_server["port"], "http", "/admin")
    assert "[DEFAULT CREDS]" not in out
