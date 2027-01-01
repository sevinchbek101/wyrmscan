#!/usr/bin/env python3
"""Zaif test sayt 2: IDOR (/profile?id=), ochiq admin panel, standart parol (admin:admin)."""
import sys
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# Ikki test akkaunti (faqat lokal laboratoriya uchun)
ACCOUNTS = {"alice": ("alice-pass", 1), "bob": ("bob-pass", 2)}
USERS = {
    1: {"username": "alice", "email": "alice@test.com", "note": "Alice shaxsiy eslatmasi"},
    2: {"username": "bob", "email": "bob@test.com", "note": "Bob shaxsiy eslatmasi"},
}
SESSIONS = {}  # sessiya id -> foydalanuvchi

HOME = """<!DOCTYPE html><html><head><title>Intranet Portal</title></head><body>
<h1>Intranet Portal</h1>
<ul>
  <li><a href="/login">Kirish</a></li>
  <li><a href="/profile?id=1">Mening profilim</a></li>
  <li><a href="/admin">Admin panel</a></li>
</ul>
</body></html>"""


def login_page(title, action):
    return (f'<html><body><h1>{title}</h1><form method="POST" action="{action}">'
            '<input name="username"><input name="password" type="password">'
            '<button name="login">Kirish</button></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def _user(self):
        morsel = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return SESSIONS.get(morsel.value) if morsel else None

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send(200, HOME)
        elif parsed.path == "/login":
            self._send(200, login_page("Kirish sahifasi", "/login"))
        elif parsed.path == "/admin":
            self._send(200, login_page("Admin panel login", "/admin"))
        elif parsed.path == "/admin/dashboard":
            if self._user() == "admin":
                self._send(200, "<html><body><h1>Boshqaruv</h1><p>Barcha foydalanuvchilar</p></body></html>")
            else:
                self._send(403, "<html><body>Access denied</body></html>")
        elif parsed.path == "/profile":
            if not self._user():
                self._send(403, "<html><body>Access denied</body></html>")
                return
            try:
                uid = int(parse_qs(parsed.query).get("id", ["0"])[0])
            except ValueError:
                uid = 0
            user = USERS.get(uid)
            if user:
                # ZAIF: IDOR - yozuv egasi tekshirilmaydi
                self._send(200, f"<html><body><h1>Profil: {user['username']}</h1>"
                                f"<p>Email: {user['email']}</p><p>{user['note']}</p></body></html>")
            else:
                self._send(404, "<html><body>Foydalanuvchi topilmadi</body></html>")
        else:
            self._send(404, "<html><body>Topilmadi</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
        path = urlparse(self.path).path
        name = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        if path == "/login" and name in ACCOUNTS and ACCOUNTS[name][0] == password:
            self._login(name, "/")
        elif path == "/admin" and name == "admin" and password == "admin":
            # ZAIF: standart parol
            self._login("admin", "/admin/dashboard")
        else:
            self._send(200, "<html><body>Kirish rad etildi</body></html>")

    def _login(self, name, location):
        sid = uuid.uuid4().hex
        SESSIONS[sid] = name
        self._send(302, "", {"Location": location, "Set-Cookie": f"session={sid}; Path=/; HttpOnly"})

    def _send(self, code, html, headers=None):
        data = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8082
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
