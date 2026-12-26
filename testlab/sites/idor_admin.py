#!/usr/bin/env python3
"""Zaif test sayt 2: IDOR (/profile?id=), ochiq admin panel, standart parol (admin:admin)."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

USERS = {
    1: {"username": "admin", "email": "admin@test.com", "note": "API token: ADMIN-SECRET-12345"},
    2: {"username": "user", "email": "user@test.com", "note": "Shaxsiy eslatma: parolim user123"},
    3: {"username": "boss", "email": "boss@test.com", "note": "Maxfiy loyiha hujjati"},
}

HOME = """<!DOCTYPE html><html><head><title>Intranet Portal</title></head><body>
<h1>Intranet Portal</h1>
<ul>
  <li><a href="/profile?id=1">Mening profilim</a></li>
  <li><a href="/profile?id=2">Hamkasb profili</a></li>
  <li><a href="/admin">Admin panel</a></li>
  <li><a href="/search?q=test">Qidiruv</a></li>
</ul>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        q = parse_qs(parsed.query)
        if parsed.path == "/profile":
            try:
                uid = int(q.get("id", ["0"])[0])
            except ValueError:
                uid = 0
            user = USERS.get(uid)
            if user:
                # ZAIF: IDOR - boshqa foydalanuvchi ma'lumoti ruxsatsiz ko'rinadi
                body = (f"<html><body><h1>Profil: {user['username']}</h1>"
                        f"<p>Email: {user['email']}</p><p>Eslatma: {user['note']}</p></body></html>")
            else:
                body = "<html><body><p>Foydalanuvchi topilmadi</p></body></html>"
        elif parsed.path == "/admin":
            body = ('<html><body><h1>Admin panel login</h1>'
                    '<form method="POST" action="/admin">'
                    '<input name="username"><input name="password" type="password">'
                    '<button name="login">Kirish</button></form></body></html>')
        elif parsed.path == "/":
            body = HOME
        else:
            body = "<html><body><p>Topilmadi</p></body></html>"
        self._send(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
        if urlparse(self.path).path == "/admin":
            u = form.get("username", [""])[0]
            p = form.get("password", [""])[0]
            if u == "admin" and p == "admin":
                body = "<html><body><h1>Admin panel</h1><p>Maxfiy boshqaruv: barcha foydalanuvchilar!</p></body></html>"
            else:
                body = "<html><body><p>Kirish rad etildi</p></body></html>"
        else:
            body = "<html><body><p>Topilmadi</p></body></html>"
        self._send(body)

    def _send(self, html):
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8082
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
