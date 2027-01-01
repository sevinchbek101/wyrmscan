#!/usr/bin/env python3
"""Zaifligi yo'q toza test sayt: xavfsiz forma, raqamli id va rad etadigan admin login."""
import sys
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PAGES = {
    "/": '<html><body><h1>Toza sayt</h1><p>Bu oddiy sahifa.</p>'
         '<a href="/about">Biz haqimizda</a> <a href="/item?id=1">Mahsulot</a> '
         '<a href="/admin">Admin</a>'
         '<form method="GET" action="/search"><input name="q"></form></body></html>',
    "/about": '<html><body><h1>Biz haqimizda</h1><p>Sayt haqida ma\'lumot.</p>'
              '<a href="/">Bosh sahifa</a></body></html>',
}


ADMIN = ('<html><body><h1>Admin panel login</h1><form method="POST" action="/admin">'
         '<input name="username"><input name=password type=password></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        html = PAGES.get(parsed.path)
        if parsed.path == "/search":
            html = f"<html><body>Qidiruv: {escape(query.get('q', [''])[0])}</body></html>"
        elif parsed.path == "/item":
            number = query.get("id", [""])[0]
            if number in ("1", "2", "3"):
                html = f"<html><body><h1>Ochiq mahsulot {number}</h1></body></html>"
        elif parsed.path == "/admin":
            html = ADMIN
        if html is None:
            self._send(404, "<html><body><p>Not found</p></body></html>")
            return
        self._send(200, html)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        # Har qanday parol rad etiladi, lekin cookie beriladi
        self._send(200, "<html><body>Kirish rad etildi</body></html>", "session=anon; Path=/")

    def _send(self, code, html, cookie=None):
        data = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8083
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
