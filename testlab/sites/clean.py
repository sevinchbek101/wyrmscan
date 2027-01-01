#!/usr/bin/env python3
"""Zaifligi yo'q toza test sayt: formalar, parametrlar va admin panel yo'q."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PAGES = {
    "/": '<html><body><h1>Toza sayt</h1><p>Bu oddiy sahifa.</p>'
         '<a href="/about">Biz haqimizda</a></body></html>',
    "/about": '<html><body><h1>Biz haqimizda</h1><p>Sayt haqida ma\'lumot.</p>'
              '<a href="/">Bosh sahifa</a></body></html>',
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        html = PAGES.get(path)
        if html is None:
            self._send(404, "<html><body><p>Not found</p></body></html>")
            return
        self._send(200, html)

    def _send(self, code, html):
        data = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8083
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
