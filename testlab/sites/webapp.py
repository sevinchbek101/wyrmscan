#!/usr/bin/env python3
"""Zaif test sayt 1: SQL injection (login), XSS (search), LFI (page)."""
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

CON = sqlite3.connect(":memory:", check_same_thread=False)
CON.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)")
CON.execute("INSERT INTO users (username, password, email) VALUES ('admin', 'admin123', 'admin@test.com')")
CON.execute("INSERT INTO users (username, password, email) VALUES ('user', 'user123', 'user@test.com')")
CON.commit()

PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Test Site - Vulnerable Demo</title></head>
<body>
<h1>Vulnerable Test Site</h1>
{message}
<div><h2>Login Form (SQL Injection)</h2>
<form method="POST">
  <input type="text" name="username" placeholder="Username"><br>
  <input type="password" name="password" placeholder="Password"><br>
  <button type="submit" name="login">Login</button>
</form></div>
<div><h2>Search (XSS)</h2>
<form method="GET"><input type="text" name="search" placeholder="Search..."><button type="submit">Search</button></form>
{search}
</div>
<div><h2>File Viewer (LFI)</h2>
<p><a href="?page=users.txt">View users database</a></p>
<p><a href="?page=index.php">View source code</a></p>
{file}
</div>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        message = ""
        if "login" in form or username or password:
            # ZAIF: string interpolation -> real SQL injection
            query = f"SELECT username FROM users WHERE username = '{username}' AND password = '{password}'"
            try:
                row = CON.execute(query).fetchone()
                if row:
                    message = f'<div class="success">Welcome, {row[0]}!</div>'
                else:
                    message = '<div class="error">Login failed!</div>'
            except Exception as e:
                message = f'<div class="error">SQL error: {e}</div>'
        self._send(PAGE.format(message=message, search="", file=""))

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        search = ""
        if "search" in q:
            # ZAIF: escape qilinmagan -> XSS
            search = f"<p>Search results for: {q['search'][0]}</p>"
        file_html = ""
        if "page" in q:
            try:
                with open(q["page"][0], "r", errors="ignore") as f:
                    file_html = f"<pre>{f.read()[:1000]}</pre>"
            except OSError:
                file_html = "<p>File not found</p>"
        self._send(PAGE.format(message="", search=search, file=file_html))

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
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
