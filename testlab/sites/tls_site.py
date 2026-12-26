#!/usr/bin/env python3
"""Zaif test sayt 3: HTTPS, o'z-o'zidan imzolangan (self-signed) sertifikat."""
import os
import ssl
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CERT_DIR = "/tmp/wyrmscan-testlab-certs"
CERT = os.path.join(CERT_DIR, "cert.pem")
KEY = os.path.join(CERT_DIR, "key.pem")


def ensure_cert():
    if os.path.exists(CERT) and os.path.exists(KEY):
        return
    os.makedirs(CERT_DIR, exist_ok=True)
    # ZAIF: o'z-o'zidan imzolangan sertifikat, 365 kun, ochiq kalit
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", KEY, "-out", CERT, "-days", "365", "-subj", "/CN=localhost"
    ], check=True, capture_output=True)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        data = b"<html><body><h1>Secure Portal (self-signed)</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ensure_cert()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8443
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
