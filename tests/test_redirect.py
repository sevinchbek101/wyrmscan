"""Redirect qoidalari testi (faqat lokal test serverlar)."""
import json
import socket
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import wyrmscan as w  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_cert(tmp_dir: Path):
    cert, key = tmp_dir / "cert.pem", tmp_dir / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=127.0.0.1"],
        check=True, capture_output=True,
    )
    return cert, key


class Recorder:
    def __init__(self):
        self.hits = []


@pytest.fixture(scope="module")
def servers(tmp_path_factory):
    http_port, https_port, other_port = free_port(), free_port(), free_port()
    rec = {"http": Recorder(), "https": Recorder(), "other": Recorder()}
    state = {"redirect_to": f"https://127.0.0.1:{https_port}"}

    class HttpHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            rec["http"].hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", state["redirect_to"] + self.path)
            self.end_headers()

        def log_message(self, *a):
            pass

    class HttpsHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            rec["https"].hits.append(self.path)
            parsed = urlparse(self.path)
            if parsed.path == "/search":
                q = parse_qs(parsed.query).get("q", [""])[0]
                html = f"<html><body><p>Search results for: {q}</p></body></html>"
            elif parsed.path in ("", "/"):
                html = (
                    "<html><body><h1>https page</h1>"
                    f'<a href="https://127.0.0.1:{https_port}/search?q=hello">Search</a>'
                    "</body></html>"
                )
            else:
                html = "<html><body><h1>https page</h1></body></html>"
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    class OtherHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            rec["other"].hits.append(self.path)
            body = b"<html><body>other server</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    cert, key = make_cert(tmp_path_factory.mktemp("certs"))
    http_srv = ThreadingHTTPServer(("127.0.0.1", http_port), HttpHandler)
    https_srv = ThreadingHTTPServer(("127.0.0.1", https_port), HttpsHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
    other_srv = ThreadingHTTPServer(("127.0.0.1", other_port), OtherHandler)

    for srv in (http_srv, https_srv, other_srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    yield {
        "http": http_port, "https": https_port, "other": other_port,
        "rec": rec, "state": state,
    }
    for srv in (http_srv, https_srv, other_srv):
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def allowed(tmp_path, monkeypatch, servers):
    """targets.json ni vaqtinchalik fayl bilan almashtiramiz va port mosligini o'rnatamiz."""
    monkeypatch.setattr(w, "HTTP_TO_HTTPS_PORTS", {servers["http"]: servers["https"]})

    def set_allowed(entries):
        f = tmp_path / "targets.json"
        f.write_text(json.dumps({"allowed": entries}))
        monkeypatch.setattr(w, "TARGETS_FILE", f)

    set_allowed([f"127.0.0.1:{servers['http']}", f"127.0.0.1:{servers['https']}"])
    return set_allowed


def test_http80_to_https443_is_followed(allowed, servers):
    status, body, final_url = w._fetch(f"http://127.0.0.1:{servers['http']}/hello")
    assert status == 200
    assert "https page" in body
    assert final_url == f"https://127.0.0.1:{servers['https']}/hello"
    assert "/hello" in servers["rec"]["https"].hits


def test_redirect_blocked_when_https_port_not_allowed(allowed, servers):
    allowed([f"127.0.0.1:{servers['http']}"])
    before = len(servers["rec"]["https"].hits)
    status, body, _ = w._fetch(f"http://127.0.0.1:{servers['http']}/hello")
    assert status == w.REDIRECT_UNCHECKED
    assert body.startswith("redirect, tekshirilmadi:")
    assert len(servers["rec"]["https"].hits) == before


def test_redirect_to_other_host_is_blocked(allowed, servers):
    servers["state"]["redirect_to"] = f"http://localhost:{servers['other']}"
    try:
        status, body, _ = w._fetch(f"http://127.0.0.1:{servers['http']}/x")
        assert status == w.REDIRECT_UNCHECKED
        assert "tekshirilmadi" in body
        assert servers["rec"]["other"].hits == []
    finally:
        servers["state"]["redirect_to"] = f"https://127.0.0.1:{servers['https']}"


def test_redirect_to_other_port_on_same_host_is_blocked(allowed, servers):
    servers["state"]["redirect_to"] = f"http://127.0.0.1:{servers['other']}"
    try:
        status, body, _ = w._fetch(f"http://127.0.0.1:{servers['http']}/x")
        assert status == w.REDIRECT_UNCHECKED
        assert "tekshirilmadi" in body
        assert servers["rec"]["other"].hits == []
    finally:
        servers["state"]["redirect_to"] = f"https://127.0.0.1:{servers['https']}"


def test_web_param_check_reports_redirect_not_not_found(allowed, servers):
    allowed([f"127.0.0.1:{servers['http']}"])
    out = w.run_web_param_check("127.0.0.1", servers["http"], "http", "/")
    assert "redirect, tekshirilmadi" in out
    assert "topilmadi" not in out.lower()


def test_xss_on_full_https_link_after_redirect_is_found(allowed, servers):
    out = w.run_web_param_check("127.0.0.1", servers["http"], "http", "/")
    expected = f"https://127.0.0.1:{servers['https']}/search?q="
    assert "[XSS] 'q' parametri HTMLni escape qilmaydi:" in out
    assert expected in out
    assert any(
        hit.startswith("/search?q=") and "xss7f3a" in hit
        for hit in servers["rec"]["https"].hits
    )
