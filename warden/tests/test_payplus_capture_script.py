"""scripts/payplus_capture.py: local-only capture of PayPlus sandbox callbacks (prep-3)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import secrets
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("payplus_capture", ROOT / "scripts" / "payplus_capture.py")
cap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cap)


def _serve(handler) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_bytes_and_headers_are_kept_and_forwarded_unchanged_and_the_answer_comes_back(tmp_path):
    seen: dict = {}

    class Gateway(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["raw"] = self.rfile.read(int(self.headers["content-length"]))
            seen["headers"] = {k.lower(): v for k, v in self.headers.items()}
            body = b'{"received":true,"applied":false}'
            self.send_response(409)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            return

    gw, gw_url = _serve(Gateway)
    capsrv, cap_url = _serve(cap.make_handler(gw_url + "/m2m-store/storefront/shop/webhooks/payplus", tmp_path, 5))
    try:
        # Spaces and key order a JSON re-encode would change: the signature covers these exact bytes.
        raw = b'{"transaction_type": "Refund",  "transaction": {"uid":"tx-1", "amount": 30.00}}'
        sig = base64.b64encode(hmac.new(secrets.token_hex(16).encode(), raw, hashlib.sha256).digest()).decode()
        req = urllib.request.Request(cap_url + "/", data=raw, method="POST", headers={
            "hash": sig, "user-agent": "PayPlus", "content-type": "application/json",
            "x-api-key": "should-not-travel", "authorization": "should-not-travel"})
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=5)
        assert err.value.code == 409 and err.value.read() == b'{"received":true,"applied":false}'
    finally:
        capsrv.shutdown()
        gw.shutdown()
    assert seen["raw"] == raw
    assert seen["headers"]["hash"] == sig and seen["headers"]["user-agent"] == "PayPlus"
    assert "x-api-key" not in seen["headers"] and "authorization" not in seen["headers"]
    bodies, metas = sorted(tmp_path.glob("*.body")), sorted(tmp_path.glob("*.json"))
    assert len(bodies) == len(metas) == 1 and bodies[0].read_bytes() == raw
    meta = json.loads(metas[0].read_text(encoding="utf-8"))
    assert meta["upstream_status"] == 409 and set(meta["headers"]) <= {"hash", "user-agent", "content-type"}
    assert "should-not-travel" not in metas[0].read_text(encoding="utf-8")


def test_a_dump_folder_inside_the_repository_is_refused_unless_it_is_the_ignored_one(tmp_path):
    with pytest.raises(SystemExit):
        cap.check_out_dir(ROOT / "warden" / "captures-here")
    assert cap.check_out_dir(tmp_path / "x") == (tmp_path / "x").resolve()
    assert "payplus-captures/" in (ROOT / ".gitignore").read_text(encoding="utf-8")


@pytest.mark.parametrize("url", ["http://api.example.com/hook", "ftp://x/y", "https://u:p@api.example.com/h"])
def test_the_target_must_be_https_or_local(url):
    with pytest.raises(SystemExit):
        cap.check_target(url)


def test_a_redirect_is_passed_back_not_followed(tmp_path):
    hits: list[str] = []

    class Gateway(BaseHTTPRequestHandler):
        def do_POST(self):
            hits.append(self.path)
            self.rfile.read(int(self.headers["content-length"]))
            self.send_response(302)
            self.send_header("location", "/elsewhere")
            self.send_header("content-length", "0")
            self.end_headers()

        def do_GET(self):
            hits.append("GET " + self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            return

    gw, gw_url = _serve(Gateway)
    try:
        status, _, _ = cap.forward(gw_url + "/hook", b"{}", {"content-type": "application/json"}, 5)
    finally:
        gw.shutdown()
    assert status == 302 and hits == ["/hook"]


def test_a_chunked_or_lengthless_callback_is_refused_and_nothing_is_written(tmp_path):
    import http.client

    capsrv, cap_url = _serve(cap.make_handler("http://127.0.0.1:9/unused", tmp_path, 1))
    try:
        port = capsrv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/")
        conn.putheader("transfer-encoding", "chunked")
        conn.endheaders()
        conn.send(b"2\r\n{}\r\n0\r\n\r\n")
        assert conn.getresponse().status == 411
        conn.close()
    finally:
        capsrv.shutdown()
    assert list(tmp_path.iterdir()) == []


def test_the_repository_is_known_without_git():
    assert cap._repo_root() == ROOT


def test_a_body_that_cannot_be_saved_is_not_forwarded(tmp_path, monkeypatch):
    sent: list[bytes] = []
    monkeypatch.setattr(cap, "forward", lambda *a, **k: sent.append(a[1]) or (200, b"{}", "application/json"))

    def broken(path, data):
        raise OSError("disk full")

    monkeypatch.setattr(cap, "_write", broken)
    capsrv, cap_url = _serve(cap.make_handler("http://127.0.0.1:9/unused", tmp_path, 1))
    try:
        req = urllib.request.Request(cap_url + "/", data=b"{}", method="POST", headers={"content-type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=5)
    finally:
        capsrv.shutdown()
    assert err.value.code == 500 and sent == []
