#!/usr/bin/env python3
"""Local capture of PayPlus sandbox callbacks for docs/payplus-sandbox-checklist.md (S1-S7).

Runs on the owner's own computer only. The gateway never stores a raw webhook body (Task 18); this
script keeps one on local disk so a sandbox callback can be compared with the assumed fixtures in
warden/m2m_store/tests/test_payplus_sandbox_fixtures.py.

For each POST it receives it:
  1. writes the raw body bytes to <out>/<stamp>.body, unchanged, and the ``hash``, ``user-agent`` and
     ``content-type`` headers plus the gateway's answer to <out>/<stamp>.json (files are mode 0600);
  2. forwards the same raw bytes, with only those three headers, to the gateway webhook URL, without
     parsing or re-encoding the JSON (the ``hash`` signature covers the exact bytes);
  3. answers PayPlus with the gateway's own status and body.

No API key or secret key is read, written or forwarded. A callback body can carry a buyer's name,
e-mail or masked card digits: keep the dumps local, and replace every such value before a capture
becomes a test fixture.

Usage (stdlib only):
  python scripts/payplus_capture.py \
      --target https://api.shadow-warden-ai.com/m2m-store/storefront/<slug>/webhooks/payplus
  cloudflared tunnel --url http://127.0.0.1:8787      # in a second terminal: a temporary https URL

Paste the tunnel URL into the PayPlus dashboard as the terminal's callback URL (System Settings).
The payment page's own callback is the gateway URL the store sets when it creates the page, so a
charge on that page goes to the gateway directly; the terminal callback is what reaches this script.
Dumps go to ~/payplus-captures unless --out names another folder outside the repository.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY = 1024 * 1024
FORWARDED = ("hash", "user-agent", "content-type")
IGNORED_IN_REPO = "payplus-captures"  # listed in .gitignore, the only folder name allowed inside the repo


def _repo_root() -> Path | None:
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             cwd=Path(__file__).resolve().parent, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(out.stdout.strip()).resolve() if out.returncode == 0 and out.stdout.strip() else None


def check_out_dir(out: Path) -> Path:
    """The dump folder, refused inside the repository unless it is the git-ignored payplus-captures."""
    out = out.expanduser().resolve()
    root = _repo_root()
    if root is not None and (out == root or root in out.parents):
        rel = out.relative_to(root)
        if not rel.parts or rel.parts[0] != IGNORED_IN_REPO:
            raise SystemExit(f"Refusing to write captures inside the repository ({out}). Use a folder "
                             f"outside it, or {root / IGNORED_IN_REPO}, which git ignores.")
    out.mkdir(parents=True, exist_ok=True)
    return out


def check_target(url: str) -> str:
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme not in ("https", "http") or (parts.scheme == "http" and not local) or not parts.hostname:
        raise SystemExit("--target must be an https URL (http only for 127.0.0.1 or localhost).")
    if parts.username or parts.password:
        raise SystemExit("--target must not carry a user name or password.")
    return url


def _write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def forward(target: str, raw: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes, str]:
    """POST the exact bytes on; the gateway's status, body and content type come back unchanged."""
    req = urllib.request.Request(target, data=raw, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_BODY), resp.headers.get("content-type", "application/json")
    except urllib.error.HTTPError as exc:  # a 4xx/5xx is an answer to pass back, not a failure here
        return exc.code, exc.read(MAX_BODY), exc.headers.get("content-type", "application/json")


def make_handler(target: str, out: Path, timeout: float) -> type[BaseHTTPRequestHandler]:
    class Capture(BaseHTTPRequestHandler):
        server_version = "payplus-capture"

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length < 0 or length > MAX_BODY:
                self.send_error(413, "Body too large")
                return
            raw = self.rfile.read(length)
            kept = {h: self.headers[h] for h in FORWARDED if self.headers.get(h) is not None}
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
            _write(out / f"{stamp}.body", raw)
            try:
                status, body, ctype = forward(target, raw, kept, timeout)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                status, body, ctype = 502, json.dumps({"capture_error": str(exc)[:200]}).encode(), "application/json"
            meta = {"received_at": stamp, "path": self.path, "headers": kept, "body_bytes": len(raw),
                    "forwarded_to": target, "upstream_status": status,
                    "upstream_body": body[:4000].decode("utf-8", "replace")}
            _write(out / f"{stamp}.json", json.dumps(meta, indent=2, ensure_ascii=False).encode())
            print(f"{stamp}  {len(raw)} bytes  -> {status}", flush=True)
            self.send_response(status)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self.send_error(405, "POST only")

        def log_message(self, fmt: str, *args: object) -> None:
            return  # one line per callback is printed by do_POST instead

    return Capture


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", required=True, help="the gateway's PayPlus webhook URL for the test store")
    ap.add_argument("--out", default=str(Path.home() / "payplus-captures"), help="dump folder (outside the repo)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args(argv)
    target, out = check_target(args.target), check_out_dir(Path(args.out))
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(target, out, args.timeout))
    print(f"Listening on http://127.0.0.1:{args.port}  ->  {target}\nDumps: {out}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
