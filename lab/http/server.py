#!/usr/bin/env python3
"""Synthetic HTTP authentication lab server for Ophydra local testing only.

Implements:
- GET  /health  -> 200 "ok"
- GET  /basic   -> HTTP Basic auth
- GET  /login   -> query-string form auth
- POST /login   -> application/x-www-form-urlencoded form auth

The credentials below are intentionally synthetic lab fixtures and are not
valid anywhere else. Request logging is disabled because GET form paths can
contain credentials.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SYNTHETIC_USERS = {
    b"labuser": b"labpass",
    b"labadmin": b"labsecret",
}
MAX_BODY_BYTES = 4096


def credentials_match(username: str, password: str) -> bool:
    user = username.encode("utf-8", "surrogatepass")
    supplied = password.encode("utf-8", "surrogatepass")
    expected = SYNTHETIC_USERS.get(user, b"")
    password_ok = hmac.compare_digest(supplied, expected)
    return password_ok and user in SYNTHETIC_USERS


def parse_basic_header(header: str) -> tuple[str, str] | None:
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "basic":
        return None
    token = token.strip()
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    if ":" not in decoded:
        return None
    username, password = decoded.split(":", 1)
    return username, password


class LabRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "OphydraLabHTTP/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        # Never log GET-form query strings or Authorization headers.
        return

    def log_error(self, format: str, *args: object) -> None:
        return

    def _send(
        self,
        status: int,
        body: str,
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _check_form(self, values: dict[str, list[str]]) -> str:
        username = values.get("username", [""])[0]
        password = values.get("password", [""])[0]
        if credentials_match(username, password):
            return "Login succeeded\n"
        return "Login failed\n"

    def _handle_get(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send(200, "ok\n")
            return
        if parsed.path == "/":
            self._send(
                200,
                "Ophydra synthetic HTTP lab\nendpoints: /health /basic /login\n",
            )
            return
        if parsed.path == "/basic":
            header = self.headers.get("Authorization", "")
            parsed_basic = parse_basic_header(header)
            if parsed_basic is not None and credentials_match(*parsed_basic):
                self._send(200, "Basic auth accepted\n")
                return
            self._send(
                401,
                "Basic auth rejected\n",
                extra_headers={"WWW-Authenticate": 'Basic realm="ophydra-lab"'},
            )
            return
        if parsed.path == "/login":
            query = parse_qs(parsed.query, keep_blank_values=True)
            self._send(200, self._check_form(query))
            return
        self._send(404, "Not found\n")

    def do_GET(self) -> None:
        self._handle_get()

    def do_HEAD(self) -> None:
        self._handle_get()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/login":
            self._send(404, "Not found\n")
            return
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._send(411, "Content-Length required\n")
            return
        try:
            length = int(raw_length)
        except ValueError:
            self._send(400, "Invalid Content-Length\n")
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._send(413, "Request body too large\n")
            return
        body = self.rfile.read(length)
        try:
            decoded = body.decode("utf-8")
        except UnicodeDecodeError:
            self._send(400, "Invalid form encoding\n")
            return
        values = parse_qs(decoded, keep_blank_values=True)
        self._send(200, self._check_form(values))


class LabHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    port = int(os.environ.get("LAB_HTTP_PORT", "8080"))
    server = LabHTTPServer(("0.0.0.0", port), LabRequestHandler)
    print(f"Ophydra synthetic HTTP lab listening on 0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
