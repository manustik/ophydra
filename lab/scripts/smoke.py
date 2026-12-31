#!/usr/bin/env python3
"""Smoke-test the local Ophydra HTTP/SSH/FTP lab services.

Only talks to the loopback lab ports. Synthetic fixtures only.
"""

from __future__ import annotations

import argparse
import base64
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request


def call(
    url: str,
    *,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    request = urllib.request.Request(
        url,
        data=data,
        headers=headers or {},
        method="POST" if data is not None else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def expect(condition: bool, label: str, detail: str = "") -> None:
    if not condition:
        raise AssertionError(f"{label}: {detail}")
    print(f"PASS {label}")


def basic_header(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def check_http(base: str) -> None:
    status, body = call(f"{base}/health")
    expect(status == 200 and body.strip() == "ok", "GET /health")

    status, _ = call(f"{base}/basic")
    expect(status == 401, "GET /basic unauthenticated -> 401")

    status, body = call(f"{base}/basic", headers=basic_header("labuser", "wrong"))
    expect(status == 401 and "rejected" in body, "GET /basic invalid -> 401")

    status, body = call(
        f"{base}/basic", headers=basic_header("labuser", "labpass")
    )
    expect(status == 200 and "accepted" in body, "GET /basic valid -> 200")

    query = urllib.parse.urlencode({"username": "labuser", "password": "wrong"})
    status, body = call(f"{base}/login?{query}")
    expect(status == 200 and "Login failed" in body, "GET /login invalid")

    query = urllib.parse.urlencode({"username": "labuser", "password": "labpass"})
    status, body = call(f"{base}/login?{query}")
    expect(status == 200 and "Login succeeded" in body, "GET /login valid")

    form = urllib.parse.urlencode(
        {"username": "labuser", "password": "wrong"}
    ).encode()
    status, body = call(
        f"{base}/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    expect(status == 200 and "Login failed" in body, "POST /login invalid")

    form = urllib.parse.urlencode(
        {"username": "labadmin", "password": "labsecret"}
    ).encode()
    status, body = call(
        f"{base}/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    expect(status == 200 and "Login succeeded" in body, "POST /login valid")


def check_ssh(host: str, port: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(5)
            banner = connection.recv(256).decode("ascii", "replace")
    except OSError as error:
        raise AssertionError(f"SSH connect failed: {error}") from error
    expect(banner.startswith("SSH-2.0-"), "SSH banner", banner.strip())


def check_ftp(host: str, port: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(5)
            banner = connection.recv(256).decode("ascii", "replace")
    except OSError as error:
        raise AssertionError(f"FTP connect failed: {error}") from error
    expect(banner.startswith("220 "), "FTP banner", banner.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--ftp-port", type=int, default=2121)
    parser.add_argument("--skip-ssh", action="store_true")
    parser.add_argument("--skip-ftp", action="store_true")
    args = parser.parse_args()
    base = f"http://{args.host}:{args.http_port}"
    try:
        check_http(base)
        if not args.skip_ssh:
            check_ssh(args.host, args.ssh_port)
        if not args.skip_ftp:
            check_ftp(args.host, args.ftp_port)
    except AssertionError as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    print("Lab smoke test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
