#!/usr/bin/env python3
"""Minimal synthetic FTP control server for the Ophydra local lab.

Implements only the control-channel commands needed for authentication tests:
USER, PASS, QUIT, SYST, NOOP and FEAT. It never accepts data-channel commands
and never logs credentials. Synthetic fixtures only.
"""

from __future__ import annotations

import hmac
import os
import socketserver

SYNTHETIC_USERS = {
    b"labuser": b"labpass",
    b"labadmin": b"labsecret",
}
MAX_LINE_BYTES = 1024


class FtpHandler(socketserver.StreamRequestHandler):
    def send_reply(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode("ascii"))
        self.wfile.flush()

    def handle(self) -> None:
        self.send_reply("220 Ophydra synthetic FTP lab ready")
        username: bytes | None = None
        while True:
            raw = self.rfile.readline(MAX_LINE_BYTES + 1)
            if not raw:
                return
            if len(raw) > MAX_LINE_BYTES:
                self.send_reply("500 Command line too long")
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            command, _, argument = line.partition(" ")
            command = command.upper()
            if command == "USER":
                username = argument.encode("utf-8", "surrogatepass")
                self.send_reply("331 Password required")
            elif command == "PASS":
                supplied = argument.encode("utf-8", "surrogatepass")
                expected = SYNTHETIC_USERS.get(username or b"", b"")
                accepted = bool(expected) and hmac.compare_digest(supplied, expected)
                self.send_reply("230 Login successful" if accepted else "530 Login incorrect")
                username = None
            elif command == "QUIT":
                self.send_reply("221 Goodbye")
                return
            elif command == "SYST":
                self.send_reply("215 UNIX Type: L8")
            elif command == "NOOP":
                self.send_reply("200 OK")
            elif command == "FEAT":
                self.send_reply("211-Features:")
                self.send_reply("211 End")
            else:
                self.send_reply("502 Command not implemented")


class FtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        # Never print request paths or credentials from a failed connection.
        return


def main() -> None:
    port = int(os.environ.get("LAB_FTP_PORT", "2121"))
    with FtpServer(("0.0.0.0", port), FtpHandler) as server:
        print(f"Ophydra synthetic FTP lab listening on 0.0.0.0:{port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
