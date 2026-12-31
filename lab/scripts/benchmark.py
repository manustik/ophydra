#!/usr/bin/env python3
"""Manual benchmark harness for the local Ophydra HTTP/SSH/FTP lab.

Runs the compiled `ophydra` binary against the loopback lab services and
optionally invokes the official THC Hydra client (host binary or the optional
Compose profile) with the same synthetic fixtures. This script is for local,
manual, authorized laboratory use only and is never a CI dependency.

It never starts targets automatically; start the lab first with:

    docker compose -f lab/compose.yaml up -d --build

Then, for example:

    cargo build --release -p ophydra-cli
    python lab/scripts/benchmark.py --mode http-basic
    python lab/scripts/benchmark.py --mode http-basic --min-interval-ms 1000 --with-hydra
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PASSWORD_FILE = REPO_ROOT / "lab" / "fixtures" / "passwords.txt"
COMPOSE_FILE = REPO_ROOT / "lab" / "compose.yaml"

MODES = ("http-basic", "http-form-post", "http-form-get", "ssh", "ftp")


def default_ophydra_binary() -> Path:
    candidate = REPO_ROOT / "target" / "release" / ("ophydra.exe" if os.name == "nt" else "ophydra")
    if candidate.exists():
        return candidate
    found = shutil.which("ophydra")
    return Path(found) if found else candidate


def count_credential_lines(path: Path) -> int:
    count = 0
    with path.open("r", encoding="utf-8-sig") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            count += 1
    if count == 0:
        raise SystemExit(f"password file {path} contains no credentials")
    return count


def discover_ssh_fingerprint(host: str, port: int) -> str | None:
    keyscan = shutil.which("ssh-keyscan")
    keygen = shutil.which("ssh-keygen")
    if not keyscan or not keygen:
        return None
    try:
        scan = subprocess.run(
            [keyscan, "-T", "5", "-p", str(port), host],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if scan.returncode != 0 or not scan.stdout.strip():
            return None
        fingerprint = subprocess.run(
            [keygen, "-lf", "-"],
            input=scan.stdout,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in fingerprint.stdout.splitlines():
        match = re.search(r"(SHA256:[A-Za-z0-9+/=]+)", line)
        if match:
            return match.group(1)
    return None


def check_loopback_service(host: str, port: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=3):
            return
    except OSError as error:
        raise SystemExit(
            f"cannot reach {host}:{port} ({error}). Start the lab first with "
            "`docker compose -f lab/compose.yaml up -d --build`."
        ) from error


def render_config(
    mode: str,
    *,
    http_port: int,
    ssh_port: int,
    ftp_port: int,
    max_attempts: int,
    min_interval_ms: int,
    ssh_fingerprint: str | None,
) -> str:
    if mode == "ssh":
        port = ssh_port
        adapter = "ssh"
        if not ssh_fingerprint:
            raise SystemExit(
                "SSH mode needs a host-key fingerprint: pass --ssh-fingerprint SHA256:... "
                "or install ssh-keyscan/ssh-keygen for automatic discovery."
            )
        options = (
            f'host = "127.0.0.1"\nport = {port}\n'
            f'server_fingerprint = "{ssh_fingerprint}"\n'
        )
    elif mode == "ftp":
        port = ftp_port
        adapter = "ftp"
        options = f'host = "127.0.0.1"\nport = {port}\n'
    else:
        port = http_port
        adapter = "http"
        if mode == "http-basic":
            options = (
                f'host = "127.0.0.1"\nport = {port}\nmode = "basic"\npath = "/basic"\n'
            )
        elif mode == "http-form-post":
            options = (
                f'host = "127.0.0.1"\nport = {port}\nmode = "form_post"\n'
                'path = "/login"\nfailure_text = "Login failed"\n'
            )
        else:
            options = (
                f'host = "127.0.0.1"\nport = {port}\nmode = "form_get"\n'
                'path = "/login"\nfailure_text = "Login failed"\n'
            )
    run_timeout_ms = max(10_000, max_attempts * max(min_interval_ms, 1) + 10_000)
    return f"""version = 1
adapter = "{adapter}"

[policy]
mode = "network"
allowed_targets = ["lab-target"]

[authorization]
confirmed = true
reference = "SYNTHETIC-LAB-BENCHMARK"

[network_scope]
min_interval_ms = {min_interval_ms}

[[network_scope.grants]]
host = "127.0.0.1"
ports = ["{port}"]
transports = ["tcp"]

[budget]
max_attempts = {max_attempts}
max_concurrency = 1
attempt_timeout_ms = 2000
run_timeout_ms = {run_timeout_ms}

[[targets]]
id = "lab-target"
label = "Local synthetic lab benchmark target"
[targets.options]
{options}"""


def run_ophydra(
    args: argparse.Namespace,
    *,
    password_file: Path,
    max_attempts: int,
    ssh_fingerprint: str | None,
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="ophydra-bench-") as temp_dir:
        config_path = Path(temp_dir) / "benchmark.toml"
        config_path.write_text(
            render_config(
                args.mode,
                http_port=args.http_port,
                ssh_port=args.ssh_port,
                ftp_port=args.ftp_port,
                max_attempts=max_attempts,
                min_interval_ms=args.min_interval_ms,
                ssh_fingerprint=ssh_fingerprint,
            ),
            encoding="utf-8",
        )
        command = [
            str(args.ophydra_bin),
            "--format",
            "json",
            "--log-level",
            "debug",
            "run",
            str(config_path),
            "--authorized",
            "--user",
            args.user,
            "--password-file",
            str(password_file),
            "--no-save",
        ]
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=args.timeout,
                cwd=REPO_ROOT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "tool": "ophydra",
                "outcome": "timeout",
                "exit_code": None,
                "duration_s": round(time.perf_counter() - started, 3),
                "attempts": None,
                "attempts_per_s": None,
            }
        duration = time.perf_counter() - started
    attempts_started = completed.stderr.count('"kind":"attempt_started"')
    attempts_finished = completed.stderr.count('"kind":"attempt_finished"')
    outcome = "error"
    try:
        parsed = json.loads(completed.stdout)
        findings = parsed.get("findings", [])
        if findings:
            outcome = str(findings[0].get("outcome", "unknown"))
        else:
            outcome = str(parsed.get("status", "unknown"))
    except json.JSONDecodeError:
        outcome = "invalid-json"
    if completed.returncode != 0:
        outcome = f"exit-{completed.returncode}"
    if completed.returncode != 0:
        print(completed.stderr.strip(), file=sys.stderr)
    return {
        "tool": "ophydra",
        "outcome": outcome,
        "exit_code": completed.returncode,
        "duration_s": round(duration, 3),
        "attempts": attempts_started,
        "attempts_finished": attempts_finished,
        "attempts_per_s": (
            round(attempts_started / duration, 3) if duration > 0 else None
        ),
        "pacing_warning": args.min_interval_ms < 100,
    }


def hydra_command(args: argparse.Namespace, password_file: Path, hydra_binary: str | None) -> list[str]:
    use_compose = hydra_binary is None
    if args.mode.startswith("http"):
        target_host = "http"
        target_port = 8080
    elif args.mode == "ssh":
        target_host = "ssh"
        target_port = 22
    else:
        target_host = "ftp"
        target_port = 2121
    if use_compose:
        if password_file.resolve() != DEFAULT_PASSWORD_FILE.resolve():
            raise SystemExit(
                "--with-hydra with a custom --password-file requires --hydra-binary "
                "(the Compose service only mounts lab/fixtures at /fixtures)."
            )
        prefix = [
            "docker",
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "--profile",
            "hydra",
            "run",
            "--rm",
            "hydra",
        ]
        password_arg = "/fixtures/passwords.txt"
    else:
        prefix = [hydra_binary]
        target_host = "127.0.0.1"
        if args.mode.startswith("http"):
            target_port = args.http_port
        elif args.mode == "ssh":
            target_port = args.ssh_port
        else:
            target_port = args.ftp_port
        password_arg = str(password_file.resolve())

    base = [*prefix, "-l", args.user, "-P", password_arg, "-s", str(target_port), target_host]
    if args.mode == "http-basic":
        return [*base, "http-get", "/basic"]
    if args.mode == "http-form-post":
        return [*base, "http-post-form", "/login:username=^USER^&password=^PASS^:F=Login failed"]
    if args.mode == "http-form-get":
        return [*base, "http-get-form", "/login:username=^USER^&password=^PASS^:F=Login failed"]
    if args.mode == "ssh":
        return [*base, "ssh"]
    return [*base, "ftp"]


def run_hydra(
    args: argparse.Namespace,
    password_file: Path,
    hydra_binary: str | None,
) -> dict[str, object]:
    command = hydra_command(args, password_file, hydra_binary)
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=args.timeout,
            cwd=REPO_ROOT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {
            "tool": "hydra",
            "outcome": "unavailable",
            "error": str(error),
            "exit_code": None,
            "duration_s": round(time.perf_counter() - started, 3),
        }
    duration = time.perf_counter() - started
    output = f"{completed.stdout}\n{completed.stderr}"
    found = bool(re.search(r"[1-9]\d* valid password found", output)) or (
        completed.returncode == 0 and "password:" in output.lower()
    )
    attempts_match = re.search(r"(\d+)\s+tries\b", output)
    attempts = int(attempts_match.group(1)) if attempts_match else None
    return {
        "tool": "hydra",
        "outcome": "passed" if found else "not-found",
        "exit_code": completed.returncode,
        "duration_s": round(duration, 3),
        "attempts": attempts,
        "attempts_per_s": (
            round(attempts / duration, 3) if attempts is not None and duration > 0 else None
        ),
        "source": "compose" if hydra_binary is None else "host-binary",
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--mode", choices=MODES, default="http-basic")
    parser.add_argument("--ophydra-bin", type=Path, default=default_ophydra_binary())
    parser.add_argument("--with-hydra", action="store_true")
    parser.add_argument("--hydra-binary", default=shutil.which("hydra"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--ftp-port", type=int, default=2121)
    parser.add_argument("--user", default="labuser")
    parser.add_argument("--password-file", type=Path, default=DEFAULT_PASSWORD_FILE)
    parser.add_argument("--min-interval-ms", type=int, default=0)
    parser.add_argument("--max-attempts", type=int, default=None)
    parser.add_argument("--ssh-fingerprint", default=None)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--output", type=Path, default=None)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.ophydra_bin.exists():
        raise SystemExit(
            f"ophydra binary not found: {args.ophydra_bin}. Build it with "
            "`cargo build --release -p ophydra-cli` or pass --ophydra-bin."
        )
    if args.min_interval_ms < 0:
        raise SystemExit("--min-interval-ms must be >= 0")
    password_file = args.password_file.resolve()
    if not password_file.exists():
        raise SystemExit(f"password file not found: {password_file}")
    max_attempts = (
        args.max_attempts
        if args.max_attempts is not None
        else count_credential_lines(password_file)
    )
    if max_attempts <= 0:
        raise SystemExit("--max-attempts must be > 0")
    if args.host != "127.0.0.1":
        raise SystemExit("the lab benchmark only targets 127.0.0.1 (loopback lab only)")
    if args.mode == "ssh":
        target_port = args.ssh_port
    elif args.mode == "ftp":
        target_port = args.ftp_port
    else:
        target_port = args.http_port
    check_loopback_service(args.host, target_port)

    ssh_fingerprint = args.ssh_fingerprint
    if args.mode == "ssh" and not ssh_fingerprint:
        ssh_fingerprint = discover_ssh_fingerprint(args.host, args.ssh_port)
        if not ssh_fingerprint:
            raise SystemExit(
                "SSH host-key fingerprint could not be discovered; pass --ssh-fingerprint SHA256:..."
            )

    report: dict[str, object] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "host": args.host,
        "min_interval_ms": args.min_interval_ms,
        "max_attempts": max_attempts,
        "password_file": password_file.name,
        "ophydra": run_ophydra(
            args,
            password_file=password_file,
            max_attempts=max_attempts,
            ssh_fingerprint=ssh_fingerprint,
        ),
    }
    if args.with_hydra:
        report["hydra"] = run_hydra(args, password_file, args.hydra_binary)
    ophydra_result = report["ophydra"]
    if not isinstance(ophydra_result, dict) or ophydra_result.get("outcome") != "passed":
        print("benchmark failed: Ophydra did not report a passed finding", file=sys.stderr)
    if args.with_hydra:
        hydra_result = report.get("hydra")
        if not isinstance(hydra_result, dict) or hydra_result.get("outcome") != "passed":
            print("benchmark warning: Hydra did not report a passed finding", file=sys.stderr)

    text = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    print(text)

    exact = isinstance(ophydra_result, dict) and ophydra_result.get("outcome") == "passed"
    if args.with_hydra:
        hydra_result = report.get("hydra")
        exact = exact and isinstance(hydra_result, dict) and hydra_result.get("outcome") == "passed"
    return 0 if exact else 1


if __name__ == "__main__":
    raise SystemExit(main())
