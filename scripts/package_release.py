#!/usr/bin/env python3
"""Package an Ophydra release binary with docs and a SHA-256 checksum.

Runs on Linux, macOS and Windows runners without external archive tools:
Linux/macOS targets produce a tar.gz archive (preserving the executable bit)
and Windows targets produce a zip archive. The archive contains a top-level
directory named ``ophydra-<version>-<target>`` with the binary, LICENSE,
README.md and CHANGELOG.md. A ``<archive>.sha256`` file is written next to it
in the standard ``sha256sum`` format.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys
import tarfile
import zipfile

DOC_FILES = ("LICENSE", "README.md", "CHANGELOG.md")


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Ophydra version without leading v")
    parser.add_argument("--target", required=True, help="Rust target triple")
    parser.add_argument("--binary", required=True, help="Path to the built ophydra binary")
    parser.add_argument("--output-dir", required=True, help="Directory for the archive and checksum")
    return parser


def main() -> int:
    args = build_argument_parser().parse_args()
    binary = pathlib.Path(args.binary)
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 1

    for doc in DOC_FILES:
        if not pathlib.Path(doc).is_file():
            print(f"required release document not found: {doc}", file=sys.stderr)
            return 1

    package_name = f"ophydra-{args.version}-{args.target}"
    output_dir = pathlib.Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.target.endswith("windows-msvc"):
        archive = output_dir / f"{package_name}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.write(binary, f"{package_name}/ophydra.exe")
            for doc in DOC_FILES:
                bundle.write(doc, f"{package_name}/{doc}")
    else:
        archive = output_dir / f"{package_name}.tar.gz"

        def normalize(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            return info

        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(binary, arcname=f"{package_name}/ophydra", filter=normalize)
            for doc in DOC_FILES:
                bundle.add(doc, arcname=f"{package_name}/{doc}", filter=normalize)

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = output_dir / f"{archive.name}.sha256"
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(archive.name)
    print(checksum.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
