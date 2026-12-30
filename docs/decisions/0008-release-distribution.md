# ADR 0008: Release distribution

- **Status:** Accepted
- **Date:** 2026-12-30
- **Milestone:** 0.2.1 (Distribution)

## Context

Ophydra is a public, security-oriented CLI that users should be able to
download and run without building from source. Linux distributions differ in
their glibc versions and package managers, and a Rust binary linked against a
new glibc does not run on systems with an older one. The project has no
registry credentials and should not need any to publish binaries.

## Decision

1. **One portable binary per platform and architecture**, not one build per
   Linux distribution:
   - Linux x86_64 and aarch64: static musl binaries built with `cargo-zigbuild`
     on Ubuntu 22.04.
   - macOS x86_64 and aarch64: Apple targets cross-compiled from Ubuntu 22.04
     with `cargo-zigbuild` (zig provides the libSystem stubs), avoiding macOS
     runner capacity constraints.
   - Windows x86_64: MSVC on `windows-latest`.
2. **Tag-gated release workflow** (`.github/workflows/release.yml`):
   - `v*` tag pushes build, package, attest and publish;
   - `workflow_dispatch` performs a build/smoke run without publishing;
   - build jobs are read-only except `id-token: write` and
     `attestations: write` for provenance;
   - only the tag-gated `publish` job has `contents: write`, used to verify
     `SHA256SUMS` and upload archives to the GitHub Release.
3. **Packaging** is performed by `scripts/package_release.py` on Linux, macOS
   and Windows without external archive tools. Archives contain the binary,
   `LICENSE`, `README.md` and `CHANGELOG.md`; a `.sha256` file is produced per
   archive and aggregated into `SHA256SUMS`.
4. **Portability is tested, not assumed.** The `smoke-linux` job asserts the
   Linux x86_64 binary is statically linked and runs `version`, `demo` and
   `run examples/lab.toml` inside Ubuntu 22.04 and 24.04, Debian 12, Fedora,
   Kali Rolling and Alpine containers.
5. **Provenance** is attached to every archive with
   `actions/attest-build-provenance` and verifiable with
   `gh attestation verify <archive> --repo manustik/ophydra`.
6. **No automatic registry publishing.** Release archives and `.deb`/`.rpm`
   packages (built from the same static Linux binaries with `nfpm`, v0.4.1) are
   published only from reviewed `v*` tags protected against updates and
   deletion. crates.io publication is a separate manual `workflow_dispatch`
   workflow (`publish-crates.yml`) using Trusted Publishing (GitHub OIDC, no
   stored tokens) and requires the maintainer to configure Trusted Publishers
   for each crate on crates.io first; see `docs/releasing.md`.

## Consequences

- Users on any modern Linux distribution can use the same static binary; no
  per-distribution build matrix is needed.
- Static musl binaries do not use the system glibc; Ophydra's simulation
  milestone does not rely on TLS/NSS/system resolver features where musl
  differences would matter.
- Release builds require zig/cargo-zigbuild in the Linux build jobs; this is
  isolated in the release workflow and does not affect normal CI.
- A failed release workflow cannot be fixed by moving the tag (tags are
  protected); a new patch tag is required.
- `.deb`/`.rpm` packaging and the crates.io Trusted Publishing workflow were
  added in v0.4.1 under this decision; signing/notarization or Homebrew would
  require a new ADR and explicit approval.
