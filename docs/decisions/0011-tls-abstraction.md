# ADR 0011: TLS abstraction design

- **Status:** Accepted and implemented in Phase 6D (`ophydra-net` verified `rustls` TLS); multi-credential streaming remains Phase 6E
- **Date:** 2026-12-30 (decision package closed 2026-12-31)
- **Phase:** 2 (Protocol architecture) / 6 (Live auditing)

## Context

At the time this decision was drafted Ophydra had no network or TLS
dependency. ADR 0010 accepts the design for live adapters and this ADR fixes
the TLS choices in advance, preventing TLS decisions from being made ad hoc
inside adapters. Phase 6D implements it in `ophydra-net` with `rustls`.

## Decision

1. **Use `rustls`**, not OpenSSL or `native-tls`. It is memory-safe Rust,
   actively maintained and avoids system TLS library variance across the
   platforms in the release matrix.
2. **Keep TLS out of `ophydra-core`, the engine and the simulator.** Place the
   client abstraction in the dedicated `ophydra-net` crate used by approved
   live adapters. Simulation remains the default; TLS is isolated in
   `ophydra-net` and only exercised by opt-in live mode.
3. **Explicit cancel-safe client abstraction:** a small surface that accepts a
   server name, validated bytes/stream and deadlines, returning an asynchronous
   stream owned by the attempt future. The engine continues to enforce timeouts
   and cancellation by dropping the future (ADR 0005); TLS code must be
   cancel-safe and must not spawn detached tasks.
4. **Safe defaults only:**
   - certificate and hostname verification always enabled;
   - no insecure verifier and no "accept any certificate" flag in core, CLI or
     production paths; loopback/lab tests use a trusted test CA/certificate;
   - TLS 1.2 minimum with `rustls` defaults for cipher suites and ALPN unless a
     reviewed adapter requires a stricter policy;
   - SNI and hostname verification derive from the validated `HostScope`
     hostname/IP, with explicit IP-address certificate handling.
5. **Trust store:** use `webpki-roots` pinned in `Cargo.lock` for reproducible
   static builds (Linux musl, macOS, Windows). Allow an explicit per-target
   `ca_file` for private CAs and local laboratory/self-signed test servers;
   loading failures fail closed. Using an OS trust store would require a new
   reviewed decision; it is not part of the MVP.
6. **Supply-chain review:** pin `rustls`, `rustls-webpki`, root store and
   crypto-provider crates in `Cargo.lock`; run `cargo deny check`; keep MSRV
   1.89 compatibility; record the chosen crypto provider and update the threat
   model. No `unsafe` in our wrapper code.
7. **Testing:** local loopback TLS server fixtures with generated test
   certificates (test-only dev dependency), negative tests for expired,
   wrong-hostname, wrong-CA and untrusted certificates, plus cancellation/
   timeout tests. No real external targets in CI.

## Explicitly rejected

- `native-tls`/OpenSSL for portability and supply-chain reasons.
- TLS termination or proxy features inside the CLI.
- Disabling verification for "lab" convenience; lab tests use a trusted test
  CA via `ca_file` instead.
- OS trust-store loading in the MVP (requires a separate reviewed decision).

## Consequences

- `rustls` (with `ring`) is isolated in `ophydra-net`, not in core/engine or
  the simulator; Ophydra wrapper code remains safe and `unsafe`-free.
- The abstraction isolates crypto-sensitive code from protocol logic and keeps
  cancellation/timeout guarantees in the engine.
- Trust store and crypto provider choices are fixed for the MVP: pinned
  `webpki-roots` plus optional `ca_file`, verification always enabled.

## Implementation notes (v0.7.0 — Phase 6C; v0.8.0 — Phase 6D)

Phase 6C added the scope-checked resolver and cancel-safe TCP connector.
Phase 6D adds `connect_tls` with `rustls` 0.23 and the `ring` provider,
pinned `webpki-roots`, optional per-target PEM `ca_file`, and loopback tests
using generated test CA/server certificates (including untrusted-CA rejection);
`rustls` verification is always enabled and no insecure verifier exists.
`ophydra-net` is linked into the CLI; its first crates.io publication still
requires a temporary maintainer token (ADR 0014).
