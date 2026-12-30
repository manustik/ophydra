# ADR 0011: TLS abstraction design (proposal)

- **Status:** Proposed — no TLS dependency or code is added by this ADR
- **Date:** 2026-12-30
- **Phase:** 2 (Protocol architecture)

## Context

Ophydra currently has no network, TLS or database dependency. The brief allows
evaluating `rustls` when a concrete reviewed adapter requires transport
security. No such adapter exists yet (ADR 0010 gate is closed), so this ADR
records the design constraints in advance to prevent TLS choices from being
made ad hoc inside an adapter.

## Proposed decision (when a reviewed adapter needs it)

1. **Use `rustls`**, not OpenSSL or `native-tls`. It is memory-safe Rust,
   actively maintained and avoids system TLS library variance across the
   platforms in the release matrix.
2. **Keep TLS out of `ophydra-core`, the engine and the simulator.** Place the
   client abstraction in a dedicated feature-gated crate (for example
   `ophydra-transport`) used only by approved live adapter crates. Default
   workspace builds and release binaries remain unchanged until activation.
3. **Explicit client abstraction:** a small trait surface that accepts a
   server name, validated bytes/stream and deadlines, returning an
   asynchronous stream owned by the attempt future. The engine continues to
   enforce timeouts and cancellation by dropping the future (ADR 0005); TLS
   code must be cancel-safe and must not spawn detached tasks.
4. **Safe defaults only:**
   - certificate and hostname verification always enabled;
   - no insecure verifier, no "accept any certificate" flag in core or CLI
     production paths; loopback tests use a test CA/certificate fixture;
   - TLS 1.2 minimum with rustls defaults for cipher suites and ALPN;
   - SNI and hostname verification derive from the validated `HostScope`
     hostname/IP, with explicit IP-address certificate handling.
5. **Trust store choice** (decide when implementing): `webpki-roots` pinned in
   the binary for reproducibility versus OS trust store through a reviewed
   native certificate loader. If the OS store is used, loading failures must
   fail closed and be testable with injected roots.
6. **Supply-chain review:** pin `rustls`, `rustls-webpki`, root store and
   crypto-provider crates in `Cargo.lock`; run `cargo deny check`; record the
   chosen crypto provider and update the threat model. No `unsafe` in our
   wrapper code.
7. **Testing:** local loopback TLS server fixtures with generated test
   certificates (test-only dev dependency), negative tests for expired,
   wrong-hostname and untrusted certificates, and fuzzing for parsers only if
   Ophydra adds its own parsing (rustls handles record parsing internally).

## Explicitly rejected for now

- Native-tls/OpenSSL for portability and supply-chain reasons.
- TLS termination or proxy features inside the CLI.
- Disabling verification for "lab" convenience; lab tests use a trusted test
  CA instead.

## Consequences

- TLS remains absent from the default dependency tree and binaries until an
  approved adapter justifies it.
- When needed, the abstraction isolates crypto-sensitive code from protocol
  logic and keeps cancellation/timeout guarantees in the engine.
- Selecting the trust store and crypto provider remains an open decision for
  the implementation ADR that activates TLS.
