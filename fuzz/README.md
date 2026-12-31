# Fuzz targets

`cargo-fuzz` targets for Ophydra's pure parsers and sanitizers. The crate is
excluded from the main Cargo workspace and requires a nightly toolchain:

```bash
cargo +nightly fuzz run parse_config -- -runs=1000
cargo +nightly fuzz run sanitize_text -- -runs=1000
cargo +nightly fuzz run identifiers -- -runs=1000
cargo +nightly fuzz run credential_pairs -- -runs=1000
```

| Target | Invariants |
|---|---|
| `parse_config` | Arbitrary UTF-8 TOML input may be rejected, but must never panic through syntax parsing, strict schema decoding or `AuditConfig::compile`. |
| `sanitize_text` | Output never contains control characters, stays within `MAX_TEXT_CHARS + 3` characters, and sensitive metadata values are replaced with `[REDACTED]`. |
| `identifiers` | Accepted `TargetId` values are also valid `TargetLabel` values. |
| `credential_pairs` | Colon/CSV/TSV pair parsing and username/password validation never panic; accepted values are non-empty and contain no control characters. |

The `fuzz` CI job builds every target and smoke-runs each one for a bounded
number of iterations. Crash artifacts (`fuzz/artifacts/`) and generated
corpora (`fuzz/corpus/`) are ignored by Git; reduce any finding to a
regression test before fixing it.
