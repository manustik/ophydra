# THC Hydra reference analysis

- **Upstream:** <https://github.com/vanhauser-thc/thc-hydra>
- **Version analysed:** `v9.9`, commit `bcd14dc4b3e0798a52227468a1b4a646475f891a` (2026-11-27)
- **Repository state:** archived; license `AGPL-3.0`
- **Method:** read-only inspection of a shallow clone of the tag in a temporary
  directory outside this repository. No source code, comments, tests or
  implementation files were copied into Ophydra. Line references below point to
  the upstream v9.9 tag and are provided as evidence only.

This document separates **confirmed observations** (visible in the v9.9 source
or changelog) from **architectural trade-offs**, **historical decisions**,
**potential improvements**, **features worth retaining** and **features that
should be redesigned** in Ophydra. Statements about runtime performance or
exploitability are deliberately not made: no benchmarks or dynamic analysis
were performed.

## 1. Confirmed technical observations

### 1.1 Directory and module structure

- The engine and CLI live in a single 4,709-line translation unit, `hydra.c`.
  Shared runtime helpers live in `hydra-mod.c` (1,530 lines) with declarations
  and many mutable `extern` globals in the 84-line `hydra-mod.h`.
- Protocol implementations are individual C files named `hydra-<protocol>.c`
  (57 `hydra-*.c` files including the two helpers above). They are compiled
  directly into the single `hydra` binary; `Makefile.am` lists every object
  file explicitly (`SRC = hydra-vnc.c hydra-pcnfs.c ...`).
- Additional in-tree helper modules provide cryptography and encoding
  primitives (`crc32.c`, `d3des.c`, `ntlm.c`, `sasl.c`, `hmacmd5.c`, `bfg.c`).
- A separate small binary, `pw-inspector`, is built from `pw-inspector.c`.
- Third-party libraries are optional and selected at configure time by a shell
  script (`configure` probes `libpq`, `openssl`, `libssh`, `libidn2`, `pcre2-8`,
  `pcre`, `mysqlclient`/`mariadb`, `apr-1`, `libsvn_client`, `gcrypt`,
  `freerdp`, `zlib`, and others; `configure` line 181 and following checks).

### 1.2 How protocol modules are organised

- `hydra.c` builds a static `services[]` table (starting at line 378) that maps
  service names to optional `init`/`exec`/`usage` functions; entries are either
  `SERVICE(name)` macro invocations or spelled-out `{ "name", init, exec, usage }`
  records. The table mixes roughly 64 service names, including several HTTP
  variants that share one implementation.
- Availability of some modules is conditional at compile time (`#ifdef LIBAFP`,
  `#ifdef LIBFIREBIRD`, `#ifdef LIBSSH`, ...), so the compiled service set
  depends on the build environment.
- Protocol files do not expose a per-module descriptor object. They are
  called directly by the parent/child bootstrap and interact with the rest of
  the program through functions declared in `hydra-mod.h`:
  `hydra_get_next_pair`, `hydra_get_next_login`, `hydra_get_next_password`,
  `hydra_completed_pair`, `hydra_completed_pair_found`,
  `hydra_completed_pair_skip`, `hydra_connect_tcp`, `hydra_connect_udp`,
  `hydra_connect_ssl`, `hydra_receive_line`, `hydra_send`, and reporting
  helpers.
- `hydra-mod.h` also declares mutable global state (`debug`, `verbose`,
  `waittime`, `port`, `found`, proxy tables, ...) that modules read and write
  directly. Modules therefore depend on process-global configuration rather
  than on an explicit context parameter.

### 1.3 How the execution engine coordinates components

- The parent process spawns worker "heads" with `socketpair` followed by
  `fork` in `hydra_spawn_head` (`hydra.c:1328`; `fork` at line 1344). Each head
  runs one protocol module against one target and exits when done.
- The child frees the other targets' and heads' structures (`hydra.c`
  lines ~1353-1365) and receives work from the parent over the socketpair.
- The wire protocol between parent and head is ad hoc: the parent reads a
  NUL-separated login/password pair (`hydra_get_next_pair`,
  `hydra-mod.c:715`), and the child answers with one-character codes: `N` for
  "completed, not found", `F` plus login string for "found", `f` plus login
  string for "skipped" (`hydra-mod.c:747-770`).
- The parent tracks `hydra_heads[]` and `hydra_targets[]` arrays, selects the
  next target/pair, respawns heads, and accounts for failures per target
  (`hydra_increase_fail_count`, `hydra.c:1581`). Failed pairs can be queued in
  per-target redo lists and retried near the end.
- Bounds are compile-time constants: `MAXBUF 520`, `MAXTASKS 64`,
  `MAXSERVERS 16`, `MAXFAIL 3`, `MAXENDWAIT 20` (`hydra.c:216-221`);
  `MAX_PROXY_COUNT 64` (`hydra.h:166`); credential-list limits
  `MAX_LINES 50000000` and `MAX_BYTES 500000000` (`hydra.c:226-227`).

### 1.4 Concurrency and resource management

- Concurrency is process-based: `-t`/`tasks` and `max_use` control how many
  work items and worker processes are used; `MAXTASKS` caps tasks at 64 and the
  head array is sized from `max_use` (`hydra.c:670`).
- Network wait timeouts are implemented with POSIX `alarm()` and a `SIGALRM`
  handler plus `select()` wrappers (`alarming`/`my_select`,
  `hydra-mod.c:64-106`; `alarm(waittime)` around `connect`, lines 238-263).
- Children report termination through process exit; the parent reaps them with
  `waitpid(-1, ..., WNOHANG)` (for example `hydra.c:1140`, `1577`, `4528`,
  `4653`) and signal handlers (installed per child around `hydra.c:1345-1355`).
- Resource ownership is implicit: memory is `malloc`/`free` managed by hand,
  child processes inherit copies of parent state, and file descriptors
  (sockets, output files, IPC sockets) are global or passed as integers.
- Credential material necessarily flows through the parent process and the
  socketpair as NUL-terminated strings in each direction.

### 1.5 How errors and authentication responses are classified

- There is no typed result or error model. Each protocol module inspects the
  service response itself (substring, regex or structural checks) and calls
  `hydra_completed_pair_found()` on success or `hydra_completed_pair()` /
  `hydra_completed_pair_skip()` otherwise.
- Only success is propagated to the parent. Connection and protocol failures
  surface indirectly as child exits or module return codes and are counted per
  target in `fail_count`; when thresholds are hit a target is marked as error
  or unresolved and its heads are killed (`hydra_increase_fail_count`,
  `hydra.c:1581` and following).
- Retry heuristics (`redo_login`/`redo_pass`, `hydra_options.skip_redo`,
  `MAXFAIL`) are embedded in the parent loop.
- In v9.9 the changelog lists several "target-spoof success-indicator
  hardening" fixes (for example PCNFS structural RPC checks, MySQL requiring an
  OK packet header, VNC receive length checks), which confirms that
  distinguishing a legitimate "rejected" answer from a malformed or spoofed
  "accepted" answer was historically decided inside individual modules and
  was error-prone.

### 1.6 Configuration and command-line options

- Options are parsed manually in `main` (`hydra.c:2363` and following). The
  200+ documented switches map onto one large `hydra_option` struct
  (`hydra.h:180-213`) that mixes execution flags, credentials sources, target
  lists, ports, timeouts, proxy settings, output format and restore state.
- Values live in globals (`hydra_options`, `hydra_brains`, `hydra_targets`,
  `hydra_heads`), and many modules read `hydra_options` or `options` directly.
- There is no schema or per-module configuration validation object; invalid
  combinations are rejected by ad hoc checks in the parser and in module
  `usage_*` functions.

### 1.7 Results, restore and output

- Human output is printed as the run progresses. Successful findings are also
  written to the optional output file (`-o`). `-b` selects `text`, `json` or
  `jsonv1` (`hydra.c:529-530`, format enum handling at lines 2624-2628).
- JSON output is assembled by hand-written `fprintf` fragments at scattered
  points of the run (for example `hydra.c:1313`, `4086-4098`, `4386`, `4695`),
  not from a versioned schema or serializer.
- Session restore writes the raw in-memory `hydra_option` struct with
  `fwrite(&hydra_options, sizeof(hydra_option), 1, f)` plus flat lists of
  targets, offsets and head state (`hydra_restore_write`, `hydra.c:689-805`).
  Reading (`hydra_restore_read`, `hydra.c:806` and following) compares platform
  and version markers and rebuilds pointer-based tables from saved offsets.

### 1.8 External dependencies

- C standard library, POSIX process/signal/socket APIs and optional third-party
  libraries listed in section 1.1. Cryptography helpers (DES, NTLM, HMAC-MD5,
  SASL, CRC32) are vendored inside the tree.
- No async runtime, package manifest, lockfile or vendored dependency pinning
  mechanism beyond the configure script and system libraries.

### 1.9 Testing strategy

- The repository contains no unit-test, integration-test or fuzz-test suite;
  there are no files matching `*test*` other than the unrelated
  `pw-inspector` sources, and `.github/workflows` contains only `release.yml`.
- Verification relies on manual testing and community bug reports. The
  changelog is the main record of fixes.

### 1.10 Known security problems and historical fixes

The v9.9 changelog (`CHANGES` lines 4-60) is dominated by security fixes:

- `hydra.restore` deserialization: ownership validation and clamping of
  length/count/offset fields before they drive allocations and loop bounds.
- Parent IPC: NUL-termination after `read_safe` to avoid a stack-buffer
  `strcpy` overrun (CodeQL `cpp-unbounded-write`).
- Restore/output/segment files opened with `0600` and `O_NOFOLLOW`; segment
  files via `mkstemps`.
- Signal handlers switched from `exit` to async-signal-safe `_exit`.
- Argument parser rejects negative values for `-W`/`-T` and refuses `-t > 30`
  on Cygwin due to a long-documented stack-smash issue.
- Dozens of module-level buffer overflows and NULL-dereference fixes (ICQ,
  IRC, rlogin/rsh/rexec, telnet, SMB1, NCP, PCNFS, pcAnywhere, AFP, SNMP,
  LDAP, SOCKS5, Oracle listener, POP3, SMTP, HTTP, NTLM, VNC, TeamSpeak, RPCAP,
  ...), plus HTTP-form cookie/Authorization clearing on cross-host redirects
  and PCRE2 match limits.
- An OpenSSL/libssh dependency advisory is surfaced at runtime (CVE-2025-4877
  for libssh < 0.10.6).

Release 9.7 (line 62 and following) and earlier entries record the same
pattern (POP3, HTTP-proxy, SASL, RTSP and debug-output buffer overflows). This
is the clearest evidence for the brief's memory-safety and classification
concerns: a large amount of protocol-specific parsing is written in C with
manual length handling, and errors around authentication responses have led to
spoofing fixes.

## 2. Confirmed technical limitations

Only limitations directly supported by the evidence above:

1. **Monolithic, globally coupled state.** The CLI, scheduler, target model and
   option struct live in one 4,709-line file; options and helpers are shared
   with modules through mutable globals (`hydra.h:180-213`, `hydra-mod.h`).
2. **Ad hoc process IPC.** Parent/child communication is a hand-rolled
   single-character protocol carrying NUL-terminated credential strings over a
   socketpair; v9.9 had to fix a stack overrun in this path.
3. **Unversioned binary session format.** Restore files are memory images of a
   C struct plus offset tables, tied to platform and version; v9.9 added
   substantial defensive validation to make parsing survivable.
4. **Untyped result classification.** There is no separation between
   "authentication rejected", "transport error", "timeout" and "unexpected
   response"; modules collapse non-success paths into a couple of calls and
   module-specific heuristics decide success. Changelog entries about
   success-indicator hardening show this was exploitable by misleading servers.
5. **Hand-built structured output.** JSON is emitted by scattered `fprintf`
   calls with no schema, serializer or contract test.
6. **No automated test suite in the repository**, and CI limited to release
   automation.
7. **Memory-unsafe implementation of parsing-heavy protocol code**, with a
   long changelog of buffer overflows and pointer bugs.
8. **Compile-time module inclusion via `#ifdef`** produces different feature
   sets per build environment without a declared capability model.

## 3. Architectural trade-offs (not defects per se)

- **Process per head.** Gives crash isolation for modules and simple
  blocking-socket code without threads; costs memory, spawn overhead and
  forces all shared state through IPC. Fork semantics also encourage global
  variables because children get private copies.
- **Static service table in one binary.** Produces a self-contained executable
  with fast dispatch; couples every module's dependencies and build flags into
  one artifact.
- **Direct socket helpers plus `alarm`/`select`.** Easy to write for C modules
  and covers many plain-text protocols; timeouts are global per process rather
  than per operation, and composition with TLS or async IO is limited.
- **Single global option struct.** Short parsing code and trivially reused for
  restore; makes invariants hard to enforce and makes the parser and restore
  loader share one attack surface.
- **Optional system libraries.** Keeps the tree self-contained for some
  protocols while shifting others to host packages; reproducibility then
  depends on the build host.

## 4. Historical decisions

- 2001-era design that started as a Hydra/THC fork per service and grew by
  adding `hydra-<service>.c` files to the same table and `Makefile.am`.
- Keeping credentials in the process tree and in a binary restore blob was
  acceptable for the original threat model; v9.9's `0600`/`O_NOFOLLOW` and
  clamping work is a late hardening of those decisions.
- `jsonv1` and `json` output modes were appended to the existing print-as-you-go
  pipeline rather than replacing it with a structured result model.

## 5. Potential improvements (adopted by Ophydra)

| Hydra observation | Ophydra design response |
|---|---|
| Untyped error/outcome handling | `CheckOutcome` is separate from `ErrorCategory`; adapters return `CheckResponse::{Outcome, Error}` and errors never map to `passed`/`failed` (ADR 0004). |
| Global mutable options and ad hoc validation | Strict TOML schema (`deny_unknown_fields`), typed `AuditConfig`, adapter-owned `validate_config`, compilation through the policy layer. |
| No authorization model | `ScopePolicy` is default-deny, allows only targets in an explicit allowlist, caps attempts through `ExecutionBudget`, and yields an `AuthorizedPlan` required by the engine (ADR 0003). |
| Process-per-head and `alarm` timeouts | Tokio engine with a bounded `JoinSet`, per-attempt timeouts, total run deadline, cancellation token and panic isolation (ADR 0005). |
| Credential strings in IPC/logs | Milestone 1 uses only synthetic fixtures; `SecretString` and centralized sanitizers keep secrets out of events, errors and JSON. |
| Internal dependencies via headers and globals | Adapter contract is a Rust trait in `ophydra-core`; static registration in `AdapterRegistry`; no shared mutable state between adapters (ADR 0004). |
| Binary restore blobs | Not implemented in milestone 1; future persistence will be explicit, versioned and schema-validated (ADR 0001, roadmap). |
| No tests | Unit, integration, property-based tests with paused-time deterministic tests; CI enforces fmt, clippy, tests, build and dependency checks. |
| Hand-built JSON | `AuditResult` and `AuditEvent` are serialized from typed structs with a documented schema (`docs/json-output.md`). |

## 6. Features worth retaining

- The concept of a static, discoverable registry of protocol modules with
  metadata (Ophydra: `AdapterMetadata` plus capabilities in `AdapterRegistry`).
- Support for multiple output formats through a single stable data model.
- The idea of resumable sessions and explicit failure accounting (deferred to
  Phase 3 as a validated, versioned persistence design).
- Breadth of protocol coverage as a long-term roadmap direction, subject to the
  brief's rule that no live adapter is implemented without a separate security
  and authorization review.

## 7. Features that should be redesigned

- Concurrency and IPC (replace with bounded async tasks in one process).
- Module interface and configuration validation.
- Error/outcome taxonomy and result aggregation.
- Restore/session persistence format.
- CLI option model (typed subcommands instead of one flag struct).
- Secret handling and redaction across logs, errors and output files.
- Build-time module selection (static registration in milestone 1; optional
  Cargo features only when justified).

## 8. Licensing boundary

THC Hydra is distributed under AGPL-3.0. Ophydra is an independent
implementation licensed under Apache-2.0. This analysis was written from
factual inspection only and contains no Hydra code, comments or tests. No
Hydra source may be reused without explicit license review recorded in an ADR.
