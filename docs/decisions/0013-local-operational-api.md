# ADR 0013: Local read-only operational API, dashboard and metrics

- **Status:** Accepted and implemented in v0.6.0; extended in v0.6.1 (Phase 5A)
- **Date:** 2026-12-30
- **Phase:** 5 (Operational tooling)

## Context

Phase 5 evaluates operational tooling: a REST API, dashboard, Prometheus
metrics and containerized test environments. The first increment (Phase 5A)
should make the existing SQLite audit history observable from a local browser
or monitoring agent without widening Ophydra's security boundary. In
particular, it must not add live adapters, outbound network access, credential
handling, audit execution over HTTP, write endpoints or remote access.

The existing crates already provide everything needed to read history:
`ophydra-store` returns `StoredRun` and `RunSummary`, and `ophydra-report`
renders the JSON, CSV and HTML report formats. The remaining decisions are
where the server lives, which dependencies it uses and how the local list of
HTTP endpoints is constrained.

## Options compared

| Option | Dependency cost | Attack surface | Verdict |
|---|---|---|---|
| New published `ophydra-api` crate | More crates to version/publish and review | Same HTTP surface | **Rejected for 5A** — no independent consumers yet; adds release and first-publish overhead |
| CLI-private module in `ophydra-cli` | None beyond the existing binary crate | Same HTTP surface; not linked into library users | **Adopted** |
| `hyper` directly | Lower-level, manual routing/body handling | More custom HTTP code to review | Rejected — more parser/routing logic to get right |
| `axum` + Tokio `net` | Small, reviewed, type-safe extractors/routing; ecosystem standard | Standard HTTP/1.1 handling | **Adopted** |

## Decision

1. **Location.** The server is a private module of `ophydra-cli`
   (`src/commands/serve.rs`), exposed only through the `ophydra serve` command.
   No new published crate is added. Dependencies are `axum` 0.8 with only the
   `http1`, `json`, `query` and `tokio` features, Tokio's `net` feature for the
   CLI, and `tower` 0.5 `util` as a dev-dependency for in-process router tests.
2. **Loopback-only.** `ophydra serve` accepts `--bind <ADDR>` (default
   `127.0.0.1:7878`) and rejects any non-loopback address with an operational
   error (exit code `2`) before opening the database or socket. Remote access,
   authentication and TLS are deliberately not implemented; enabling them
   requires a separate ADR and threat-model review.
3. **Read-only endpoints.** The API exposes only:
   - `GET /` — server-rendered HTML dashboard (latest 50 runs);
   - `GET /api/health` — `{"status":"ok","name":"ophydra","version":...}`;
   - `GET /api/version` — crate version and `api_version`;
   - `GET /api/capabilities` — read-only/loopback flags, endpoint list, report
     formats, allowed filter values and pagination bounds;
   - `GET /api/runs` — paginated `{"runs":[RunSummary...],"total":...,
     "limit":...,"offset":...,"has_more":...}` with optional `limit` (default
     20, range 1–200), `offset` (default 0), `status` and `source` filters;
     unknown, duplicate or malformed query parameters are rejected;
   - `GET /api/runs/{run_id}` — `StoredRun` JSON;
   - `GET /api/runs/{run_id}/report/{json|csv|html}` — rendered report with
     the appropriate content type;
   - `GET /metrics` — Prometheus text exposition format (`ophydra_build_info`,
     `ophydra_history_schema_version`, `ophydra_history_runs_total`,
     `ophydra_history_runs{status=...}`).

   There are no write, delete, configuration, replay or execution endpoints.
   No method other than `GET` (and automatic `HEAD` where Axum supports it) is
   routed.
4. **Same trust boundary as the CLI.** Requests are handled with the same
   `RunStore` decoding and `ophydra-report` renderers used by the CLI. Invalid
   run ids and query parameters return structured JSON errors
   (`{"error":{"code":"...","message":"..."}}`) with `400`; unknown runs and
   routes return `404`; unsupported report formats return `400`. Store or
   renderer failures return a generic `500` JSON error and are logged to
   stderr, without leaking paths or internal details in the response.
5. **Browser/network hardening.** Every request must carry a `Host` header for
   `localhost`, `127.0.0.1` or `[::1]` (with an optional port matching the
   listener). This blocks DNS-rebinding requests aimed at the local port. No
   CORS headers are sent, so browsers do not permit cross-origin reads of the
   API. Every response carries `Content-Security-Policy:
   default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none';
   base-uri 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options:
   DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The
   dashboard and HTML report are self-contained, include no JavaScript or
   external resources, and escape every dynamic value (including run ids,
   labels, statuses and finding details) with `html_escape`.
6. **Prometheus format.** Metrics are rendered directly as Prometheus text
   (`text/plain; version=0.0.4; charset=utf-8`) from store aggregate queries
   (`count_runs`, `count_by_status`, `schema_version`); no metrics crate is
   added and the metric names/labels are part of the documented contract.
7. **Availability and shutdown.** The server opens the history database once
   at startup to validate it (creating/migrating if needed) and opens it per
   request for queries, so CLI commands can continue writing to the same
   SQLite database under its busy timeout. Ctrl+C triggers graceful shutdown.

## Consequences

- Operators can inspect local runs, download reports and scrape metrics
  without enabling any outbound network activity or live auditing.
- The HTTP server is local-only by design and is not multi-user; another
  process running as the same user can reach the loopback listener, which is
  consistent with the CLI's local-history trust model (it contains only
  synthetic simulation data and validated non-secret configuration).
- A remote or multi-user API, write endpoints, execution over HTTP, TLS or
  authentication remain out of scope and require a new ADR, threat-model update
  and explicit maintainer approval.
- `cargo-deny` continues to review the added HTTP stack; the dependency tree
  stays free of TLS, async runtime extras beyond Tokio's existing use, and
  external frontend assets.

## Implementation notes (v0.6.0 — Phase 5A)

- `ophydra-cli/src/commands/serve.rs` implements the router, middleware,
  loopback validation, dashboard, metrics and unit tests; `tests/serve.rs`
  runs the built binary over a real loopback TCP socket as an end-to-end smoke
  test.
- `ophydra-store` adds `RunStore::count_by_status` for the metrics endpoint.
- CI `coverage` remains informational; the `security-guard` sensitive paths
  already cover `crates/**`, so no workflow change is required for this
  increment.

## Implementation notes (v0.6.1 — local API usability)

- Adds read-only, validated query filters (`status`, `source`) and offset
  pagination metadata (`total`, `limit`, `offset`, `has_more`) to `GET
  /api/runs`, backed by `RunStore::count_runs_filtered` and
  `RunStore::list_runs_filtered`.
- Adds `GET /api/version` and `GET /api/capabilities` so local clients can
  discover the API version and supported read-only features.
- No new endpoints with side effects, no new dependencies and no change to the
  loopback-only/read-only security model; unknown, duplicate and invalid query
  parameters return structured `400` errors.
