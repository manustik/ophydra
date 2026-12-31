//! `ophydra serve` implementation: read-only local dashboard, JSON API and
//! Prometheus metrics.
//!
//! The server only binds to loopback addresses and rejects other binds. It
//! exposes read-only endpoints over the SQLite history database; there are no
//! write endpoints, no audit execution endpoints, no CORS and no remote access.
//! Security headers and a strict Host header check mitigate DNS rebinding and
//! framing; HTML pages are fully escaped and contain no scripts or external
//! resources.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use axum::body::Body;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use ophydra_core::ids::AuditRunId;
use ophydra_core::state::ExecutionStatus;
use ophydra_report::{html_escape, render_csv, render_html, render_json};
use ophydra_store::{RunSource, RunStore, RunSummary};
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::db::resolve_db_path;

const API_VERSION: u32 = 1;
const DEFAULT_LIMIT: u32 = 20;
const MAX_LIMIT: u32 = 200;
const DASHBOARD_LIMIT: u32 = 50;
const STATUS_VALUES: [&str; 7] = [
    "created",
    "validating",
    "running",
    "completed",
    "cancelled",
    "timed_out",
    "failed",
];
const SOURCE_VALUES: [&str; 3] = ["demo", "run", "replay"];
const REPORT_FORMATS: [&str; 3] = ["json", "csv", "html"];
const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";
const DASHBOARD_CSS: &str = "\
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 1100px; padding: 2rem 1.25rem; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; line-height: 1.5; }
h1 { margin: 0 0 0.25rem; font-size: 1.6rem; }
p.lead { margin: 0 0 1.5rem; opacity: 0.8; }
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td { border-bottom: 1px solid #8884; padding: 0.5rem 0.45rem; text-align: left; vertical-align: top; }
th { font-weight: 600; }
.mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.88em; word-break: break-all; }
.links a { margin-right: 0.65rem; }
.empty { padding: 1.5rem 0; opacity: 0.8; }
footer { margin-top: 2rem; font-size: 0.8rem; opacity: 0.7; }
";

#[derive(Debug, Clone)]
struct AppState {
    db_path: Arc<PathBuf>,
    port: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunsQuery {
    limit: Option<String>,
    offset: Option<String>,
    status: Option<String>,
    source: Option<String>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
        }
    }

    fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code,
            message: message.into(),
        }
    }

    fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: "internal server error".to_owned(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        });
        (self.status, Json(body)).into_response()
    }
}

/// Runs the local read-only HTTP server until Ctrl+C.
///
/// Non-loopback bind addresses are rejected; remote access is out of scope for
/// this milestone and would require a separate security review.
pub async fn run(bind: SocketAddr, db: Option<&Path>) -> anyhow::Result<ExitCode> {
    if !bind.ip().is_loopback() {
        anyhow::bail!(
            "refusing to bind the local API to non-loopback address {bind}; use 127.0.0.1 or [::1] (remote access requires a separate security review)"
        );
    }
    let db_path = resolve_db_path(db);
    RunStore::open(&db_path)
        .with_context(|| format!("cannot open history database `{}`", db_path.display()))?;

    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("cannot bind local API to {bind}"))?;
    let local_addr = listener
        .local_addr()
        .context("cannot determine local listener address")?;
    let app = build_router(db_path.clone(), local_addr.port());

    eprintln!("Ophydra local API listening on http://{local_addr}");
    eprintln!("database: {}", db_path.display());
    eprintln!(
        "read-only endpoints: /, /api/health, /api/version, /api/capabilities, /api/runs, /api/runs/{{id}}, /api/runs/{{id}}/report/{{json|csv|html}}, /metrics"
    );
    eprintln!("Press Ctrl+C to stop.");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("local API server failed")?;
    Ok(ExitCode::SUCCESS)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

fn build_router(db_path: PathBuf, port: u16) -> Router {
    let state = AppState {
        db_path: Arc::new(db_path),
        port,
    };
    Router::new()
        .route("/", get(dashboard))
        .route("/api/health", get(health))
        .route("/api/version", get(version))
        .route("/api/capabilities", get(capabilities))
        .route("/api/runs", get(list_runs))
        .route("/api/runs/{run_id}", get(show_run))
        .route("/api/runs/{run_id}/report/{format}", get(run_report))
        .route("/metrics", get(metrics))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard,
        ))
        .with_state(state)
}

fn open_store(state: &AppState) -> Result<RunStore, ophydra_store::StoreError> {
    RunStore::open(&state.db_path)
}

fn internal_error(context: &'static str, error: &dyn std::fmt::Display) -> Response {
    tracing::error!(%error, context, "local API request failed");
    ApiError::internal().into_response()
}

fn parse_run_id(raw: &str) -> Result<AuditRunId, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::bad_request("invalid_run_id", "run id must be a UUID"))
}

async fn security_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return ApiError::bad_request("missing_host", "Host header is required").into_response();
    };
    if !is_allowed_host(host, state.port) {
        return ApiError::bad_request(
            "invalid_host",
            "Host header must be localhost, 127.0.0.1 or [::1] with the configured port",
        )
        .into_response();
    }

    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    response
}

fn is_allowed_host(host: &str, expected_port: u16) -> bool {
    let host = host.trim();
    if host.is_empty() {
        return false;
    }
    let (hostname, port) = if let Some(rest) = host.strip_prefix('[') {
        let Some((address, after)) = rest.split_once(']') else {
            return false;
        };
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            match port.parse::<u16>() {
                Ok(port) => Some(port),
                Err(_) => return false,
            }
        } else {
            return false;
        };
        (format!("[{address}]"), port)
    } else if let Some((name, port)) = host.rsplit_once(':') {
        match port.parse::<u16>() {
            Ok(port) => (name.to_ascii_lowercase(), Some(port)),
            Err(_) => (host.to_ascii_lowercase(), None),
        }
    } else {
        (host.to_ascii_lowercase(), None)
    };
    if !matches!(hostname.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
        return false;
    }
    port.is_none_or(|port| port == expected_port)
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({
        "status": "ok",
        "name": "ophydra",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn version() -> Json<serde_json::Value> {
    Json(json!({
        "name": "ophydra",
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": API_VERSION,
    }))
}

async fn capabilities() -> Json<serde_json::Value> {
    Json(json!({
        "api_version": API_VERSION,
        "read_only": true,
        "loopback_only": true,
        "endpoints": [
            "/",
            "/api/health",
            "/api/version",
            "/api/capabilities",
            "/api/runs",
            "/api/runs/{run_id}",
            "/api/runs/{run_id}/report/{format}",
            "/metrics",
        ],
        "report_formats": REPORT_FORMATS,
        "run_filters": {
            "status": STATUS_VALUES,
            "source": SOURCE_VALUES,
        },
        "pagination": {
            "default_limit": DEFAULT_LIMIT,
            "max_limit": MAX_LIMIT,
            "default_offset": 0,
        },
    }))
}

fn parse_status_filter(raw: &str) -> Result<ExecutionStatus, ApiError> {
    match raw {
        "created" => Ok(ExecutionStatus::Created),
        "validating" => Ok(ExecutionStatus::Validating),
        "running" => Ok(ExecutionStatus::Running),
        "completed" => Ok(ExecutionStatus::Completed),
        "cancelled" => Ok(ExecutionStatus::Cancelled),
        "timed_out" => Ok(ExecutionStatus::TimedOut),
        "failed" => Ok(ExecutionStatus::Failed),
        _ => Err(ApiError::bad_request(
            "invalid_status",
            format!("status must be one of: {}", STATUS_VALUES.join(", ")),
        )),
    }
}

fn parse_source_filter(raw: &str) -> Result<RunSource, ApiError> {
    match raw {
        "demo" => Ok(RunSource::Demo),
        "run" => Ok(RunSource::Run),
        "replay" => Ok(RunSource::Replay),
        _ => Err(ApiError::bad_request(
            "invalid_source",
            format!("source must be one of: {}", SOURCE_VALUES.join(", ")),
        )),
    }
}

async fn list_runs(
    State(state): State<AppState>,
    query: Result<Query<RunsQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => {
            return ApiError::bad_request(
                "invalid_query",
                "unsupported or malformed query parameters; supported: limit, offset, status, source",
            )
            .into_response();
        }
    };
    let limit = match query.limit.as_deref() {
        None => DEFAULT_LIMIT,
        Some(raw) => match raw.parse::<u32>() {
            Ok(value) if (1..=MAX_LIMIT).contains(&value) => value,
            _ => {
                return ApiError::bad_request(
                    "invalid_limit",
                    format!("limit must be an integer between 1 and {MAX_LIMIT}"),
                )
                .into_response();
            }
        },
    };
    let offset = match query.offset.as_deref() {
        None => 0,
        Some(raw) => match raw.parse::<u32>() {
            Ok(value) => value,
            Err(_) => {
                return ApiError::bad_request(
                    "invalid_offset",
                    "offset must be a non-negative integer",
                )
                .into_response();
            }
        },
    };
    let status = match query.status.as_deref() {
        None => None,
        Some(raw) => match parse_status_filter(raw) {
            Ok(status) => Some(status),
            Err(error) => return error.into_response(),
        },
    };
    let source = match query.source.as_deref() {
        None => None,
        Some(raw) => match parse_source_filter(raw) {
            Ok(source) => Some(source),
            Err(error) => return error.into_response(),
        },
    };
    let store = match open_store(&state) {
        Ok(store) => store,
        Err(error) => return internal_error("open store", &error),
    };
    let total = match store.count_runs_filtered(status, source) {
        Ok(total) => total,
        Err(error) => return internal_error("count runs", &error),
    };
    let runs = match store.list_runs_filtered(limit, offset, status, source) {
        Ok(runs) => runs,
        Err(error) => return internal_error("list runs", &error),
    };
    let has_more =
        u64::from(offset).saturating_add(u64::try_from(runs.len()).unwrap_or(u64::MAX)) < total;
    Json(json!({
        "runs": runs,
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
    }))
    .into_response()
}

async fn show_run(
    State(state): State<AppState>,
    AxumPath(raw_run_id): AxumPath<String>,
) -> Response {
    let run_id = match parse_run_id(&raw_run_id) {
        Ok(run_id) => run_id,
        Err(error) => return error.into_response(),
    };
    let store = match open_store(&state) {
        Ok(store) => store,
        Err(error) => return internal_error("open store", &error),
    };
    match store.get_run(run_id) {
        Ok(Some(stored)) => Json(stored).into_response(),
        Ok(None) => ApiError::not_found("run_not_found", format!("run `{run_id}` was not found"))
            .into_response(),
        Err(error) => internal_error("get run", &error),
    }
}

async fn run_report(
    State(state): State<AppState>,
    AxumPath((raw_run_id, format)): AxumPath<(String, String)>,
) -> Response {
    let run_id = match parse_run_id(&raw_run_id) {
        Ok(run_id) => run_id,
        Err(error) => return error.into_response(),
    };
    let store = match open_store(&state) {
        Ok(store) => store,
        Err(error) => return internal_error("open store", &error),
    };
    let stored = match store.get_run(run_id) {
        Ok(Some(stored)) => stored,
        Ok(None) => {
            return ApiError::not_found("run_not_found", format!("run `{run_id}` was not found"))
                .into_response();
        }
        Err(error) => return internal_error("get run", &error),
    };
    let (content_type, body) = match format.as_str() {
        "json" => match render_json(&stored.result) {
            Ok(body) => ("application/json; charset=utf-8", body),
            Err(error) => return internal_error("render json report", &error),
        },
        "csv" => ("text/csv; charset=utf-8", render_csv(&stored.result)),
        "html" => ("text/html; charset=utf-8", render_html(&stored.result)),
        _ => {
            return ApiError::bad_request(
                "unsupported_report_format",
                "report format must be one of: json, csv, html",
            )
            .into_response();
        }
    };
    match Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
    {
        Ok(response) => response,
        Err(error) => internal_error("build report response", &error),
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    let store = match open_store(&state) {
        Ok(store) => store,
        Err(error) => return internal_error("open store", &error),
    };
    let total = match store.count_runs() {
        Ok(total) => total,
        Err(error) => return internal_error("count runs", &error),
    };
    let schema_version = match store.schema_version() {
        Ok(version) => version,
        Err(error) => return internal_error("read schema version", &error),
    };
    let by_status = match store.count_by_status() {
        Ok(counts) => counts,
        Err(error) => return internal_error("count runs by status", &error),
    };

    let mut output = String::new();
    let _ = writeln!(output, "# HELP ophydra_build_info Build information.");
    let _ = writeln!(output, "# TYPE ophydra_build_info gauge");
    let _ = writeln!(
        output,
        "ophydra_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        output,
        "# HELP ophydra_history_schema_version SQLite schema version."
    );
    let _ = writeln!(output, "# TYPE ophydra_history_schema_version gauge");
    let _ = writeln!(output, "ophydra_history_schema_version {schema_version}");
    let _ = writeln!(
        output,
        "# HELP ophydra_history_runs_total Number of stored audit runs."
    );
    let _ = writeln!(output, "# TYPE ophydra_history_runs_total gauge");
    let _ = writeln!(output, "ophydra_history_runs_total {total}");
    let _ = writeln!(
        output,
        "# HELP ophydra_history_runs Number of stored audit runs by status."
    );
    let _ = writeln!(output, "# TYPE ophydra_history_runs gauge");
    for (status, count) in by_status {
        let _ = writeln!(
            output,
            "ophydra_history_runs{{status=\"{}\"}} {count}",
            status.as_str()
        );
    }

    match Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(Body::from(output))
    {
        Ok(response) => response,
        Err(error) => internal_error("build metrics response", &error),
    }
}

async fn dashboard(State(state): State<AppState>) -> Response {
    let store = match open_store(&state) {
        Ok(store) => store,
        Err(error) => return internal_error("open store", &error),
    };
    let runs = match store.list_runs(DASHBOARD_LIMIT) {
        Ok(runs) => runs,
        Err(error) => return internal_error("list runs", &error),
    };
    match Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(render_dashboard(&runs)))
    {
        Ok(response) => response,
        Err(error) => internal_error("build dashboard response", &error),
    }
}

async fn not_found() -> Response {
    ApiError::not_found("not_found", "route not found").into_response()
}

fn render_dashboard(runs: &[RunSummary]) -> String {
    let mut html = String::new();
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(html, "<title>Ophydra local dashboard</title>");
    let _ = writeln!(html, "<style>{DASHBOARD_CSS}</style>");
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    let _ = writeln!(html, "<h1>Ophydra local dashboard</h1>");
    let _ = writeln!(
        html,
        "<p class=\"lead\">Read-only view of the local SQLite audit history (showing up to {DASHBOARD_LIMIT} runs). Simulation-only milestone.</p>"
    );
    if runs.is_empty() {
        let _ = writeln!(
            html,
            "<p class=\"empty\">No runs stored yet. Run <span class=\"mono\">ophydra demo</span> or <span class=\"mono\">ophydra run examples/lab.toml</span>.</p>"
        );
    } else {
        let _ = writeln!(html, "<table>");
        let _ = writeln!(
            html,
            "<thead><tr><th>Run</th><th>Recorded (UTC)</th><th>Adapter</th><th>Status</th><th>Source</th><th>Summary</th><th>Links</th></tr></thead>"
        );
        let _ = writeln!(html, "<tbody>");
        for run in runs {
            let run_id = run.run_id.to_string();
            let escaped_id = html_escape(&run_id);
            let escaped_time = html_escape(&run.recorded_at.to_string());
            let escaped_adapter = html_escape(run.adapter.as_str());
            let escaped_status = html_escape(run.status.as_str());
            let escaped_source = html_escape(run.source.as_str());
            let summary = run.summary;
            let links = format!(
                "<a href=\"/api/runs/{escaped_id}/report/html\">HTML</a><a href=\"/api/runs/{escaped_id}\">JSON</a><a href=\"/api/runs/{escaped_id}/report/csv\">CSV</a>"
            );
            let _ = writeln!(
                html,
                "<tr><td class=\"mono\">{escaped_id}</td><td class=\"mono\">{escaped_time}</td><td>{escaped_adapter}</td><td>{escaped_status}</td><td>{escaped_source}</td><td>total={} passed={} failed={} inconclusive={} skipped={} not_applicable={}</td><td class=\"links\">{links}</td></tr>",
                summary.total,
                summary.passed,
                summary.failed,
                summary.inconclusive,
                summary.skipped,
                summary.not_applicable
            );
        }
        let _ = writeln!(html, "</tbody>");
        let _ = writeln!(html, "</table>");
    }
    let _ = writeln!(
        html,
        "<footer>Read-only local API. JSON endpoints: <span class=\"mono\">/api/health</span>, <span class=\"mono\">/api/version</span>, <span class=\"mono\">/api/capabilities</span>, <span class=\"mono\">/api/runs</span>, <span class=\"mono\">/api/runs/{{id}}</span>; metrics: <span class=\"mono\">/metrics</span>. No scripts or external resources.</footer>"
    );
    let _ = writeln!(html, "</body>");
    let _ = writeln!(html, "</html>");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::http::{Method, Request};
    use ophydra_core::errors::ErrorCategory;
    use ophydra_core::ids::{AdapterId, TargetId};
    use ophydra_core::models::{AuditFinding, AuditResult, CheckOutcome};
    use ophydra_core::state::ExecutionStatus;
    use ophydra_store::{RunSource, StoredRun};
    use tower::ServiceExt;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_db(label: &str) -> PathBuf {
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "ophydra-serve-{label}-{}-{unique}.db",
            std::process::id()
        ))
    }

    fn sample_run() -> StoredRun {
        let findings = vec![
            AuditFinding {
                target: TargetId::new("lab-accepted").expect("valid target id"),
                outcome: CheckOutcome::Passed,
                error_category: None,
                detail: "simulated acceptance".to_owned(),
            },
            AuditFinding {
                target: TargetId::new("lab-xss").expect("valid target id"),
                outcome: CheckOutcome::Inconclusive,
                error_category: Some(ErrorCategory::Timeout),
                detail: "detail with <script>alert(1)</script>".to_owned(),
            },
        ];
        let result = AuditResult::new(
            AuditRunId::generate(),
            AdapterId::new("simulator").expect("valid adapter id"),
            ExecutionStatus::Completed,
            findings,
        );
        StoredRun::new(
            result,
            RunSource::Demo,
            "version = 1\nadapter = \"simulator\"\n",
            None,
        )
    }

    fn run_recorded(recorded_at: &str, status: ExecutionStatus, source: RunSource) -> StoredRun {
        let findings = vec![AuditFinding {
            target: TargetId::new("lab-accepted").expect("valid target id"),
            outcome: CheckOutcome::Passed,
            error_category: None,
            detail: "simulated acceptance".to_owned(),
        }];
        let result = AuditResult::new(
            AuditRunId::generate(),
            AdapterId::new("simulator").expect("valid adapter id"),
            status,
            findings,
        );
        StoredRun::at(
            recorded_at.parse().expect("valid timestamp"),
            result,
            source,
            "version = 1\nadapter = \"simulator\"\n",
            None,
        )
    }

    fn seeded_router(label: &str) -> (Router, PathBuf, StoredRun) {
        let path = test_db(label);
        let run = sample_run();
        let store = RunStore::open(&path).expect("opens store");
        store.save_run(&run).expect("saves run");
        drop(store);
        (build_router(path.clone(), 7878), path, run)
    }

    async fn get(app: &Router, uri: &str) -> Response {
        get_with_host(app, uri, "127.0.0.1:7878").await
    }

    async fn get_with_host(app: &Router, uri: &str, host: &str) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("host", host)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("router responds")
    }

    async fn body_text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body collects");
        String::from_utf8(bytes.to_vec()).expect("body is utf-8")
    }

    #[tokio::test]
    async fn health_endpoint_returns_strict_json() {
        let (app, path, _run) = seeded_router("health");
        let response = get(&app, "/api/health").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert!(
            response
                .headers()
                .contains_key(header::CONTENT_SECURITY_POLICY)
        );
        let body = body_text(response).await;
        let value: serde_json::Value = serde_json::from_str(&body).expect("valid json");
        assert_eq!(value["status"], "ok");
        assert_eq!(value["name"], "ophydra");
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn runs_list_and_detail_endpoints_work() {
        let (app, path, run) = seeded_router("runs");
        let list_response = get(&app, "/api/runs").await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list: serde_json::Value =
            serde_json::from_str(&body_text(list_response).await).expect("list json");
        let runs = list["runs"].as_array().expect("runs array");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0]["run_id"], run.run_id.to_string());
        assert_eq!(list["total"], 1);
        assert_eq!(list["limit"], DEFAULT_LIMIT);
        assert_eq!(list["offset"], 0);
        assert_eq!(list["has_more"], false);

        let detail_response = get(&app, &format!("/api/runs/{}", run.run_id)).await;
        assert_eq!(detail_response.status(), StatusCode::OK);
        let detail: serde_json::Value =
            serde_json::from_str(&body_text(detail_response).await).expect("detail json");
        assert_eq!(detail["run_id"], run.run_id.to_string());
        assert_eq!(detail["source"], "demo");
        assert_eq!(
            detail["result"]["findings"]
                .as_array()
                .expect("findings")
                .len(),
            2
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn version_and_capabilities_describe_the_read_only_api() {
        let (app, path, _run) = seeded_router("capabilities");
        let version_response = get(&app, "/api/version").await;
        assert_eq!(version_response.status(), StatusCode::OK);
        let version: serde_json::Value =
            serde_json::from_str(&body_text(version_response).await).expect("version json");
        assert_eq!(version["name"], "ophydra");
        assert_eq!(version["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(version["api_version"], API_VERSION);

        let capabilities_response = get(&app, "/api/capabilities").await;
        assert_eq!(capabilities_response.status(), StatusCode::OK);
        let capabilities: serde_json::Value =
            serde_json::from_str(&body_text(capabilities_response).await)
                .expect("capabilities json");
        assert_eq!(capabilities["api_version"], API_VERSION);
        assert_eq!(capabilities["read_only"], true);
        assert_eq!(capabilities["loopback_only"], true);
        assert_eq!(
            capabilities["report_formats"],
            json!(["json", "csv", "html"])
        );
        assert_eq!(capabilities["run_filters"]["status"], json!(STATUS_VALUES));
        assert_eq!(capabilities["run_filters"]["source"], json!(SOURCE_VALUES));
        assert_eq!(capabilities["pagination"]["default_limit"], DEFAULT_LIMIT);
        assert_eq!(capabilities["pagination"]["max_limit"], MAX_LIMIT);
        assert_eq!(capabilities["pagination"]["default_offset"], 0);
        let endpoints = capabilities["endpoints"].as_array().expect("endpoints");
        for expected in [
            "/",
            "/api/health",
            "/api/version",
            "/api/capabilities",
            "/api/runs",
            "/api/runs/{run_id}",
            "/api/runs/{run_id}/report/{format}",
            "/metrics",
        ] {
            assert!(endpoints.iter().any(|value| value == expected));
        }
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn runs_list_supports_filters_and_pagination() {
        let path = test_db("filters");
        let first = run_recorded(
            "2026-12-30T10:00:00Z",
            ExecutionStatus::Completed,
            RunSource::Run,
        );
        let second = run_recorded(
            "2026-12-30T11:00:00Z",
            ExecutionStatus::Failed,
            RunSource::Demo,
        );
        let replay = run_recorded(
            "2026-12-30T12:00:00Z",
            ExecutionStatus::Completed,
            RunSource::Replay,
        );
        let store = RunStore::open(&path).expect("opens store");
        store.save_run(&first).expect("saves first");
        store.save_run(&second).expect("saves second");
        store.save_run(&replay).expect("saves replay");
        drop(store);
        let app = build_router(path.clone(), 7878);

        let latest = get(&app, "/api/runs").await;
        let latest: serde_json::Value =
            serde_json::from_str(&body_text(latest).await).expect("list json");
        assert_eq!(latest["total"], 3);
        assert_eq!(latest["has_more"], false);
        let runs = latest["runs"].as_array().expect("runs");
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0]["run_id"], replay.run_id.to_string());
        assert_eq!(runs[1]["run_id"], second.run_id.to_string());
        assert_eq!(runs[2]["run_id"], first.run_id.to_string());

        let completed = get(&app, "/api/runs?status=completed").await;
        let completed: serde_json::Value =
            serde_json::from_str(&body_text(completed).await).expect("list json");
        assert_eq!(completed["total"], 2);
        let runs = completed["runs"].as_array().expect("runs");
        assert_eq!(runs.len(), 2);
        assert!(runs.iter().all(|run| run["status"] == "completed"));

        let demo = get(&app, "/api/runs?source=demo").await;
        let demo: serde_json::Value =
            serde_json::from_str(&body_text(demo).await).expect("list json");
        assert_eq!(demo["total"], 1);
        assert_eq!(demo["runs"][0]["run_id"], second.run_id.to_string());

        let combined = get(&app, "/api/runs?status=completed&source=replay").await;
        let combined: serde_json::Value =
            serde_json::from_str(&body_text(combined).await).expect("list json");
        assert_eq!(combined["total"], 1);
        assert_eq!(combined["runs"][0]["run_id"], replay.run_id.to_string());

        let middle = get(&app, "/api/runs?limit=1&offset=1").await;
        let middle: serde_json::Value =
            serde_json::from_str(&body_text(middle).await).expect("list json");
        assert_eq!(middle["total"], 3);
        assert_eq!(middle["limit"], 1);
        assert_eq!(middle["offset"], 1);
        assert_eq!(middle["has_more"], true);
        assert_eq!(middle["runs"].as_array().expect("runs").len(), 1);
        assert_eq!(middle["runs"][0]["run_id"], second.run_id.to_string());

        let last_page = get(&app, "/api/runs?limit=2&offset=1").await;
        let last_page: serde_json::Value =
            serde_json::from_str(&body_text(last_page).await).expect("list json");
        assert_eq!(last_page["total"], 3);
        assert_eq!(last_page["has_more"], false);
        let runs = last_page["runs"].as_array().expect("runs");
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0]["run_id"], second.run_id.to_string());
        assert_eq!(runs[1]["run_id"], first.run_id.to_string());

        let beyond = get(&app, "/api/runs?offset=99").await;
        let beyond: serde_json::Value =
            serde_json::from_str(&body_text(beyond).await).expect("list json");
        assert_eq!(beyond["total"], 3);
        assert_eq!(beyond["has_more"], false);
        assert!(beyond["runs"].as_array().expect("runs").is_empty());

        let no_match = get(&app, "/api/runs?status=timed_out&source=replay").await;
        let no_match: serde_json::Value =
            serde_json::from_str(&body_text(no_match).await).expect("list json");
        assert_eq!(no_match["total"], 0);
        assert_eq!(no_match["has_more"], false);
        assert!(no_match["runs"].as_array().expect("runs").is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn invalid_queries_ids_and_missing_runs_return_structured_errors() {
        let (app, path, _run) = seeded_router("errors");
        for (uri, expected_status, expected_code) in [
            (
                "/api/runs?limit=0",
                StatusCode::BAD_REQUEST,
                "invalid_limit",
            ),
            (
                "/api/runs?limit=201",
                StatusCode::BAD_REQUEST,
                "invalid_limit",
            ),
            (
                "/api/runs?limit=abc",
                StatusCode::BAD_REQUEST,
                "invalid_limit",
            ),
            (
                "/api/runs?other=1",
                StatusCode::BAD_REQUEST,
                "invalid_query",
            ),
            (
                "/api/runs?limit=10&limit=20",
                StatusCode::BAD_REQUEST,
                "invalid_query",
            ),
            (
                "/api/runs?offset=-1",
                StatusCode::BAD_REQUEST,
                "invalid_offset",
            ),
            (
                "/api/runs?offset=abc",
                StatusCode::BAD_REQUEST,
                "invalid_offset",
            ),
            (
                "/api/runs?status=bogus",
                StatusCode::BAD_REQUEST,
                "invalid_status",
            ),
            (
                "/api/runs?status=completed&status=failed",
                StatusCode::BAD_REQUEST,
                "invalid_query",
            ),
            (
                "/api/runs?source=bogus",
                StatusCode::BAD_REQUEST,
                "invalid_source",
            ),
            (
                "/api/runs/not-a-uuid",
                StatusCode::BAD_REQUEST,
                "invalid_run_id",
            ),
            (
                "/api/runs/00000000-0000-4000-8000-000000000000",
                StatusCode::NOT_FOUND,
                "run_not_found",
            ),
            (
                "/api/runs/00000000-0000-4000-8000-000000000000/report/html",
                StatusCode::NOT_FOUND,
                "run_not_found",
            ),
            ("/unknown", StatusCode::NOT_FOUND, "not_found"),
        ] {
            let response = get(&app, uri).await;
            assert_eq!(response.status(), expected_status, "uri: {uri}");
            let value: serde_json::Value =
                serde_json::from_str(&body_text(response).await).expect("error json");
            assert_eq!(value["error"]["code"], expected_code, "uri: {uri}");
            assert!(
                value["error"]["message"]
                    .as_str()
                    .is_some_and(|m| !m.is_empty())
            );
        }

        let bad_id_with_format = get(&app, "/api/runs/not-a-uuid/report/xml").await;
        assert_eq!(bad_id_with_format.status(), StatusCode::BAD_REQUEST);
        let value: serde_json::Value =
            serde_json::from_str(&body_text(bad_id_with_format).await).expect("error json");
        assert_eq!(value["error"]["code"], "invalid_run_id");
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_requests_are_served() {
        let (app, path, run) = seeded_router("concurrent");
        let run_id = run.run_id.to_string();
        let mut handles = Vec::new();
        for index in 0..16 {
            let app = app.clone();
            let uri = match index % 4 {
                0 => "/api/runs?status=completed".to_owned(),
                1 => format!("/api/runs/{run_id}"),
                2 => "/api/capabilities".to_owned(),
                _ => "/api/runs?limit=1&offset=0".to_owned(),
            };
            handles.push(tokio::spawn(async move {
                let response = get(&app, &uri).await;
                let status = response.status();
                let body = body_text(response).await;
                (uri, status, body)
            }));
        }
        for handle in handles {
            let (uri, status, body) = handle.await.expect("request task completes");
            assert_eq!(status, StatusCode::OK, "uri: {uri}");
            assert!(!body.is_empty(), "uri: {uri}");
        }
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn only_read_methods_are_routed() {
        let (app, path, _run) = seeded_router("methods");
        for (method, uri) in [
            (Method::POST, "/api/runs"),
            (
                Method::DELETE,
                "/api/runs/00000000-0000-4000-8000-000000000000",
            ),
            (Method::PUT, "/api/health"),
            (Method::POST, "/"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(uri)
                        .header("host", "127.0.0.1:7878")
                        .body(Body::empty())
                        .expect("request builds"),
                )
                .await
                .expect("router responds");
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {uri}"
            );
        }
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn report_endpoints_render_json_csv_and_escaped_html() {
        let (app, path, run) = seeded_router("reports");
        let base = format!("/api/runs/{}/report", run.run_id);

        let json_response = get(&app, &format!("{base}/json")).await;
        assert_eq!(json_response.status(), StatusCode::OK);
        assert_eq!(
            json_response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json; charset=utf-8")
        );
        let json: serde_json::Value =
            serde_json::from_str(&body_text(json_response).await).expect("report json");
        assert_eq!(json["run_id"], run.run_id.to_string());

        let csv_response = get(&app, &format!("{base}/csv")).await;
        assert_eq!(csv_response.status(), StatusCode::OK);
        let csv_body = body_text(csv_response).await;
        assert!(
            csv_body.starts_with("run_id,adapter,status,target,outcome,error_category,detail\n")
        );
        assert!(csv_body.contains("lab-accepted"));

        let html_response = get(&app, &format!("{base}/html")).await;
        assert_eq!(html_response.status(), StatusCode::OK);
        assert_eq!(
            html_response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        let html_body = body_text(html_response).await;
        assert!(html_body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html_body.contains("<script"));
        assert!(html_body.contains("default-src 'none'"));

        let unsupported = get(&app, &format!("{base}/xml")).await;
        assert_eq!(unsupported.status(), StatusCode::BAD_REQUEST);
        let value: serde_json::Value =
            serde_json::from_str(&body_text(unsupported).await).expect("error json");
        assert_eq!(value["error"]["code"], "unsupported_report_format");
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn dashboard_and_metrics_are_read_only_and_escaped() {
        let (app, path, run) = seeded_router("dashboard");
        let dashboard_response = get(&app, "/").await;
        assert_eq!(dashboard_response.status(), StatusCode::OK);
        let body = body_text(dashboard_response).await;
        assert!(body.contains("Ophydra local dashboard"));
        assert!(body.contains(&run.run_id.to_string()));
        assert!(body.contains("report/html"));
        assert!(!body.contains("<script"));
        assert!(body.contains("default-src 'none'") || !body.contains("<script"));

        let metrics_response = get(&app, "/metrics").await;
        assert_eq!(metrics_response.status(), StatusCode::OK);
        let metrics_body = body_text(metrics_response).await;
        assert!(metrics_body.contains("ophydra_build_info{"));
        assert!(metrics_body.contains("ophydra_history_runs_total 1"));
        assert!(metrics_body.contains("ophydra_history_runs{status=\"completed\"} 1"));
        assert!(metrics_body.contains("ophydra_history_schema_version 1"));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn host_header_must_be_localhost_with_matching_port() {
        let (app, path, _run) = seeded_router("host");
        for host in [
            "evil.example",
            "localhost:9999",
            "127.0.0.1:9999",
            "[::1]:9999",
        ] {
            let response = get_with_host(&app, "/api/health", host).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "host: {host}");
            let value: serde_json::Value =
                serde_json::from_str(&body_text(response).await).expect("error json");
            assert_eq!(value["error"]["code"], "invalid_host");
        }
        for host in [
            "localhost:7878",
            "127.0.0.1:7878",
            "[::1]:7878",
            "localhost",
        ] {
            let response = get_with_host(&app, "/api/health", host).await;
            assert_eq!(response.status(), StatusCode::OK, "host: {host}");
        }
        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("router responds");
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
        let value: serde_json::Value =
            serde_json::from_str(&body_text(missing).await).expect("error json");
        assert_eq!(value["error"]["code"], "missing_host");
        let _ = std::fs::remove_file(path);
    }
}
