//! End-to-end smoke test for `ophydra serve` over a real loopback socket.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn fresh_db(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "ophydra-serve-e2e-{label}-{}-{unique}.db",
        std::process::id()
    ))
}

fn get(port: u16, host: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connects to local API");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("sets timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .expect("writes request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("reads response");
    response
}

fn body(response: &str) -> &str {
    response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("response has header separator")
}

#[test]
fn serve_binary_exposes_read_only_local_endpoints() {
    let db = fresh_db("e2e");
    let db_text = db.to_str().expect("utf-8 path");

    let demo = Command::new(env!("CARGO_BIN_EXE_ophydra"))
        .args(["--db", db_text, "--format", "json", "demo"])
        .output()
        .expect("runs demo");
    assert!(demo.status.success(), "demo failed");
    let demo_json: Value = serde_json::from_slice(&demo.stdout).expect("demo json");
    let run_id = demo_json["run_id"].as_str().expect("run id").to_owned();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ophydra"))
        .args(["--db", db_text, "serve", "--bind", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns serve");
    let stderr = child.stderr.take().expect("piped stderr");
    let guard = ChildGuard(child);
    let mut reader = BufReader::new(stderr);
    let port = loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("reads stderr");
        if read == 0 {
            panic!("serve exited before announcing its listen address");
        }
        if let Some(address) = line
            .trim()
            .strip_prefix("Ophydra local API listening on http://")
        {
            break address
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok())
                .expect("listen address includes a port");
        }
    };
    let host = format!("127.0.0.1:{port}");

    let health = get(port, &host, "/api/health");
    assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
    assert!(
        health
            .to_ascii_lowercase()
            .contains("content-security-policy:")
    );
    assert!(
        health
            .to_ascii_lowercase()
            .contains("x-content-type-options: nosniff")
    );
    let health_json: Value = serde_json::from_str(body(&health)).expect("health json");
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["version"], env!("CARGO_PKG_VERSION"));

    let version = get(port, &host, "/api/version");
    assert!(version.starts_with("HTTP/1.1 200 OK"), "{version}");
    let version_json: Value = serde_json::from_str(body(&version)).expect("version json");
    assert_eq!(version_json["api_version"], 1);
    assert_eq!(version_json["version"], env!("CARGO_PKG_VERSION"));

    let capabilities = get(port, &host, "/api/capabilities");
    assert!(
        capabilities.starts_with("HTTP/1.1 200 OK"),
        "{capabilities}"
    );
    let capabilities_json: Value =
        serde_json::from_str(body(&capabilities)).expect("capabilities json");
    assert_eq!(capabilities_json["read_only"], true);
    assert_eq!(capabilities_json["loopback_only"], true);

    let filtered = get(
        port,
        &host,
        "/api/runs?status=completed&source=demo&limit=1&offset=0",
    );
    assert!(filtered.starts_with("HTTP/1.1 200 OK"), "{filtered}");
    let filtered_json: Value = serde_json::from_str(body(&filtered)).expect("list json");
    assert_eq!(filtered_json["total"], 1);
    assert_eq!(filtered_json["has_more"], false);
    assert_eq!(filtered_json["runs"][0]["run_id"], run_id);

    let dashboard = get(port, &host, "/");
    assert!(dashboard.starts_with("HTTP/1.1 200 OK"), "{dashboard}");
    assert!(body(&dashboard).contains(&run_id));
    assert!(body(&dashboard).contains("/api/runs/"));
    assert!(!body(&dashboard).contains("<script"));

    let report = get(port, &host, &format!("/api/runs/{run_id}/report/html"));
    assert!(report.starts_with("HTTP/1.1 200 OK"), "{report}");
    assert!(body(&report).contains("<!DOCTYPE html>"));
    assert!(body(&report).contains("lab-accepted"));

    let metrics = get(port, &host, "/metrics");
    assert!(metrics.starts_with("HTTP/1.1 200 OK"), "{metrics}");
    assert!(body(&metrics).contains("ophydra_history_runs_total 1"));
    assert!(body(&metrics).contains("ophydra_history_runs{status=\"completed\"} 1"));

    let invalid_host = get(port, "evil.example", "/api/health");
    assert!(
        invalid_host.starts_with("HTTP/1.1 400 Bad Request"),
        "{invalid_host}"
    );
    assert!(body(&invalid_host).contains("invalid_host"));

    let unknown = get(port, &host, "/unknown");
    assert!(unknown.starts_with("HTTP/1.1 404 Not Found"), "{unknown}");
    assert!(body(&unknown).contains("not_found"));

    drop(guard);
    let _ = std::fs::remove_file(&db);
}
