//! End-to-end tests for the `ophydra` binary.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use serde_json::Value;

fn shared_test_db() -> PathBuf {
    static DB: OnceLock<PathBuf> = OnceLock::new();
    DB.get_or_init(|| {
        std::env::temp_dir().join(format!("ophydra-cli-tests-{}.db", std::process::id()))
    })
    .clone()
}

fn fresh_db(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "ophydra-cli-{label}-{}-{unique}.db",
        std::process::id()
    ))
}

fn ophydra() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ophydra"));
    command.env("OPHYDRA_DB", shared_test_db());
    command
}

fn run(args: &[&str]) -> Output {
    ophydra().args(args).output().expect("ophydra binary runs")
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn example_config() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("lab.toml")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_str(&stdout(output)).expect("stdout is valid JSON")
}

fn run_json(args: &[&str]) -> Value {
    let output = run(args);
    assert!(
        output.status.success(),
        "command failed: {}\nstderr: {}",
        args.join(" "),
        stderr(&output)
    );
    json_stdout(&output)
}

#[test]
fn help_lists_commands_and_safety_boundaries() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let text = stdout(&output);
    for expected in [
        "version",
        "config",
        "run",
        "demo",
        "history",
        "replay",
        "export",
        "serve",
        "completions",
        "man",
        "simulation by default",
        "Exit codes",
    ] {
        assert!(
            text.contains(expected),
            "help should mention {expected}:\n{text}"
        );
    }

    let config_help = run(&["config", "--help"]);
    assert!(config_help.status.success());
    assert!(stdout(&config_help).contains("validate"));

    let validate_help = run(&["config", "validate", "--help"]);
    assert!(validate_help.status.success());
    let validate_text = stdout(&validate_help);
    assert!(validate_text.contains("<FILE>"));
    assert!(validate_text.contains("TOML"));

    let run_help = run(&["run", "--help"]);
    assert!(run_help.status.success());
    let run_text = stdout(&run_help);
    for flag in [
        "--authorized",
        "--no-save",
        "--user",
        "--user-file",
        "--password-file",
        "--password-stdin",
        "--pair-file",
        "--pair-format",
        "--deduplicate",
        "--continue-after-found",
        "--show-credentials",
    ] {
        assert!(
            run_text.contains(flag),
            "run help should mention {flag}:\n{run_text}"
        );
    }
}

#[test]
fn config_validate_enforces_network_mode_gates_and_adapter_capabilities() {
    let fixture_path = fixture("network_lab_adapter.toml");
    let fixture_text = fixture_path.to_str().expect("utf-8 path");
    let output = run(&["--format", "json", "config", "validate", fixture_text]);
    assert_eq!(output.status.code(), Some(1));
    let value = json_stdout(&output);
    assert_eq!(value["valid"], false);
    let issues = value["issues"].as_array().expect("issues array");
    assert!(
        issues.iter().any(|issue| issue["code"] == "mode_mismatch"),
        "expected mode_mismatch issue, got {issues:?}"
    );

    let lab_db = fresh_db("authorized-lab");
    let lab = run(&[
        "--db",
        lab_db.to_str().expect("utf-8 path"),
        "run",
        example_config().to_str().expect("utf-8 path"),
        "--authorized",
        "--no-save",
    ]);
    assert!(
        lab.status.success(),
        "laboratory run accepts --authorized as a no-op: {}",
        stderr(&lab)
    );

    let http_fixture = fixture("network_http.toml");
    let http_text = http_fixture.to_str().expect("utf-8 path");
    let valid = run(&["config", "validate", http_text]);
    assert!(
        valid.status.success(),
        "network http config validates: {}",
        stderr(&valid)
    );
    assert!(stdout(&valid).contains("mode=network"));

    let unauthorized = run(&["run", http_text, "--no-save"]);
    assert_eq!(unauthorized.status.code(), Some(2));
    assert!(stderr(&unauthorized).contains("--authorized"));

    let no_credential = run(&["run", http_text, "--authorized", "--no-save"]);
    assert_eq!(no_credential.status.code(), Some(2));
    assert!(stderr(&no_credential).contains("runtime credential"));
}

#[test]
fn network_run_loads_single_password_file_without_leaking_it() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds probe listener");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let dir = std::env::temp_dir().join(format!("ophydra-network-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("creates temp dir");
    let config_path = dir.join("network.toml");
    let password_path = dir.join("password.txt");
    std::fs::write(
        &config_path,
        format!(
            r#"version = 1
adapter = "http"

[policy]
mode = "network"
allowed_targets = ["lab-http"]

[authorization]
confirmed = true

[network_scope]
min_interval_ms = 0

[[network_scope.grants]]
host = "127.0.0.1"
ports = ["{port}"]
transports = ["tcp"]

[budget]
max_attempts = 1
max_concurrency = 1
attempt_timeout_ms = 500
run_timeout_ms = 2000

[[targets]]
id = "lab-http"
label = "Closed loopback port"
[targets.options]
host = "127.0.0.1"
port = {port}
mode = "basic"
path = "/basic"
"#
        ),
    )
    .expect("writes config");
    std::fs::write(&password_path, "labpass\n").expect("writes password file");

    let config_text = config_path.to_str().expect("utf-8 path");
    let password_text = password_path.to_str().expect("utf-8 path");
    let output = run(&[
        "--format",
        "json",
        "run",
        config_text,
        "--authorized",
        "--user",
        "labuser",
        "--password-file",
        password_text,
        "--no-save",
    ]);
    assert!(
        output.status.success(),
        "network run completes with inconclusive finding: {}",
        stderr(&output)
    );
    let raw = stdout(&output);
    assert!(!raw.contains("labpass"));
    assert!(!stderr(&output).contains("labpass"));
    let result: Value = serde_json::from_str(&raw).expect("run stdout is JSON");
    assert_eq!(result["status"], "completed");
    assert_eq!(result["findings"][0]["outcome"], "inconclusive");
    let category = result["findings"][0]["error_category"]
        .as_str()
        .expect("error category");
    assert!(
        matches!(category, "unavailable" | "timeout"),
        "unexpected category: {category}"
    );

    let both_missing = run(&[
        "run",
        config_text,
        "--authorized",
        "--user",
        "labuser",
        "--no-save",
    ]);
    assert_eq!(both_missing.status.code(), Some(2));
    assert!(stderr(&both_missing).contains("must be provided together"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn version_human_output() {
    let output = run(&["version"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains(&format!("ophydra {}", env!("CARGO_PKG_VERSION"))));
    assert!(text.contains("commit:"));
    assert!(text.contains("target:"));
    assert!(text.contains("profile:"));
}

#[test]
fn version_json_output() {
    let value = run_json(&["--format", "json", "version"]);
    assert_eq!(value["name"], "ophydra");
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    for field in ["commit", "target", "profile"] {
        let text = value[field].as_str().expect("field is a string");
        assert!(!text.is_empty(), "{field} should not be empty");
    }
}

#[test]
fn config_validate_accepts_the_example_configuration() {
    let path = example_config();
    let path_text = path.to_str().expect("utf-8 path");

    let human = run(&["config", "validate", path_text]);
    assert!(human.status.success(), "stderr: {}", stderr(&human));
    let text = stdout(&human);
    assert!(text.contains("OK:"));
    assert!(text.contains("is valid"));
    assert!(text.contains("adapter=simulator"));
    assert!(text.contains("targets=7"));

    let json = run(&["--format", "json", "config", "validate", path_text]);
    assert!(json.status.success());
    let value = json_stdout(&json);
    assert_eq!(value["valid"], true);
    assert_eq!(value["issues"].as_array().expect("array").len(), 0);
    assert_eq!(value["path"], path_text);
}

#[test]
fn config_validate_reports_structured_issues_with_exit_code_one() {
    let cases = [
        ("denied_target.toml", "target_not_allowed"),
        ("unknown_field.toml", "schema"),
        ("syntax_error.toml", "toml_syntax"),
        ("bad_adapter_options.toml", "adapter_options"),
        ("unknown_adapter.toml", "unknown_adapter"),
        ("budget_exceeded.toml", "attempt_budget_exceeded"),
        ("duplicate_target.toml", "duplicate_target"),
    ];

    for (file, expected_code) in cases {
        let path = fixture(file);
        let path_text = path.to_str().expect("utf-8 path");
        let output = run(&["--format", "json", "config", "validate", path_text]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{file} should exit with code 1; stdout={} stderr={}",
            stdout(&output),
            stderr(&output)
        );
        let value = json_stdout(&output);
        assert_eq!(value["valid"], false, "{file}");
        let issues = value["issues"].as_array().expect("issues array");
        assert!(!issues.is_empty(), "{file} should report issues");
        let codes: Vec<&str> = issues
            .iter()
            .map(|issue| issue["code"].as_str().expect("code is a string"))
            .collect();
        assert!(
            codes.contains(&expected_code),
            "{file}: expected code {expected_code}, got {codes:?}"
        );
        for issue in issues {
            assert!(issue["message"].as_str().is_some_and(|m| !m.is_empty()));
            assert!(issue["field"].is_string());
        }
    }
}

#[test]
fn config_validate_human_output_for_invalid_file() {
    let path = fixture("denied_target.toml");
    let output = run(&["config", "validate", path.to_str().expect("utf-8 path")]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains("INVALID:"));
    assert!(text.contains("[target_not_allowed]"));
    assert!(text.contains("lab-b"));
}

#[test]
fn config_validate_missing_file_is_an_operational_error() {
    let path = fixture("does-not-exist.toml");
    let output = run(&[
        "--format",
        "json",
        "config",
        "validate",
        path.to_str().expect("utf-8 path"),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stdout(&output).is_empty(),
        "stdout must stay clean on errors"
    );
    assert!(stderr(&output).contains("error:"));
    assert!(stderr(&output).contains("does-not-exist.toml"));
}

#[test]
fn run_executes_the_example_configuration() {
    let path = example_config();
    let path_text = path.to_str().expect("utf-8 path");

    let human = run(&["run", path_text]);
    assert!(human.status.success(), "stderr: {}", stderr(&human));
    let text = stdout(&human);
    assert!(!text.contains("Ophydra simulation demo"));
    assert!(text.contains("status: completed"));
    assert!(text.contains("lab-accepted"));
    assert!(text.contains("lab-invalid-config"));
    assert!(
        text.contains(
            "summary: total=7 passed=1 failed=1 inconclusive=4 skipped=1 not_applicable=0"
        ),
        "unexpected run summary:\n{text}"
    );

    let output = run(&["--format", "json", "run", path_text]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let raw = stdout(&output);
    assert!(!raw.contains("fixture-value-not-a-credential"));
    let value: Value = serde_json::from_str(&raw).expect("run stdout is JSON");
    assert_eq!(value["adapter"], "simulator");
    assert_eq!(value["status"], "completed");
    assert_eq!(value["findings"].as_array().expect("findings").len(), 7);
    assert_eq!(value["summary"]["total"], 7);
    assert_eq!(value["summary"]["passed"], 1);
    assert_eq!(value["summary"]["failed"], 1);
    assert_eq!(value["summary"]["inconclusive"], 4);
    assert_eq!(value["summary"]["skipped"], 1);
}

#[test]
fn run_rejects_invalid_configuration_with_exit_code_one() {
    let path = fixture("denied_target.toml");
    let output = run(&[
        "--format",
        "json",
        "run",
        path.to_str().expect("utf-8 path"),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let value = json_stdout(&output);
    assert_eq!(value["valid"], false);
    let first = &value["issues"][0];
    assert_eq!(first["code"], "target_not_allowed");
}

#[test]
fn run_missing_file_is_an_operational_error() {
    let path = fixture("does-not-exist.toml");
    let output = run(&["run", path.to_str().expect("utf-8 path")]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("error:"));
}

#[test]
fn run_is_reproducible_except_for_the_run_id() {
    let path = example_config();
    let path_text = path.to_str().expect("utf-8 path");
    let first = run_json(&["--format", "json", "run", path_text]);
    let second = run_json(&["--format", "json", "run", path_text]);
    assert_ne!(first["run_id"], second["run_id"]);
    assert_eq!(first["status"], second["status"]);
    assert_eq!(first["findings"], second["findings"]);
    assert_eq!(first["summary"], second["summary"]);
}

#[test]
fn shell_completions_are_generated_for_supported_shells() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let output = run(&["completions", shell]);
        assert!(output.status.success(), "{shell}: {}", stderr(&output));
        let text = stdout(&output);
        assert!(!text.is_empty(), "{shell} completion is empty");
        assert!(
            text.contains("ophydra"),
            "{shell} completion lacks binary name"
        );
        assert!(
            text.contains("completions"),
            "{shell} completion lacks subcommands"
        );
    }
}

#[test]
fn man_page_is_generated() {
    let output = run(&["man"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains(".TH ophydra"), "missing roff title:\n{text}");
    assert!(text.contains("run"), "missing run subcommand in man page");
}

#[test]
fn demo_human_output_shows_every_scenario_and_summary() {
    let output = run(&["demo"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Ophydra simulation demo"));
    assert!(text.contains("status: completed"));
    for expected in [
        "lab-accepted",
        "lab-rejected",
        "lab-unavailable",
        "lab-timeout",
        "lab-protocol-error",
        "lab-inconsistent-response",
        "lab-invalid-config",
    ] {
        assert!(text.contains(expected), "missing {expected}:\n{text}");
    }
    assert!(
        text.contains(
            "summary: total=7 passed=1 failed=1 inconclusive=4 skipped=1 not_applicable=0"
        ),
        "unexpected summary:\n{text}"
    );
}

#[test]
fn demo_json_matches_documented_schema_and_expected_classifications() {
    let output = run(&["--format", "json", "demo"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let raw = stdout(&output);
    assert!(!raw.contains("fixture-value-not-a-credential"));
    assert!(!stderr(&output).contains("fixture-value-not-a-credential"));

    let value: Value = serde_json::from_str(&raw).expect("stdout is JSON");
    assert!(value["run_id"].as_str().is_some_and(|id| !id.is_empty()));
    assert_eq!(value["adapter"], "simulator");
    assert_eq!(value["status"], "completed");

    let findings = value["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 7);
    let expected = [
        ("lab-accepted", "passed", Value::Null),
        ("lab-rejected", "failed", Value::Null),
        (
            "lab-unavailable",
            "inconclusive",
            Value::String("unavailable".into()),
        ),
        (
            "lab-timeout",
            "inconclusive",
            Value::String("timeout".into()),
        ),
        (
            "lab-protocol-error",
            "inconclusive",
            Value::String("protocol".into()),
        ),
        ("lab-inconsistent-response", "inconclusive", Value::Null),
        (
            "lab-invalid-config",
            "skipped",
            Value::String("configuration".into()),
        ),
    ];
    for (finding, (target, outcome, category)) in findings.iter().zip(expected) {
        assert_eq!(finding["target"], target);
        assert_eq!(finding["outcome"], outcome, "{target}");
        assert_eq!(finding["error_category"], category, "{target}");
        assert!(finding["detail"].as_str().is_some_and(|d| !d.is_empty()));
    }

    let summary = &value["summary"];
    assert_eq!(summary["total"], 7);
    assert_eq!(summary["passed"], 1);
    assert_eq!(summary["failed"], 1);
    assert_eq!(summary["inconclusive"], 4);
    assert_eq!(summary["skipped"], 1);
    assert_eq!(summary["not_applicable"], 0);
}

#[test]
fn json_stdout_stays_parseable_with_sensitive_debug_logging() {
    let output = run(&["--format", "json", "--log-level", "debug", "demo"]);
    assert!(output.status.success());
    let value = json_stdout(&output);
    assert_eq!(value["status"], "completed");
    let logs = stderr(&output);
    assert!(
        logs.contains("audit event"),
        "expected debug events in stderr:\n{logs}"
    );
    assert!(
        logs.contains("attempt_finished"),
        "expected structured events:\n{logs}"
    );
    assert!(!logs.contains("fixture-value-not-a-credential"));
}

#[test]
fn demo_runs_are_reproducible_except_for_the_run_id() {
    let first = run_json(&["--format", "json", "demo"]);
    let second = run_json(&["--format", "json", "demo"]);
    assert_ne!(first["run_id"], second["run_id"]);
    assert_eq!(first["adapter"], second["adapter"]);
    assert_eq!(first["status"], second["status"]);
    assert_eq!(first["findings"], second["findings"]);
    assert_eq!(first["summary"], second["summary"]);
}

#[test]
fn run_and_demo_are_saved_and_listed_in_history() {
    let db = fresh_db("history");
    let db_text = db.to_str().expect("utf-8 path");
    let demo_output = run(&["--db", db_text, "--format", "json", "demo"]);
    assert!(
        demo_output.status.success(),
        "stderr: {}",
        stderr(&demo_output)
    );
    let demo = json_stdout(&demo_output);
    let run_output = run(&[
        "--db",
        db_text,
        "--format",
        "json",
        "run",
        example_config().to_str().expect("utf-8 path"),
    ]);
    assert!(
        run_output.status.success(),
        "stderr: {}",
        stderr(&run_output)
    );
    let run_value = json_stdout(&run_output);
    assert_ne!(demo["run_id"], run_value["run_id"]);

    let list_output = run(&["--db", db_text, "--format", "json", "history", "list"]);
    assert!(
        list_output.status.success(),
        "stderr: {}",
        stderr(&list_output)
    );
    let list = json_stdout(&list_output);
    let runs = list["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["run_id"], run_value["run_id"], "newest first");
    assert_eq!(runs[0]["source"], "run");
    assert_eq!(runs[0]["replayed_from"], Value::Null);
    assert_eq!(runs[0]["summary"]["total"], 7);
    assert_eq!(runs[1]["run_id"], demo["run_id"]);
    assert_eq!(runs[1]["source"], "demo");

    let human_list = run(&["--db", db_text, "history", "list", "--limit", "1"]);
    assert!(human_list.status.success());
    let text = stdout(&human_list);
    assert!(text.contains("RUN ID"));
    assert!(text.contains(run_value["run_id"].as_str().expect("run id")));
    assert!(!text.contains(demo["run_id"].as_str().expect("demo id")));
    let _ = std::fs::remove_file(&db);
}

#[test]
fn history_show_and_no_save_flags() {
    let db = fresh_db("show");
    let db_text = db.to_str().expect("utf-8 path");
    let run_output = run(&[
        "--db",
        db_text,
        "--format",
        "json",
        "run",
        example_config().to_str().expect("utf-8 path"),
    ]);
    assert!(run_output.status.success());
    let result = json_stdout(&run_output);
    let run_id = result["run_id"].as_str().expect("run id").to_owned();

    let show_json = run(&[
        "--db", db_text, "--format", "json", "history", "show", &run_id,
    ]);
    assert!(show_json.status.success(), "stderr: {}", stderr(&show_json));
    let stored = json_stdout(&show_json);
    assert_eq!(stored["run_id"], run_id);
    assert_eq!(stored["status"], "completed");
    assert_eq!(stored["source"], "run");
    assert_eq!(stored["replayed_from"], Value::Null);
    assert!(
        stored["config_toml"]
            .as_str()
            .is_some_and(|config| config.contains("adapter = \"simulator\""))
    );
    assert_eq!(
        stored["result"]["findings"]
            .as_array()
            .expect("findings")
            .len(),
        7
    );
    assert!(stored["recorded_at"].as_str().is_some());

    let show_human = run(&["--db", db_text, "history", "show", &run_id]);
    assert!(show_human.status.success());
    let text = stdout(&show_human);
    assert!(text.contains("recorded:"));
    assert!(text.contains("source: run"));
    assert!(text.contains("summary: total=7"));

    let no_save_demo = run(&["--db", db_text, "demo", "--no-save"]);
    assert!(no_save_demo.status.success());
    let no_save_run = run(&[
        "--db",
        db_text,
        "run",
        example_config().to_str().expect("utf-8 path"),
        "--no-save",
    ]);
    assert!(no_save_run.status.success());
    let list = run(&["--db", db_text, "--format", "json", "history", "list"]);
    assert_eq!(
        json_stdout(&list)["runs"].as_array().expect("runs").len(),
        1
    );
    let _ = std::fs::remove_file(&db);
}

#[test]
fn replay_reexecutes_the_stored_configuration_and_links_the_run() {
    let db = fresh_db("replay");
    let db_text = db.to_str().expect("utf-8 path");
    let first = run(&["--db", db_text, "--format", "json", "demo"]);
    assert!(first.status.success(), "stderr: {}", stderr(&first));
    let original = json_stdout(&first);
    let original_id = original["run_id"].as_str().expect("run id").to_owned();

    let replay_output = run(&["--db", db_text, "--format", "json", "replay", &original_id]);
    assert!(
        replay_output.status.success(),
        "stderr: {}",
        stderr(&replay_output)
    );
    let replayed = json_stdout(&replay_output);
    assert_ne!(replayed["run_id"], original["run_id"]);
    assert_eq!(replayed["findings"], original["findings"]);
    assert_eq!(replayed["summary"], original["summary"]);
    assert_eq!(replayed["status"], original["status"]);

    let replayed_id = replayed["run_id"].as_str().expect("run id");
    let show = run(&[
        "--db",
        db_text,
        "--format",
        "json",
        "history",
        "show",
        replayed_id,
    ]);
    assert!(show.status.success());
    let stored = json_stdout(&show);
    assert_eq!(stored["source"], "replay");
    assert_eq!(stored["replayed_from"], original["run_id"]);

    let human = run(&["--db", db_text, "history", "show", replayed_id]);
    assert!(human.status.success());
    assert!(stdout(&human).contains("replayed_from:"));
    let _ = std::fs::remove_file(&db);
}

#[test]
fn export_renders_json_csv_and_html_to_stdout_and_files() {
    let db = fresh_db("export");
    let db_text = db.to_str().expect("utf-8 path");
    let run_output = run(&["--db", db_text, "--format", "json", "demo"]);
    assert!(run_output.status.success());
    let result = json_stdout(&run_output);
    let run_id = result["run_id"].as_str().expect("run id").to_owned();

    let json_export = run(&["--db", db_text, "export", &run_id, "--report", "json"]);
    assert!(json_export.status.success());
    assert_eq!(json_stdout(&json_export), result);

    let csv_export = run(&["--db", db_text, "export", &run_id, "--report", "csv"]);
    assert!(csv_export.status.success());
    let csv_text = stdout(&csv_export);
    let mut lines = csv_text.lines();
    assert_eq!(
        lines.next(),
        Some("run_id,adapter,status,target,outcome,error_category,detail")
    );
    assert_eq!(lines.count(), 7);

    let html_path = fresh_db("report").with_extension("html");
    let html_export = run(&[
        "--db",
        db_text,
        "export",
        &run_id,
        "--report",
        "html",
        "--output",
        html_path.to_str().expect("utf-8 path"),
    ]);
    assert!(
        html_export.status.success(),
        "stderr: {}",
        stderr(&html_export)
    );
    assert!(stdout(&html_export).is_empty());
    let html = std::fs::read_to_string(&html_path).expect("html report written");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("lab-accepted"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&html_path);
}

#[test]
fn serve_rejects_non_loopback_bind_addresses() {
    let db = fresh_db("serve-bind");
    let db_text = db.to_str().expect("utf-8 path");
    for bind in ["0.0.0.0:7878", "[::]:7878", "192.168.1.10:7878"] {
        let output = run(&["--db", db_text, "serve", "--bind", bind]);
        assert_eq!(output.status.code(), Some(2), "bind: {bind}");
        assert!(stdout(&output).is_empty(), "bind: {bind}");
        let error = stderr(&output);
        assert!(error.contains("non-loopback"), "bind: {bind}: {error}");
    }
    let help = run(&["serve", "--help"]);
    assert!(help.status.success());
    let help_text = stdout(&help);
    assert!(help_text.contains("--bind"));
    assert!(help_text.contains("127.0.0.1:7878"));
    let _ = std::fs::remove_file(&db);
}

#[test]
fn history_and_export_errors_are_operational_failures() {
    let db = fresh_db("errors");
    let db_text = db.to_str().expect("utf-8 path");
    let missing_id = "00000000-0000-4000-8000-000000000000";
    for args in [
        vec!["--db", db_text, "history", "show", missing_id],
        vec!["--db", db_text, "export", missing_id],
        vec!["--db", db_text, "replay", missing_id],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "args: {args:?}");
        assert!(stdout(&output).is_empty());
        assert!(stderr(&output).contains("not found"));
    }
    let invalid_id = run(&["--db", db_text, "history", "show", "not-a-run-id"]);
    assert_eq!(invalid_id.status.code(), Some(2));
    assert!(stderr(&invalid_id).contains("invalid run id"));
    let zero_limit = run(&["--db", db_text, "history", "list", "--limit", "0"]);
    assert_eq!(zero_limit.status.code(), Some(2));
    assert!(stderr(&zero_limit).contains("--limit"));
    let _ = std::fs::remove_file(&db);
}

const VALID_BASIC_AUTHORIZATION: &str = "Basic bGFidXNlcjpsYWJwYXNz";

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "ophydra-cli-{label}-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("creates temp dir");
    path
}

fn run_with_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = ophydra()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns ophydra");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input).expect("writes stdin");
    }
    child.wait_with_output().expect("waits for ophydra")
}

struct LoopbackHttpAuthServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackHttpAuthServer {
    fn start(expected_authorization: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binds loopback server");
        listener
            .set_nonblocking(true)
            .expect("sets nonblocking listener");
        let port = listener.local_addr().expect("local addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_for_thread = Arc::clone(&hits);
        let stop_for_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_for_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut request = Vec::new();
                        let mut buffer = [0u8; 1024];
                        loop {
                            match stream.read(&mut buffer) {
                                Ok(0) | Err(_) => break,
                                Ok(read) => {
                                    request.extend_from_slice(&buffer[..read]);
                                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        hits_for_thread.fetch_add(1, Ordering::SeqCst);
                        let headers = String::from_utf8_lossy(&request);
                        let authorized = headers.lines().any(|line| {
                            line.split_once(':').is_some_and(|(name, value)| {
                                name.eq_ignore_ascii_case("authorization")
                                    && value.trim() == expected_authorization
                            })
                        });
                        let (status, body) = if authorized {
                            ("200 OK", "OK")
                        } else {
                            ("401 Unauthorized", "denied")
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn wait_for_hits(&self, expected: usize) -> usize {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let hits = self.hits();
            if hits >= expected || std::time::Instant::now() >= deadline {
                return hits;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for LoopbackHttpAuthServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn network_http_config(port: u16, max_attempts: u32) -> String {
    format!(
        r#"version = 1
adapter = "http"

[policy]
mode = "network"
allowed_targets = ["lab-http"]

[authorization]
confirmed = true

[network_scope]
min_interval_ms = 0

[[network_scope.grants]]
host = "127.0.0.1"
ports = ["{port}"]
transports = ["tcp"]

[budget]
max_attempts = {max_attempts}
max_concurrency = 1
attempt_timeout_ms = 1000
run_timeout_ms = 5000

[[targets]]
id = "lab-http"
label = "Loopback HTTP Basic server"
[targets.options]
host = "127.0.0.1"
port = {port}
mode = "basic"
path = "/basic"
"#
    )
}

#[test]
fn network_run_streams_password_file_and_show_credentials_is_ephemeral() {
    let server = LoopbackHttpAuthServer::start(VALID_BASIC_AUTHORIZATION);
    let dir = unique_temp_dir("stream-show");
    let db = fresh_db("stream-show");
    let config_path = dir.join("network.toml");
    let password_path = dir.join("passwords.txt");
    std::fs::write(&config_path, network_http_config(server.port, 4)).expect("writes config");
    std::fs::write(
        &password_path,
        b"\xEF\xBB\xBFwrong1\r\nlabpass\r\nwrong2\r\n",
    )
    .expect("writes password file");

    let output = run(&[
        "--db",
        db.to_str().expect("utf-8 db"),
        "--format",
        "json",
        "--log-level",
        "debug",
        "run",
        config_path.to_str().expect("utf-8 config"),
        "--authorized",
        "--user",
        "labuser",
        "--password-file",
        password_path.to_str().expect("utf-8 password file"),
        "--show-credentials",
    ]);
    assert!(output.status.success(), "run failed: {}", stderr(&output));
    assert_eq!(
        server.wait_for_hits(2),
        2,
        "stops at first accepted credential"
    );
    let value = json_stdout(&output);
    assert_eq!(value["status"], "completed");
    assert_eq!(value["findings"][0]["outcome"], "passed");
    let discovered = value["discovered_credentials"]
        .as_array()
        .expect("ephemeral discovered credentials array");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0]["target"], "lab-http");
    assert_eq!(discovered[0]["username"], "labuser");
    assert_eq!(discovered[0]["password"], "labpass");
    let logs = stderr(&output);
    assert!(!logs.contains("labpass"));
    assert!(!logs.contains("wrong1"));

    let run_id = value["run_id"].as_str().expect("run id");
    let history = run(&[
        "--db",
        db.to_str().expect("utf-8 db"),
        "--format",
        "json",
        "history",
        "show",
        run_id,
    ]);
    assert!(
        history.status.success(),
        "history show failed: {}",
        stderr(&history)
    );
    let history_raw = stdout(&history);
    assert!(!history_raw.contains("labpass"));
    assert!(!history_raw.contains("wrong1"));
    assert!(!history_raw.contains("discovered_credentials"));
    assert!(!history_raw.contains("passwords.txt"));

    let export = run(&[
        "--db",
        db.to_str().expect("utf-8 db"),
        "export",
        run_id,
        "--report",
        "html",
    ]);
    assert!(export.status.success());
    let export_raw = stdout(&export);
    assert!(!export_raw.contains("labpass"));
    assert!(!export_raw.contains("wrong1"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn network_run_pair_file_never_prints_credentials_by_default() {
    let server = LoopbackHttpAuthServer::start(VALID_BASIC_AUTHORIZATION);
    let dir = unique_temp_dir("pair-file");
    let config_path = dir.join("network.toml");
    let pair_path = dir.join("pairs.txt");
    std::fs::write(&config_path, network_http_config(server.port, 4)).expect("writes config");
    std::fs::write(&pair_path, "wrong:secretvalue\nlabuser:labpass\n").expect("writes pairs");

    let output = run(&[
        "--format",
        "json",
        "--log-level",
        "debug",
        "run",
        config_path.to_str().expect("utf-8 config"),
        "--authorized",
        "--pair-file",
        pair_path.to_str().expect("utf-8 pairs"),
        "--pair-format",
        "colon",
        "--deduplicate",
        "--no-save",
    ]);
    assert!(output.status.success(), "run failed: {}", stderr(&output));
    assert_eq!(server.wait_for_hits(2), 2);
    let raw = stdout(&output);
    assert!(!raw.contains("labpass"));
    assert!(!raw.contains("secretvalue"));
    assert!(!raw.contains("labuser"));
    assert!(!raw.contains("discovered_credentials"));
    let value: Value = serde_json::from_str(&raw).expect("json stdout");
    assert_eq!(value["findings"][0]["outcome"], "passed");
    let logs = stderr(&output);
    assert!(!logs.contains("labpass"));
    assert!(!logs.contains("secretvalue"));
    assert!(!logs.contains("labuser"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn network_run_reads_single_password_from_stdin() {
    let server = LoopbackHttpAuthServer::start(VALID_BASIC_AUTHORIZATION);
    let dir = unique_temp_dir("stdin");
    let config_path = dir.join("network.toml");
    std::fs::write(&config_path, network_http_config(server.port, 1)).expect("writes config");

    let output = run_with_stdin(
        &[
            "--format",
            "json",
            "run",
            config_path.to_str().expect("utf-8 config"),
            "--authorized",
            "--user",
            "labuser",
            "--password-stdin",
            "--no-save",
        ],
        b"labpass\n",
    );
    assert!(
        output.status.success(),
        "stdin run failed: {}",
        stderr(&output)
    );
    assert_eq!(server.wait_for_hits(1), 1);
    let raw = stdout(&output);
    assert!(!raw.contains("labpass"));
    let value: Value = serde_json::from_str(&raw).expect("json stdout");
    assert_eq!(value["findings"][0]["outcome"], "passed");

    let multiline = run_with_stdin(
        &[
            "run",
            config_path.to_str().expect("utf-8 config"),
            "--authorized",
            "--user",
            "labuser",
            "--password-stdin",
            "--no-save",
        ],
        b"one\ntwo\n",
    );
    assert_eq!(multiline.status.code(), Some(2));
    assert!(stderr(&multiline).contains("password from stdin"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn network_run_rejects_invalid_credential_flag_combinations() {
    let dir = unique_temp_dir("flag-combos");
    let config_path = fixture("network_http.toml");
    let config_text = config_path.to_str().expect("utf-8 config");
    let users = dir.join("users.txt");
    let passwords = dir.join("passwords.txt");
    std::fs::write(&users, "labuser\n").expect("writes users");
    std::fs::write(&passwords, "labpass\n").expect("writes passwords");
    let users_text = users.to_str().expect("utf-8 users");
    let passwords_text = passwords.to_str().expect("utf-8 passwords");

    let missing_pair = run(&[
        "run",
        config_text,
        "--authorized",
        "--user-file",
        users_text,
        "--no-save",
    ]);
    assert_eq!(missing_pair.status.code(), Some(2));
    assert!(stderr(&missing_pair).contains("must be provided together"));

    let conflicting_pair = run(&[
        "run",
        config_text,
        "--authorized",
        "--pair-file",
        users_text,
        "--user",
        "labuser",
        "--no-save",
    ]);
    assert_eq!(conflicting_pair.status.code(), Some(2));
    assert!(stderr(&conflicting_pair).contains("cannot be combined"));

    let conflicting_password = run(&[
        "run",
        config_text,
        "--authorized",
        "--user",
        "labuser",
        "--password-file",
        passwords_text,
        "--password-stdin",
        "--no-save",
    ]);
    assert_eq!(conflicting_password.status.code(), Some(2));
    assert!(stderr(&conflicting_password).contains("cannot be combined"));

    let stdin_with_user_file = run(&[
        "run",
        config_text,
        "--authorized",
        "--user-file",
        users_text,
        "--password-stdin",
        "--no-save",
    ]);
    assert_eq!(stdin_with_user_file.status.code(), Some(2));
    assert!(stderr(&stdin_with_user_file).contains("--password-stdin requires --user"));

    let empty_users = dir.join("empty-users.txt");
    std::fs::write(&empty_users, "\n# comment\n").expect("writes empty users");
    let empty_source = run(&[
        "run",
        config_text,
        "--authorized",
        "--user-file",
        empty_users.to_str().expect("utf-8 empty users"),
        "--password-file",
        passwords_text,
        "--no-save",
    ]);
    assert_eq!(empty_source.status.code(), Some(2));
    assert!(stderr(&empty_source).contains("contains no credentials"));

    let lab_credentials = run(&[
        "run",
        example_config().to_str().expect("utf-8 lab config"),
        "--user",
        "labuser",
        "--password-file",
        passwords_text,
        "--no-save",
    ]);
    assert_eq!(lab_credentials.status.code(), Some(2));
    assert!(stderr(&lab_credentials).contains("only valid in network mode"));

    let lab_show = run(&[
        "run",
        example_config().to_str().expect("utf-8 lab config"),
        "--show-credentials",
        "--no-save",
    ]);
    assert_eq!(lab_show.status.code(), Some(2));
    assert!(stderr(&lab_show).contains("only valid in network mode"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn network_run_streams_user_and_password_files_without_leaking() {
    let server = LoopbackHttpAuthServer::start(VALID_BASIC_AUTHORIZATION);
    let dir = unique_temp_dir("user-password-files");
    let config_path = dir.join("network.toml");
    let users_path = dir.join("users.txt");
    let passwords_path = dir.join("passwords.txt");
    std::fs::write(&config_path, network_http_config(server.port, 4)).expect("writes config");
    std::fs::write(&users_path, "# lab identities\nwronguser\nlabuser\n").expect("writes users");
    std::fs::write(&passwords_path, "labpass\n").expect("writes passwords");

    let output = run(&[
        "--format",
        "json",
        "run",
        config_path.to_str().expect("utf-8 config"),
        "--authorized",
        "--user-file",
        users_path.to_str().expect("utf-8 users"),
        "--password-file",
        passwords_path.to_str().expect("utf-8 passwords"),
        "--deduplicate",
        "--no-save",
    ]);
    assert!(output.status.success(), "run failed: {}", stderr(&output));
    assert_eq!(server.wait_for_hits(2), 2);
    let raw = stdout(&output);
    assert!(!raw.contains("labpass"));
    assert!(!raw.contains("labuser"));
    assert!(!raw.contains("wronguser"));
    let value: Value = serde_json::from_str(&raw).expect("json stdout");
    assert_eq!(value["findings"][0]["outcome"], "passed");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn network_ftp_config_validates_and_requires_credential() {
    let fixture_path = fixture("network_ftp.toml");
    let fixture_text = fixture_path.to_str().expect("utf-8 path");

    let valid = run(&["config", "validate", fixture_text]);
    assert!(
        valid.status.success(),
        "network ftp config validates: {}",
        stderr(&valid)
    );
    let text = stdout(&valid);
    assert!(text.contains("adapter=ftp"), "{text}");
    assert!(text.contains("mode=network"), "{text}");

    let unauthorized = run(&["run", fixture_text, "--no-save"]);
    assert_eq!(unauthorized.status.code(), Some(2));
    assert!(stderr(&unauthorized).contains("--authorized"));

    let no_credential = run(&["run", fixture_text, "--authorized", "--no-save"]);
    assert_eq!(no_credential.status.code(), Some(2));
    assert!(stderr(&no_credential).contains("runtime credential"));
}
