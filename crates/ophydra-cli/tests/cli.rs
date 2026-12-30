//! End-to-end tests for the `ophydra` binary.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn ophydra() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ophydra"))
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
        "completions",
        "man",
        "simulation-only",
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
