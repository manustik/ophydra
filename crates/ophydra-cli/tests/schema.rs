//! Contract checks between CLI JSON output and the published JSON Schemas.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use ophydra_core::errors::ErrorCategory;
use ophydra_core::events::{AuditEvent, Component, EventKind};
use ophydra_core::ids::{AuditRunId, TargetId};
use ophydra_core::models::CheckOutcome;
use ophydra_core::state::ExecutionStatus;
use serde_json::Value;

fn test_db() -> PathBuf {
    std::env::temp_dir().join(format!("ophydra-schema-tests-{}.db", std::process::id()))
}

fn ophydra(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ophydra"))
        .env("OPHYDRA_DB", test_db())
        .args(args)
        .output()
        .expect("ophydra binary runs")
}

fn schema(name: &str) -> Value {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs")
        .join("schema")
        .join(format!("{name}.schema.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read schema {}: {error}", path.display()));
    serde_json::from_str(&text).expect("schema is valid JSON")
}

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("value is an object")
        .keys()
        .cloned()
        .collect()
}

fn required_set(object_schema: &Value) -> BTreeSet<String> {
    object_schema["required"]
        .as_array()
        .expect("required array")
        .iter()
        .map(|item| item.as_str().expect("required string").to_owned())
        .collect()
}

fn property_keys(object_schema: &Value) -> BTreeSet<String> {
    object_schema["properties"]
        .as_object()
        .expect("properties object")
        .keys()
        .cloned()
        .collect()
}

fn string_enum<'a>(schema: &'a Value, pointer: &str) -> Vec<&'a str> {
    schema
        .pointer(pointer)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing enum at {pointer}"))
        .iter()
        .map(|item| item.as_str().expect("enum string"))
        .collect()
}

fn one_of_string_enum<'a>(schema: &'a Value, pointer: &str) -> Vec<&'a str> {
    let branches = schema
        .pointer(pointer)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing oneOf at {pointer}"));
    branches
        .iter()
        .filter_map(|branch| branch.get("enum").and_then(Value::as_array))
        .flatten()
        .map(|item| item.as_str().expect("enum string"))
        .collect()
}

#[test]
fn audit_result_schema_matches_demo_json() {
    let schema = schema("audit-result");
    let required = required_set(&schema);
    let properties = property_keys(&schema);
    assert!(required.is_subset(&properties));
    assert!(properties.contains("discovered_credentials"));
    assert!(!required.contains("discovered_credentials"));
    assert_eq!(
        required,
        ["run_id", "adapter", "status", "findings", "summary"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    let output = ophydra(&["--format", "json", "demo"]);
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).expect("demo stdout is valid JSON");

    assert_eq!(keys(&result), required);
    assert!(keys(&result).is_subset(&properties));
    let discovered_schema = &schema["$defs"]["discoveredCredential"];
    assert_eq!(
        required_set(discovered_schema),
        property_keys(discovered_schema)
    );
    assert_eq!(
        required_set(discovered_schema),
        ["password", "target", "username"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    let status_enum = string_enum(&schema, "/properties/status/enum");
    assert!(status_enum.contains(&result["status"].as_str().expect("status string")));

    let finding_schema = &schema["$defs"]["finding"];
    assert_eq!(required_set(finding_schema), property_keys(finding_schema));
    let outcome_enum = string_enum(finding_schema, "/properties/outcome/enum");
    let error_enum = one_of_string_enum(finding_schema, "/properties/error_category/oneOf");
    for finding in result["findings"].as_array().expect("findings array") {
        assert_eq!(keys(finding), required_set(finding_schema));
        assert!(outcome_enum.contains(&finding["outcome"].as_str().expect("outcome string")));
        match &finding["error_category"] {
            Value::Null => {}
            Value::String(category) => assert!(error_enum.contains(&category.as_str())),
            other => panic!("unexpected error_category value: {other}"),
        }
    }

    let summary_schema = &schema["$defs"]["summary"];
    assert_eq!(required_set(summary_schema), property_keys(summary_schema));
    assert_eq!(keys(&result["summary"]), required_set(summary_schema));
}

#[test]
fn validation_report_schema_matches_valid_and_invalid_outputs() {
    let schema = schema("validation-report");
    assert_eq!(required_set(&schema), property_keys(&schema));
    let issue_schema = &schema["$defs"]["issue"];
    assert_eq!(required_set(issue_schema), property_keys(issue_schema));
    let code_enum = string_enum(issue_schema, "/properties/code/enum");

    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("lab.toml");
    let output = ophydra(&[
        "--format",
        "json",
        "config",
        "validate",
        example.to_str().expect("utf-8 path"),
    ]);
    assert!(output.status.success());
    let valid: Value = serde_json::from_slice(&output.stdout).expect("valid report JSON");
    assert_eq!(keys(&valid), required_set(&schema));
    assert_eq!(valid["valid"], true);

    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("denied_target.toml");
    let output = ophydra(&[
        "--format",
        "json",
        "config",
        "validate",
        fixture.to_str().expect("utf-8 path"),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let invalid: Value = serde_json::from_slice(&output.stdout).expect("invalid report JSON");
    assert_eq!(keys(&invalid), required_set(&schema));
    assert_eq!(invalid["valid"], false);
    let issues = invalid["issues"].as_array().expect("issues array");
    assert!(!issues.is_empty());
    for issue in issues {
        assert_eq!(keys(issue), required_set(issue_schema));
        let code = issue["code"].as_str().expect("code string");
        assert!(code_enum.contains(&code), "unknown schema code {code}");
    }
}

#[test]
fn build_info_schema_matches_version_json() {
    let schema = schema("build-info");
    assert_eq!(required_set(&schema), property_keys(&schema));

    let output = ophydra(&["--format", "json", "version"]);
    assert!(output.status.success());
    let version: Value = serde_json::from_slice(&output.stdout).expect("version JSON");
    assert_eq!(keys(&version), required_set(&schema));
    assert_eq!(version["name"], schema["properties"]["name"]["const"]);
    for field in ["version", "commit", "target", "profile"] {
        assert!(
            version[field]
                .as_str()
                .is_some_and(|value| !value.is_empty())
        );
    }
}

#[test]
fn audit_event_schema_matches_serialized_events() {
    let schema = schema("audit-event");
    assert_eq!(required_set(&schema), property_keys(&schema));

    let event = AuditEvent::new(
        AuditRunId::generate(),
        Component::Engine,
        EventKind::AttemptFinished,
        ExecutionStatus::Running,
    )
    .with_target(TargetId::new("lab-accepted").expect("valid target"))
    .with_outcome(CheckOutcome::Inconclusive)
    .with_error_category(ErrorCategory::Timeout)
    .with_metadata([("detail", "attempt exceeded timeout")]);
    let serialized = serde_json::to_value(&event).expect("event serializes");
    assert_eq!(keys(&serialized), required_set(&schema));

    let kinds = string_enum(&schema, "/properties/kind/enum");
    for expected in [
        "validation_started",
        "validation_passed",
        "validation_failed",
        "attempt_started",
        "attempt_finished",
        "run_completed",
        "run_cancelled",
        "run_timed_out",
    ] {
        assert!(kinds.contains(&expected), "missing event kind {expected}");
    }
    let components = string_enum(&schema, "/properties/component/enum");
    for expected in ["engine", "policy", "adapter", "cli"] {
        assert!(components.contains(&expected));
    }
    let categories = one_of_string_enum(&schema, "/properties/error_category/oneOf");
    for category in [
        "configuration",
        "policy_denied",
        "budget_exhausted",
        "rate_limited",
        "timeout",
        "unavailable",
        "protocol",
        "cancelled",
        "internal",
    ] {
        assert!(
            categories.contains(&category),
            "missing category {category}"
        );
    }
}

#[test]
fn history_schemas_match_live_output() {
    let db = std::env::temp_dir().join(format!("ophydra-schema-history-{}.db", std::process::id()));
    let db_text = db.to_str().expect("utf-8 path");
    let demo = ophydra(&["--db", db_text, "--format", "json", "demo"]);
    assert!(demo.status.success());
    let result: Value = serde_json::from_slice(&demo.stdout).expect("demo JSON");
    let run_id = result["run_id"].as_str().expect("run id");

    let list_schema = schema("history-list");
    assert_eq!(required_set(&list_schema), property_keys(&list_schema));
    let summary_schema = &list_schema["$defs"]["runSummary"];
    assert_eq!(required_set(summary_schema), property_keys(summary_schema));
    let source_enum = string_enum(summary_schema, "/properties/source/enum");

    let list_output = ophydra(&["--db", db_text, "--format", "json", "history", "list"]);
    assert!(list_output.status.success());
    let list: Value = serde_json::from_slice(&list_output.stdout).expect("history list JSON");
    assert_eq!(keys(&list), required_set(&list_schema));
    let runs = list["runs"].as_array().expect("runs array");
    assert!(!runs.is_empty());
    for run in runs {
        assert_eq!(keys(run), required_set(summary_schema));
        assert!(source_enum.contains(&run["source"].as_str().expect("source string")));
        assert_eq!(
            keys(&run["summary"]),
            required_set(&list_schema["$defs"]["summary"])
        );
    }

    let stored_schema = schema("stored-run");
    assert_eq!(required_set(&stored_schema), property_keys(&stored_schema));
    let show_output = ophydra(&[
        "--db", db_text, "--format", "json", "history", "show", run_id,
    ]);
    assert!(show_output.status.success());
    let stored: Value = serde_json::from_slice(&show_output.stdout).expect("stored run JSON");
    assert_eq!(keys(&stored), required_set(&stored_schema));
    assert!(source_enum.contains(&stored["source"].as_str().expect("source string")));
    let result_schema = &stored_schema["$defs"]["result"];
    assert_eq!(keys(&stored["result"]), required_set(result_schema));
    let finding_schema = &stored_schema["$defs"]["finding"];
    for finding in stored["result"]["findings"].as_array().expect("findings") {
        assert_eq!(keys(finding), required_set(finding_schema));
    }
    let _ = std::fs::remove_file(&db);
}
