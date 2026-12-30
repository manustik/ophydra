//! Rendering tests for JSON, CSV and HTML reports.

use ophydra_core::errors::ErrorCategory;
use ophydra_core::ids::{AdapterId, AuditRunId, TargetId};
use ophydra_core::models::{AuditFinding, AuditResult, CheckOutcome};
use ophydra_core::state::ExecutionStatus;
use ophydra_report::{html_escape, render_csv, render_html, render_json};

fn sample_result() -> AuditResult {
    let findings = vec![
        AuditFinding {
            target: TargetId::new("lab-accepted").expect("valid id"),
            outcome: CheckOutcome::Passed,
            error_category: None,
            detail: "accepted, plain detail".to_owned(),
        },
        AuditFinding {
            target: TargetId::new("lab-xss").expect("valid id"),
            outcome: CheckOutcome::Inconclusive,
            error_category: Some(ErrorCategory::Timeout),
            detail: "<script>alert(\"x\")</script> & =SUM(A1:A2)".to_owned(),
        },
        AuditFinding {
            target: TargetId::new("lab-formula").expect("valid id"),
            outcome: CheckOutcome::Skipped,
            error_category: Some(ErrorCategory::Configuration),
            detail: "=cmd|' /C calc'!A0, \"quoted\"\nsecond line".to_owned(),
        },
    ];
    AuditResult::new(
        AuditRunId::generate(),
        AdapterId::new("simulator").expect("valid adapter"),
        ExecutionStatus::Completed,
        findings,
    )
}

#[test]
fn json_report_round_trips_to_the_same_result() {
    let result = sample_result();
    let json = render_json(&result).expect("renders");
    let parsed: AuditResult = serde_json::from_str(&json).expect("parses");
    assert_eq!(parsed, result);
    assert!(json.ends_with('\n'));
}

#[test]
fn csv_report_has_header_rows_and_safe_escaping() {
    let result = sample_result();
    let csv = render_csv(&result);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines[0],
        "run_id,adapter,status,target,outcome,error_category,detail"
    );
    let run_id = result.run_id.to_string();
    assert_eq!(
        csv.matches(&run_id).count(),
        3,
        "one row per finding:\n{csv}"
    );
    assert!(csv.contains("lab-accepted,passed,,\"accepted, plain detail\""));
    // Comma/quote/newline fields are quoted; leading formula characters are neutralized.
    assert!(csv.contains("\"<script>alert(\"\"x\"\")</script> & =SUM(A1:A2)\""));
    assert!(csv.contains("\"'=cmd|' /C calc'!A0, \"\"quoted\"\"\nsecond line\""));
    assert!(!csv.contains("\n=cmd"));
}

#[test]
fn html_report_escapes_all_dynamic_values_and_forbids_scripts() {
    let result = sample_result();
    let html = render_html(&result);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    assert!(html.contains("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"));
    assert!(html.contains("&amp; =SUM(A1:A2)"));
    assert!(html.contains("lab-xss"));
    assert!(html.contains("inconclusive"));
    assert!(html.contains("timeout"));
    assert!(html.contains("Total"));
    assert!(html.contains(&result.run_id.to_string()));
    // No external resources are referenced by the report.
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
}

#[test]
fn html_escape_handles_all_special_characters() {
    assert_eq!(
        html_escape("<a href=\"x\" title='y'>&</a>"),
        "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;"
    );
}

#[test]
fn reports_are_deterministic() {
    let result = sample_result();
    assert_eq!(render_csv(&result), render_csv(&result));
    assert_eq!(render_html(&result), render_html(&result));
    assert_eq!(
        render_json(&result).expect("renders"),
        render_json(&result).expect("renders")
    );
}
