//! Rendering helpers for human-readable command results.

use std::fmt::Write as _;

use ophydra_core::errors::ErrorCategory;
use ophydra_core::models::AuditResult;

/// Renders an [`AuditResult`] as aligned human-readable text ending in a newline.
pub(crate) fn render_result_human(heading: Option<&str>, result: &AuditResult) -> String {
    let mut out = String::new();
    if let Some(heading) = heading {
        let _ = writeln!(out, "{heading}");
    }
    let _ = writeln!(out, "run: {}", result.run_id);
    let _ = writeln!(out, "adapter: {}", result.adapter);
    let _ = writeln!(out, "status: {}", result.status);
    let _ = writeln!(out);

    let target_width = column_width("TARGET", result.findings.iter().map(|f| f.target.as_str()));
    let outcome_width = column_width(
        "OUTCOME",
        result.findings.iter().map(|f| f.outcome.as_str()),
    );
    let error_width = column_width(
        "ERROR",
        result
            .findings
            .iter()
            .map(|f| f.error_category.map_or("-", ErrorCategory::as_str)),
    );

    let _ = writeln!(
        out,
        "{:<target_width$}  {:<outcome_width$}  {:<error_width$}  DETAIL",
        "TARGET", "OUTCOME", "ERROR"
    );
    for finding in &result.findings {
        let error = finding.error_category.map_or("-", ErrorCategory::as_str);
        let _ = writeln!(
            out,
            "{:<target_width$}  {:<outcome_width$}  {:<error_width$}  {}",
            finding.target.as_str(),
            finding.outcome.as_str(),
            error,
            finding.detail
        );
    }
    let _ = writeln!(out);

    let summary = result.summary;
    let _ = writeln!(
        out,
        "summary: total={} passed={} failed={} inconclusive={} skipped={} not_applicable={}",
        summary.total,
        summary.passed,
        summary.failed,
        summary.inconclusive,
        summary.skipped,
        summary.not_applicable
    );
    out
}

fn column_width<'a>(header: &str, values: impl Iterator<Item = &'a str>) -> usize {
    values.map(str::len).fold(header.len(), usize::max)
}
