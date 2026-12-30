//! Report and export rendering for Ophydra audit results.
//!
//! All renderers are deterministic and offline. HTML values are escaped and
//! the document uses a restrictive Content Security Policy with no scripts or
//! external resources. CSV output quotes fields as needed and prefixes values
//! that could be interpreted as spreadsheet formulas, mitigating CSV formula
//! injection from attacker-influenced detail strings.

use std::fmt::Write as _;

use ophydra_core::models::{AuditFinding, AuditResult};

/// Error returned when a report cannot be rendered.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// JSON serialization failed.
    #[error("failed to serialize JSON report: {0}")]
    Json(#[from] serde_json::Error),
}

/// Renders an [`AuditResult`] as pretty-printed JSON (the stable `AuditResult` schema).
pub fn render_json(result: &AuditResult) -> Result<String, ReportError> {
    Ok(format!("{}\n", serde_json::to_string_pretty(result)?))
}

/// Renders an [`AuditResult`] as CSV with one row per finding.
///
/// Columns: `run_id,adapter,status,target,outcome,error_category,detail`.
#[must_use]
pub fn render_csv(result: &AuditResult) -> String {
    let mut output = String::from("run_id,adapter,status,target,outcome,error_category,detail\n");
    for finding in &result.findings {
        let error = finding
            .error_category
            .map_or_else(String::new, |category| category.to_string());
        let fields = [
            result.run_id.to_string(),
            result.adapter.to_string(),
            result.status.to_string(),
            finding.target.to_string(),
            finding.outcome.to_string(),
            error,
            finding.detail.clone(),
        ];
        for (index, field) in fields.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            output.push_str(&csv_field(field));
        }
        output.push('\n');
    }
    output
}

/// Renders a self-contained HTML report for an [`AuditResult`].
///
/// Every dynamic value is HTML-escaped. The report contains inline CSS only
/// and embeds a Content Security Policy that forbids scripts and external
/// resources.
#[must_use]
pub fn render_html(result: &AuditResult) -> String {
    let mut html = String::new();
    let run_id = html_escape(&result.run_id.to_string());
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
    );
    let _ = writeln!(html, "<title>Ophydra audit report - {run_id}</title>");
    let _ = writeln!(html, "<style>{}</style>", REPORT_CSS);
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    let _ = writeln!(html, "<header>");
    let _ = writeln!(html, "<h1>Ophydra audit report</h1>");
    let _ = writeln!(html, "<dl class=\"meta\">");
    let _ = writeln!(html, "<dt>Run</dt><dd class=\"mono\">{run_id}</dd>");
    let _ = writeln!(
        html,
        "<dt>Adapter</dt><dd>{}</dd>",
        html_escape(result.adapter.as_str())
    );
    let _ = writeln!(
        html,
        "<dt>Status</dt><dd>{}</dd>",
        html_escape(result.status.as_str())
    );
    let _ = writeln!(html, "</dl>");
    let _ = writeln!(html, "</header>");

    let summary = result.summary;
    let _ = writeln!(html, "<section aria-label=\"Summary\">");
    let _ = writeln!(html, "<h2>Summary</h2>");
    let _ = writeln!(html, "<table class=\"summary\">");
    let _ = writeln!(
        html,
        "<thead><tr><th>Total</th><th>Passed</th><th>Failed</th><th>Inconclusive</th><th>Skipped</th><th>Not applicable</th></tr></thead>"
    );
    let _ = writeln!(
        html,
        "<tbody><tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></tbody>",
        summary.total,
        summary.passed,
        summary.failed,
        summary.inconclusive,
        summary.skipped,
        summary.not_applicable
    );
    let _ = writeln!(html, "</table>");
    let _ = writeln!(html, "</section>");

    let _ = writeln!(html, "<section aria-label=\"Findings\">");
    let _ = writeln!(html, "<h2>Findings</h2>");
    let _ = writeln!(html, "<table class=\"findings\">");
    let _ = writeln!(
        html,
        "<thead><tr><th>Target</th><th>Outcome</th><th>Error category</th><th>Detail</th></tr></thead>"
    );
    let _ = writeln!(html, "<tbody>");
    for finding in &result.findings {
        let _ = writeln!(html, "{}", finding_row(finding));
    }
    let _ = writeln!(html, "</tbody>");
    let _ = writeln!(html, "</table>");
    let _ = writeln!(html, "</section>");
    let _ = writeln!(
        html,
        "<footer>Generated offline by Ophydra. All values are HTML-escaped; no scripts or external resources are loaded.</footer>"
    );
    let _ = writeln!(html, "</body>");
    let _ = writeln!(html, "</html>");
    html
}

fn finding_row(finding: &AuditFinding) -> String {
    let error = finding
        .error_category
        .map_or_else(|| "-".to_owned(), |category| category.to_string());
    format!(
        "<tr><td class=\"mono\">{}</td><td><span class=\"outcome outcome-{}\">{}</span></td><td>{}</td><td>{}</td></tr>",
        html_escape(finding.target.as_str()),
        html_escape(finding.outcome.as_str()),
        html_escape(finding.outcome.as_str()),
        html_escape(&error),
        html_escape(&finding.detail)
    )
}

fn csv_field(value: &str) -> String {
    let neutralized = if value
        .chars()
        .next()
        .is_some_and(|first| matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

/// Escapes text for HTML element content and double-quoted attributes.
#[must_use]
pub fn html_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

const REPORT_CSS: &str = "\
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 960px; padding: 2rem 1.25rem; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; line-height: 1.5; }
h1 { margin: 0 0 1rem; font-size: 1.6rem; }
h2 { margin: 2rem 0 0.75rem; font-size: 1.15rem; }
.meta { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0; }
.meta dt { font-weight: 600; }
.meta dd { margin: 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.9em; word-break: break-all; }
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td { border-bottom: 1px solid #8884; padding: 0.45rem 0.5rem; text-align: left; vertical-align: top; }
th { font-weight: 600; }
.summary td, .summary th { text-align: right; }
.findings td:first-child { white-space: nowrap; }
.outcome { display: inline-block; padding: 0.1rem 0.45rem; border-radius: 999px; font-size: 0.82rem; font-weight: 600; background: #8882; }
.outcome-passed { background: #2e7d3233; }
.outcome-failed { background: #c6282833; }
.outcome-inconclusive { background: #ed6c0233; }
.outcome-skipped, .outcome-not_applicable { background: #607d8b33; }
footer { margin-top: 2rem; font-size: 0.8rem; opacity: 0.75; }
";
