//! Engagement report rendering.
//!
//! Reports are a pure function of the store snapshot: no network, no
//! templates on disk, no shell. HTML output escapes every value taken from
//! tool output so a hostile scan result cannot inject markup into a client
//! deliverable.

use std::fmt::Write as _;

use aegis_core::model::{Artifact, Asset, Finding, Service, Severity, ToolRun};
use aegis_core::scope::TargetScope;
use aegis_db::Stats;
use chrono::{DateTime, Utc};

/// Everything the renderers need, captured once from the store.
#[derive(Debug)]
pub struct ReportData {
    pub generated_at: DateTime<Utc>,
    pub engagement: Option<TargetScope>,
    pub stats: Stats,
    pub findings: Vec<Finding>,
    pub assets: Vec<Asset>,
    pub services: Vec<Service>,
    pub runs: Vec<ToolRun>,
    pub artifacts: Vec<Artifact>,
}

/// Renders a Markdown report.
pub fn render_markdown(data: &ReportData) -> String {
    let mut out = String::with_capacity(4_096);
    out.push_str("# AegisForge — engagement report\n\n");
    let _ = writeln!(out, "- Generated: {}", data.generated_at.to_rfc3339());
    match &data.engagement {
        Some(engagement) => {
            let _ = writeln!(out, "- Engagement: {}", engagement.engagement);
            let _ = writeln!(out, "- Authorized by: {}", engagement.authorized_by);
            match engagement.expires_at {
                Some(expires) => {
                    let _ = writeln!(out, "- Expires: {}", expires.to_rfc3339());
                }
                None => out.push_str("- Expires: no expiry recorded\n"),
            }
        }
        None => out.push_str("- Scope: not available at report time\n"),
    }
    out.push('\n');

    out.push_str("## Summary\n\n");
    out.push_str("| Metric | Value |\n| --- | --- |\n");
    let _ = writeln!(out, "| Tool runs | {} |", data.stats.runs);
    let _ = writeln!(out, "| Assets | {} |", data.stats.assets);
    let _ = writeln!(out, "| Services | {} |", data.stats.services);
    let _ = writeln!(out, "| Findings | {} |", data.stats.findings);
    let _ = writeln!(out, "| Artifacts | {} |", data.stats.artifacts);
    let _ = writeln!(
        out,
        "| High + critical | {} |",
        data.stats.high_or_critical()
    );
    out.push('\n');

    out.push_str("### Findings by severity\n\n| Severity | Count |\n| --- | --- |\n");
    for severity in Severity::ALL.iter().rev() {
        let count = data
            .stats
            .by_severity
            .get(severity.as_str())
            .copied()
            .unwrap_or(0);
        let _ = writeln!(out, "| {} | {count} |", severity.as_str());
    }
    out.push('\n');

    out.push_str("## Findings\n\n");
    if data.findings.is_empty() {
        out.push_str("No findings stored yet.\n\n");
    } else {
        for finding in &data.findings {
            let _ = writeln!(
                out,
                "### [{}] {}\n",
                finding.severity.as_str().to_ascii_uppercase(),
                finding.title
            );
            let _ = writeln!(out, "- Target: `{}`", finding.target);
            let _ = writeln!(out, "- Tool: `{}`", finding.tool_id);
            let _ = writeln!(out, "- Recorded: {}", finding.created_at.to_rfc3339());
            if !finding.description.is_empty() {
                let _ = writeln!(out, "\n{}\n", finding.description);
            }
            if let Some(evidence) = &finding.evidence {
                out.push_str("Evidence:\n\n```text\n");
                out.push_str(evidence);
                out.push_str("\n```\n\n");
            }
            if !finding.references.is_empty() {
                out.push_str("References:\n\n");
                for reference in &finding.references {
                    let _ = writeln!(out, "- {reference}");
                }
                out.push('\n');
            }
        }
    }

    out.push_str("## Assets\n\n");
    if data.assets.is_empty() {
        out.push_str("No assets stored yet.\n\n");
    } else {
        out.push_str("| Kind | Value | Source |\n| --- | --- | --- |\n");
        for asset in &data.assets {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} |",
                asset.kind.as_str(),
                escape_markdown(&asset.value),
                asset.source_tool
            );
        }
        out.push('\n');
    }

    out.push_str("## Services\n\n");
    if data.services.is_empty() {
        out.push_str("No services stored yet.\n\n");
    } else {
        out.push_str("| Asset | Port | Protocol | Service |\n| --- | --- | --- | --- |\n");
        for service in &data.services {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                escape_markdown(&service.asset),
                service.port,
                service.protocol,
                escape_markdown(&service.label())
            );
        }
        out.push('\n');
    }

    out.push_str("## Tool runs\n\n");
    if data.runs.is_empty() {
        out.push_str("No runs recorded.\n\n");
    } else {
        out.push_str(
            "| Tool | Target | Status | Exit | Started |\n| --- | --- | --- | --- | --- |\n",
        );
        for run in &data.runs {
            let started = run
                .started_at
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} | {} |",
                run.tool_id,
                escape_markdown(&run.target),
                run.status.as_str(),
                run.exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                started
            );
        }
        out.push('\n');
    }

    out.push_str("## Artifacts\n\n");
    if data.artifacts.is_empty() {
        out.push_str("No artifacts stored.\n");
    } else {
        out.push_str("| Kind | Path | Bytes | SHA-256 |\n| --- | --- | --- | --- |\n");
        for artifact in &data.artifacts {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | `{}` |",
                artifact.kind,
                escape_markdown(&artifact.path),
                artifact.bytes,
                artifact.sha256
            );
        }
    }
    out.push('\n');
    out
}

/// Renders a standalone HTML report.
pub fn render_html(data: &ReportData) -> String {
    let mut out = String::with_capacity(8_192);
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>AegisForge engagement report</title>\n<style>\n");
    out.push_str(
        ":root{color-scheme:light dark}body{font:16px/1.5 system-ui,sans-serif;max-width:960px;\
         margin:2rem auto;padding:0 1rem}h1,h2{border-bottom:1px solid #8884;padding-bottom:.25rem}\
         table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #8886;\
         padding:.35rem .5rem;text-align:left;vertical-align:top}code,pre{font-family:ui-monospace,\
         monospace;font-size:.9em}pre{background:#8881;padding:.75rem;overflow:auto}\
         .critical{color:#b00020;font-weight:600}.high{color:#c2410c;font-weight:600}\
         .medium{color:#a16207}.low{color:#0369a1}.info{opacity:.8}\
         footer{margin-top:2rem;opacity:.7;font-size:.9em}\n</style>\n</head>\n<body>\n",
    );
    out.push_str("<h1>AegisForge — engagement report</h1>\n");
    out.push_str("<p>");
    let _ = write!(
        out,
        "Generated: {}",
        escape_html(&data.generated_at.to_rfc3339())
    );
    if let Some(engagement) = &data.engagement {
        let _ = write!(
            out,
            "<br>Engagement: <strong>{}</strong><br>Authorized by: {}",
            escape_html(&engagement.engagement),
            escape_html(&engagement.authorized_by)
        );
    }
    out.push_str("</p>\n");

    out.push_str("<h2>Summary</h2>\n<table><tbody>\n");
    for (label, value) in [
        ("Tool runs", data.stats.runs),
        ("Assets", data.stats.assets),
        ("Services", data.stats.services),
        ("Findings", data.stats.findings),
        ("Artifacts", data.stats.artifacts),
        ("High + critical", data.stats.high_or_critical()),
    ] {
        let _ = writeln!(out, "<tr><th>{label}</th><td>{value}</td></tr>");
    }
    out.push_str("</tbody></table>\n");

    out.push_str("<h2>Findings by severity</h2>\n<table><tbody>\n");
    for severity in Severity::ALL.iter().rev() {
        let count = data
            .stats
            .by_severity
            .get(severity.as_str())
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "<tr><th>{}</th><td>{count}</td></tr>",
            severity.as_str()
        );
    }
    out.push_str("</tbody></table>\n");

    out.push_str("<h2>Findings</h2>\n");
    if data.findings.is_empty() {
        out.push_str("<p>No findings stored yet.</p>\n");
    } else {
        for finding in &data.findings {
            let _ = write!(
                out,
                "<article><h3 class=\"{}\">[{}] {}</h3>",
                finding.severity.as_str(),
                finding.severity.as_str().to_ascii_uppercase(),
                escape_html(&finding.title)
            );
            let _ = write!(
                out,
                "<p>Target <code>{}</code> · tool <code>{}</code> · {}</p>",
                escape_html(&finding.target),
                escape_html(&finding.tool_id),
                escape_html(&finding.created_at.to_rfc3339())
            );
            if !finding.description.is_empty() {
                let _ = write!(out, "<p>{}</p>", escape_html(&finding.description));
            }
            if let Some(evidence) = &finding.evidence {
                let _ = write!(out, "<pre>{}</pre>", escape_html(evidence));
            }
            if !finding.references.is_empty() {
                out.push_str("<ul>");
                for reference in &finding.references {
                    let _ = write!(
                        out,
                        "<li><a href=\"{0}\">{0}</a></li>",
                        escape_html(reference)
                    );
                }
                out.push_str("</ul>");
            }
            out.push_str("</article>\n");
        }
    }

    out.push_str("<h2>Assets</h2>\n");
    if data.assets.is_empty() {
        out.push_str("<p>No assets stored yet.</p>\n");
    } else {
        out.push_str(
            "<table><thead><tr><th>Kind</th><th>Value</th><th>Source</th></tr></thead><tbody>\n",
        );
        for asset in &data.assets {
            let _ = write!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
                asset.kind.as_str(),
                escape_html(&asset.value),
                escape_html(&asset.source_tool)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Services</h2>\n");
    if data.services.is_empty() {
        out.push_str("<p>No services stored yet.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Asset</th><th>Port</th><th>Protocol</th><th>Service</th></tr></thead><tbody>\n");
        for service in &data.services {
            let _ = write!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&service.asset),
                service.port,
                escape_html(&service.protocol),
                escape_html(&service.label())
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Tool runs</h2>\n");
    if data.runs.is_empty() {
        out.push_str("<p>No runs recorded.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Tool</th><th>Target</th><th>Status</th><th>Exit</th><th>Started</th></tr></thead><tbody>\n");
        for run in &data.runs {
            let started = run
                .started_at
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "-".to_string());
            let _ = write!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&run.tool_id),
                escape_html(&run.target),
                run.status.as_str(),
                run.exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                escape_html(&started)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Artifacts</h2>\n");
    if data.artifacts.is_empty() {
        out.push_str("<p>No artifacts stored.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Kind</th><th>Path</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>\n");
        for artifact in &data.artifacts {
            let _ = write!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>\n",
                escape_html(&artifact.kind),
                escape_html(&artifact.path),
                artifact.bytes,
                escape_html(&artifact.sha256)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    let _ = write!(
        out,
        "<footer>Generated by AegisForge {}. Authorized testing only.</footer>\n",
        env!("CARGO_PKG_VERSION")
    );
    out.push_str("</body>\n</html>\n");
    out
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn escape_markdown(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use aegis_core::model::{AssetKind, Severity};
    use chrono::Utc;

    use super::*;

    fn data() -> ReportData {
        let finding = Finding::new(
            "Reflected XSS <script>alert(1)</script>",
            Severity::High,
            "dalfox-xss",
            "https://example.com",
        )
        .with_description("Parameter q is reflected without encoding.")
        .with_evidence("https://example.com/?q=<script>alert(1)</script>");
        ReportData {
            generated_at: Utc::now(),
            engagement: None,
            stats: Stats {
                findings: 1,
                ..Stats::default()
            },
            findings: vec![finding],
            assets: vec![Asset::new(AssetKind::Url, "https://example.com", "httpx")],
            services: Vec::new(),
            runs: Vec::new(),
            artifacts: Vec::new(),
        }
    }

    #[test]
    fn markdown_contains_summary_and_findings() {
        let rendered = render_markdown(&data());
        assert!(rendered.contains("# AegisForge"));
        assert!(rendered.contains("### [HIGH] Reflected XSS"));
        assert!(rendered.contains("https://example.com"));
    }

    #[test]
    fn html_escapes_tool_output() {
        let rendered = render_html(&data());
        assert!(rendered.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!rendered.contains("<script>alert(1)</script>"));
    }

    #[test]
    fn markdown_escapes_table_pipes() {
        assert_eq!(escape_markdown("a|b\nc"), "a\\|b c");
    }
}
