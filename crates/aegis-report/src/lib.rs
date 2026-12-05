//! Bilingual engagement report rendering.
//!
//! Reports are a pure function of the store snapshot: no network, no
//! templates on disk, no shell. HTML output escapes every value taken from
//! tool output so a hostile scan result cannot inject markup into a client
//! deliverable.
//!
//! Every label exists in Polish and English. [`Lang::PlEn`] prints each label
//! once as `polski / English`, so a single document serves both audiences.

use std::borrow::Cow;
use std::fmt::Write as _;

use aegis_core::i18n::Lang;
use aegis_core::model::{Artifact, Asset, Finding, Service, Severity, ToolRun};
use aegis_core::scope::TargetScope;
use aegis_core::Redactor;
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

/// `polski` for [`Lang::Pl`], `English` for [`Lang::En`], both for [`Lang::PlEn`].
fn label(lang: Lang, pl: &'static str, en: &'static str) -> Cow<'static, str> {
    match lang {
        Lang::Pl => Cow::Borrowed(pl),
        Lang::En => Cow::Borrowed(en),
        Lang::PlEn => Cow::Owned(format!("{pl} / {en}")),
    }
}

/// Renders a Markdown report in the requested language.
pub fn render_markdown(data: &ReportData, lang: Lang) -> String {
    let mut out = String::with_capacity(4_096);
    let redactor = Redactor::from_env();
    let _ = writeln!(
        out,
        "# AegisForge — {}",
        label(lang, "raport z zaangażowania", "engagement report")
    );
    let _ = writeln!(
        out,
        "- {}: {}",
        label(lang, "Wygenerowano", "Generated"),
        data.generated_at.to_rfc3339()
    );
    match &data.engagement {
        Some(engagement) => {
            let _ = writeln!(
                out,
                "- {}: {}",
                label(lang, "Zaangażowanie", "Engagement"),
                engagement.engagement
            );
            let _ = writeln!(
                out,
                "- {}: {}",
                label(lang, "Autoryzowane przez", "Authorized by"),
                engagement.authorized_by
            );
            match engagement.expires_at {
                Some(expires) => {
                    let _ = writeln!(
                        out,
                        "- {}: {}",
                        label(lang, "Wygasa", "Expires"),
                        expires.to_rfc3339()
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "- {}: {}",
                        label(lang, "Wygasa", "Expires"),
                        label(lang, "brak daty wygaśnięcia", "no expiry recorded")
                    );
                }
            }
        }
        None => {
            let _ = writeln!(
                out,
                "- {}",
                label(
                    lang,
                    "Zakres: niedostępny w momencie raportu",
                    "Scope: not available at report time"
                )
            );
        }
    }
    out.push('\n');

    let _ = writeln!(out, "## {}", label(lang, "Podsumowanie", "Summary"));
    let _ = writeln!(
        out,
        "| {} | {} |\n| --- | --- |",
        label(lang, "Metryka", "Metric"),
        label(lang, "Wartość", "Value")
    );
    for (pl, en, value) in [
        ("Uruchomienia narzędzi", "Tool runs", data.stats.runs),
        ("Zasoby", "Assets", data.stats.assets),
        ("Usługi", "Services", data.stats.services),
        ("Znaleziska", "Findings", data.stats.findings),
        ("Artefakty", "Artifacts", data.stats.artifacts),
        (
            "Wysokie i krytyczne",
            "High + critical",
            data.stats.high_or_critical(),
        ),
    ] {
        let _ = writeln!(out, "| {} | {value} |", label(lang, pl, en));
    }
    out.push('\n');

    let _ = writeln!(
        out,
        "### {}",
        label(lang, "Znaleziska według wagi", "Findings by severity")
    );
    let _ = writeln!(
        out,
        "| {} | {} |\n| --- | --- |",
        label(lang, "Waga", "Severity"),
        label(lang, "Liczba", "Count")
    );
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

    let _ = writeln!(out, "## {}", label(lang, "Znaleziska", "Findings"));
    if data.findings.is_empty() {
        let _ = writeln!(
            out,
            "{}\n",
            label(
                lang,
                "Brak zapisanych znalezisk.",
                "No findings stored yet."
            )
        );
    } else {
        for finding in &data.findings {
            let _ = writeln!(
                out,
                "### [{}] {}\n",
                finding.severity.as_str().to_ascii_uppercase(),
                finding.title
            );
            let _ = writeln!(
                out,
                "- {}: `{}`",
                label(lang, "Cel", "Target"),
                finding.target
            );
            let _ = writeln!(
                out,
                "- {}: `{}`",
                label(lang, "Narzędzie", "Tool"),
                finding.tool_id
            );
            let _ = writeln!(
                out,
                "- {}: {}",
                label(lang, "Zapisano", "Recorded"),
                finding.created_at.to_rfc3339()
            );
            if !finding.description.is_empty() {
                let _ = writeln!(out, "\n{}\n", finding.description);
            }
            if let Some(evidence) = &finding.evidence {
                let _ = writeln!(
                    out,
                    "{}:\n\n```text\n{}\n```\n",
                    label(lang, "Dowody", "Evidence"),
                    redactor.text(evidence)
                );
            }
            if !finding.references.is_empty() {
                let _ = writeln!(out, "{}:\n", label(lang, "Odnośniki", "References"));
                for reference in &finding.references {
                    let _ = writeln!(out, "- {reference}");
                }
                out.push('\n');
            }
        }
    }

    let _ = writeln!(out, "## {}", label(lang, "Zasoby", "Assets"));
    if data.assets.is_empty() {
        let _ = writeln!(
            out,
            "{}\n",
            label(lang, "Brak zapisanych zasobów.", "No assets stored yet.")
        );
    } else {
        let _ = writeln!(
            out,
            "| {} | {} | {} |\n| --- | --- | --- |",
            label(lang, "Rodzaj", "Kind"),
            label(lang, "Wartość", "Value"),
            label(lang, "Źródło", "Source")
        );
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

    let _ = writeln!(out, "## {}", label(lang, "Usługi", "Services"));
    if data.services.is_empty() {
        let _ = writeln!(
            out,
            "{}\n",
            label(lang, "Brak zapisanych usług.", "No services stored yet.")
        );
    } else {
        let _ = writeln!(
            out,
            "| {} | Port | {} | {} |\n| --- | --- | --- | --- |",
            label(lang, "Zasób", "Asset"),
            label(lang, "Protokół", "Protocol"),
            label(lang, "Usługa", "Service")
        );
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

    let _ = writeln!(
        out,
        "## {}",
        label(lang, "Uruchomienia narzędzi", "Tool runs")
    );
    if data.runs.is_empty() {
        let _ = writeln!(
            out,
            "{}\n",
            label(lang, "Brak zapisanych uruchomień.", "No runs recorded.")
        );
    } else {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |\n| --- | --- | --- | --- | --- |",
            label(lang, "Narzędzie", "Tool"),
            label(lang, "Cel", "Target"),
            label(lang, "Status", "Status"),
            label(lang, "Kod wyjścia", "Exit"),
            label(lang, "Start", "Started")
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

    let _ = writeln!(out, "## {}", label(lang, "Artefakty", "Artifacts"));
    if data.artifacts.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            label(lang, "Brak zapisanych artefaktów.", "No artifacts stored.")
        );
    } else {
        let _ = writeln!(
            out,
            "| {} | {} | {} | SHA-256 |\n| --- | --- | --- | --- |",
            label(lang, "Rodzaj", "Kind"),
            label(lang, "Ścieżka", "Path"),
            label(lang, "Bajty", "Bytes")
        );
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

/// Renders a standalone HTML report in the requested language.
pub fn render_html(data: &ReportData, lang: Lang) -> String {
    let mut out = String::with_capacity(8_192);
    let redactor = Redactor::from_env();
    let html_lang = match lang {
        Lang::Pl => "pl",
        Lang::En => "en",
        Lang::PlEn => "pl-en",
    };
    let title = label(lang, "raport z zaangażowania", "engagement report");
    let _ = writeln!(
        out,
        "<!doctype html>\n<html lang=\"{html_lang}\">\n<head>\n<meta charset=\"utf-8\">"
    );
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(out, "<title>AegisForge — {title}</title>\n<style>");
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
    let _ = writeln!(out, "<h1>AegisForge — {title}</h1>");
    out.push_str("<p>");
    let _ = write!(
        out,
        "{}: {}",
        label(lang, "Wygenerowano", "Generated"),
        escape_html(&data.generated_at.to_rfc3339())
    );
    if let Some(engagement) = &data.engagement {
        let _ = write!(
            out,
            "<br>{}: <strong>{}</strong><br>{}: {}",
            label(lang, "Zaangażowanie", "Engagement"),
            escape_html(&engagement.engagement),
            label(lang, "Autoryzowane przez", "Authorized by"),
            escape_html(&engagement.authorized_by)
        );
    }
    out.push_str("</p>\n");

    let _ = writeln!(
        out,
        "<h2>{}</h2>\n<table><tbody>",
        label(lang, "Podsumowanie", "Summary")
    );
    for (pl, en, value) in [
        ("Uruchomienia narzędzi", "Tool runs", data.stats.runs),
        ("Zasoby", "Assets", data.stats.assets),
        ("Usługi", "Services", data.stats.services),
        ("Znaleziska", "Findings", data.stats.findings),
        ("Artefakty", "Artifacts", data.stats.artifacts),
        (
            "Wysokie i krytyczne",
            "High + critical",
            data.stats.high_or_critical(),
        ),
    ] {
        let _ = writeln!(
            out,
            "<tr><th>{}</th><td>{value}</td></tr>",
            label(lang, pl, en)
        );
    }
    out.push_str("</tbody></table>\n");

    let _ = writeln!(
        out,
        "<h2>{}</h2>\n<table><tbody>",
        label(lang, "Znaleziska według wagi", "Findings by severity")
    );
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

    let _ = writeln!(out, "<h2>{}</h2>", label(lang, "Znaleziska", "Findings"));
    if data.findings.is_empty() {
        let _ = writeln!(
            out,
            "<p>{}</p>",
            label(
                lang,
                "Brak zapisanych znalezisk.",
                "No findings stored yet."
            )
        );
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
                "<p>{} <code>{}</code> · {} <code>{}</code> · {}</p>",
                label(lang, "Cel", "Target"),
                escape_html(&finding.target),
                label(lang, "Narzędzie", "Tool"),
                escape_html(&finding.tool_id),
                escape_html(&finding.created_at.to_rfc3339())
            );
            if !finding.description.is_empty() {
                let _ = write!(out, "<p>{}</p>", escape_html(&finding.description));
            }
            if let Some(evidence) = &finding.evidence {
                let _ = write!(out, "<pre>{}</pre>", escape_html(&redactor.text(evidence)));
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

    let _ = writeln!(out, "<h2>{}</h2>", label(lang, "Zasoby", "Assets"));
    if data.assets.is_empty() {
        let _ = writeln!(
            out,
            "<p>{}</p>",
            label(lang, "Brak zapisanych zasobów.", "No assets stored yet.")
        );
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            label(lang, "Rodzaj", "Kind"),
            label(lang, "Wartość", "Value"),
            label(lang, "Źródło", "Source")
        );
        for asset in &data.assets {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                asset.kind.as_str(),
                escape_html(&asset.value),
                escape_html(&asset.source_tool)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    let _ = writeln!(out, "<h2>{}</h2>", label(lang, "Usługi", "Services"));
    if data.services.is_empty() {
        let _ = writeln!(
            out,
            "<p>{}</p>",
            label(lang, "Brak zapisanych usług.", "No services stored yet.")
        );
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>{}</th><th>Port</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            label(lang, "Zasób", "Asset"),
            label(lang, "Protokół", "Protocol"),
            label(lang, "Usługa", "Service")
        );
        for service in &data.services {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&service.asset),
                service.port,
                escape_html(&service.protocol),
                escape_html(&service.label())
            );
        }
        out.push_str("</tbody></table>\n");
    }

    let _ = writeln!(
        out,
        "<h2>{}</h2>",
        label(lang, "Uruchomienia narzędzi", "Tool runs")
    );
    if data.runs.is_empty() {
        let _ = writeln!(
            out,
            "<p>{}</p>",
            label(lang, "Brak zapisanych uruchomień.", "No runs recorded.")
        );
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            label(lang, "Narzędzie", "Tool"),
            label(lang, "Cel", "Target"),
            label(lang, "Status", "Status"),
            label(lang, "Kod wyjścia", "Exit"),
            label(lang, "Start", "Started")
        );
        for run in &data.runs {
            let started = run
                .started_at
                .map(|value| value.to_rfc3339())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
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

    let _ = writeln!(out, "<h2>{}</h2>", label(lang, "Artefakty", "Artifacts"));
    if data.artifacts.is_empty() {
        let _ = writeln!(
            out,
            "<p>{}</p>",
            label(lang, "Brak zapisanych artefaktów.", "No artifacts stored.")
        );
    } else {
        let _ = writeln!(
            out,
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>SHA-256</th></tr></thead><tbody>",
            label(lang, "Rodzaj", "Kind"),
            label(lang, "Ścieżka", "Path"),
            label(lang, "Bajty", "Bytes")
        );
        for artifact in &data.artifacts {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(&artifact.kind),
                escape_html(&artifact.path),
                artifact.bytes,
                escape_html(&artifact.sha256)
            );
        }
        out.push_str("</tbody></table>\n");
    }

    let _ = writeln!(
        out,
        "<footer>{} {}. {}</footer>",
        label(
            lang,
            "Wygenerowane przez AegisForge",
            "Generated by AegisForge"
        ),
        env!("CARGO_PKG_VERSION"),
        label(
            lang,
            "Wyłącznie autoryzowane testy.",
            "Authorized testing only."
        )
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
        let rendered = render_markdown(&data(), Lang::En);
        assert!(rendered.contains("# AegisForge"));
        assert!(rendered.contains("### [HIGH] Reflected XSS"));
        assert!(rendered.contains("https://example.com"));
    }

    #[test]
    fn html_escapes_tool_output() {
        let rendered = render_html(&data(), Lang::En);
        assert!(rendered.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!rendered.contains("<script>alert(1)</script>"));
    }

    #[test]
    fn reports_redact_credentials_in_evidence() {
        let mut report = data();
        report.findings[0].evidence = Some("Authorization: Bearer abc123".to_string());
        let markdown = render_markdown(&report, Lang::En);
        assert!(!markdown.contains("abc123"), "{markdown}");
        assert!(markdown.contains("[REDACTED]"), "{markdown}");
        let html = render_html(&report, Lang::En);
        assert!(!html.contains("abc123"), "{html}");
    }

    #[test]
    fn markdown_escapes_table_pipes() {
        assert_eq!(escape_markdown("a|b\nc"), "a\\|b c");
    }

    #[test]
    fn polish_reports_keep_diacritics_and_pl_en_keeps_both_languages() {
        let polish = render_markdown(&data(), Lang::Pl);
        assert!(polish.contains("## Zasoby"), "{polish}");
        assert!(polish.contains("## Usługi"), "{polish}");
        let both = render_html(&data(), Lang::PlEn);
        assert!(both.contains("Usługi"), "{both}");
        assert!(both.contains("Services"), "{both}");
    }
}
