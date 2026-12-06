//! JSON scanners: httpx, nuclei and ffuf.
//!
//! `httpx -json` and `nuclei -jsonl` emit one object per line; `ffuf -of json`
//! emits a single document with a `results` array. Both shapes are normalized
//! into assets and findings; each record keeps its raw line as evidence.

use std::collections::BTreeMap;

use aegis_core::model::{Finding, Severity};
use serde::Deserialize;

use crate::{
    cap_field, check_output_records, classify_asset, ParseContext, ParseError, ParseOutput,
};

#[derive(Debug, Deserialize)]
struct HttpxRecord {
    url: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    status_code: Option<u16>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    webserver: Option<String>,
    #[serde(default)]
    tech: Vec<String>,
}

/// Parses `httpx -json` output (one JSON object per line).
pub fn parse_httpx_jsonl(text: &str, context: &ParseContext) -> Result<ParseOutput, ParseError> {
    let mut output = ParseOutput::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record: HttpxRecord =
            serde_json::from_str(line).map_err(|source| ParseError::Json {
                line: index + 1,
                source,
            })?;
        let Some(url) = record.url.clone() else {
            continue;
        };
        let url = cap_field(url);
        output.push_asset(aegis_core::model::AssetKind::Url, &url, &context.tool_id);
        if let Some(host) = &record.host {
            let host = cap_field(host.clone());
            if let Some(kind) = classify_asset(&host) {
                output.push_asset(kind, &host, &context.tool_id);
            }
        }
        let status = record
            .status_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let mut details = vec![format!("status {status}")];
        if let Some(title) = record.title.as_ref().filter(|title| !title.is_empty()) {
            details.push(format!("title {:?}", cap_field(title.clone())));
        }
        if let Some(webserver) = &record.webserver {
            details.push(format!("server {}", cap_field(webserver.clone())));
        }
        if !record.tech.is_empty() {
            let tech: Vec<String> = record.tech.iter().cloned().map(cap_field).collect();
            details.push(format!("tech {}", tech.join(", ")));
        }
        let finding = Finding::new(
            cap_field(format!("HTTP endpoint {url}")),
            Severity::Info,
            context.tool_id.clone(),
            context.target.clone(),
        )
        .with_description(format!("Reachable HTTP endpoint ({status})."))
        .with_evidence(cap_field(format!("{}\n{}", details.join("; "), line)));
        output.findings.push(finding);
        check_output_records(&output)?;
    }
    Ok(output)
}

#[derive(Debug, Deserialize)]
struct NucleiRecord {
    #[serde(rename = "template-id", default)]
    template_id: Option<String>,
    #[serde(default)]
    info: Option<NucleiInfo>,
    #[serde(default)]
    host: Option<String>,
    #[serde(rename = "matched-at", default)]
    matched_at: Option<String>,
    #[serde(rename = "matcher-name", default)]
    matcher_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NucleiInfo {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    reference: Option<StringOrVec>,
    #[serde(default)]
    tags: Option<StringOrVec>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringOrVec::One(value) => value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect(),
            StringOrVec::Many(values) => values,
        }
    }
}

/// Parses `nuclei -jsonl` output (one JSON object per line).
pub fn parse_nuclei_jsonl(text: &str, context: &ParseContext) -> Result<ParseOutput, ParseError> {
    let mut output = ParseOutput::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record: NucleiRecord =
            serde_json::from_str(line).map_err(|source| ParseError::Json {
                line: index + 1,
                source,
            })?;
        let info = record.info.unwrap_or(NucleiInfo {
            name: None,
            severity: None,
            description: None,
            reference: None,
            tags: None,
        });
        let template = record
            .template_id
            .clone()
            .unwrap_or_else(|| "nuclei-template".to_string());
        let title = info
            .name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| template.clone());
        let severity = info
            .severity
            .as_deref()
            .and_then(Severity::parse)
            .unwrap_or(Severity::Info);
        let location = record
            .matched_at
            .clone()
            .or_else(|| record.host.clone())
            .unwrap_or_else(|| context.target.clone());
        let mut description = info
            .description
            .clone()
            .unwrap_or_else(|| format!("Detection from template {template}."));
        let tags = info.tags.map(StringOrVec::into_vec).unwrap_or_default();
        if !tags.is_empty() {
            description.push_str(&format!(" [tags: {}]", tags.join(", ")));
        }
        let mut finding = Finding::new(
            cap_field(format!("{title} ({template})")),
            severity,
            context.tool_id.clone(),
            context.target.clone(),
        )
        .with_description(cap_field(description))
        .with_evidence(cap_field(location.clone()))
        .with_references(
            info.reference
                .map(StringOrVec::into_vec)
                .unwrap_or_default()
                .into_iter()
                .map(cap_field)
                .collect(),
        );
        if let Some(matcher) = &record.matcher_name {
            let description = cap_field(format!("{} [matcher: {matcher}]", finding.description));
            finding = finding.with_description(description);
        }
        output.findings.push(finding);
        if let Some(kind) = classify_asset(&location) {
            output.push_asset(kind, &location, &context.tool_id);
        }
        check_output_records(&output)?;
    }
    Ok(output)
}

#[derive(Debug, Deserialize)]
struct FfufFile {
    #[serde(default)]
    results: Vec<FfufResult>,
}

#[derive(Debug, Deserialize)]
struct FfufResult {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    input: BTreeMap<String, String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    words: Option<u64>,
    #[serde(default)]
    lines: Option<u64>,
    #[serde(rename = "content-type", default)]
    content_type: Option<String>,
}

/// Parses an `ffuf -of json` results document.
pub fn parse_ffuf_json(text: &str, context: &ParseContext) -> Result<ParseOutput, ParseError> {
    let file: FfufFile =
        serde_json::from_str(text).map_err(|source| ParseError::Json { line: 1, source })?;
    let mut output = ParseOutput::default();
    for result in file.results {
        let Some(url) = result.url.clone() else {
            continue;
        };
        let url = cap_field(url);
        output.push_asset(aegis_core::model::AssetKind::Url, &url, &context.tool_id);
        let payload = cap_field(
            result
                .input
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join("&"),
        );
        let status = result
            .status
            .map(|status| status.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let mut evidence = vec![format!("{url} -> {status}")];
        if let Some(length) = result.length {
            evidence.push(format!("length {length}"));
        }
        if let Some(words) = result.words {
            evidence.push(format!("words {words}"));
        }
        if let Some(lines) = result.lines {
            evidence.push(format!("lines {lines}"));
        }
        if let Some(content_type) = &result.content_type {
            evidence.push(format!("content-type {}", cap_field(content_type.clone())));
        }
        let finding = Finding::new(
            cap_field(format!("Discovered path {url}")),
            Severity::Info,
            context.tool_id.clone(),
            context.target.clone(),
        )
        .with_description(if payload.is_empty() {
            "Content discovery hit.".to_string()
        } else {
            cap_field(format!("Content discovery hit for {payload}."))
        })
        .with_evidence(cap_field(evidence.join("; ")));
        output.findings.push(finding);
        check_output_records(&output)?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use aegis_core::model::AssetKind;

    use super::*;

    fn context() -> ParseContext {
        ParseContext::new("httpx-probe", "https://example.com")
    }

    #[test]
    fn parses_httpx_json_lines() {
        let text = r#"{"url":"https://example.com","host":"example.com","status_code":200,"title":"Home","webserver":"nginx","tech":["nginx","hsts"]}
{"url":"https://api.example.com","host":"api.example.com","status_code":403}
"#;
        let output = parse_httpx_jsonl(text, &context()).expect("parse");
        assert_eq!(output.assets.len(), 4);
        assert_eq!(output.findings.len(), 2);
        assert!(output
            .findings
            .iter()
            .any(|finding| finding.title.contains("https://example.com")));
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Domain && asset.value == "example.com"));
    }

    #[test]
    fn invalid_json_reports_the_line_number() {
        let error =
            parse_httpx_jsonl("{\"url\":\"x\"}\nnot json\n", &context()).expect_err("must fail");
        match error {
            ParseError::Json { line, .. } => assert_eq!(line, 2),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn parses_nuclei_json_lines_with_severity_and_references() {
        let text = r#"{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"JNDI lookup","reference":["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]},"host":"https://example.com","matched-at":"https://example.com/login","matcher-name":"jndi"}
{"template-id":"tech-detect","info":{"name":"Nginx detected","severity":"info","tags":"nginx,fingerprint"},"host":"https://example.com"}
"#;
        let output = parse_nuclei_jsonl(text, &context()).expect("parse");
        assert_eq!(output.findings.len(), 2);
        assert_eq!(output.findings[0].severity, Severity::Critical);
        assert!(output.findings[0].title.contains("Log4Shell"));
        assert_eq!(output.findings[0].references.len(), 1);
        assert_eq!(output.findings[1].severity, Severity::Info);
    }

    #[test]
    fn parses_ffuf_results() {
        let text = r#"{"results":[
  {"input":{"FUZZ":"admin"},"url":"https://example.com/admin","status":302,"length":0,"words":1,"lines":1,"content-type":"text/html"},
  {"input":{"FUZZ":"backup"},"url":"https://example.com/backup.zip","status":200,"length":10240}
]}"#;
        let output = parse_ffuf_json(text, &context()).expect("parse");
        assert_eq!(output.findings.len(), 2);
        assert_eq!(output.assets.len(), 2);
        assert!(output.findings[1]
            .evidence
            .as_deref()
            .unwrap_or("")
            .contains("10240"));
    }

    #[test]
    fn empty_scanner_output_is_empty_not_an_error() {
        let output = parse_httpx_jsonl("\n\n", &context()).expect("parse");
        assert!(output.is_empty());
    }

    #[test]
    fn a_runaway_httpx_line_count_is_refused() {
        let mut text = String::new();
        for index in 0..=crate::MAX_PARSER_RECORDS {
            text.push_str(&format!(
                "{{\"url\":\"https://example.com/{index}\",\"status_code\":200}}\n"
            ));
        }
        let error = parse_httpx_jsonl(&text, &context()).expect_err("must fail");
        assert!(matches!(error, ParseError::Limit(_)), "{error:?}");
    }

    #[test]
    fn an_oversized_httpx_field_is_truncated_to_the_cap() {
        let long = "a".repeat(crate::MAX_PARSER_FIELD_CHARS + 64);
        let text = format!("{{\"url\":\"https://example.com/{long}\"}}");
        let output = parse_httpx_jsonl(&text, &context()).expect("parse");
        assert_eq!(
            output.findings[0].title.chars().count(),
            crate::MAX_PARSER_FIELD_CHARS
        );
    }
}
