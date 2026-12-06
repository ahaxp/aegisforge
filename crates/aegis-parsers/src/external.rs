//! Tier C: out-of-process normalizers.
//!
//! A community parser can be written in any language when it does not have to
//! live inside the Rust binary. The contract is one JSON document on stdin and
//! one normalized JSON document on stdout:
//!
//! ```text
//! stdin:  {"tool":"httpx","target":"https://example.com",
//!          "format":"text","content":"<raw tool output>"}
//! stdout: {"assets":[{"kind":"url","value":"https://example.com"}],
//!          "services":[{"asset":"example.com","port":443,"name":"https"}],
//!          "findings":[{"title":"…","severity":"info","evidence":"…"}]}
//! ```
//!
//! The process runs through [`aegis_core::runner::run_with_input_sandboxed`] in
//! the CLI, so it gets the same argv validation, timeout, process-tree kill,
//! sandbox and limiter as a scanner. The invocation is behind
//! [`ExternalRunner`] so the JSON contract is testable without spawning
//! anything.

use std::time::Duration;

use aegis_core::model::{AssetKind, Finding, RunStatus, Service, Severity};
use aegis_core::registry::ParserSpec;
use aegis_core::runner::{self, CommandPlan, RunOutcome};
use serde::Deserialize;

use crate::{cap_field, check_record_count, classify_asset, ParseContext, ParseError, ParseOutput};

/// Longest normalizer run when the manifest declares no timeout.
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// stderr kept in a failure message; enough to explain, short enough to read.
const MAX_FAILURE_STDERR: usize = 500;

/// One invocation of a normalizer process.
pub trait ExternalRunner {
    /// Runs `plan` with `payload` on stdin and returns what it produced.
    fn run(
        &self,
        plan: &CommandPlan,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<RunOutcome, String>;
}

/// Runs the normalizer through the shell-free runner.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessRunner;

impl ExternalRunner for ProcessRunner {
    fn run(
        &self,
        plan: &CommandPlan,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<RunOutcome, String> {
        runner::run_with_input(plan, timeout, payload).map_err(|error| error.to_string())
    }
}

/// Builds the JSON document a normalizer receives on stdin.
pub fn external_payload(raw: &str, context: &ParseContext) -> Vec<u8> {
    let document = serde_json::json!({
        "tool": context.tool_id,
        "target": context.target,
        "format": "text",
        "content": raw,
    });
    serde_json::to_vec(&document).unwrap_or_default()
}

/// Runs the profile's normalizer and normalizes its answer.
pub fn run_external(
    spec: &ParserSpec,
    raw: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    run_external_with(&ProcessRunner, spec, raw, context)
}

/// Same as [`run_external`], with an explicit process runner.
pub fn run_external_with<R: ExternalRunner>(
    process: &R,
    spec: &ParserSpec,
    raw: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    let command = spec.command.as_deref().ok_or_else(|| {
        ParseError::External("the manifest declares no normalizer command".to_string())
    })?;
    let plan = CommandPlan::new(command, spec.args.clone());
    plan.validate()
        .map_err(|error| ParseError::External(error.to_string()))?;
    let timeout = Duration::from_secs(spec.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));
    let outcome = process
        .run(&plan, &external_payload(raw, context), timeout)
        .map_err(ParseError::External)?;
    if outcome.status != RunStatus::Succeeded {
        let stderr = outcome.stderr_text();
        // Bounded by characters, not bytes: a multibyte message must not
        // panic the parser on a byte slice that ends mid-character.
        let stderr: String = stderr.trim().chars().take(MAX_FAILURE_STDERR).collect();
        return Err(ParseError::External(format!(
            "{command} exited with {:?} after {:?}: {stderr}",
            outcome.exit_code, outcome.duration
        )));
    }
    parse_external_response(&outcome.stdout_text(), context)
}

/// Parses the normalized JSON a tier C process wrote to stdout.
pub fn parse_external_response(
    text: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    let document: Document =
        serde_json::from_str(text).map_err(|source| ParseError::Json { line: 1, source })?;
    check_record_count(document.assets.len() + document.services.len() + document.findings.len())?;
    let mut output = ParseOutput::default();
    for asset in document.assets {
        let value = cap_field(asset.value);
        let kind = asset
            .kind
            .as_deref()
            .and_then(asset_kind)
            .or_else(|| classify_asset(&value));
        if let Some(kind) = kind {
            output.push_asset(kind, &value, &context.tool_id);
        }
    }
    for service in document.services {
        let asset = cap_field(service.asset);
        let mut record = Service::new(
            asset.clone(),
            service.port,
            service.protocol.unwrap_or_else(|| "tcp".to_string()),
        );
        record.name = service.name.map(cap_field);
        record.product = service.product.map(cap_field);
        record.version = service.version.map(cap_field);
        output.services.push(record);
        if let Some(kind) = classify_asset(&asset) {
            output.push_asset(kind, &asset, &context.tool_id);
        }
    }
    for finding in document.findings {
        let severity = finding
            .severity
            .as_deref()
            .and_then(Severity::parse)
            .unwrap_or(Severity::Info);
        let mut record = Finding::new(
            cap_field(finding.title),
            severity,
            context.tool_id.clone(),
            context.target.clone(),
        );
        if let Some(description) = finding.description {
            record = record.with_description(cap_field(description));
        }
        if let Some(evidence) = finding.evidence {
            record = record.with_evidence(cap_field(evidence));
        }
        if !finding.references.is_empty() {
            record =
                record.with_references(finding.references.into_iter().map(cap_field).collect());
        }
        output.findings.push(record);
    }
    Ok(output)
}

#[derive(Debug, Deserialize)]
struct Document {
    #[serde(default)]
    assets: Vec<AssetRecord>,
    #[serde(default)]
    services: Vec<ServiceRecord>,
    #[serde(default)]
    findings: Vec<FindingRecord>,
}

#[derive(Debug, Deserialize)]
struct AssetRecord {
    #[serde(default)]
    kind: Option<String>,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ServiceRecord {
    asset: String,
    port: u16,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FindingRecord {
    title: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    evidence: Option<String>,
    #[serde(default)]
    references: Vec<String>,
}

fn asset_kind(value: &str) -> Option<AssetKind> {
    match value.trim() {
        "host" => Some(AssetKind::Host),
        "ip" => Some(AssetKind::Ip),
        "domain" => Some(AssetKind::Domain),
        "url" => Some(AssetKind::Url),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A runner that records the payload and replays a fixed document.
    struct Fake {
        stdout: String,
        status: RunStatus,
        seen: std::cell::RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(stdout: &str) -> Self {
            Fake {
                stdout: stdout.to_string(),
                status: RunStatus::Succeeded,
                seen: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl ExternalRunner for Fake {
        fn run(
            &self,
            plan: &CommandPlan,
            payload: &[u8],
            _timeout: Duration,
        ) -> Result<RunOutcome, String> {
            assert_eq!(plan.program, "normalize");
            self.seen
                .borrow_mut()
                .push(String::from_utf8_lossy(payload).into_owned());
            Ok(RunOutcome {
                status: self.status,
                exit_code: Some(0),
                stdout: self.stdout.clone().into_bytes(),
                stderr: b"no output".to_vec(),
                duration: Duration::ZERO,
                timed_out: false,
            })
        }
    }

    fn spec() -> ParserSpec {
        ParserSpec {
            kind: aegis_core::registry::ParserKind::External,
            emits: None,
            map: std::collections::BTreeMap::new(),
            command: Some("normalize".to_string()),
            args: vec!["--contract".to_string(), "v1".to_string()],
            timeout_secs: Some(5),
        }
    }

    #[test]
    fn the_payload_carries_the_tool_the_target_and_the_raw_text() {
        let payload = external_payload("raw line", &ParseContext::new("httpx", "https://x"));
        let document: serde_json::Value = serde_json::from_slice(&payload).expect("json");
        assert_eq!(document["tool"], "httpx");
        assert_eq!(document["target"], "https://x");
        assert_eq!(document["content"], "raw line");
        assert_eq!(document["format"], "text");
    }

    #[test]
    fn a_normalized_document_becomes_domain_records() {
        let document = r#"{
            "assets":[{"kind":"url","value":"https://example.com"}],
            "services":[{"asset":"example.com","port":443,"name":"https","product":"nginx"}],
            "findings":[{"title":"Missing HSTS","severity":"low","description":"No HSTS","evidence":"header absent","references":["https://owasp.org"]}]
        }"#;
        let output = parse_external_response(document, &ParseContext::new("audit", "example.com"))
            .expect("parse");
        assert_eq!(output.assets.len(), 2);
        assert_eq!(output.assets[0].kind, AssetKind::Url);
        assert_eq!(output.services[0].port, 443);
        assert_eq!(output.services[0].product.as_deref(), Some("nginx"));
        assert_eq!(output.findings[0].severity, Severity::Low);
        assert_eq!(output.findings[0].references.len(), 1);
    }

    #[test]
    fn a_runaway_normalizer_document_is_refused() {
        let records: Vec<String> = (0..=crate::MAX_PARSER_RECORDS)
            .map(|index| format!(r#"{{"value":"https://example.com/{index}"}}"#))
            .collect();
        let document = format!(r#"{{"assets":[{}]}}"#, records.join(","));
        let error = parse_external_response(&document, &ParseContext::new("audit", "example.com"))
            .expect_err("must fail");
        assert!(matches!(error, ParseError::Limit(_)), "{error:?}");
    }

    #[test]
    fn an_oversized_normalized_field_is_truncated_to_the_cap() {
        let long = "a".repeat(crate::MAX_PARSER_FIELD_CHARS + 64);
        let document = format!(r#"{{"assets":[{{"value":"https://example.com/{long}"}}]}}"#);
        let output = parse_external_response(&document, &ParseContext::new("audit", "example.com"))
            .expect("parse");
        assert_eq!(
            output.assets[0].value.chars().count(),
            crate::MAX_PARSER_FIELD_CHARS
        );
    }

    #[test]
    fn the_process_receives_the_payload_and_a_non_zero_exit_is_an_error() {
        let fake = Fake::new(r#"{"services":[{"asset":"192.0.2.10","port":22,"name":"ssh"}]}"#);
        let output = run_external_with(
            &fake,
            &spec(),
            "raw",
            &ParseContext::new("demo", "192.0.2.10"),
        )
        .expect("parse");
        assert_eq!(output.services.len(), 1);
        let seen = fake.seen.borrow();
        assert!(seen[0].contains("\"content\":\"raw\""));

        let mut failing = Fake::new("");
        failing.status = RunStatus::Failed;
        let error = run_external_with(
            &failing,
            &spec(),
            "raw",
            &ParseContext::new("demo", "192.0.2.10"),
        )
        .expect_err("a failed normalizer must not look like empty output");
        assert!(error.to_string().contains("no output"), "{error}");
    }

    #[test]
    fn invalid_normalized_json_reports_a_json_error() {
        let fake = Fake::new("not json");
        let error = run_external_with(
            &fake,
            &spec(),
            "raw",
            &ParseContext::new("demo", "192.0.2.10"),
        )
        .expect_err("must fail");
        assert!(matches!(error, ParseError::Json { .. }));
    }
}
