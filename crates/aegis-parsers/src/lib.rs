//! AegisForge output normalizers.
//!
//! Each tool speaks a different dialect. Parsers in this crate translate raw
//! output into the shared domain model so reports and the store never have to
//! know whether a record came from Nmap, httpx, nuclei, ffuf or a capture.
//!
//! ```no_run
//! use aegis_parsers::{parse_output, ParseContext};
//! use aegis_core::registry::OutputFormat;
//!
//! let context = ParseContext::new("nmap-top1000", "192.0.2.10");
//! let text = std::fs::read_to_string("scan.xml")?;
//! let normalized = parse_output(OutputFormat::NmapXml, &text, &context)?;
//! println!("{} services", normalized.services.len());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod declarative;
pub mod error;
pub mod external;
pub mod jsonl;
pub mod nmap;
pub mod tshark;

use std::collections::BTreeSet;
use std::net::IpAddr;

use aegis_core::model::{Asset, AssetKind, Finding, Service};
use aegis_core::registry::{OutputFormat, ParserKind, ToolManifest, ToolProfile};

pub use declarative::parse_declarative;
pub use error::ParseError;
pub use external::{
    parse_external_response, run_external, run_external_with, ExternalRunner, ProcessRunner,
};
pub use jsonl::{parse_ffuf_json, parse_httpx_jsonl, parse_nuclei_jsonl};
pub use nmap::parse_nmap_xml;
pub use tshark::parse_tshark_json;

pub use aegis_pcap::{DnsQuery, HttpRequest, PcapSummary, Talker, MAX_CAPTURE_BYTES};

/// Upper bound on the records one parser invocation may produce.
///
/// stdout is already capped by the runner, but a compact 64 MiB document can
/// still expand into millions of domain records. Refusing an implausible record
/// count keeps a runaway or hostile tool from exhausting memory.
pub(crate) const MAX_PARSER_RECORDS: usize = 100_000;

/// Upper bound on one normalized field, in characters.
///
/// Evidence needs to stay readable and bounded; a base64 blob or a pasted
/// certificate does not stop being evidence when its tail is cut.
pub(crate) const MAX_PARSER_FIELD_CHARS: usize = 4_096;

/// Fails once a parser has collected more records than the cap allows.
pub(crate) fn check_record_count(records: usize) -> Result<(), ParseError> {
    if records > MAX_PARSER_RECORDS {
        return Err(ParseError::Limit(format!(
            "{records} records (cap {MAX_PARSER_RECORDS})"
        )));
    }
    Ok(())
}

/// Fails once a [`ParseOutput`] holds more than the record cap across all
/// three record lists.
pub(crate) fn check_output_records(output: &ParseOutput) -> Result<(), ParseError> {
    check_record_count(output.assets.len() + output.services.len() + output.findings.len())
}

/// Truncates one field to [`MAX_PARSER_FIELD_CHARS`] without splitting a
/// multibyte character.
pub(crate) fn cap_field(text: String) -> String {
    if text.chars().count() <= MAX_PARSER_FIELD_CHARS {
        return text;
    }
    text.chars().take(MAX_PARSER_FIELD_CHARS).collect()
}

/// Summarizes a capture already loaded in memory.
pub fn summarize_pcap(bytes: &[u8]) -> Result<PcapSummary, ParseError> {
    aegis_pcap::summarize_pcap(bytes).map_err(ParseError::from)
}

/// Reads a capture file and summarizes its traffic, DNS and cleartext HTTP.
pub fn summarize_pcap_file(path: impl AsRef<std::path::Path>) -> Result<PcapSummary, ParseError> {
    aegis_pcap::summarize_pcap_file(path).map_err(ParseError::from)
}

/// Attribution for everything produced by one parser invocation.
#[derive(Debug, Clone)]
pub struct ParseContext {
    /// Manifest id of the tool that produced the output.
    pub tool_id: String,
    /// Target the tool ran against, recorded on findings.
    pub target: String,
}

impl ParseContext {
    /// Creates a context.
    pub fn new(tool_id: impl Into<String>, target: impl Into<String>) -> Self {
        ParseContext {
            tool_id: tool_id.into(),
            target: target.into(),
        }
    }
}

/// Everything a parser extracted from one output file.
#[derive(Debug, Clone, Default)]
pub struct ParseOutput {
    /// Hosts, addresses, domains and URLs.
    pub assets: Vec<Asset>,
    /// Open ports and detected services.
    pub services: Vec<Service>,
    /// Observations and weaknesses.
    pub findings: Vec<Finding>,
    seen_assets: BTreeSet<String>,
}

impl ParseOutput {
    /// Adds an asset unless the same `kind:value` was already produced.
    pub fn push_asset(&mut self, kind: AssetKind, value: &str, tool_id: &str) {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = format!("{}:{}", kind.as_str(), trimmed.to_ascii_lowercase());
        if self.seen_assets.insert(key) {
            self.assets.push(Asset::new(kind, trimmed, tool_id));
        }
    }

    /// Merges another parse result into this one.
    pub fn merge(&mut self, other: ParseOutput) {
        for asset in other.assets {
            self.push_asset(asset.kind, &asset.value, &asset.source_tool);
        }
        self.services.extend(other.services);
        self.findings.extend(other.findings);
    }

    /// Whether the parser extracted nothing at all.
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty() && self.services.is_empty() && self.findings.is_empty()
    }

    /// Concise `(assets, services, findings)` counts for CLI output.
    pub fn counts(&self) -> (usize, usize, usize) {
        (self.assets.len(), self.services.len(), self.findings.len())
    }
}

/// Guesses the asset kind for a bare host or URL from tool output.
pub fn classify_asset(value: &str) -> Option<AssetKind> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        return Some(AssetKind::Url);
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Some(AssetKind::Ip);
    }
    let host = trimmed
        .split_once(':')
        .map(|(host, _)| host)
        .unwrap_or(trimmed);
    if host.contains('.') && !host.contains('/') && !host.contains(' ') {
        return Some(AssetKind::Domain);
    }
    None
}

/// Normalizes one profile's output.
///
/// The profile's `parser` wins: a declarative mapping is applied in process
/// (tier A) and an external command is run with the raw text on stdin (tier
/// C). Without a profile parser the manifest's dedicated `output.format` is
/// used (tier B), and a manifest that declares neither produces nothing.
pub fn parse_profile_output(
    manifest: &ToolManifest,
    profile: &ToolProfile,
    text: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    parse_profile_output_with(&external::ProcessRunner, manifest, profile, text, context)
}

/// Same as [`parse_profile_output`], with an explicit tier C process runner.
///
/// The CLI passes a runner that applies the configured sandbox and limiter, so
/// an external normalizer is confined like every other child process.
pub fn parse_profile_output_with<R: ExternalRunner>(
    process: &R,
    manifest: &ToolManifest,
    profile: &ToolProfile,
    text: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    if let Some(parser) = profile.parser.as_ref() {
        return match parser.kind {
            ParserKind::External => external::run_external_with(process, parser, text, context),
            _ => parse_declarative(parser, text, context),
        };
    }
    match manifest.output.as_ref() {
        Some(spec) => parse_output(spec.format, text, context),
        None => Ok(ParseOutput::default()),
    }
}

/// Normalizes output according to the manifest's declared format.
pub fn parse_output(
    format: OutputFormat,
    text: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    match format {
        OutputFormat::NmapXml => parse_nmap_xml(text, context),
        OutputFormat::HttpxJsonl => parse_httpx_jsonl(text, context),
        OutputFormat::NucleiJsonl => parse_nuclei_jsonl(text, context),
        OutputFormat::FfufJson => parse_ffuf_json(text, context),
        OutputFormat::TsharkJson => parse_tshark_json(text, context),
        OutputFormat::Text => Ok(ParseOutput::default()),
    }
}

/// Parser crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_assets() {
        assert_eq!(classify_asset("https://example.com"), Some(AssetKind::Url));
        assert_eq!(classify_asset("192.0.2.10"), Some(AssetKind::Ip));
        assert_eq!(classify_asset("example.com:443"), Some(AssetKind::Domain));
        assert_eq!(classify_asset("not a host"), None);
    }

    #[test]
    fn assets_are_deduplicated_per_output() {
        let mut output = ParseOutput::default();
        output.push_asset(AssetKind::Domain, "Example.com", "httpx");
        output.push_asset(AssetKind::Domain, "example.com", "nuclei");
        assert_eq!(output.assets.len(), 1);
        assert_eq!(output.counts(), (1, 0, 0));
    }
}
