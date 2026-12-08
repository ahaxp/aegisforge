//! Declarative tool manifests and their registry.
//!
//! A manifest is data, never code: it names a binary, one or more named
//! argument templates ("profiles") and a small set of typed placeholders.
//! Rendering substitutes owned strings into a template and validates every
//! value, so a manifest cannot smuggle a shell operator or an option-looking
//! target into the argument vector.
//!
//! One tool is one YAML file, and category sub-directories keep a catalog of
//! hundreds of tools navigable without touching Rust:
//!
//! ```text
//! manifests/tools/02_network_discovery/nmap.yaml
//! manifests/tools/03_web_assessment/ffuf.yaml
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ManifestError};
use crate::i18n::Lang;
use crate::params::{ParamKind, ParamSpec};
use crate::privilege::Privilege;
use crate::redact::looks_like_secret;
use crate::runner::CommandPlan;
use crate::scope::{normalize_domain, validate_target_syntax, AuthorizedTarget, TargetBinding};

/// Default per-tool timeout when neither the tool nor the profile sets one.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
/// Highest manifest schema version this build understands.
///
/// A manifest without `schema_version` is version 1 (the shape shipped by
/// v1.0); version 2 adds typed `params`, profile-scoped limits and a
/// declarative `parser`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 2;
/// Upper bound for a manifest timeout (24 hours).
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
/// Argument used to ask a tool for its version when a manifest is silent.
pub const DEFAULT_VERSION_ARG: &str = "--version";
/// Placeholders the engine fills from an [`AuthorizedTarget`]. They are not
/// declared in `placeholders`; a manifest may use them only in `resolve_args`.
pub const RESERVED_PLACEHOLDERS: [&str; 6] = [
    "target_ip",
    "target_host",
    "target_hostport",
    "target_port",
    "target_url",
    "target_rule",
];
/// Upper bound for one rendered placeholder value.
const MAX_VALUE_LEN: usize = 4_096;
/// How deep category directories may nest below the manifest root.
const MAX_MANIFEST_DEPTH: usize = 4;

/// A description available in Polish and English.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalizedText {
    /// English text.
    pub en: String,
    /// Polish text.
    pub pl: String,
}

impl LocalizedText {
    /// Picks the text for the requested language; the bilingual mode falls
    /// back to English, because one manifest field cannot carry both strings.
    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::Pl => &self.pl,
            Lang::En | Lang::PlEn => &self.en,
        }
    }

    fn validate(&self, id: &str, field: &str) -> Result<(), ManifestError> {
        if self.en.trim().is_empty() || self.pl.trim().is_empty() {
            return Err(invalid(
                id,
                &format!("{field} needs both English and Polish text"),
            ));
        }
        Ok(())
    }
}

/// What a placeholder means, which decides how strictly it is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderKind {
    /// A target checked by the scope guard; may not look like a flag.
    ScopeTarget,
    /// A single IPv4 or IPv6 address.
    Ip,
    /// A network in CIDR notation.
    Cidr,
    /// A domain name without a scheme.
    Domain,
    /// An absolute URL with a scheme and a host.
    Url,
    /// A filesystem path; may not look like a flag.
    Path,
    /// A signed decimal integer.
    Int,
    /// A path under the run directory, chosen by the engine.
    OutputPath,
    /// A file the engine fills with the authorized target.
    ///
    /// For tools whose only input is a list flag, such as a profile with
    /// `["-l", "{{targets_file}}"]`: the engine writes the file and passes its
    /// path, so the tool never receives a target on the command line.
    TargetsFile,
    /// A path to a wordlist or other input file.
    Wordlist,
    /// A local capture file read by an analysis tool (no network target).
    InputPcap,
    /// Any other literal value supplied by the operator.
    Value,
}

impl PlaceholderKind {
    /// Stable name used in documentation and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            PlaceholderKind::ScopeTarget => "scope_target",
            PlaceholderKind::Ip => "ip",
            PlaceholderKind::Cidr => "cidr",
            PlaceholderKind::Domain => "domain",
            PlaceholderKind::Url => "url",
            PlaceholderKind::Path => "path",
            PlaceholderKind::Int => "int",
            PlaceholderKind::OutputPath => "output_path",
            PlaceholderKind::TargetsFile => "targets_file",
            PlaceholderKind::Wordlist => "wordlist",
            PlaceholderKind::InputPcap => "input_pcap",
            PlaceholderKind::Value => "value",
        }
    }
}

/// Declaration of one placeholder used in `args`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Placeholder {
    /// Semantics of the value.
    pub kind: PlaceholderKind,
    /// Whether the value must be supplied before rendering.
    #[serde(default)]
    pub required: bool,
}

/// Output dialect that the parser layer understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OutputFormat {
    /// Nmap `-oX` XML.
    NmapXml,
    /// One JSON object per line from `httpx -json`.
    HttpxJsonl,
    /// One JSON object per line from `nuclei -jsonl`.
    NucleiJsonl,
    /// `ffuf -of json` results file.
    FfufJson,
    /// One JSON object per packet from `tshark -T ek`.
    TsharkJson,
    /// Unstructured text; stored as an artifact only.
    Text,
}

impl OutputFormat {
    /// Stable name used in manifests, logs and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            OutputFormat::NmapXml => "nmap-xml",
            OutputFormat::HttpxJsonl => "httpx-jsonl",
            OutputFormat::NucleiJsonl => "nuclei-jsonl",
            OutputFormat::FfufJson => "ffuf-json",
            OutputFormat::TsharkJson => "tshark-json",
            OutputFormat::Text => "text",
        }
    }
}

/// How the tool output should be captured and parsed.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// Dialect of the file written to the output placeholder.
    pub format: OutputFormat,
}

/// Declarative output dialect understood by the generic parser tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    /// One JSON object per line.
    Jsonl,
    /// One JSON document: an array of records or a single object.
    Json,
    /// Delimited text whose first line names the columns.
    Csv,
    /// One record per line, extracted with a named-group regular expression.
    RegexLines,
    /// XML where the mapping names element paths and attributes.
    XmlXpath,
    /// A separate process: JSON on stdin, normalized JSON on stdout.
    External,
}

impl ParserKind {
    /// Stable spelling used in manifests and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            ParserKind::Jsonl => "jsonl",
            ParserKind::Json => "json",
            ParserKind::Csv => "csv",
            ParserKind::RegexLines => "regex_lines",
            ParserKind::XmlXpath => "xml_xpath",
            ParserKind::External => "external",
        }
    }
}

/// Which of the three parser tiers a profile uses.
///
/// Tier A is the declarative mapping, tier B a dedicated Rust parser selected
/// through `output.format`, and tier C an out-of-process normalizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParserTier {
    /// Declarative YAML mapping; no Rust code per tool.
    Generic,
    /// Dedicated Rust parser with golden-file tests.
    Dedicated,
    /// Separate process speaking the stdin/stdout JSON contract.
    External,
}

impl ParserTier {
    /// Stable spelling used in diagnostics and the TUI.
    pub fn as_str(self) -> &'static str {
        match self {
            ParserTier::Generic => "generic",
            ParserTier::Dedicated => "dedicated",
            ParserTier::External => "external",
        }
    }
}

/// What one parsed record becomes in the domain model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EmitKind {
    /// An HTTP endpoint: URL asset plus an HTTP service and an info finding.
    ServiceHttp,
    /// A network service with a port and an optional product/version.
    Service,
    /// A host, address, domain or URL asset.
    Asset,
    /// A discovered host with an address and an optional hostname.
    Host,
    /// An observation with a title, a severity and evidence.
    Finding,
}

impl EmitKind {
    /// Every emit kind, in documentation order.
    pub const ALL: [EmitKind; 5] = [
        EmitKind::ServiceHttp,
        EmitKind::Service,
        EmitKind::Asset,
        EmitKind::Host,
        EmitKind::Finding,
    ];

    /// Stable spelling used in manifests, workflow `produces` and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            EmitKind::ServiceHttp => "service_http",
            EmitKind::Service => "service",
            EmitKind::Asset => "asset",
            EmitKind::Host => "host",
            EmitKind::Finding => "finding",
        }
    }

    /// Parses a stable spelling, used to validate workflow `produces`.
    pub fn parse(value: &str) -> Option<EmitKind> {
        EmitKind::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value.trim())
    }

    /// Mapping fields this kind understands; a key outside this list is a
    /// manifest error, so a typo cannot silently drop a column.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            EmitKind::ServiceHttp => &[
                "url", "host", "port", "scheme", "status", "title", "server", "tech",
            ],
            EmitKind::Service => &[
                "asset", "host", "port", "protocol", "name", "product", "version",
            ],
            EmitKind::Asset => &["value", "kind"],
            EmitKind::Host => &["ip", "hostname", "os_family"],
            EmitKind::Finding => &["title", "severity", "description", "evidence", "references"],
        }
    }
}

/// Parser selected by one profile.
///
/// `jsonl`, `json`, `csv`, `regex_lines` and `xml_xpath` are tier A and need
/// no Rust code. `external` is tier C: the declared command is started through
/// the shell-free runner and speaks the JSON stdin/stdout contract.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParserSpec {
    /// Dialect of the captured output.
    pub kind: ParserKind,
    /// What each record becomes; required for tier A.
    #[serde(default)]
    pub emits: Option<EmitKind>,
    /// Field mapping: domain field to extraction expression.
    #[serde(default)]
    pub map: BTreeMap<String, String>,
    /// Bare binary name of an external normalizer (tier C only).
    #[serde(default)]
    pub command: Option<String>,
    /// Literal arguments passed to the external normalizer.
    #[serde(default)]
    pub args: Vec<String>,
    /// Timeout for the external normalizer, in seconds.
    #[serde(default, alias = "timeout_s")]
    pub timeout_secs: Option<u64>,
}

impl ParserSpec {
    /// Parser tier implied by the dialect.
    pub fn tier(&self) -> ParserTier {
        match self.kind {
            ParserKind::External => ParserTier::External,
            _ => ParserTier::Generic,
        }
    }

    /// Validates the mapping or the external contract before a run.
    pub fn validate(&self, tool: &str, profile: &str) -> Result<(), ManifestError> {
        let fail = |message: String| {
            Err(invalid(
                tool,
                &format!("profile {profile:?} parser {message}"),
            ))
        };
        if self.kind == ParserKind::External {
            let command = self.command.as_deref().unwrap_or_default();
            if !is_binary_name(command) {
                return fail(
                    "external needs a bare `command` name without path separators".to_string(),
                );
            }
            if self.emits.is_some() || !self.map.is_empty() {
                return fail(
                    "an external parser returns normalized JSON, so it takes no `emits` or `map`"
                        .to_string(),
                );
            }
            for arg in &self.args {
                if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                    return fail(format!(
                        "argument {arg:?} contains the shell metacharacter {bad:?}"
                    ));
                }
                if arg.contains('{') || arg.contains('}') {
                    return fail(format!(
                        "argument {arg:?} may not use placeholders; the payload arrives on stdin"
                    ));
                }
                if looks_like_secret(arg) {
                    return fail(format!(
                        "argument {arg:?} looks like a credential; keep secrets in the normalizer's environment"
                    ));
                }
            }
            if let Some(timeout) = self.timeout_secs {
                check_timeout(
                    tool,
                    timeout,
                    &format!("profile {profile} parser timeout_secs"),
                )?;
            }
            return Ok(());
        }

        if self.command.is_some() || !self.args.is_empty() {
            return fail("`command` and `args` are only valid for kind: external".to_string());
        }
        let Some(emits) = self.emits else {
            return fail(format!(
                "kind: {} needs `emits` so the engine knows what a record becomes",
                self.kind.as_str()
            ));
        };
        if self.map.is_empty() {
            return fail("a declarative parser needs a non-empty `map`".to_string());
        }
        let fields = emits.fields();
        for (field, expression) in &self.map {
            if !self.allowed_key(field, emits) {
                return fail(format!(
                    "map field {field:?} is not understood by emits: {} (allowed: {})",
                    emits.as_str(),
                    fields.join(", ")
                ));
            }
            if expression.trim().is_empty() {
                return fail(format!("map field {field:?} has an empty expression"));
            }
            if looks_like_secret(expression) {
                return fail(format!(
                    "map field {field:?} looks like a credential literal"
                ));
            }
            if expression.ends_with("[*]")
                && !matches!(self.kind, ParserKind::Jsonl | ParserKind::Json)
            {
                return fail(format!(
                    "map field {field:?}: array expansion [*] is only available for jsonl and json"
                ));
            }
        }
        match self.kind {
            ParserKind::RegexLines => {
                let Some(pattern) = self.map.get("pattern") else {
                    return fail(
                        "regex_lines needs a `pattern` map entry with named groups".to_string(),
                    );
                };
                regex::Regex::new(pattern).map_err(|source| {
                    invalid(
                        tool,
                        &format!("profile {profile:?} parser pattern is invalid: {source}"),
                    )
                })?;
                if self.map.len() < 2 {
                    return fail("regex_lines needs at least one named group to map".to_string());
                }
            }
            ParserKind::XmlXpath => {
                if !self.map.contains_key("record") {
                    return fail(
                        "xml_xpath needs a `record` map entry naming the repeated element"
                            .to_string(),
                    );
                }
            }
            ParserKind::External => unreachable!("handled above"),
            _ => {}
        }
        Ok(())
    }

    /// Reserved mapping keys that select records rather than fields.
    fn allowed_key(&self, key: &str, emits: EmitKind) -> bool {
        match self.kind {
            ParserKind::RegexLines if key == "pattern" => true,
            ParserKind::Json if key == "record" => true,
            ParserKind::XmlXpath if key == "record" => true,
            _ => emits.fields().contains(&key),
        }
    }
}

/// How much caution a profile deserves during an engagement.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// No traffic at all: parsing, formatting or a local lookup.
    Info,
    /// Passive or read-only lookups.
    Low,
    /// Active scanning that is normally safe on a lab target.
    #[default]
    Medium,
    /// Intrusive, privileged or potentially disruptive activity.
    High,
}

impl RiskLevel {
    /// Stable name used in manifests, listings and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Info => "info",
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
        }
    }

    /// Whether this profile needs an explicit `--confirm`.
    pub fn needs_confirmation(self) -> bool {
        self >= RiskLevel::Medium
    }
}

/// Per-tool execution budget. Every field is optional; a missing value falls
/// back to the workspace configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Process starts per second, and the value passed to `{rate}`.
    #[serde(default, alias = "rps")]
    pub requests_per_second: Option<u32>,
    /// Concurrent processes of this tool.
    #[serde(default, alias = "concurrency")]
    pub max_concurrency: Option<usize>,
}

/// Package-manager hints shown by `aegis doctor` when a binary is missing.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallHints {
    /// Debian/Ubuntu package name.
    #[serde(default)]
    pub apt: Option<String>,
    /// Homebrew formula name.
    #[serde(default)]
    pub brew: Option<String>,
    /// Arch Linux package name.
    #[serde(default)]
    pub pacman: Option<String>,
}

impl InstallHints {
    /// One copy-paste hint, preferring the first package manager listed.
    ///
    /// The command is complete: `apt` and `pacman` need root, `brew` does
    /// not, so the hint can be pasted as-is instead of being prefix-guessed.
    pub fn hint(&self) -> Option<String> {
        self.apt
            .as_ref()
            .map(|package| format!("sudo apt install {package}"))
            .or_else(|| {
                self.brew
                    .as_ref()
                    .map(|package| format!("brew install {package}"))
            })
            .or_else(|| {
                self.pacman
                    .as_ref()
                    .map(|package| format!("sudo pacman -S {package}"))
            })
    }
}

/// One named argument template of a tool.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolProfile {
    /// Bilingual description shown by `tools list` and `tools show`.
    pub description: LocalizedText,
    /// Fixed argument template with `{placeholder}` slots.
    #[serde(default)]
    pub args: Vec<String>,
    /// Feed the authorized target, or every record of a page, to the process
    /// on stdin. For tools such as hakrawler that read their URL from stdin and
    /// have no target argument; the scope guard still authorizes each line.
    #[serde(default)]
    pub stdin_target: bool,
    /// Optional timeout override for this profile only.
    #[serde(default, alias = "timeout_s")]
    pub timeout_secs: Option<u64>,
    /// How careful the operator should be. Overrides the tool default.
    #[serde(default)]
    pub risk_level: Option<RiskLevel>,
    /// Whether this profile needs a scope-checked target. Overrides the tool.
    #[serde(default)]
    pub requires_scope: Option<bool>,
    /// Capabilities this profile needs, merged with the tool's declarations.
    #[serde(default)]
    pub privileges: Vec<Privilege>,
    /// Concurrency and start-rate overrides for this profile only.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    /// Parser for this profile's output (tier A or C).
    #[serde(default)]
    pub parser: Option<ParserSpec>,
    /// Arguments that restore a virtual host's `Host` header when a named
    /// target is pinned to its address, for example
    /// `["-H", "Host: {target_hostport}"]`. They may use only `{target_host}`
    /// and `{target_hostport}`, and are appended only for `pinned` targets
    /// that carry a name.
    #[serde(default)]
    pub host_header_args: Vec<String>,
}

/// One tool definition loaded from a YAML file below `manifests/tools/`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolManifest {
    /// Manifest schema version. Missing means 1; v2 adds typed `params`,
    /// profile-scoped limits and a declarative parser.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Stable kebab-case identifier referenced by workflows.
    pub id: String,
    /// Binary name resolved through `PATH` (no paths, no shell).
    pub binary: String,
    /// Free-form category used for grouping in the TUI.
    pub category: String,
    /// Engagement phase, 1–5 (recon, enumeration, assessment, ...).
    pub phase: u8,
    /// Bilingual display name.
    pub name: LocalizedText,
    /// Bilingual description.
    pub description: LocalizedText,
    /// Argument the binary needs to print its version.
    #[serde(default = "default_version_arg")]
    pub version_arg: String,
    /// Install hints for `doctor`.
    #[serde(default)]
    pub install: Option<InstallHints>,
    /// How careful the operator should be.
    #[serde(default)]
    pub risk_level: RiskLevel,
    /// Capabilities the tool expects the runner to hold, for example
    /// `net_raw`. `aegis doctor` reports whether this process has them.
    #[serde(default)]
    pub privileges: Vec<Privilege>,
    /// Whether every profile needs a scope-checked target.
    #[serde(default = "default_true")]
    pub requires_scope: bool,
    /// How the verified target is passed to the tool.
    ///
    /// `pinned` substitutes the verified address so the tool cannot perform a
    /// second DNS lookup. `resolve` keeps the host name for TLS/SNI and adds
    /// the `resolve_args` mapping declared below.
    #[serde(default)]
    pub target_binding: TargetBinding,
    /// Mapping arguments appended when `target_binding: resolve`, for example
    /// `["--resolve", "{target_host}:{target_port}:{target_ip}"]`.
    #[serde(default)]
    pub resolve_args: Vec<String>,
    /// Whether the tool may follow HTTP redirects. False by default: a
    /// redirect can leave the authorized scope after the guard has passed.
    #[serde(default)]
    pub follow_redirects: bool,
    /// Arguments that explicitly disable redirect-following, appended when
    /// `follow_redirects` is false. Optional, because not every tool has one.
    #[serde(default)]
    pub no_redirect_args: Vec<String>,
    /// Per-tool concurrency and start-rate overrides.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    /// Arguments that pass the configured request rate to the tool, for
    /// example `["-rate-limit", "{rate}"]`. The engine appends them only when
    /// a rate is configured.
    #[serde(default)]
    pub rate_args: Vec<String>,
    /// Named argument templates, keyed by profile name.
    pub profiles: BTreeMap<String, ToolProfile>,
    /// Profile used by `aegis run` when `--profile` is omitted.
    #[serde(default)]
    pub default_profile: Option<String>,
    /// Declared placeholders, keyed by name.
    #[serde(default)]
    pub placeholders: BTreeMap<String, Placeholder>,
    /// Parser for the captured output, if any.
    #[serde(default)]
    pub output: Option<OutputSpec>,
    /// Hard timeout in seconds for profiles without an override.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Free-form tags for filtering.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Advisory links shown in reports.
    #[serde(default)]
    pub references: Vec<String>,
    /// Extra binaries required by this tool (for example `nmap` scripts).
    #[serde(default)]
    pub requires: Vec<String>,
    /// Typed parameters a workflow step can fill from the store.
    #[serde(default)]
    pub params: BTreeMap<String, ParamSpec>,
    /// Catalog fixtures that pin the parser and are checked by the tests.
    /// Paths are relative to the manifest's own directory.
    #[serde(default)]
    pub fixtures: Vec<String>,
    /// Directory the manifest was loaded from; loader state, never stored.
    #[serde(skip)]
    #[schemars(skip)]
    pub origin: Option<PathBuf>,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_schema_version() -> u32 {
    1
}

fn default_version_arg() -> String {
    DEFAULT_VERSION_ARG.to_string()
}

fn default_true() -> bool {
    true
}

impl ToolManifest {
    /// Validates the manifest before it can ever be executed.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if !is_identifier(&self.id) {
            return Err(invalid(&self.id, "id must be lowercase kebab-case"));
        }
        if !is_binary_name(&self.binary) {
            return Err(invalid(
                &self.id,
                "binary must be a bare name without path separators",
            ));
        }
        if self.category.trim().is_empty() {
            return Err(invalid(&self.id, "category must not be empty"));
        }
        if !(1..=MANIFEST_SCHEMA_VERSION).contains(&self.schema_version) {
            return Err(invalid(
                &self.id,
                &format!("schema_version must be between 1 and {MANIFEST_SCHEMA_VERSION}"),
            ));
        }
        if self.schema_version < 2 {
            if !self.params.is_empty() {
                return Err(invalid(&self.id, "params needs schema_version: 2"));
            }
            if !self.fixtures.is_empty() {
                return Err(invalid(&self.id, "fixtures needs schema_version: 2"));
            }
            if self
                .profiles
                .values()
                .any(|profile| profile.parser.is_some())
            {
                return Err(invalid(
                    &self.id,
                    "a declarative parser needs schema_version: 2",
                ));
            }
        }
        self.validate_params()?;
        self.validate_fixtures()?;
        self.validate_privileges()?;
        if !(1..=5).contains(&self.phase) {
            return Err(invalid(&self.id, "phase must be between 1 and 5"));
        }
        self.name.validate(&self.id, "name")?;
        self.description.validate(&self.id, "description")?;
        if self.version_arg.trim().is_empty() {
            return Err(invalid(&self.id, "version_arg must not be empty"));
        }
        if self.version_arg.chars().any(char::is_control) {
            return Err(invalid(
                &self.id,
                "version_arg must not contain control characters",
            ));
        }
        check_timeout(&self.id, self.timeout_secs, "timeout_secs")?;
        if self.profiles.is_empty() {
            return Err(invalid(&self.id, "at least one profile is required"));
        }
        for name in self.placeholders.keys() {
            if !is_placeholder_name(name) {
                return Err(invalid(
                    &self.id,
                    &format!("placeholder name {name:?} must be [a-z0-9_]+"),
                ));
            }
            if RESERVED_PLACEHOLDERS.contains(&name.as_str()) {
                return Err(invalid(
                    &self.id,
                    &format!("placeholder name {name:?} is reserved by the engine"),
                ));
            }
        }

        let required: BTreeSet<String> = self
            .placeholders
            .iter()
            .filter(|(_, spec)| spec.required)
            .map(|(name, _)| name.clone())
            .collect();
        let mut used_anywhere = BTreeSet::new();
        for (name, profile) in &self.profiles {
            used_anywhere.extend(self.validate_profile(name, profile, &required)?);
        }

        for name in self.placeholders.keys() {
            if !used_anywhere.contains(name) {
                return Err(ManifestError::UnusedPlaceholder(name.clone()));
            }
        }

        match &self.default_profile {
            Some(name) => {
                if !self.profiles.contains_key(name) {
                    return Err(invalid(
                        &self.id,
                        &format!("default_profile {name:?} is not one of the declared profiles"),
                    ));
                }
            }
            None => {
                if self.profiles.len() > 1 {
                    return Err(invalid(
                        &self.id,
                        "a tool with several profiles needs an explicit default_profile",
                    ));
                }
            }
        }

        // A bulk profile has no `{target}` at all: it receives the authorized
        // page of targets as a file, so that file carries the scope obligation.
        let scope_placeholders = self
            .placeholders
            .values()
            .filter(|spec| {
                matches!(
                    spec.kind,
                    PlaceholderKind::ScopeTarget | PlaceholderKind::TargetsFile
                )
            })
            .count();
        if self.requires_scope && scope_placeholders == 0 {
            return Err(invalid(
                &self.id,
                "requires_scope is true but neither a scope_target nor a targets_file placeholder is declared",
            ));
        }
        if !self.requires_scope && scope_placeholders > 0 {
            return Err(invalid(
                &self.id,
                "requires_scope is false but a scope_target or targets_file placeholder is declared",
            ));
        }
        self.validate_binding()?;
        self.validate_redirects()?;
        self.validate_rate_limit()?;
        self.validate_no_literal_secrets()
    }

    /// Refuses arguments that carry a credential instead of a placeholder.
    ///
    /// There is no secret placeholder by design: tokens belong in the tool's
    /// own environment or config file. A literal that matches a known token
    /// shape would otherwise be persisted in `command_argv` and in every
    /// report built from the run.
    fn validate_no_literal_secrets(&self) -> Result<(), ManifestError> {
        for (name, profile) in &self.profiles {
            for arg in &profile.args {
                if looks_like_secret(arg) {
                    return Err(invalid(
                        &self.id,
                        &format!(
                            "profile {name:?} argument {arg:?} looks like a credential; keep secrets in the tool's environment or config"
                        ),
                    ));
                }
            }
        }
        for (field, args) in [
            ("resolve_args", &self.resolve_args),
            ("no_redirect_args", &self.no_redirect_args),
            ("rate_args", &self.rate_args),
        ] {
            for arg in args {
                if looks_like_secret(arg) {
                    return Err(invalid(
                        &self.id,
                        &format!(
                            "{field} entry {arg:?} looks like a credential; keep secrets in the tool's environment or config"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates every declared parameter and its source expression.
    ///
    /// A param named after a placeholder feeds that argument at run time, so
    /// the two kinds must agree; otherwise the mismatch would only surface
    /// once a value exists, halfway through an engagement.
    fn validate_params(&self) -> Result<(), ManifestError> {
        for (name, spec) in &self.params {
            if !is_placeholder_name(name) {
                return Err(invalid(
                    &self.id,
                    &format!("param name {name:?} must be [a-z0-9_]+"),
                ));
            }
            spec.validate(name)
                .map_err(|message| invalid(&self.id, &message))?;
            if let Some(placeholder) = self.placeholders.get(name) {
                if !param_kind_fits(spec.kind, placeholder.kind) {
                    return Err(invalid(
                        &self.id,
                        &format!(
                            "param {name:?} is {} but placeholder {name:?} is {}; a value of that shape cannot fill that argument",
                            spec.kind.as_str(),
                            placeholder.kind.as_str()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Fixtures stay inside the manifest directory and are relative paths.
    fn validate_fixtures(&self) -> Result<(), ManifestError> {
        for fixture in &self.fixtures {
            if fixture.trim().is_empty() {
                return Err(invalid(&self.id, "fixtures entries must not be empty"));
            }
            if is_rooted_path(fixture) || fixture.split(['/', '\\']).any(|part| part == "..") {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "fixture {fixture:?} must be a relative path inside the manifest directory"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Rejects duplicate privilege declarations.
    fn validate_privileges(&self) -> Result<(), ManifestError> {
        let mut seen = BTreeSet::new();
        for privilege in &self.privileges {
            if !seen.insert(*privilege) {
                return Err(invalid(
                    &self.id,
                    &format!("privilege {:?} is declared twice", privilege.as_str()),
                ));
            }
        }
        Ok(())
    }

    /// Validates per-tool limits and the `{rate}` argument template.
    fn validate_rate_limit(&self) -> Result<(), ManifestError> {
        if let Some(limit) = &self.rate_limit {
            validate_rate_values(&self.id, limit, "rate_limit")?;
        }
        if self.rate_args.is_empty() {
            return Ok(());
        }
        let configured = self
            .rate_limit
            .as_ref()
            .and_then(|limit| limit.requests_per_second)
            .is_some();
        if !configured {
            return Err(invalid(
                &self.id,
                "rate_args needs rate_limit.requests_per_second so {rate} has a value",
            ));
        }
        let mut has_rate = false;
        for arg in &self.rate_args {
            if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                return Err(invalid(
                    &self.id,
                    &format!("rate argument {arg:?} contains the shell metacharacter {bad:?}"),
                ));
            }
            for name in placeholder_names(arg).map_err(|error| attach_id(error, &self.id))? {
                if name == "rate" {
                    has_rate = true;
                } else if !self.placeholders.contains_key(&name) {
                    return Err(ManifestError::UndeclaredPlaceholder(name));
                }
            }
        }
        if !has_rate {
            return Err(invalid(
                &self.id,
                "rate_args must use the {rate} placeholder at least once",
            ));
        }
        Ok(())
    }

    /// Rejects redirect-following flags unless the manifest opted in.
    fn validate_redirects(&self) -> Result<(), ManifestError> {
        if self.follow_redirects {
            if !self.no_redirect_args.is_empty() {
                return Err(invalid(
                    &self.id,
                    "no_redirect_args is set but follow_redirects is true",
                ));
            }
            return Ok(());
        }
        for (name, profile) in &self.profiles {
            for arg in &profile.args {
                if is_redirect_flag(arg) {
                    return Err(invalid(
                        &self.id,
                        &format!(
                            "profile {name:?} follows redirects with {arg:?}; set follow_redirects: true to allow it"
                        ),
                    ));
                }
            }
        }
        for (field, args) in [
            ("resolve_args", &self.resolve_args),
            ("rate_args", &self.rate_args),
        ] {
            for arg in args {
                if is_redirect_flag(arg) {
                    return Err(invalid(
                        &self.id,
                        &format!(
                            "{field} entry {arg:?} follows redirects; set follow_redirects: true to allow it"
                        ),
                    ));
                }
            }
        }
        for arg in &self.no_redirect_args {
            if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "no_redirect_args entry {arg:?} contains the shell metacharacter {bad:?}"
                    ),
                ));
            }
            if is_redirect_flag(arg) {
                return Err(invalid(
                    &self.id,
                    &format!("no_redirect_args entry {arg:?} enables redirects"),
                ));
            }
            for placeholder in placeholder_names(arg).map_err(|error| attach_id(error, &self.id))? {
                if !self.placeholders.contains_key(&placeholder) {
                    return Err(ManifestError::UndeclaredPlaceholder(placeholder));
                }
            }
        }
        Ok(())
    }

    /// Validates the target binding and its resolve-style mapping arguments.
    fn validate_binding(&self) -> Result<(), ManifestError> {
        match self.target_binding {
            TargetBinding::Pinned => {
                if !self.resolve_args.is_empty() {
                    return Err(invalid(
                        &self.id,
                        "resolve_args is set but target_binding is pinned",
                    ));
                }
            }
            TargetBinding::Name => {
                if !self.resolve_args.is_empty() {
                    return Err(invalid(
                        &self.id,
                        "resolve_args is set but target_binding is name; a name binding maps nothing",
                    ));
                }
            }
            TargetBinding::Resolve => {
                if !self.requires_scope {
                    return Err(invalid(
                        &self.id,
                        "target_binding: resolve requires requires_scope: true",
                    ));
                }
                if self.resolve_args.is_empty() {
                    return Err(invalid(
                        &self.id,
                        "target_binding: resolve needs at least one resolve_args entry",
                    ));
                }
                let reserved: BTreeSet<&str> = RESERVED_PLACEHOLDERS.iter().copied().collect();
                let mut maps_address = false;
                for arg in &self.resolve_args {
                    if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                        return Err(invalid(
                            &self.id,
                            &format!(
                                "resolve argument {arg:?} contains the shell metacharacter {bad:?}"
                            ),
                        ));
                    }
                    let names =
                        placeholder_names(arg).map_err(|error| attach_id(error, &self.id))?;
                    for name in &names {
                        if reserved.contains(name.as_str()) {
                            maps_address |= name == "target_ip";
                        } else if !self.placeholders.contains_key(name) {
                            return Err(ManifestError::UndeclaredPlaceholder(name.clone()));
                        }
                    }
                }
                if !maps_address {
                    return Err(invalid(
                        &self.id,
                        "resolve_args must map the verified address with {target_ip}",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_profile(
        &self,
        name: &str,
        profile: &ToolProfile,
        required: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, ManifestError> {
        if !is_placeholder_name(name) {
            return Err(invalid(
                &self.id,
                &format!("profile name {name:?} must be [a-z0-9_]+"),
            ));
        }
        profile
            .description
            .validate(&self.id, &format!("profile {name} description"))?;
        if let Some(parser) = &profile.parser {
            parser.validate(&self.id, name)?;
        }
        if let Some(limit) = &profile.rate_limit {
            validate_rate_values(&self.id, limit, &format!("profile {name} rate_limit"))?;
        }
        let mut privileges = BTreeSet::new();
        for privilege in &profile.privileges {
            if !privileges.insert(*privilege) {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "profile {name:?} declares privilege {:?} twice",
                        privilege.as_str()
                    ),
                ));
            }
        }
        if profile.args.is_empty() {
            return Err(invalid(
                &self.id,
                &format!("profile {name:?} needs at least one argument"),
            ));
        }
        if let Some(timeout) = profile.timeout_secs {
            check_timeout(&self.id, timeout, &format!("profile {name} timeout_secs"))?;
        }
        let mut used = BTreeSet::new();
        for arg in &profile.args {
            if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                return Err(invalid(
                    &self.id,
                    &format!("argument {arg:?} contains the shell metacharacter {bad:?}"),
                ));
            }
            for placeholder in placeholder_names(arg).map_err(|error| attach_id(error, &self.id))? {
                if !self.placeholders.contains_key(&placeholder) {
                    return Err(ManifestError::UndeclaredPlaceholder(placeholder));
                }
                used.insert(placeholder);
            }
        }
        for placeholder in required {
            if !used.contains(placeholder) {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "required placeholder {{{placeholder}}} is missing from profile {name:?}"
                    ),
                ));
            }
        }
        self.validate_host_header_args(name, profile, &used)?;
        if let Some(requires_scope) = profile.requires_scope {
            let uses_scope_target = used.iter().any(|placeholder| {
                self.placeholders
                    .get(placeholder)
                    .map(|spec| spec.kind == PlaceholderKind::ScopeTarget)
                    .unwrap_or(false)
            });
            if requires_scope && !uses_scope_target {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "profile {name:?} declares requires_scope: true but uses no scope_target placeholder"
                    ),
                ));
            }
            if !requires_scope && uses_scope_target {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "profile {name:?} declares requires_scope: false but renders a scope_target placeholder"
                    ),
                ));
            }
        }
        Ok(used)
    }

    /// Validates the optional virtual-host header arguments.
    ///
    /// Only a pinned name loses its host name, so only that combination may
    /// declare these arguments. Restricting them to two engine-owned
    /// placeholders keeps the connection target (`{target}`) the only value a
    /// profile can point a scanner at.
    fn validate_host_header_args(
        &self,
        name: &str,
        profile: &ToolProfile,
        used: &BTreeSet<String>,
    ) -> Result<(), ManifestError> {
        if profile.host_header_args.is_empty() {
            return Ok(());
        }
        if self.target_binding != TargetBinding::Pinned {
            return Err(invalid(
                &self.id,
                &format!(
                    "profile {name:?} host_header_args only applies to target_binding: pinned; {} keeps the name in {{target}}",
                    self.target_binding.as_str()
                ),
            ));
        }
        let uses_scope_target = used.iter().any(|placeholder| {
            self.placeholders
                .get(placeholder)
                .map(|spec| spec.kind == PlaceholderKind::ScopeTarget)
                .unwrap_or(false)
        });
        if !uses_scope_target {
            return Err(invalid(
                &self.id,
                &format!("profile {name:?} host_header_args needs a scope_target placeholder"),
            ));
        }
        let allowed = ["target_host", "target_hostport"];
        let mut uses_host = false;
        for arg in &profile.host_header_args {
            if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                return Err(invalid(
                    &self.id,
                    &format!(
                        "host header argument {arg:?} contains the shell metacharacter {bad:?}"
                    ),
                ));
            }
            for placeholder in placeholder_names(arg).map_err(|error| attach_id(error, &self.id))? {
                if !allowed.contains(&placeholder.as_str()) {
                    return Err(invalid(
                        &self.id,
                        &format!(
                            "host header argument {arg:?} may use only {{target_host}} or {{target_hostport}}, not {{{placeholder}}}"
                        ),
                    ));
                }
                uses_host = true;
            }
        }
        if !uses_host {
            return Err(invalid(
                &self.id,
                &format!(
                    "profile {name:?} host_header_args must use {{target_host}} or {{target_hostport}}"
                ),
            ));
        }
        Ok(())
    }

    /// Risk level that applies to one profile.
    pub fn risk_for(&self, profile: &ToolProfile) -> RiskLevel {
        profile.risk_level.unwrap_or(self.risk_level)
    }

    /// Whether one profile needs a scope-checked target.
    pub fn requires_scope_for(&self, profile: &ToolProfile) -> bool {
        profile.requires_scope.unwrap_or(self.requires_scope)
    }

    /// Privileges of one profile: the tool's declarations plus the profile's,
    /// deduplicated and ordered so `doctor` output is stable.
    pub fn privileges_for(&self, profile: &ToolProfile) -> Vec<Privilege> {
        let mut all: BTreeSet<Privilege> = self.privileges.iter().copied().collect();
        all.extend(profile.privileges.iter().copied());
        all.into_iter().collect()
    }

    /// Whether the tool reads a page of targets from a file.
    ///
    /// A step that consumes many records can then run once over the whole page,
    /// because the argument is a file holding every target rather than a single
    /// target.
    pub fn reads_target_page(&self) -> bool {
        self.placeholders
            .values()
            .any(|spec| spec.kind == PlaceholderKind::TargetsFile)
    }

    /// Whether this profile reads its targets from a page file.
    ///
    /// Only such a profile may take a whole consumed page at once; a profile
    /// that renders `{target}` can carry one record, so a step selecting it
    /// keeps running once per record even if the tool has a bulk sibling.
    pub fn profile_reads_target_page(&self, profile: &ToolProfile) -> bool {
        profile.args.iter().any(|arg| {
            placeholder_names(arg)
                .unwrap_or_default()
                .iter()
                .any(|name| {
                    self.placeholders
                        .get(name)
                        .map(|spec| spec.kind == PlaceholderKind::TargetsFile)
                        .unwrap_or(false)
                })
        })
    }

    /// Rate limit that applies to one profile; the profile wins.
    pub fn rate_limit_for<'a>(&'a self, profile: &'a ToolProfile) -> Option<&'a RateLimit> {
        profile.rate_limit.as_ref().or(self.rate_limit.as_ref())
    }

    /// Parser tier of one profile: `parser` for tiers A and C, otherwise the
    /// dedicated dialect named by `output.format`.
    pub fn parser_tier(&self, profile: &ToolProfile) -> Option<ParserTier> {
        if let Some(parser) = &profile.parser {
            return Some(parser.tier());
        }
        match self.output.as_ref()?.format {
            OutputFormat::Text => None,
            _ => Some(ParserTier::Dedicated),
        }
    }

    /// External normalizer that would run for one profile, if any.
    ///
    /// Tier B parsers are compiled into the binary and tier A parses in
    /// process, so only a tier C command is a second process that the binary
    /// allow-list has to see.
    pub fn external_parser_for<'a>(&self, profile: &'a ToolProfile) -> Option<&'a ParserSpec> {
        profile
            .parser
            .as_ref()
            .filter(|parser| parser.kind == ParserKind::External)
    }

    /// Path of a declared fixture, relative to the manifest it came from.
    pub fn fixture_path(&self, fixture: &str) -> PathBuf {
        match &self.origin {
            Some(dir) => dir.join(fixture),
            None => PathBuf::from(fixture),
        }
    }

    /// JSON Schema of the manifest shape, generated from these Rust types by
    /// `schemars`. Editors and assistants use it to complete YAML fields.
    pub fn json_schema() -> serde_json::Value {
        match serde_json::to_value(schemars::schema_for!(ToolManifest)) {
            Ok(value) => value,
            Err(_) => serde_json::Value::Null,
        }
    }

    /// Resolves a requested profile name, falling back to `default_profile`.
    pub fn profile(&self, requested: Option<&str>) -> Result<(&str, &ToolProfile), ManifestError> {
        let name = requested.or(self.default_profile.as_deref()).or_else(|| {
            (self.profiles.len() == 1)
                .then(|| self.profiles.keys().next().map(String::as_str))
                .flatten()
        });
        let name = match name {
            Some(name) => name,
            None => return Err(ManifestError::NoDefaultProfile(self.id.clone())),
        };
        match self.profiles.get_key_value(name) {
            Some((key, profile)) => Ok((key.as_str(), profile)),
            None => Err(ManifestError::UnknownProfile {
                id: self.id.clone(),
                profile: name.to_string(),
                available: self.profile_names(),
            }),
        }
    }

    /// Profile names in declaration order (alphabetical, stable).
    pub fn profile_names(&self) -> String {
        self.profiles.keys().cloned().collect::<Vec<_>>().join(", ")
    }

    /// Timeout that applies to one profile.
    pub fn timeout_for(&self, profile: &ToolProfile) -> u64 {
        profile.timeout_secs.unwrap_or(self.timeout_secs)
    }

    /// Renders the selected profile into a validated command plan.
    pub fn render(
        &self,
        requested: Option<&str>,
        values: &BTreeMap<String, String>,
    ) -> Result<CommandPlan, ManifestError> {
        self.render_template_set(requested, values, &BTreeSet::new())
    }

    /// Renders the selected profile for a target that passed the scope guard.
    ///
    /// `{target}` is filled from the authorized target according to
    /// `target_binding`; `resolve` mappings are appended after the profile
    /// arguments. The caller's `values` cannot override `{target}` or any
    /// reserved placeholder.
    pub fn render_authorized(
        &self,
        requested: Option<&str>,
        target: &AuthorizedTarget,
        values: &BTreeMap<String, String>,
    ) -> Result<CommandPlan, ManifestError> {
        match self.target_binding {
            TargetBinding::Pinned if !target.is_pinned() => {
                return Err(ManifestError::BindingUnavailable {
                    id: self.id.clone(),
                    binding: self.target_binding.as_str().to_string(),
                    reason: "the target has no verified address to pin; enable DNS verification or use a resolve-style manifest".to_string(),
                });
            }
            TargetBinding::Resolve if target.target_ip().is_empty() => {
                return Err(ManifestError::BindingUnavailable {
                    id: self.id.clone(),
                    binding: self.target_binding.as_str().to_string(),
                    reason: "the resolve mapping needs {target_ip}, but the target has no verified address".to_string(),
                });
            }
            _ => {}
        }

        let mut merged = target.reserved_values();
        for (name, value) in values {
            if name == "target" || merged.contains_key(name) {
                continue;
            }
            merged.insert(name.clone(), value.clone());
        }
        merged.insert(
            "target".to_string(),
            target.tool_target(self.target_binding),
        );

        let reserved: BTreeSet<&str> = RESERVED_PLACEHOLDERS.iter().copied().collect();
        let mut plan = self.render_template_set(requested, &merged, &reserved)?;
        if self.target_binding == TargetBinding::Pinned && target.is_named() {
            let (_, profile) = self.profile(requested)?;
            for arg in &profile.host_header_args {
                plan.args.push(self.render_arg(arg, &merged, &reserved)?);
            }
        }
        if self.target_binding == TargetBinding::Resolve {
            for arg in &self.resolve_args {
                plan.args.push(self.render_arg(arg, &merged, &reserved)?);
            }
        }
        Ok(plan)
    }

    fn render_template_set(
        &self,
        requested: Option<&str>,
        values: &BTreeMap<String, String>,
        reserved: &BTreeSet<&str>,
    ) -> Result<CommandPlan, ManifestError> {
        let (_, profile) = self.profile(requested)?;
        for (name, spec) in &self.placeholders {
            if spec.required && !values.contains_key(name) {
                return Err(ManifestError::MissingValue(name.clone()));
            }
        }
        let mut args = Vec::with_capacity(
            profile.args.len() + self.no_redirect_args.len() + self.rate_args.len(),
        );
        for arg in &profile.args {
            args.push(self.render_arg(arg, values, reserved)?);
        }
        for arg in &self.no_redirect_args {
            args.push(self.render_arg(arg, values, &BTreeSet::new())?);
        }
        if !self.rate_args.is_empty() {
            if !values.contains_key("rate") {
                return Err(ManifestError::MissingValue("rate".to_string()));
            }
            let rate: BTreeSet<&str> = ["rate"].into_iter().collect();
            for arg in &self.rate_args {
                args.push(self.render_arg(arg, values, &rate)?);
            }
        }
        Ok(CommandPlan::new(self.binary.clone(), args))
    }

    fn render_arg(
        &self,
        arg: &str,
        values: &BTreeMap<String, String>,
        reserved: &BTreeSet<&str>,
    ) -> Result<String, ManifestError> {
        let mut rendered = String::with_capacity(arg.len() + 32);
        let mut rest = arg;
        while let Some(start) = rest.find('{') {
            rendered.push_str(&rest[..start]);
            let tail = &rest[start..];
            let (name, consumed) = template_token(arg, tail)?;
            let kind = if reserved.contains(name) {
                PlaceholderKind::Value
            } else {
                self.placeholders
                    .get(name)
                    .ok_or_else(|| ManifestError::UndeclaredPlaceholder(name.to_string()))?
                    .kind
            };
            let value = values
                .get(name)
                .ok_or_else(|| ManifestError::MissingValue(name.to_string()))?;
            if reserved.contains(name) && value.is_empty() {
                return Err(ManifestError::MissingValue(name.to_string()));
            }
            validate_value(name, kind, value)?;
            rendered.push_str(value);
            rest = &tail[consumed..];
        }
        rendered.push_str(rest);
        Ok(rendered)
    }
}

/// Registry of validated manifests, ordered by phase and then by id.
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    tools: Vec<ToolManifest>,
    index: BTreeMap<String, usize>,
}

impl ToolRegistry {
    /// Builds a registry from already parsed manifests.
    pub fn new(mut manifests: Vec<ToolManifest>) -> Result<Self, ManifestError> {
        let mut seen = BTreeSet::new();
        for manifest in &manifests {
            manifest.validate()?;
            if !seen.insert(manifest.id.clone()) {
                return Err(ManifestError::Duplicate(manifest.id.clone()));
            }
        }
        manifests.sort_by(|left, right| {
            left.phase
                .cmp(&right.phase)
                .then_with(|| left.id.cmp(&right.id))
        });
        let index = manifests
            .iter()
            .enumerate()
            .map(|(position, tool)| (tool.id.clone(), position))
            .collect();
        Ok(ToolRegistry {
            tools: manifests,
            index,
        })
    }

    /// Loads every `*.yaml` / `*.yml` file below a directory, recursively.
    ///
    /// Category sub-directories are part of the layout, so a catalog of
    /// hundreds of tools stays navigable. The whole tree is parsed in one
    /// pass; the loader is I/O bound, not algorithmically expensive.
    pub fn load_dir(dir: &Path) -> Result<Self, CoreError> {
        let paths = yaml_files(dir)?;
        let mut manifests = Vec::with_capacity(paths.len());
        for path in paths {
            let text = std::fs::read_to_string(&path).map_err(|source| CoreError::Read {
                path: path.clone(),
                source,
            })?;
            let mut manifest: ToolManifest =
                serde_yaml::from_str(&text).map_err(|source| CoreError::Yaml {
                    path: path.clone(),
                    source,
                })?;
            manifest.origin = path.parent().map(Path::to_path_buf);
            manifest.validate()?;
            check_fixtures(&manifest)?;
            manifests.push(manifest);
        }
        Self::new(manifests).map_err(CoreError::from)
    }

    /// Looks up a tool by id.
    pub fn get(&self, id: &str) -> Option<&ToolManifest> {
        self.index
            .get(id)
            .and_then(|position| self.tools.get(*position))
    }

    /// Looks up a tool by id, or reports which id was unknown.
    pub fn require(&self, id: &str) -> Result<&ToolManifest, ManifestError> {
        self.get(id)
            .ok_or_else(|| ManifestError::Unknown(id.to_string()))
    }

    /// Iterates tools ordered by phase, then id.
    pub fn iter(&self) -> impl Iterator<Item = &ToolManifest> {
        self.tools.iter()
    }

    /// Number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Total number of argument profiles across every tool.
    pub fn profile_count(&self) -> usize {
        self.tools
            .iter()
            .map(|tool| tool.profiles.len())
            .sum::<usize>()
    }

    /// Counts tools per category.
    pub fn categories(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for tool in &self.tools {
            *counts.entry(tool.category.clone()).or_insert(0) += 1;
        }
        counts
    }
}

fn validate_rate_values(id: &str, limit: &RateLimit, field: &str) -> Result<(), ManifestError> {
    if limit.requests_per_second == Some(0) {
        return Err(invalid(
            id,
            &format!("{field}.requests_per_second must be at least 1"),
        ));
    }
    if limit.max_concurrency == Some(0) {
        return Err(invalid(
            id,
            &format!("{field}.max_concurrency must be at least 1"),
        ));
    }
    Ok(())
}

fn check_fixtures(manifest: &ToolManifest) -> Result<(), ManifestError> {
    for fixture in &manifest.fixtures {
        let path = manifest.fixture_path(fixture);
        if !path.is_file() {
            return Err(invalid(
                &manifest.id,
                &format!(
                    "fixture {fixture:?} is declared but {} does not exist",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Whether a path starts at a filesystem root on any platform.
///
/// `Path::is_absolute` is host-specific: on Windows `/etc/passwd` is only
/// rooted, so a manifest could otherwise declare a fixture outside its tree.
fn is_rooted_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    value.starts_with('/')
        || value.starts_with('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn check_timeout(id: &str, timeout: u64, field: &str) -> Result<(), ManifestError> {
    if timeout == 0 || timeout > MAX_TIMEOUT_SECS {
        return Err(invalid(
            id,
            &format!("{field} must be between 1 and {MAX_TIMEOUT_SECS}"),
        ));
    }
    Ok(())
}

fn yaml_files(dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let mut paths = Vec::new();
    collect_yaml(dir, 0, &mut paths)?;
    paths.sort();
    Ok(paths)
}

fn collect_yaml(dir: &Path, depth: usize, paths: &mut Vec<PathBuf>) -> Result<(), CoreError> {
    if depth > MAX_MANIFEST_DEPTH {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir).map_err(|source| CoreError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CoreError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_yaml(&path, depth + 1, paths)?;
            continue;
        }
        if path.is_file() && is_yaml(&path) {
            paths.push(path);
        }
    }
    Ok(())
}

fn is_yaml(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| {
            extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml")
        })
        .unwrap_or(false)
}

fn invalid(id: &str, message: &str) -> ManifestError {
    ManifestError::Invalid {
        id: id.to_string(),
        message: message.to_string(),
    }
}

fn attach_id(error: ManifestError, id: &str) -> ManifestError {
    match error {
        ManifestError::UnclosedPlaceholder(arg) => ManifestError::Invalid {
            id: id.to_string(),
            message: format!("argument {arg:?} has an unclosed placeholder"),
        },
        other => other,
    }
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_binary_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
}

fn is_placeholder_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Unambiguous flags that make a tool follow HTTP redirects. Short flags with
/// other meanings (`-r` is recursion in some tools) are deliberately absent.
fn is_redirect_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--location"
            | "--location=true"
            | "--location=1"
            | "-fr"
            | "-follow-redirects"
            | "--follow-redirects"
            | "--follow-redirects=true"
            | "--follow-redirects=1"
    )
}

/// Whether a param of one kind can fill a placeholder of another.
///
/// The vocabularies are deliberately separate: `params` describes the *value*
/// (a list of URLs, a run-directory path), `placeholders` describes the
/// *argument slot* (one URL, one file of them). A `[*_]list` value only reaches
/// a command line as a file, so `targets_file` is the one slot that accepts a
/// list; everything else takes exactly one value.
fn param_kind_fits(param: ParamKind, placeholder: PlaceholderKind) -> bool {
    match param {
        ParamKind::UrlList => matches!(
            placeholder,
            PlaceholderKind::Url
                | PlaceholderKind::ScopeTarget
                | PlaceholderKind::TargetsFile
                | PlaceholderKind::Value
        ),
        ParamKind::DomainList => matches!(
            placeholder,
            PlaceholderKind::Domain
                | PlaceholderKind::ScopeTarget
                | PlaceholderKind::TargetsFile
                | PlaceholderKind::Value
        ),
        ParamKind::IpList => matches!(
            placeholder,
            PlaceholderKind::Ip
                | PlaceholderKind::Cidr
                | PlaceholderKind::ScopeTarget
                | PlaceholderKind::TargetsFile
                | PlaceholderKind::Value
        ),
        ParamKind::Path => matches!(
            placeholder,
            PlaceholderKind::Path
                | PlaceholderKind::OutputPath
                | PlaceholderKind::Wordlist
                | PlaceholderKind::InputPcap
                | PlaceholderKind::TargetsFile
                | PlaceholderKind::Value
        ),
        ParamKind::String => matches!(
            placeholder,
            PlaceholderKind::Value
                | PlaceholderKind::Path
                | PlaceholderKind::OutputPath
                | PlaceholderKind::Wordlist
                | PlaceholderKind::InputPcap
        ),
        ParamKind::Int => matches!(placeholder, PlaceholderKind::Int | PlaceholderKind::Value),
    }
}

fn is_shell_metacharacter(c: char) -> bool {
    matches!(
        c,
        '$' | '`' | '|' | '&' | ';' | '>' | '<' | '\n' | '\r' | '\0'
    )
}

fn placeholder_names(arg: &str) -> Result<Vec<String>, ManifestError> {
    let mut names = Vec::new();
    let mut rest = arg;
    while let Some(start) = rest.find('{') {
        let tail = &rest[start..];
        let (name, consumed) = template_token(arg, tail)?;
        names.push(name.to_string());
        rest = &tail[consumed..];
    }
    Ok(names)
}

/// Reads one template slot at the head of `tail`.
///
/// `{name}` and `{{name}}` mean the same placeholder. The doubled form is
/// accepted because published manifest examples use it and because it reads
/// better next to a tool argument that itself contains a brace.
fn template_token<'a>(arg: &str, tail: &'a str) -> Result<(&'a str, usize), ManifestError> {
    let (open, close) = if tail.starts_with("{{") {
        (2, "}}")
    } else {
        (1, "}")
    };
    let body = &tail[open..];
    let end = body
        .find(close)
        .ok_or_else(|| ManifestError::UnclosedPlaceholder(arg.to_string()))?;
    Ok((&body[..end], open + end + close.len()))
}

fn validate_value(name: &str, kind: PlaceholderKind, value: &str) -> Result<(), ManifestError> {
    let reject = |reason: &str| {
        Err(ManifestError::UnsafeValue {
            name: name.to_string(),
            reason: reason.to_string(),
        })
    };
    if value.trim().is_empty() {
        return reject("value is empty");
    }
    if value.len() > MAX_VALUE_LEN {
        return reject("value is longer than 4096 characters");
    }
    if value.chars().any(char::is_control) {
        return reject("control characters are not allowed");
    }
    if value.starts_with('-')
        && matches!(
            kind,
            PlaceholderKind::ScopeTarget
                | PlaceholderKind::Ip
                | PlaceholderKind::Cidr
                | PlaceholderKind::Domain
                | PlaceholderKind::Url
                | PlaceholderKind::Path
                | PlaceholderKind::Int
                | PlaceholderKind::InputPcap
                | PlaceholderKind::TargetsFile
        )
    {
        return reject("a value of this kind cannot start with '-' (argument injection)");
    }
    match kind {
        PlaceholderKind::ScopeTarget => {
            if value.chars().any(char::is_whitespace) {
                return reject("a target cannot contain whitespace");
            }
            validate_target_syntax(value).map_err(|error| ManifestError::UnsafeValue {
                name: name.to_string(),
                reason: error.to_string(),
            })?;
        }
        PlaceholderKind::Ip => {
            if value.parse::<std::net::IpAddr>().is_err() {
                return reject("expected a single IPv4 or IPv6 address");
            }
        }
        PlaceholderKind::Cidr => {
            if value.parse::<ipnet::IpNet>().is_err() {
                return reject("expected a network in CIDR notation");
            }
        }
        PlaceholderKind::Domain => {
            let domain = normalize_domain(value).map_err(|error| ManifestError::UnsafeValue {
                name: name.to_string(),
                reason: error.to_string(),
            })?;
            if domain.starts_with("*.") {
                return reject("a domain parameter cannot be a wildcard rule");
            }
            if domain.contains('/') {
                return reject("a domain parameter cannot contain a path");
            }
        }
        PlaceholderKind::Url => validate_url_param(name, value)?,
        PlaceholderKind::Path => {
            if value.trim().is_empty() {
                return reject("a path cannot be empty");
            }
        }
        PlaceholderKind::Int => {
            if value.parse::<i64>().is_err() {
                return reject("expected a signed decimal integer");
            }
        }
        PlaceholderKind::InputPcap => {
            if value.starts_with('-') {
                return reject("a capture path cannot start with '-' (argument injection)");
            }
        }
        PlaceholderKind::OutputPath
        | PlaceholderKind::TargetsFile
        | PlaceholderKind::Wordlist
        | PlaceholderKind::Value => {}
    }
    Ok(())
}

/// Validates an absolute URL used as an argument: a scheme, a host and no
/// embedded credentials (a secret in argv would land in `command.txt`).
fn validate_url_param(name: &str, value: &str) -> Result<(), ManifestError> {
    let reject = |reason: &str| {
        Err(ManifestError::UnsafeValue {
            name: name.to_string(),
            reason: reason.to_string(),
        })
    };
    validate_target_syntax(value).map_err(|error| ManifestError::UnsafeValue {
        name: name.to_string(),
        reason: error.to_string(),
    })?;
    let Some((scheme, rest)) = value.split_once("://") else {
        return reject("a URL parameter needs a scheme such as https://");
    };
    if !matches!(scheme, "http" | "https") {
        return reject("only http and https URLs are accepted");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return reject("a URL parameter needs a host");
    }
    if authority.contains('@') {
        return reject("URL credentials are not allowed in an argument");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NMAP: &str = r#"
id: nmap
binary: nmap
category: network-discovery
phase: 1
name:
  en: Nmap
  pl: Nmap
description:
  en: TCP connect scan of the top 1000 ports.
  pl: Skan TCP 1000 najpopularniejszych portów.
default_profile: top1000
profiles:
  top1000:
    description:
      en: TCP connect scan of the top 1000 ports.
      pl: Skan TCP 1000 najpopularniejszych portów.
    args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]
  full_tcp:
    description:
      en: Full 65535-port TCP scan.
      pl: Pełny skan TCP 65535 portów.
    args: ["-sT", "-p-", "-oX", "{output}", "{target}"]
    timeout_secs: 3600
placeholders:
  target: { kind: scope_target, required: true }
  output: { kind: output_path, required: true }
output:
  format: nmap-xml
timeout_secs: 600
"#;

    fn manifest(text: &str) -> ToolManifest {
        serde_yaml::from_str(text).expect("manifest")
    }

    fn values() -> BTreeMap<String, String> {
        let mut values = BTreeMap::new();
        values.insert("target".to_string(), "192.0.2.10".to_string());
        values.insert("output".to_string(), "data/runs/x/nmap.xml".to_string());
        values
    }

    #[test]
    fn parses_and_renders_the_default_profile() {
        let tool = manifest(NMAP);
        tool.validate().expect("valid");
        let plan = tool.render(None, &values()).expect("render");
        assert_eq!(plan.program, "nmap");
        assert_eq!(
            plan.args,
            vec![
                "-sT",
                "-sV",
                "--top-ports",
                "1000",
                "-oX",
                "data/runs/x/nmap.xml",
                "192.0.2.10"
            ]
        );
    }

    #[test]
    fn doubled_braces_name_the_same_placeholder() {
        let text = NMAP.replace("{output}", "{{output}}");
        let tool = manifest(&text);
        tool.validate().expect("the doubled form must validate");
        let plan = tool.render(Some("top1000"), &values()).expect("render");
        assert!(
            plan.args.iter().any(|arg| arg == "data/runs/x/nmap.xml"),
            "{:?}",
            plan.args
        );
    }

    #[test]
    fn a_bulk_profile_takes_its_targets_from_a_file() {
        let text = r#"
id: bulk
binary: bulk
category: web
phase: 1
name: { en: Bulk, pl: Bulk }
description: { en: bulk reader, pl: czytnik listy }
requires_scope: true
default_profile: list
profiles:
  list:
    description: { en: read the list, pl: czytaj listę }
    args: ["-l", "{{targets_file}}"]
placeholders:
  targets_file: { kind: targets_file, required: true }
timeout_secs: 60
"#;
        let tool = manifest(text);
        tool.validate()
            .expect("a targets_file placeholder satisfies requires_scope");
        let mut values = BTreeMap::new();
        values.insert(
            "targets_file".to_string(),
            "data/runs/x/targets.txt".to_string(),
        );
        let plan = tool.render(Some("list"), &values).expect("render");
        assert_eq!(plan.args, ["-l", "data/runs/x/targets.txt"]);
        assert!(
            tool.render(Some("list"), &BTreeMap::new()).is_err(),
            "a required targets file cannot be missing"
        );
    }

    #[test]
    fn renders_a_named_profile_and_its_timeout() {
        let tool = manifest(NMAP);
        let (name, profile) = tool.profile(Some("full_tcp")).expect("profile");
        assert_eq!(name, "full_tcp");
        assert_eq!(tool.timeout_for(profile), 3600);
        let plan = tool.render(Some("full_tcp"), &values()).expect("render");
        assert_eq!(plan.args[1], "-p-");
    }

    #[test]
    fn unknown_profiles_list_the_available_names() {
        let tool = manifest(NMAP);
        let error = tool.profile(Some("udp")).expect_err("unknown");
        match error {
            ManifestError::UnknownProfile { available, .. } => {
                assert!(available.contains("top1000"), "{available}");
                assert!(available.contains("full_tcp"), "{available}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn literal_credentials_are_rejected_before_a_run() {
        let text = NMAP.replace(
            r#"args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]"#,
            r#"args: ["-sT", "--api-key", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "{output}", "{target}"]"#,
        );
        let error = manifest(&text)
            .validate()
            .expect_err("a literal token must be rejected");
        assert!(
            error.to_string().contains("looks like a credential"),
            "{error}"
        );
    }

    #[test]
    fn several_profiles_require_a_default() {
        let text = NMAP.replace("default_profile: top1000\n", "");
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("default_profile"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn rejects_undeclared_placeholders() {
        let text = NMAP.replace("{output}", "{output_dir}");
        let error = manifest(&text).validate().expect_err("must fail");
        assert!(matches!(error, ManifestError::UndeclaredPlaceholder(_)));
    }

    #[test]
    fn rejects_shell_metacharacters_in_templates() {
        let text = NMAP.replace(
            r#"args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]"#,
            r#"args: ["-sT", "{target}", "|", "sh"]"#,
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("shell metacharacter"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn required_placeholders_must_appear_in_every_profile() {
        let text = NMAP.replace(
            r#"args: ["-sT", "-p-", "-oX", "{output}", "{target}"]"#,
            r#"args: ["-sT", "-p-", "{target}"]"#,
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(
                    message.contains("required placeholder {output}"),
                    "{message}"
                )
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn target_values_cannot_look_like_flags() {
        let tool = manifest(NMAP);
        tool.validate().expect("valid");
        let mut values = values();
        values.insert("target".to_string(), "--script=exploit".to_string());
        let error = tool.render(None, &values).expect_err("must fail");
        assert!(matches!(error, ManifestError::UnsafeValue { .. }));
    }

    #[test]
    fn typed_placeholders_reject_a_mismatched_value() {
        let cases = [
            (PlaceholderKind::Ip, "10.20.0.7", "10.20.0.0/24"),
            (PlaceholderKind::Cidr, "10.20.0.0/24", "10.20.0.7"),
            (
                PlaceholderKind::Domain,
                "app.example.com",
                "https://app.example.com",
            ),
            (
                PlaceholderKind::Url,
                "https://app.example.com/login",
                "app.example.com",
            ),
            (PlaceholderKind::Int, "443", "https"),
            (
                PlaceholderKind::Path,
                "wordlists/common.txt",
                "--read-filter",
            ),
        ];
        for (kind, good, bad) in cases {
            validate_value("value", kind, good)
                .unwrap_or_else(|error| panic!("{kind:?} rejected {good:?}: {error}"));
            assert!(
                matches!(
                    validate_value("value", kind, bad),
                    Err(ManifestError::UnsafeValue { .. })
                ),
                "{kind:?} accepted {bad:?}"
            );
        }
    }

    #[test]
    fn url_parameters_never_carry_credentials() {
        let error = validate_value(
            "url",
            PlaceholderKind::Url,
            "https://user:secret@example.com/login",
        )
        .expect_err("must fail");
        assert!(matches!(error, ManifestError::UnsafeValue { .. }));
        validate_value(
            "url",
            PlaceholderKind::Url,
            "https://example.com:8443/login",
        )
        .expect("valid URL");
    }

    #[test]
    fn redirect_following_flags_are_refused_by_default() {
        let text = NMAP.replace(
            r#"args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]"#,
            r#"args: ["-sT", "--follow-redirects", "-oX", "{output}", "{target}"]"#,
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("follow_redirects"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let text = text.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\nfollow_redirects: true\n",
        );
        manifest(&text).validate().expect("explicit opt-in");
    }

    #[test]
    fn no_redirect_args_are_appended_when_redirects_are_off() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\nno_redirect_args: [\"--max-redirs\", \"0\"]\n",
        );
        let tool = manifest(&text);
        tool.validate().expect("valid");
        let plan = tool.render(None, &values()).expect("render");
        assert_eq!(plan.args[plan.args.len() - 2], "--max-redirs");
        assert_eq!(plan.args[plan.args.len() - 1], "0");
    }

    #[test]
    fn redirect_flags_cannot_hide_in_supporting_arguments() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\n\
             rate_limit: { requests_per_second: 5 }\n\
             rate_args: [\"--location\", \"-rate-limit\", \"{rate}\"]\n",
        );
        let error = manifest(&text).validate().expect_err("must fail");
        assert!(error.to_string().contains("follow_redirects"), "{error}");
    }

    #[test]
    fn rate_arguments_receive_the_configured_rate() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\n\
             rate_limit: { requests_per_second: 5, max_concurrency: 2 }\n\
             rate_args: [\"-rate-limit\", \"{rate}\"]\n",
        );
        let tool = manifest(&text);
        tool.validate().expect("valid rate manifest");
        let mut values = values();
        values.insert("rate".to_string(), "5".to_string());
        let plan = tool.render(None, &values).expect("render");
        assert_eq!(plan.args[plan.args.len() - 2], "-rate-limit");
        assert_eq!(plan.args[plan.args.len() - 1], "5");
    }

    #[test]
    fn rate_arguments_without_a_rate_are_rejected() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\nrate_args: [\"-rate-limit\", \"{rate}\"]\n",
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("rate_limit"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn declared_privileges_round_trip_and_duplicates_are_rejected() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\nprivileges: [net_raw, root]\n",
        );
        let tool = manifest(&text);
        tool.validate().expect("valid privileges");
        assert_eq!(tool.privileges, vec![Privilege::NetRaw, Privilege::Root]);

        let duplicate = text.replace(
            "privileges: [net_raw, root]",
            "privileges: [net_raw, net_raw]",
        );
        let error = manifest(&duplicate).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("declared twice"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn unknown_privileges_are_rejected() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\nprivileges: [net_raw, time_travel]\n",
        );
        let error = serde_yaml::from_str::<ToolManifest>(&text).expect_err("must fail");
        assert!(
            error.to_string().contains("time_travel"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn missing_values_are_reported_by_name() {
        let tool = manifest(NMAP);
        let error = tool.render(None, &BTreeMap::new()).expect_err("must fail");
        match error {
            ManifestError::MissingValue(name) => {
                assert!(
                    name == "output" || name == "target",
                    "unexpected name {name}"
                )
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn registry_rejects_duplicate_ids() {
        let tool = manifest(NMAP);
        let error = ToolRegistry::new(vec![tool.clone(), tool]).expect_err("must fail");
        assert!(matches!(error, ManifestError::Duplicate(id) if id == "nmap"));
    }

    #[test]
    fn registry_orders_tools_by_phase_then_id() {
        let first = manifest(NMAP);
        let mut second = manifest(&NMAP.replace("id: nmap", "id: httpx"));
        second.phase = 2;
        let registry = ToolRegistry::new(vec![second, first]).expect("registry");
        let ids: Vec<&str> = registry.iter().map(|tool| tool.id.as_str()).collect();
        assert_eq!(ids, vec!["nmap", "httpx"]);
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.profile_count(), 4);
        assert!(registry.get("httpx").is_some());
    }

    #[test]
    fn loads_manifests_from_category_directories() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-registry-test"));
        std::fs::create_dir_all(dir.join("01_network_discovery")).expect("temp dir");
        std::fs::write(dir.join("01_network_discovery").join("nmap.yaml"), NMAP)
            .expect("write manifest");
        std::fs::write(dir.join("notes.txt"), "ignored").expect("write junk");
        let registry = ToolRegistry::load_dir(&dir).expect("load");
        assert_eq!(registry.len(), 1);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn loads_a_three_hundred_tool_catalog_quickly() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-registry-scale"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        for index in 0..300 {
            let category = format!("{:02}_category", index / 30);
            std::fs::create_dir_all(dir.join(&category)).expect("category");
            let manifest = NMAP
                .replace("id: nmap", &format!("id: tool-{index}"))
                .replace("binary: nmap", &format!("binary: tool-{index}"));
            std::fs::write(
                dir.join(&category).join(format!("tool-{index}.yaml")),
                manifest,
            )
            .expect("write manifest");
        }

        let started = std::time::Instant::now();
        let registry = ToolRegistry::load_dir(&dir).expect("load");
        let elapsed = started.elapsed();
        std::fs::remove_dir_all(&dir).expect("cleanup");

        assert_eq!(registry.len(), 300);
        assert_eq!(registry.profile_count(), 600);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "loading 300 manifests took {elapsed:?}"
        );
    }

    #[test]
    fn install_hints_are_paste_ready() {
        let apt: InstallHints = serde_yaml::from_str("{ apt: zeek }").expect("hints");
        assert_eq!(apt.hint().as_deref(), Some("sudo apt install zeek"));
        let brew: InstallHints = serde_yaml::from_str("{ brew: zeek }").expect("hints");
        assert_eq!(brew.hint().as_deref(), Some("brew install zeek"));
        let pacman: InstallHints = serde_yaml::from_str("{ pacman: zeek }").expect("hints");
        assert_eq!(pacman.hint().as_deref(), Some("sudo pacman -S zeek"));
        assert!(InstallHints::default().hint().is_none());
    }

    #[test]
    fn resolve_binding_keeps_the_name_and_appends_the_verified_address() {
        use crate::scope::{ScopeGuard, TargetScope};

        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\n\
             target_binding: resolve\n\
             resolve_args: [\"--resolve\", \"{target_host}:{target_port}:{target_ip}\"]\n",
        );
        let tool = manifest(&text);
        tool.validate().expect("valid resolve manifest");

        let mut scope = TargetScope::new("ENG-2026-040", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        let guard =
            ScopeGuard::with_resolver(scope, |_| Some(vec!["10.20.0.77".parse().expect("ip")]))
                .expect("guard");
        let target = guard
            .authorize("https://app.example.com:8443/login")
            .expect("authorized");
        let plan = tool
            .render_authorized(None, &target, &values())
            .expect("render");
        assert!(plan
            .args
            .contains(&"https://app.example.com:8443/login".to_string()));
        assert_eq!(plan.args[plan.args.len() - 2], "--resolve");
        assert_eq!(
            plan.args[plan.args.len() - 1],
            "app.example.com:8443:10.20.0.77"
        );
    }

    #[test]
    fn pinned_binding_substitutes_the_verified_address() {
        use crate::scope::{ScopeGuard, TargetScope};

        let tool = manifest(NMAP);
        tool.validate().expect("valid");
        let mut scope = TargetScope::new("ENG-2026-041", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        let guard =
            ScopeGuard::with_resolver(scope, |_| Some(vec!["10.20.0.77".parse().expect("ip")]))
                .expect("guard");
        let target = guard.authorize("app.example.com").expect("authorized");
        let plan = tool
            .render_authorized(None, &target, &values())
            .expect("render");
        assert_eq!(plan.args.last().map(String::as_str), Some("10.20.0.77"));
    }

    #[test]
    fn a_pinned_named_target_restores_the_host_header() {
        use crate::scope::{ScopeGuard, TargetScope};

        let text = NMAP.replace(
            "    args: [\"-sT\", \"-sV\", \"--top-ports\", \"1000\", \"-oX\", \"{output}\", \"{target}\"]\n",
            "    args: [\"-sT\", \"-sV\", \"--top-ports\", \"1000\", \"-oX\", \"{output}\", \"{target}\"]\n    host_header_args: [\"-H\", \"Host: {target_hostport}\"]\n",
        );
        let tool = manifest(&text);
        tool.validate().expect("valid");

        let mut scope = TargetScope::new("ENG-2026-042", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        let guard =
            ScopeGuard::with_resolver(scope, |_| Some(vec!["10.20.0.77".parse().expect("ip")]))
                .expect("guard");

        let target = guard
            .authorize("https://app.example.com:8443/login")
            .expect("authorized");
        let plan = tool
            .render_authorized(None, &target, &values())
            .expect("render");
        assert_eq!(plan.args[plan.args.len() - 2], "-H");
        assert_eq!(plan.args[plan.args.len() - 1], "Host: app.example.com:8443");
        assert!(
            plan.args.iter().any(|arg| arg.contains("10.20.0.77")),
            "the connection target stays pinned"
        );

        let address = guard.authorize("10.20.0.77").expect("authorized");
        let plan = tool
            .render_authorized(None, &address, &values())
            .expect("render");
        assert!(
            !plan.args.iter().any(|arg| arg.starts_with("Host:")),
            "an address target needs no host header"
        );
    }

    #[test]
    fn host_header_args_reject_other_placeholders() {
        let text = NMAP.replace(
            "    args: [\"-sT\", \"-sV\", \"--top-ports\", \"1000\", \"-oX\", \"{output}\", \"{target}\"]\n",
            "    args: [\"-sT\", \"-sV\", \"--top-ports\", \"1000\", \"-oX\", \"{output}\", \"{target}\"]\n    host_header_args: [\"-H\", \"Host: {target_ip}\"]\n",
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("target_host"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn resolve_binding_requires_a_mapping_with_the_verified_address() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\n\
             target_binding: resolve\n\
             resolve_args: [\"--resolve\", \"{target_host}:443\"]\n",
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("target_ip"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn pinned_binding_rejects_resolve_arguments() {
        let text = NMAP.replace(
            "default_profile: top1000\n",
            "default_profile: top1000\n\
             resolve_args: [\"--resolve\", \"{target_host}:{target_ip}\"]\n",
        );
        let error = manifest(&text).validate().expect_err("must fail");
        match error {
            ManifestError::Invalid { message, .. } => {
                assert!(message.contains("resolve_args"), "{message}")
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn capture_paths_cannot_look_like_flags() {
        let error = validate_value(
            "input_pcap",
            PlaceholderKind::InputPcap,
            "--read-filter=dns",
        )
        .expect_err("must fail");
        assert!(matches!(error, ManifestError::UnsafeValue { .. }));
        validate_value(
            "input_pcap",
            PlaceholderKind::InputPcap,
            "C:/evidence/lab.pcap",
        )
        .expect("absolute capture paths are fine");
    }

    const HTTPX_V2: &str = r#"
schema_version: 2
id: httpx
binary: httpx
category: web-assessment
phase: 1
name: { en: httpx, pl: httpx }
description: { en: HTTP probe., pl: Sonda HTTP. }
requires_scope: true
risk_level: low
default_profile: surface_map
params:
  targets:
    type: url_list
    source: "services[where=http|https]"
  output:
    type: path
    scope: engagement_dir
profiles:
  surface_map:
    description: { en: Surface map., pl: Mapa powierzchni. }
    risk_level: low
    requires_scope: true
    timeout_s: 300
    rate_limit: { rps: 20, concurrency: 10 }
    privileges: [net_raw]
    args: ["-l", "{targets_file}", "-json", "-o", "{output}", "{target}"]
    parser:
      kind: jsonl
      emits: service_http
      map:
        host: "$.host"
        port: "$.port"
        url: "$.url"
        status: "$.status_code"
        title: "$.title"
placeholders:
  target: { kind: scope_target, required: true }
  targets_file: { kind: path, required: true }
  output: { kind: output_path, required: true }
"#;

    #[test]
    fn v2_manifest_carries_typed_params_and_profile_limits() {
        let tool = manifest(HTTPX_V2);
        tool.validate().expect("a v2 manifest is valid");
        assert_eq!(tool.schema_version, 2);
        assert_eq!(tool.params.len(), 2);
        assert_eq!(
            tool.params.get("targets").expect("param").kind,
            crate::params::ParamKind::UrlList
        );
        assert_eq!(
            tool.params.get("output").expect("param").scope,
            Some(crate::params::ParamScope::EngagementDir)
        );

        let (_, profile) = tool.profile(None).expect("profile");
        assert_eq!(tool.risk_for(profile), RiskLevel::Low);
        assert!(tool.requires_scope_for(profile));
        assert_eq!(tool.timeout_for(profile), 300);
        assert_eq!(tool.privileges_for(profile), vec![Privilege::NetRaw]);
        let limit = tool.rate_limit_for(profile).expect("profile limit");
        assert_eq!(limit.requests_per_second, Some(20));
        assert_eq!(limit.max_concurrency, Some(10));
        assert_eq!(tool.parser_tier(profile), Some(ParserTier::Generic));
    }

    const PARAM_FILL: &str = r#"
schema_version: 2
id: fill
binary: fill
category: web-assessment
phase: 1
name: { en: Fill, pl: Fill }
description: { en: Fill., pl: Wypełnij. }
requires_scope: true
params:
  targets:
    type: url_list
    source: "services[where=http|https]"
  target:
    type: domain_list
    source: target
profiles:
  list:
    description: { en: Read a page of targets., pl: Czyta stronę celów. }
    args: ["-l", "{targets}", "{target}"]
placeholders:
  targets: { kind: targets_file, required: true }
  target: { kind: scope_target, required: true }
"#;

    const NAME_BINDING: &str = r#"
id: passive
binary: passive
category: recon
phase: 1
name: { en: Passive, pl: Pasywne }
description: { en: Passive lookups., pl: Pasywne zapytania. }
requires_scope: true
target_binding: name
profiles:
  enum:
    description: { en: Enumeration., pl: Enumeracja. }
    args: ["-d", "{target}"]
placeholders:
  target: { kind: scope_target, required: true }
"#;

    #[test]
    fn a_name_binding_keeps_the_host_without_dns_and_pinned_still_refuses() {
        let tool = manifest(NAME_BINDING);
        tool.validate()
            .expect("a name binding is a valid declaration");

        let mut scope = crate::scope::TargetScope::new("ENG-2026-061", "offline lab");
        scope.allow_domain("lab.example").expect("domain rule");
        let guard = crate::scope::ScopeGuard::new(scope).expect("guard");
        let target = guard.authorize("lab.example").expect("authorized");
        assert!(!target.is_pinned(), "an offline lab resolves nothing");

        let plan = tool
            .render_authorized(None, &target, &BTreeMap::new())
            .expect("the name binding needs no address");
        assert_eq!(plan.args, ["-d", "lab.example"]);

        let pinned =
            manifest(&NAME_BINDING.replace("target_binding: name", "target_binding: pinned"));
        pinned.validate().expect("valid");
        let error = pinned
            .render_authorized(None, &target, &BTreeMap::new())
            .expect_err("pinned needs an address the target does not have");
        assert!(error.to_string().contains("no verified address"), "{error}");
    }

    #[test]
    fn a_param_must_fit_the_placeholder_it_names() {
        manifest(PARAM_FILL)
            .validate()
            .expect("a list of URLs fills a targets file and a scope target");

        let broken = PARAM_FILL.replace(
            "{ kind: targets_file, required: true }",
            "{ kind: int, required: true }",
        );
        let error = manifest(&broken).validate().expect_err("must fail");
        assert!(
            error.to_string().contains("cannot fill that argument"),
            "the mismatch names the param: {error}"
        );
    }

    #[test]
    fn v2_features_require_the_version_field() {
        let text = HTTPX_V2.replace("schema_version: 2\n", "");
        assert_eq!(manifest(&text).schema_version, 1);
        let error = manifest(&text).validate().expect_err("must fail");
        assert!(error.to_string().contains("schema_version: 2"), "{error}");
    }

    #[test]
    fn v1_manifests_still_load_unchanged() {
        let tool = manifest(NMAP);
        tool.validate().expect("legacy manifest");
        assert_eq!(tool.schema_version, 1);
        assert!(tool.params.is_empty());
        assert!(tool.origin.is_none());
    }

    #[test]
    fn declarative_parsers_reject_unknown_map_fields() {
        let text = HTTPX_V2.replace("title: \"$.title\"", "titel: \"$.title\"");
        let error = manifest(&text).validate().expect_err("must fail");
        assert!(
            error.to_string().contains("not understood by emits"),
            "{error}"
        );
    }

    #[test]
    fn regex_and_external_parsers_are_checked_before_a_run() {
        let spec: ParserSpec = serde_yaml::from_str(
            "kind: regex_lines\nemits: asset\nmap:\n  pattern: '^(?P<value>\\S+)'\n  value: value\n",
        )
        .expect("spec");
        spec.validate("demo", "profile").expect("valid regex");

        let broken: ParserSpec = serde_yaml::from_str(
            "kind: regex_lines\nemits: asset\nmap:\n  pattern: '('\n  value: value\n",
        )
        .expect("spec");
        assert!(broken.validate("demo", "profile").is_err());

        let no_command: ParserSpec = serde_yaml::from_str("kind: external\n").expect("spec");
        assert!(no_command.validate("demo", "profile").is_err());

        let path_command: ParserSpec =
            serde_yaml::from_str("kind: external\ncommand: /usr/local/bin/normalize\n")
                .expect("spec");
        assert!(path_command.validate("demo", "profile").is_err());

        let external: ParserSpec =
            serde_yaml::from_str("kind: external\ncommand: python3\nargs: [normalize.py]\n")
                .expect("spec");
        external
            .validate("demo", "profile")
            .expect("valid external");
        assert_eq!(external.tier(), ParserTier::External);
    }

    #[test]
    fn json_schema_names_the_v2_fields() {
        let schema = ToolManifest::json_schema();
        let text = serde_json::to_string(&schema).expect("schema");
        for field in ["schema_version", "params", "profiles", "parser", "fixtures"] {
            assert!(text.contains(&format!("\"{field}\"")), "missing {field}");
        }
        assert!(
            text.contains("additionalProperties\""),
            "unknown fields must be refused by the schema"
        );
    }

    #[test]
    fn profile_overrides_win_over_the_tool_defaults() {
        let text = HTTPX_V2
            .replace(
                "risk_level: low\ndefault_profile",
                "risk_level: medium\ndefault_profile",
            )
            .replace("    risk_level: low\n", "");
        let tool = manifest(&text);
        tool.validate().expect("valid");
        let (_, profile) = tool.profile(None).expect("profile");
        assert_eq!(tool.risk_for(profile), RiskLevel::Medium);
    }

    #[test]
    fn a_declared_fixture_must_be_a_relative_path() {
        let text = format!("{HTTPX_V2}fixtures: [\"/etc/passwd\"]\n");
        let error = manifest(&text).validate().expect_err("must fail");
        assert!(error.to_string().contains("relative path"), "{error}");
    }
}
