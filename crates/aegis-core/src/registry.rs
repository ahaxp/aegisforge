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

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ManifestError};
use crate::i18n::Lang;
use crate::privilege::Privilege;
use crate::redact::looks_like_secret;
use crate::runner::CommandPlan;
use crate::scope::{normalize_domain, validate_target_syntax, AuthorizedTarget, TargetBinding};

/// Default per-tool timeout when neither the tool nor the profile sets one.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
            PlaceholderKind::Wordlist => "wordlist",
            PlaceholderKind::InputPcap => "input_pcap",
            PlaceholderKind::Value => "value",
        }
    }
}

/// Declaration of one placeholder used in `args`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placeholder {
    /// Semantics of the value.
    pub kind: PlaceholderKind,
    /// Whether the value must be supplied before rendering.
    #[serde(default)]
    pub required: bool,
}

/// Output dialect that the parser layer understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// Dialect of the file written to the output placeholder.
    pub format: OutputFormat,
}

/// How much caution a profile deserves during an engagement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Process starts per second, and the value passed to `{rate}`.
    #[serde(default)]
    pub requests_per_second: Option<u32>,
    /// Concurrent processes of this tool.
    #[serde(default)]
    pub max_concurrency: Option<usize>,
}

/// Package-manager hints shown by `aegis doctor` when a binary is missing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolProfile {
    /// Bilingual description shown by `tools list` and `tools show`.
    pub description: LocalizedText,
    /// Fixed argument template with `{placeholder}` slots.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional timeout override for this profile only.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// One tool definition loaded from a YAML file below `manifests/tools/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolManifest {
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
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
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

        let scope_placeholders = self
            .placeholders
            .values()
            .filter(|spec| spec.kind == PlaceholderKind::ScopeTarget)
            .count();
        if self.requires_scope && scope_placeholders == 0 {
            return Err(invalid(
                &self.id,
                "requires_scope is true but no scope_target placeholder is declared",
            ));
        }
        if !self.requires_scope && scope_placeholders > 0 {
            return Err(invalid(
                &self.id,
                "requires_scope is false but a scope_target placeholder is declared",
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
            if limit.requests_per_second == Some(0) {
                return Err(invalid(
                    &self.id,
                    "rate_limit.requests_per_second must be at least 1",
                ));
            }
            if limit.max_concurrency == Some(0) {
                return Err(invalid(
                    &self.id,
                    "rate_limit.max_concurrency must be at least 1",
                ));
            }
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
        Ok(used)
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
            let end = tail
                .find('}')
                .ok_or_else(|| ManifestError::UnclosedPlaceholder(arg.to_string()))?;
            let name = &tail[1..end];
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
            rest = &tail[end + 1..];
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
            let manifest: ToolManifest =
                serde_yaml::from_str(&text).map_err(|source| CoreError::Yaml {
                    path: path.clone(),
                    source,
                })?;
            manifest.validate()?;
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
        let end = tail
            .find('}')
            .ok_or_else(|| ManifestError::UnclosedPlaceholder(arg.to_string()))?;
        names.push(tail[1..end].to_string());
        rest = &tail[end + 1..];
    }
    Ok(names)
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
        PlaceholderKind::OutputPath | PlaceholderKind::Wordlist | PlaceholderKind::Value => {}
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
}
