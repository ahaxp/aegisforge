//! Declarative tool manifests and their registry.
//!
//! A manifest is data, never code: it names a binary, a fixed argument
//! template and a small set of typed placeholders. Rendering substitutes
//! owned strings into that template and validates every value, so a manifest
//! cannot smuggle a shell operator or an option-looking target into the
//! argument vector.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ManifestError};
use crate::i18n::Lang;
use crate::runner::CommandPlan;

/// Default per-tool timeout when a manifest does not specify one.
pub const DEFAULT_TIMEOUT_SECS: u64 = 600;
/// Upper bound for a manifest timeout (24 hours).
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
/// Upper bound for one rendered placeholder value.
const MAX_VALUE_LEN: usize = 4_096;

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
    /// Picks the text for the requested language.
    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::Pl => &self.pl,
            Lang::En => &self.en,
        }
    }
}

/// What a placeholder means, which decides how strictly it is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderKind {
    /// A target checked by the scope guard; may not look like a flag.
    ScopeTarget,
    /// A path under the run directory, chosen by the engine.
    OutputPath,
    /// A path to a wordlist or other input file.
    Wordlist,
    /// Any other literal value supplied by the operator.
    Value,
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

/// One tool definition loaded from `manifests/tools/*.yaml`.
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
    /// Bilingual description.
    pub description: LocalizedText,
    /// Fixed argument template with `{placeholder}` slots.
    #[serde(default)]
    pub args: Vec<String>,
    /// Declared placeholders, keyed by name.
    #[serde(default)]
    pub placeholders: BTreeMap<String, Placeholder>,
    /// Parser for the captured output, if any.
    #[serde(default)]
    pub output: Option<OutputSpec>,
    /// Hard timeout in seconds.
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
        if !(1..=5).contains(&self.phase) {
            return Err(invalid(&self.id, "phase must be between 1 and 5"));
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(invalid(
                &self.id,
                &format!("timeout_secs must be between 1 and {MAX_TIMEOUT_SECS}"),
            ));
        }
        if self.args.is_empty() {
            return Err(invalid(&self.id, "args must not be empty"));
        }
        for arg in &self.args {
            if let Some(bad) = arg.chars().find(|c| is_shell_metacharacter(*c)) {
                return Err(invalid(
                    &self.id,
                    &format!("argument {arg:?} contains the shell metacharacter {bad:?}"),
                ));
            }
        }
        for name in self.placeholders.keys() {
            if !is_placeholder_name(name) {
                return Err(invalid(
                    &self.id,
                    &format!("placeholder name {name:?} must be [a-z0-9_]+"),
                ));
            }
        }
        let mut used = BTreeSet::new();
        for arg in &self.args {
            for name in placeholder_names(arg).map_err(|error| attach_id(error, &self.id))? {
                if !self.placeholders.contains_key(&name) {
                    return Err(ManifestError::UndeclaredPlaceholder(name));
                }
                used.insert(name);
            }
        }
        for (name, spec) in &self.placeholders {
            if spec.required && !used.contains(name) {
                return Err(ManifestError::UnusedPlaceholder(name.clone()));
            }
        }
        Ok(())
    }

    /// Renders the argument template into a validated command plan.
    pub fn render(&self, values: &BTreeMap<String, String>) -> Result<CommandPlan, ManifestError> {
        for (name, spec) in &self.placeholders {
            if spec.required && !values.contains_key(name) {
                return Err(ManifestError::MissingValue(name.clone()));
            }
        }
        let mut args = Vec::with_capacity(self.args.len());
        for arg in &self.args {
            args.push(self.render_arg(arg, values)?);
        }
        Ok(CommandPlan::new(self.binary.clone(), args))
    }

    fn render_arg(
        &self,
        arg: &str,
        values: &BTreeMap<String, String>,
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
            let spec = self
                .placeholders
                .get(name)
                .ok_or_else(|| ManifestError::UndeclaredPlaceholder(name.to_string()))?;
            let value = values
                .get(name)
                .ok_or_else(|| ManifestError::MissingValue(name.to_string()))?;
            validate_value(name, spec.kind, value)?;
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

    /// Loads every `*.yaml` / `*.yml` file in a directory.
    pub fn load_dir(dir: &Path) -> Result<Self, CoreError> {
        let mut paths = yaml_files(dir)?;
        paths.sort();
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

    /// Counts tools per category.
    pub fn categories(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for tool in &self.tools {
            *counts.entry(tool.category.clone()).or_insert(0) += 1;
        }
        counts
    }
}

fn yaml_files(dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let entries = std::fs::read_dir(dir).map_err(|source| CoreError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CoreError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_yaml = path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| {
                extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml")
            })
            .unwrap_or(false);
        if is_yaml {
            paths.push(path);
        }
    }
    Ok(paths)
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
    match kind {
        PlaceholderKind::ScopeTarget => {
            if value.starts_with('-') {
                return reject("a target cannot start with '-' (argument injection)");
            }
            if value.chars().any(char::is_whitespace) {
                return reject("a target cannot contain whitespace");
            }
        }
        PlaceholderKind::OutputPath | PlaceholderKind::Wordlist | PlaceholderKind::Value => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NMAP: &str = r#"
id: nmap-top1000
binary: nmap
category: network-discovery
phase: 1
description:
  en: TCP connect scan of the top 1000 ports.
  pl: Skan TCP 1000 najpopularniejszych portów.
args: ["-sT", "-sV", "--top-ports", "1000", "-oX", "{output}", "{target}"]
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

    #[test]
    fn parses_and_renders_a_manifest() {
        let tool = manifest(NMAP);
        tool.validate().expect("valid");
        let mut values = BTreeMap::new();
        values.insert("target".to_string(), "192.0.2.10".to_string());
        values.insert("output".to_string(), "data/runs/x/nmap.xml".to_string());
        let plan = tool.render(&values).expect("render");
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
    fn target_values_cannot_look_like_flags() {
        let tool = manifest(NMAP);
        tool.validate().expect("valid");
        let mut values = BTreeMap::new();
        values.insert("target".to_string(), "--script=exploit".to_string());
        values.insert("output".to_string(), "out.xml".to_string());
        let error = tool.render(&values).expect_err("must fail");
        assert!(matches!(error, ManifestError::UnsafeValue { .. }));
    }

    #[test]
    fn missing_values_are_reported_by_name() {
        let tool = manifest(NMAP);
        let values = BTreeMap::new();
        let error = tool.render(&values).expect_err("must fail");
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
        assert!(matches!(error, ManifestError::Duplicate(id) if id == "nmap-top1000"));
    }

    #[test]
    fn registry_orders_tools_by_phase_then_id() {
        let first = manifest(NMAP);
        let mut second = manifest(&NMAP.replace("nmap-top1000", "httpx-probe"));
        second.phase = 2;
        let registry = ToolRegistry::new(vec![second, first]).expect("registry");
        let ids: Vec<&str> = registry.iter().map(|tool| tool.id.as_str()).collect();
        assert_eq!(ids, vec!["nmap-top1000", "httpx-probe"]);
        assert_eq!(registry.len(), 2);
        assert!(registry.get("httpx-probe").is_some());
    }

    #[test]
    fn loads_manifests_from_a_directory() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-registry-test"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("nmap.yaml"), NMAP).expect("write manifest");
        let registry = ToolRegistry::load_dir(&dir).expect("load");
        assert_eq!(registry.len(), 1);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
