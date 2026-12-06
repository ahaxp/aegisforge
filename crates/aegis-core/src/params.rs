//! Typed manifest parameters and the sources a workflow may fill them from.
//!
//! A v2 manifest describes *what* a step reads, not only how it is spelled on
//! the command line: `type` fixes the value shape, `source` names the store
//! query that produces it, and `scope` says which directory a path belongs to.
//! The expression grammar is deliberately tiny and closed, so a typo is a
//! validation error instead of a query that silently matches nothing:
//!
//! ```text
//! services[where=http|https]      in-scope services, HTTP and HTTPS only
//! services[where=ssh;port=22]     a named service on a specific port
//! assets[kind=url]                URLs already discovered in the store
//! hosts                           every observed host
//! findings[severity>=high]        reported findings at or above a severity
//! target                          the target the operator passed on the CLI
//! ```

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{AssetKind, Severity};

/// Shape of a declared parameter value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    /// A list of absolute URLs.
    UrlList,
    /// A list of domain names.
    DomainList,
    /// A list of IPv4/IPv6 addresses.
    IpList,
    /// A filesystem path, resolved inside `scope`.
    Path,
    /// A free-form string.
    String,
    /// A signed decimal integer.
    Int,
}

impl ParamKind {
    /// Whether the kind carries many values at once.
    ///
    /// A list only reaches a command line as a file, so this is also the signal
    /// that a tool can take a page of targets instead of one target.
    pub fn is_list(self) -> bool {
        matches!(
            self,
            ParamKind::UrlList | ParamKind::DomainList | ParamKind::IpList
        )
    }

    /// Stable spelling used in manifests and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            ParamKind::UrlList => "url_list",
            ParamKind::DomainList => "domain_list",
            ParamKind::IpList => "ip_list",
            ParamKind::Path => "path",
            ParamKind::String => "string",
            ParamKind::Int => "int",
        }
    }
}

/// Directory a `path` parameter is resolved against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParamScope {
    /// The engagement directory, next to the scope file.
    EngagementDir,
    /// The evidence directory of the current run.
    RunDir,
    /// The workspace root (the directory holding `aegis.toml`).
    Workspace,
    /// No restriction; the operator chose the path.
    Any,
}

impl ParamScope {
    /// Stable spelling used in manifests and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            ParamScope::EngagementDir => "engagement_dir",
            ParamScope::RunDir => "run_dir",
            ParamScope::Workspace => "workspace",
            ParamScope::Any => "any",
        }
    }
}

/// Declaration of one typed parameter of a workflow-capable tool.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParamSpec {
    /// Value shape, serialized as `type` (a Rust keyword).
    #[serde(rename = "type")]
    pub kind: ParamKind,
    /// Store query that produces the value, for example
    /// `services[where=http|https]`.
    #[serde(default)]
    pub source: Option<String>,
    /// Directory a `path` value belongs to.
    #[serde(default)]
    pub scope: Option<ParamScope>,
    /// Whether the value must be present before a step may run.
    #[serde(default)]
    pub required: bool,
}

impl ParamSpec {
    /// Validates the parameter and returns its parsed source expression.
    ///
    /// The error is a plain message: the registry attaches the manifest id
    /// and the parameter name, so this module stays free of manifest types.
    pub fn validate(&self, name: &str) -> Result<Option<ParamSource>, String> {
        if self.scope.is_some() && self.kind != ParamKind::Path {
            return Err(format!(
                "param {name:?}: scope is only valid for type: path, not {}",
                self.kind.as_str()
            ));
        }
        let Some(raw) = self.source.as_deref() else {
            if self.required && self.kind == ParamKind::Path && self.scope.is_none() {
                return Err(format!(
                    "param {name:?}: a required path needs an explicit scope"
                ));
            }
            return Ok(None);
        };
        let source = ParamSource::parse(raw)?;
        if !source.fits(self.kind) {
            return Err(format!(
                "param {name:?}: source {raw:?} cannot produce a {} value",
                self.kind.as_str()
            ));
        }
        Ok(Some(source))
    }
}

/// Where a declared parameter comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamSource {
    /// Services observed in the store, optionally narrowed by name or port.
    Services {
        /// Service names to keep, for example `http` and `https`.
        names: Vec<String>,
        /// Ports to keep; empty means every port.
        ports: Vec<u16>,
    },
    /// Assets of one kind already discovered in the store.
    Assets {
        /// Asset kind queried from the store.
        kind: AssetKind,
    },
    /// Findings at or above a severity, used by reporting steps.
    Findings {
        /// Lowest severity included.
        min_severity: Severity,
    },
    /// Every host observed in the store.
    Hosts,
    /// The target the operator passed on the command line.
    Target,
}

impl ParamSource {
    /// Parses a source expression such as `services[where=http|https]`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("source expression is empty".to_string());
        }
        let (head, predicate) = split_predicate(raw)?;
        match head {
            "services" => {
                let mut names = Vec::new();
                let mut ports = Vec::new();
                for (key, value) in predicates(predicate)? {
                    match key {
                        "where" | "name" => names.extend(list(value)?),
                        "port" => {
                            for port in list(value)? {
                                let parsed = port.parse::<u16>().map_err(|_| {
                                    format!("source {raw:?}: {port:?} is not a port number")
                                })?;
                                ports.push(parsed);
                            }
                        }
                        other => {
                            return Err(format!(
                                "source {raw:?}: unknown services predicate {other:?}; use where= or port="
                            ))
                        }
                    }
                }
                Ok(ParamSource::Services { names, ports })
            }
            "assets" => {
                let mut kind = None;
                for (key, value) in predicates(predicate)? {
                    if key != "kind" {
                        return Err(format!(
                            "source {raw:?}: unknown assets predicate {key:?}; use kind="
                        ));
                    }
                    kind = Some(match value.trim() {
                        "url" => AssetKind::Url,
                        "domain" => AssetKind::Domain,
                        "ip" => AssetKind::Ip,
                        "host" => AssetKind::Host,
                        other => {
                            return Err(format!(
                                "source {raw:?}: unknown asset kind {other:?}; use url, domain, ip or host"
                            ))
                        }
                    });
                }
                let kind = kind.ok_or_else(|| {
                    format!("source {raw:?}: assets needs a predicate, for example assets[kind=url]")
                })?;
                Ok(ParamSource::Assets { kind })
            }
            "findings" => {
                let mut min_severity = None;
                for (key, value) in predicates(predicate)? {
                    if key != "severity" {
                        return Err(format!(
                            "source {raw:?}: unknown findings predicate {key:?}; use severity>="
                        ));
                    }
                    let value = value.trim().trim_start_matches(['>', '=']);
                    let severity = Severity::parse(value).ok_or_else(|| {
                        format!("source {raw:?}: unknown severity {value:?}")
                    })?;
                    min_severity = Some(severity);
                }
                let min_severity = min_severity.ok_or_else(|| {
                    format!(
                        "source {raw:?}: findings needs a predicate, for example findings[severity>=high]"
                    )
                })?;
                Ok(ParamSource::Findings { min_severity })
            }
            "hosts" => {
                require_bare(raw, predicate)?;
                Ok(ParamSource::Hosts)
            }
            "target" => {
                require_bare(raw, predicate)?;
                Ok(ParamSource::Target)
            }
            other => Err(format!(
                "source {raw:?}: unknown source {other:?}; use services, assets, hosts, findings or target"
            )),
        }
    }

    /// The canonical HTTP-services query, `services[where=http|https]`.
    pub fn http_services() -> Self {
        ParamSource::Services {
            names: vec!["http".to_string(), "https".to_string()],
            ports: Vec::new(),
        }
    }

    /// Whether this source can produce a value of the given parameter kind.
    pub fn fits(&self, kind: ParamKind) -> bool {
        match self {
            ParamSource::Services { .. } => kind == ParamKind::UrlList,
            ParamSource::Assets { kind: asset } => match asset {
                AssetKind::Url => kind == ParamKind::UrlList,
                AssetKind::Domain | AssetKind::Host => kind == ParamKind::DomainList,
                AssetKind::Ip => kind == ParamKind::IpList,
            },
            ParamSource::Target => matches!(
                kind,
                ParamKind::UrlList | ParamKind::DomainList | ParamKind::IpList
            ),
            ParamSource::Hosts => matches!(kind, ParamKind::DomainList | ParamKind::IpList),
            ParamSource::Findings { .. } => false,
        }
    }

    /// Whether the source selects HTTP(S) services specifically.
    pub fn is_http_services(&self) -> bool {
        match self {
            ParamSource::Services { names, .. } => {
                !names.is_empty()
                    && names.iter().all(|name| {
                        matches!(name.as_str(), "http" | "https" | "http-alt" | "https-alt")
                    })
            }
            _ => false,
        }
    }

    /// Rebuilds a canonical expression, used by `workflow status` and docs.
    pub fn as_str(&self) -> String {
        match self {
            ParamSource::Services { names, ports } => {
                let mut parts = Vec::new();
                if !names.is_empty() {
                    parts.push(format!("where={}", names.join("|")));
                }
                if !ports.is_empty() {
                    let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
                    parts.push(format!("port={}", ports.join(",")));
                }
                if parts.is_empty() {
                    "services".to_string()
                } else {
                    format!("services[{}]", parts.join(";"))
                }
            }
            ParamSource::Assets { kind } => format!("assets[kind={}]", kind.as_str()),
            ParamSource::Findings { min_severity } => {
                format!("findings[severity>={}]", min_severity.as_str())
            }
            ParamSource::Hosts => "hosts".to_string(),
            ParamSource::Target => "target".to_string(),
        }
    }
}

fn split_predicate(raw: &str) -> Result<(&str, Option<&str>), String> {
    let Some(open) = raw.find('[') else {
        return Ok((raw, None));
    };
    if !raw.ends_with(']') {
        return Err(format!("source {raw:?} has an unclosed '['"));
    }
    Ok((&raw[..open], Some(&raw[open + 1..raw.len() - 1])))
}

fn require_bare(raw: &str, predicate: Option<&str>) -> Result<(), String> {
    if predicate.map(str::trim).unwrap_or_default().is_empty() {
        return Ok(());
    }
    Err(format!("source {raw:?} takes no predicate"))
}

fn predicates(predicate: Option<&str>) -> Result<Vec<(&str, &str)>, String> {
    let Some(predicate) = predicate.map(str::trim) else {
        return Ok(Vec::new());
    };
    if predicate.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed = Vec::new();
    for part in predicate.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((key, value)) = part.split_once(">=").or_else(|| part.split_once('=')) else {
            return Err(format!("source predicate {part:?} is not a key=value pair"));
        };
        parsed.push((key.trim(), value.trim()));
    }
    Ok(parsed)
}

fn list(value: &str) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    for item in value.split(['|', ',']) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if !item
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "source list item {item:?} has unsupported characters"
            ));
        }
        values.push(item.to_string());
    }
    if values.is_empty() {
        return Err("source list is empty".to_string());
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_documented_http_services_query() {
        let source = ParamSource::parse("services[where=http|https]").expect("parse");
        assert_eq!(
            source,
            ParamSource::Services {
                names: vec!["http".to_string(), "https".to_string()],
                ports: Vec::new(),
            }
        );
        assert!(source.is_http_services());
        assert_eq!(source.as_str(), "services[where=http|https]");
    }

    #[test]
    fn parses_assets_hosts_findings_and_target() {
        assert_eq!(
            ParamSource::parse("assets[kind=url]").expect("parse"),
            ParamSource::Assets {
                kind: AssetKind::Url
            }
        );
        assert_eq!(
            ParamSource::parse("hosts").expect("parse"),
            ParamSource::Hosts
        );
        assert_eq!(
            ParamSource::parse("findings[severity>=high]").expect("parse"),
            ParamSource::Findings {
                min_severity: Severity::High
            }
        );
        assert_eq!(
            ParamSource::parse("target").expect("parse"),
            ParamSource::Target
        );
    }

    #[test]
    fn unknown_predicates_name_the_expression() {
        let error = ParamSource::parse("services[colour=red]").expect_err("must fail");
        assert!(error.contains("services[colour=red]"), "{error}");
        assert!(ParamSource::parse("nope").is_err());
        assert!(ParamSource::parse("hosts[all]").is_err());
        assert!(ParamSource::parse("assets").is_err());
    }

    #[test]
    fn ports_are_parsed_and_rendered() {
        let source = ParamSource::parse("services[where=ssh;port=22,2222]").expect("parse");
        assert_eq!(source.as_str(), "services[where=ssh;port=22,2222]");
        assert!(ParamSource::parse("services[port=ssh]").is_err());
    }

    #[test]
    fn parameter_kinds_are_checked_against_the_source() {
        let param = ParamSpec {
            kind: ParamKind::UrlList,
            source: Some("services[where=http|https]".to_string()),
            scope: None,
            required: true,
        };
        assert!(param.validate("targets").expect("valid").is_some());

        let wrong = ParamSpec {
            kind: ParamKind::Int,
            source: Some("hosts".to_string()),
            scope: None,
            required: false,
        };
        let error = wrong.validate("count").expect_err("must fail");
        assert!(
            error.contains("cannot produce"),
            "the message must name the mismatch: {error}"
        );
    }

    #[test]
    fn scope_only_applies_to_paths() {
        let param = ParamSpec {
            kind: ParamKind::Path,
            source: None,
            scope: Some(ParamScope::EngagementDir),
            required: true,
        };
        assert!(param.validate("output").expect("valid").is_none());

        let wrong = ParamSpec {
            kind: ParamKind::String,
            source: None,
            scope: Some(ParamScope::RunDir),
            required: false,
        };
        assert!(wrong.validate("label").is_err());
    }
}
