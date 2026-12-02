//! Domain model shared by the engine, parsers, storage and reports.
//!
//! Every public type owns its data (`String`, `Vec<T>`) and is `Send + Sync`
//! friendly: no borrowed lifetimes in the domain layer, per the workspace
//! rule described in `docs/ARCHITECTURE.md`.

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

static ID_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Generates an identifier that is unique within a process and sorts by time.
///
/// The format is `<prefix>-<unix millis in hex>-<sequence in hex>`, for
/// example `run-19a3f0c2b41-2`.
pub fn new_id(prefix: &str) -> String {
    let sequence = ID_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    format!("{prefix}-{millis:x}-{sequence:x}")
}

/// Severity ladder, ordered from informational to critical.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Context, not a weakness: a banner, a technology fingerprint.
    #[default]
    Info,
    /// Defense in depth or hygiene issue.
    Low,
    /// A weakness that is exploitable only under specific conditions.
    Medium,
    /// A weakness with a realistic exploitation path.
    High,
    /// Direct, immediate impact on the target.
    Critical,
}

impl Severity {
    /// All severities, ordered from lowest to highest.
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    /// Stable, report-friendly name.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Parses a severity from manifest or scanner output.
    pub fn parse(value: &str) -> Option<Severity> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "moderate" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }

    /// Numeric rank, useful for sorting findings by risk.
    pub fn rank(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }
}

/// Lifecycle state of a single tool execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// Rendered and scope-checked, but deliberately not executed.
    Planned,
    /// A child process was spawned.
    Running,
    /// Exit code 0.
    Succeeded,
    /// Non-zero exit code or a spawn failure.
    Failed,
    /// Killed after the configured timeout.
    TimedOut,
    /// Refused by the scope guard; no process was spawned.
    Blocked,
}

impl RunStatus {
    /// Stable name used in logs, the database and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Planned => "planned",
            RunStatus::Running => "running",
            RunStatus::Succeeded => "succeeded",
            RunStatus::Failed => "failed",
            RunStatus::TimedOut => "timed_out",
            RunStatus::Blocked => "blocked",
        }
    }

    /// Whether this state marks the end of a run.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RunStatus::Succeeded | RunStatus::Failed | RunStatus::TimedOut | RunStatus::Blocked
        )
    }
}

/// One execution of one tool against one target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRun {
    pub id: String,
    pub tool_id: String,
    pub target: String,
    pub status: RunStatus,
    pub command: String,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub exit_code: Option<i32>,
    pub output_path: Option<String>,
    pub error: Option<String>,
}

impl ToolRun {
    /// Creates a run in the [`RunStatus::Planned`] state.
    pub fn planned(tool_id: impl Into<String>, target: impl Into<String>) -> Self {
        ToolRun {
            id: new_id("run"),
            tool_id: tool_id.into(),
            target: target.into(),
            status: RunStatus::Planned,
            command: String::new(),
            started_at: None,
            finished_at: None,
            exit_code: None,
            output_path: None,
            error: None,
        }
    }

    /// Records the rendered command line that produced this run.
    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = command.into();
        self
    }

    /// Marks the run as started.
    pub fn mark_running(&mut self) {
        self.status = RunStatus::Running;
        self.started_at = Some(Utc::now());
    }

    /// Marks the run as finished with the given outcome.
    pub fn finish(&mut self, status: RunStatus, exit_code: Option<i32>, error: Option<String>) {
        self.status = status;
        self.exit_code = exit_code;
        self.error = error;
        self.finished_at = Some(Utc::now());
        if self.started_at.is_none() {
            self.started_at = self.finished_at;
        }
    }
}

/// Kind of an asset discovered during an engagement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// A host as named in an inventory (`web-01`).
    Host,
    /// A resolved IPv4 or IPv6 address.
    Ip,
    /// A DNS name.
    Domain,
    /// A full URL with scheme.
    Url,
}

impl AssetKind {
    /// Stable name used in storage and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            AssetKind::Host => "host",
            AssetKind::Ip => "ip",
            AssetKind::Domain => "domain",
            AssetKind::Url => "url",
        }
    }
}

/// Something that exists on the target: a host, address, domain or URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub kind: AssetKind,
    pub value: String,
    pub source_tool: String,
    pub first_seen: DateTime<Utc>,
}

impl Asset {
    /// Creates an asset attributed to the tool that discovered it.
    pub fn new(kind: AssetKind, value: impl Into<String>, source_tool: impl Into<String>) -> Self {
        Asset {
            id: new_id("asset"),
            kind,
            value: value.into(),
            source_tool: source_tool.into(),
            first_seen: Utc::now(),
        }
    }
}

/// A network service exposed on an asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub asset: String,
    pub port: u16,
    pub protocol: String,
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

impl Service {
    /// Creates a service record; `name` is usually the Nmap service name.
    pub fn new(asset: impl Into<String>, port: u16, protocol: impl Into<String>) -> Self {
        Service {
            id: new_id("svc"),
            asset: asset.into(),
            port,
            protocol: protocol.into(),
            name: None,
            product: None,
            version: None,
        }
    }

    /// Human readable label, for example `https (nginx 1.24.0)`.
    pub fn label(&self) -> String {
        let name = self.name.clone().unwrap_or_else(|| "unknown".to_string());
        match (&self.product, &self.version) {
            (Some(product), Some(version)) => format!("{name} ({product} {version})"),
            (Some(product), None) => format!("{name} ({product})"),
            _ => name,
        }
    }
}

/// A weakness, observation or piece of context worth reporting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub description: String,
    pub evidence: Option<String>,
    pub tool_id: String,
    pub target: String,
    pub references: Vec<String>,
    pub created_at: DateTime<Utc>,
}

impl Finding {
    /// Creates a finding attributed to the tool that produced it.
    pub fn new(
        title: impl Into<String>,
        severity: Severity,
        tool_id: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Finding {
            id: new_id("find"),
            title: title.into(),
            severity,
            description: String::new(),
            evidence: None,
            tool_id: tool_id.into(),
            target: target.into(),
            references: Vec::new(),
            created_at: Utc::now(),
        }
    }

    /// Attaches a human explanation.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Attaches raw evidence (a line of tool output, a request/response pair).
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    /// Attaches advisory links.
    pub fn with_references(mut self, references: Vec<String>) -> Self {
        self.references = references;
        self
    }
}

/// A raw output file kept for evidence and re-parsing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub tool_id: String,
    pub created_at: DateTime<Utc>,
}

impl Artifact {
    /// Creates an artifact record with a content hash.
    pub fn new(
        kind: impl Into<String>,
        path: impl Into<String>,
        bytes: u64,
        sha256: impl Into<String>,
        tool_id: impl Into<String>,
    ) -> Self {
        Artifact {
            id: new_id("art"),
            kind: kind.into(),
            path: path.into(),
            bytes,
            sha256: sha256.into(),
            tool_id: tool_id.into(),
            created_at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_prefixed() {
        let first = new_id("run");
        let second = new_id("run");
        assert!(first.starts_with("run-"));
        assert_ne!(first, second);
    }

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Info < Severity::Critical);
        assert_eq!(Severity::parse("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse("nope"), None);
    }

    #[test]
    fn run_lifecycle_records_timestamps() {
        let mut run = ToolRun::planned("nmap-top1000", "192.0.2.10");
        run.mark_running();
        assert_eq!(run.status, RunStatus::Running);
        run.finish(RunStatus::Succeeded, Some(0), None);
        assert_eq!(run.status, RunStatus::Succeeded);
        assert!(run.finished_at.is_some());
    }
}
