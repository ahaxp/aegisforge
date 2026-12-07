//! Domain model shared by the engine, parsers, storage and reports.
//!
//! Every public type owns its data (`String`, `Vec<T>`) and is `Send + Sync`
//! friendly: no borrowed lifetimes in the domain layer, per the workspace
//! rule described in `docs/ARCHITECTURE.md`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::hash::sha256_hex;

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
    /// Killed because Ctrl+C was pressed.
    Interrupted,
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
            RunStatus::Interrupted => "interrupted",
            RunStatus::Blocked => "blocked",
        }
    }

    /// Whether this state marks the end of a run.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RunStatus::Succeeded
                | RunStatus::Failed
                | RunStatus::TimedOut
                | RunStatus::Interrupted
                | RunStatus::Blocked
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

    /// Whether this record looks like an HTTP(S) endpoint at all.
    ///
    /// A service name that says so is enough; otherwise one of the usual web
    /// ports must match. An `ssh` row must never be picked up by a step that
    /// consumes `services[where=http]` just because it is a TCP service.
    pub fn is_http(&self) -> bool {
        let name = self
            .name
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        name.contains("http")
            || matches!(
                self.port,
                80 | 443 | 3000 | 5000 | 8000 | 8080 | 8443 | 8888
            )
    }

    /// Scheme for an HTTP URL built from this service.
    pub fn http_scheme(&self) -> &'static str {
        let name = self
            .name
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(self.port, 443 | 8443)
            || name.contains("https")
            || name.contains("ssl")
            || name.contains("tls")
        {
            "https"
        } else {
            "http"
        }
    }

    /// URL for this service, bracketing an IPv6 literal host.
    ///
    /// The CLI and the store both build step targets from this method, so a
    /// record discovered by one path produces the same URL on the other.
    pub fn http_url(&self) -> String {
        let host = match self.asset.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
            _ => self.asset.clone(),
        };
        format!("{}://{host}:{}", self.http_scheme(), self.port)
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
    /// Stable identity of the observation: a hash over the tool, target,
    /// title and the first evidence line.
    ///
    /// A rescan that reports the same observation produces the same
    /// fingerprint, so the store updates `last_seen` instead of appending a
    /// second row. Documents written before v2 carry no value; the store
    /// computes and backfills it on open.
    #[serde(default)]
    pub fingerprint: String,
    /// Last time a scan observed this finding.
    #[serde(default = "Utc::now")]
    pub last_seen: DateTime<Utc>,
}

impl Finding {
    /// Creates a finding attributed to the tool that produced it.
    pub fn new(
        title: impl Into<String>,
        severity: Severity,
        tool_id: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        let created_at = Utc::now();
        let mut finding = Finding {
            id: new_id("find"),
            title: title.into(),
            severity,
            description: String::new(),
            evidence: None,
            tool_id: tool_id.into(),
            target: target.into(),
            references: Vec::new(),
            created_at,
            fingerprint: String::new(),
            last_seen: created_at,
        };
        finding.fingerprint = finding.compute_fingerprint();
        finding
    }

    /// Recomputes the deduplication fingerprint of this observation.
    ///
    /// The description is not part of the identity: a template can reword its
    /// explanation without turning the same finding into a second one. The
    /// first line of evidence is, because that is the part a scanner repeats
    /// verbatim on a rescan.
    pub fn compute_fingerprint(&self) -> String {
        let evidence = self.evidence.as_deref().unwrap_or(&self.description);
        let key = evidence.lines().next().unwrap_or_default().trim();
        let canonical = format!(
            "{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.tool_id, self.target, self.title, key
        );
        sha256_hex(canonical.as_bytes())
    }

    /// Attaches a human explanation.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self.refresh_fingerprint();
        self
    }

    /// Attaches raw evidence (a line of tool output, a request/response pair).
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self.refresh_fingerprint();
        self
    }

    /// Attaches advisory links.
    pub fn with_references(mut self, references: Vec<String>) -> Self {
        self.references = references;
        self.refresh_fingerprint();
        self
    }

    /// Recomputes the fingerprint after a field that feeds it changed.
    pub fn refresh_fingerprint(&mut self) {
        self.fingerprint = self.compute_fingerprint();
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
    /// Tool execution that produced the file (`ToolRun::id`).
    #[serde(default)]
    pub execution_run_id: Option<String>,
    /// Media type of the file, derived from the output dialect.
    #[serde(default = "default_mime")]
    pub mime: String,
    /// Whether the redactor rewrote the file before it was hashed.
    #[serde(default)]
    pub redacted: bool,
}

fn default_mime() -> String {
    "application/octet-stream".to_string()
}

/// Media type for an output dialect or parser kind.
pub fn mime_for_kind(kind: &str) -> &'static str {
    match kind.trim().to_ascii_lowercase().as_str() {
        "nmap-xml" | "xml" | "xml_xpath" => "application/xml",
        "httpx-jsonl" | "nuclei-jsonl" | "jsonl" => "application/x-ndjson",
        "ffuf-json" | "tshark-json" | "json" => "application/json",
        "csv" => "text/csv",
        "regex_lines" => "text/plain",
        _ => "text/plain",
    }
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
        let kind = kind.into();
        Artifact {
            id: new_id("art"),
            mime: mime_for_kind(&kind).to_string(),
            kind,
            path: path.into(),
            bytes,
            sha256: sha256.into(),
            tool_id: tool_id.into(),
            created_at: Utc::now(),
            execution_run_id: None,
            redacted: false,
        }
    }

    /// Links the artifact to the tool execution that produced it.
    pub fn for_run(mut self, run_id: impl Into<String>) -> Self {
        self.execution_run_id = Some(run_id.into());
        self
    }

    /// Overrides the derived media type.
    pub fn with_mime(mut self, mime: impl Into<String>) -> Self {
        self.mime = mime.into();
        self
    }

    /// Records whether the redactor rewrote the file before hashing.
    pub fn with_redaction(mut self, redacted: bool) -> Self {
        self.redacted = redacted;
        self
    }
}

/// Lab platform an engagement belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// TryHackMe room.
    Thm,
    /// Hack The Box machine.
    Htb,
    /// A local lab or a customer network.
    #[default]
    Local,
}

impl Platform {
    /// Stable name used in the store and the report.
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Thm => "thm",
            Platform::Htb => "htb",
            Platform::Local => "local",
        }
    }

    /// Parses `thm`, `htb` or `local` (case insensitive).
    pub fn parse(value: &str) -> Option<Platform> {
        match value.trim().to_ascii_lowercase().as_str() {
            "thm" | "tryhackme" => Some(Platform::Thm),
            "htb" | "hackthebox" => Some(Platform::Htb),
            "local" | "lab" => Some(Platform::Local),
            _ => None,
        }
    }
}

/// One engagement: the project every run, host and finding belongs to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub name: String,
    pub platform: Platform,
    pub lang: String,
    pub created_at: DateTime<Utc>,
}

impl Engagement {
    /// Creates an engagement record stamped with the current time.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        platform: Platform,
        lang: impl Into<String>,
    ) -> Self {
        Engagement {
            id: id.into(),
            name: name.into(),
            platform,
            lang: lang.into(),
            created_at: Utc::now(),
        }
    }
}

/// Whether a scope rule authorizes or refuses a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// The target may be used.
    Allow,
    /// The target must not be used, even when an allow rule also matches.
    Deny,
}

impl RuleKind {
    /// Stable name used in the store and the report.
    pub fn as_str(self) -> &'static str {
        match self {
            RuleKind::Allow => "allow",
            RuleKind::Deny => "deny",
        }
    }
}

/// One rule mirrored from the engagement file into the store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeRule {
    pub id: String,
    pub engagement_id: String,
    pub rule_type: RuleKind,
    /// `cidr:`, `ip:` or `domain:` followed by the value.
    pub target: String,
    pub expires_at: Option<DateTime<Utc>>,
}

impl ScopeRule {
    /// Creates a rule whose id is derived from the kind and the target, so a
    /// second sync of the same engagement file rewrites instead of duplicating.
    pub fn new(
        engagement_id: impl Into<String>,
        rule_type: RuleKind,
        target: impl Into<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Self {
        let target = target.into();
        ScopeRule {
            id: format!("{}:{target}", rule_type.as_str()),
            engagement_id: engagement_id.into(),
            rule_type,
            target,
            expires_at,
        }
    }
}

/// A host discovered inside one engagement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    pub id: String,
    pub engagement_id: String,
    pub ip_address: String,
    pub hostname: Option<String>,
    pub os_family: Option<String>,
    /// `up` once a tool has observed the host answering.
    pub status: String,
}

impl Host {
    /// Creates a host record for an address seen answering.
    pub fn new(engagement_id: impl Into<String>, ip_address: impl Into<String>) -> Self {
        Host {
            id: new_id("host"),
            engagement_id: engagement_id.into(),
            ip_address: ip_address.into(),
            hostname: None,
            os_family: None,
            status: "up".to_string(),
        }
    }
}

/// One flow extracted from a capture file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketFlow {
    pub id: String,
    pub engagement_id: String,
    pub pcap_file: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: String,
    pub bytes: u64,
    pub info: Option<String>,
}

impl PacketFlow {
    /// Creates a flow with a deterministic id, so re-importing one capture
    /// updates its rows instead of appending a second copy.
    pub fn new(
        engagement_id: impl Into<String>,
        pcap_file: impl Into<String>,
        src_ip: impl Into<String>,
        dst_ip: impl Into<String>,
        dst_port: u16,
        proto: impl Into<String>,
        bytes: u64,
    ) -> Self {
        let engagement_id = engagement_id.into();
        let pcap_file = pcap_file.into();
        let src_ip = src_ip.into();
        let dst_ip = dst_ip.into();
        let proto = proto.into();
        PacketFlow {
            id: format!("{engagement_id}:{pcap_file}:{src_ip}>{dst_ip}:{dst_port}/{proto}"),
            engagement_id,
            pcap_file,
            src_ip,
            dst_ip,
            dst_port,
            proto,
            bytes,
            info: None,
        }
    }

    /// Attaches a short human note, for example the DNS name it carried.
    pub fn with_info(mut self, info: impl Into<String>) -> Self {
        self.info = Some(info.into());
        self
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
    fn platforms_and_rule_kinds_round_trip() {
        assert_eq!(Platform::parse("HTB"), Some(Platform::Htb));
        assert_eq!(Platform::parse("nope"), None);
        assert_eq!(Platform::default().as_str(), "local");
        assert_eq!(RuleKind::Deny.as_str(), "deny");
        let rule = ScopeRule::new("LAB-1", RuleKind::Allow, "ip:192.0.2.10", None);
        assert_eq!(rule.id, "allow:ip:192.0.2.10");
        assert_eq!(rule.engagement_id, "LAB-1");
    }

    #[test]
    fn flows_get_a_deterministic_id() {
        let first = PacketFlow::new("LAB-1", "a.pcap", "10.0.0.5", "10.0.0.9", 443, "tcp", 1200);
        let second = PacketFlow::new("LAB-1", "a.pcap", "10.0.0.5", "10.0.0.9", 443, "tcp", 900);
        assert_eq!(first.id, second.id);
        assert_eq!(first.id, "LAB-1:a.pcap:10.0.0.5>10.0.0.9:443/tcp");
        assert_eq!(first.bytes, 1200);
    }

    #[test]
    fn a_finding_fingerprint_survives_a_rescan() {
        let first = Finding::new(
            "Open redirect",
            Severity::Medium,
            "nuclei",
            "https://a.test",
        )
        .with_evidence("https://a.test/?next=//evil.test\nextra detail");
        let mut second = Finding::new(
            "Open redirect",
            Severity::Medium,
            "nuclei",
            "https://a.test",
        )
        .with_evidence("https://a.test/?next=//evil.test\nsecond scan detail");
        second.id = new_id("find");
        assert_eq!(first.fingerprint, second.fingerprint);

        let other_tool = Finding::new("Open redirect", Severity::Medium, "ffuf", "https://a.test")
            .with_evidence("https://a.test/?next=//evil.test");
        assert_ne!(first.fingerprint, other_tool.fingerprint);
        assert_eq!(first.last_seen, first.created_at);
    }

    #[test]
    fn artifacts_derive_a_mime_and_keep_the_run() {
        let artifact = Artifact::new("httpx-jsonl", "out.jsonl", 12, "abc", "httpx")
            .for_run("run-1")
            .with_redaction(true);
        assert_eq!(artifact.mime, "application/x-ndjson");
        assert_eq!(artifact.execution_run_id.as_deref(), Some("run-1"));
        assert!(artifact.redacted);
        assert_eq!(mime_for_kind("nmap-xml"), "application/xml");
        assert_eq!(mime_for_kind("text"), "text/plain");
    }

    #[test]
    fn interrupted_runs_are_terminal() {
        assert_eq!(RunStatus::Interrupted.as_str(), "interrupted");
        assert!(RunStatus::Interrupted.is_terminal());
        assert!(!RunStatus::Running.is_terminal());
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

    #[test]
    fn http_services_render_one_url_the_same_way_everywhere() {
        let mut tls = Service::new("2001:db8::5", 8443, "tcp");
        tls.name = Some("https".to_string());
        assert!(tls.is_http());
        assert_eq!(tls.http_scheme(), "https");
        assert_eq!(tls.http_url(), "https://[2001:db8::5]:8443");

        let mut ssh = Service::new("192.0.2.10", 22, "tcp");
        ssh.name = Some("ssh".to_string());
        assert!(!ssh.is_http());

        let mut plain = Service::new("10.20.0.5", 80, "tcp");
        plain.name = Some("http".to_string());
        assert_eq!(plain.http_url(), "http://10.20.0.5:80");

        // A TLS-flavoured name wins over the port, so `--from-store` and a
        // `consumes` step agree on a non-standard HTTPS port.
        let mut custom = Service::new("10.20.0.5", 9443, "tcp");
        custom.name = Some("https-alt".to_string());
        assert!(custom.is_http());
        assert_eq!(custom.http_scheme(), "https");
        assert_eq!(custom.http_url(), "https://10.20.0.5:9443");
    }
}
