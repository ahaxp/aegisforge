//! Domain types persisted by the store, plus engagement statistics.
//!
//! The types themselves live in `aegis-core` so parsers, reports, the UI and
//! storage all speak exactly the same shape. This module adds the storage key
//! convention and the aggregation result used by reports and the dashboard.

use std::collections::BTreeMap;

use serde::Serialize;

pub use aegis_core::model::{
    Artifact, Asset, AssetKind, Engagement, Finding, Host, PacketFlow, Platform, RuleKind,
    RunStatus, ScopeRule, Service, Severity, ToolRun,
};

/// Stable storage key for a service: asset, port and protocol.
///
/// This is the engine's `UNIQUE(host_id, port, protocol)`: Nmap, masscan and
/// a rescan all land on one row per exposed port.
pub fn service_key(service: &Service) -> String {
    format!(
        "{}:{}:{}",
        service.asset.trim().to_ascii_lowercase(),
        service.port,
        service.protocol.trim().to_ascii_lowercase()
    )
}

/// Stable storage key for an asset: kind and lowercased value.
///
/// Deduplicating on this key means httpx, nuclei and Nmap can all discover
/// `https://example.com` without producing three assets.
pub fn asset_key(kind: AssetKind, value: &str) -> String {
    format!("{}:{}", kind.as_str(), value.trim().to_ascii_lowercase())
}

/// Aggregated engagement counters shown by `aegis report` and the dashboard.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub runs: usize,
    pub assets: usize,
    pub services: usize,
    pub findings: usize,
    pub artifacts: usize,
    pub hosts: usize,
    pub flows: usize,
    /// Finding count per severity name, always containing every severity.
    pub by_severity: BTreeMap<String, usize>,
}

impl Stats {
    /// Total number of stored records, excluding metadata.
    pub fn total_records(&self) -> usize {
        self.runs
            + self.assets
            + self.services
            + self.findings
            + self.artifacts
            + self.hosts
            + self.flows
    }

    /// Number of findings that are high or critical.
    pub fn high_or_critical(&self) -> usize {
        self.by_severity.get("high").copied().unwrap_or(0)
            + self.by_severity.get("critical").copied().unwrap_or(0)
    }
}
