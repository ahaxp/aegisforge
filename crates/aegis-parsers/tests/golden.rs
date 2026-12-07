//! Golden-file snapshots of the normalized parser output.
//!
//! Every committed fixture is parsed by the real parser and rendered into a
//! small, stable text form. A parser change that alters what reaches the store
//! shows up as a snapshot diff instead of hiding behind a count assertion.
//!
//! `cargo test` fails when a snapshot is missing or differs; review the diff
//! and accept it with `cargo insta accept` (or `INSTA_UPDATE=always`) only when
//! the change is intended.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use aegis_core::registry::{OutputFormat, ParserKind};
use aegis_core::ToolRegistry;
use aegis_parsers::{parse_output, parse_profile_output, ParseContext, ParseOutput};

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn manifests_root() -> PathBuf {
    repository_root().join("manifests").join("tools")
}

/// Stable, readable rendering of one normalized result.
fn render(output: &ParseOutput) -> String {
    let mut lines = Vec::new();

    let mut assets: Vec<_> = output.assets.iter().collect();
    assets.sort_by(|left, right| {
        left.kind
            .as_str()
            .cmp(right.kind.as_str())
            .then_with(|| left.value.cmp(&right.value))
    });
    for asset in assets {
        lines.push(format!("asset {} {}", asset.kind.as_str(), asset.value));
    }

    let mut services: Vec<_> = output.services.iter().collect();
    services.sort_by(|left, right| {
        left.asset
            .cmp(&right.asset)
            .then_with(|| left.port.cmp(&right.port))
            .then_with(|| left.protocol.cmp(&right.protocol))
    });
    for service in services {
        lines.push(format!(
            "service {} {}/{} {}",
            service.asset,
            service.port,
            service.protocol,
            service.label()
        ));
    }

    let mut findings: Vec<_> = output.findings.iter().collect();
    findings.sort_by(|left, right| {
        left.title
            .cmp(&right.title)
            .then_with(|| left.target.cmp(&right.target))
    });
    for finding in findings {
        lines.push(format!(
            "finding {} {} @ {}",
            finding.severity.as_str(),
            finding.title,
            finding.target
        ));
    }

    if lines.is_empty() {
        lines.push("(empty)".to_string());
    }
    format!("{}\n", lines.join("\n"))
}

#[test]
fn nmap_xml_matches_the_golden_snapshot() {
    let path = repository_root()
        .join("labs")
        .join("sample_outputs")
        .join("nmap_scan.xml");
    let text = std::fs::read_to_string(path).expect("nmap fixture");
    let context = ParseContext::new("nmap", "192.0.2.10");
    let output = parse_output(OutputFormat::NmapXml, &text, &context).expect("parse");
    insta::assert_snapshot!("nmap_xml", render(&output));
}

#[test]
fn every_declarative_fixture_matches_its_golden_snapshot() {
    let registry = ToolRegistry::load_dir(&manifests_root()).expect("catalog should load");
    let mut checked = 0usize;
    for tool in registry.iter() {
        for (profile_name, profile) in &tool.profiles {
            let Some(parser) = profile.parser.as_ref() else {
                continue;
            };
            if parser.kind == ParserKind::External {
                continue;
            }
            let fixture = tool
                .fixtures
                .first()
                .unwrap_or_else(|| panic!("{}/{}: no fixture", tool.id, profile_name));
            let text = std::fs::read_to_string(tool.fixture_path(fixture))
                .unwrap_or_else(|error| panic!("{}/{}: {error}", tool.id, profile_name));
            let context = ParseContext::new(tool.id.clone(), "192.0.2.10");
            let output = parse_profile_output(tool, profile, &text, &context)
                .unwrap_or_else(|error| panic!("{}/{}: {error}", tool.id, profile_name));
            let snapshot = format!("{}_{}", tool.id, profile_name);
            insta::assert_snapshot!(snapshot, render(&output));
            checked += 1;
        }
    }
    assert!(checked >= 1, "expected at least one declarative fixture");
}
