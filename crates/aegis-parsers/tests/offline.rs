//! Tier 1: parsers run over committed fixtures, without a target and
//! without network access.
//!
//! The capture and the Nmap XML are the evidence an operator collects in a
//! lab, so the parser tests must pass on a machine that has no lab running.
// A test crate is its own crate root, so the `cfg_attr(test)` allowance in
// `lib.rs` cannot reach it; a failed expectation must still panic.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use aegis_core::model::AssetKind;
use aegis_core::registry::OutputFormat;
use aegis_parsers::error::ParseError;
use aegis_parsers::{parse_output, summarize_pcap_file, ParseContext};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join(name)
}

fn nmap_output() -> aegis_parsers::ParseOutput {
    let path = fixture("sample_outputs/nmap_scan.xml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let context = ParseContext::new("nmap-top1000", "192.0.2.0/24");
    parse_output(OutputFormat::NmapXml, &text, &context)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn the_nmap_fixture_yields_hosts_and_only_open_services() {
    let output = nmap_output();
    assert_eq!(output.assets.len(), 3, "{:?}", output.assets);
    assert!(output
        .assets
        .iter()
        .any(|asset| asset.kind == AssetKind::Domain && asset.value == "shop.lab.example"));
    assert!(output
        .assets
        .iter()
        .any(|asset| asset.kind == AssetKind::Ip && asset.value == "192.0.2.11"));

    let mut ports: Vec<u16> = output.services.iter().map(|service| service.port).collect();
    ports.sort_unstable();
    assert_eq!(
        ports,
        vec![22, 80, 161, 443, 445],
        "closed and filtered ports must be dropped"
    );
    let https = output
        .services
        .iter()
        .find(|service| service.port == 443)
        .expect("https service");
    assert_eq!(https.name.as_deref(), Some("https"));
    assert_eq!(https.product.as_deref(), Some("nginx"));
    assert_eq!(https.label(), "https (nginx 1.24.0)");
    let snmp = output
        .services
        .iter()
        .find(|service| service.port == 161)
        .expect("snmp service");
    assert_eq!(snmp.protocol, "udp");
}

#[test]
fn the_nmap_fixture_is_attributed_to_the_manifest_that_produced_it() {
    let output = nmap_output();
    assert!(output
        .assets
        .iter()
        .all(|asset| asset.source_tool == "nmap-top1000"));
}

#[test]
fn the_capture_fixture_yields_http_dns_and_flows() {
    let path = fixture("sample_pcaps/http_dns.pcap");
    let summary =
        summarize_pcap_file(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

    assert_eq!(summary.packets, 2);
    assert!(summary.bytes > 0);
    assert_eq!(summary.protocols.get("tcp"), Some(&1));
    assert_eq!(summary.protocols.get("udp"), Some(&1));

    let query = summary.dns_queries.first().expect("DNS question");
    assert_eq!(query.name, "shop.lab.example");
    assert_eq!(query.record_type, "A");

    let request = summary.http_requests.first().expect("HTTP request");
    assert_eq!(request.method, "GET");
    assert_eq!(request.uri, "/admin");
    assert_eq!(request.host.as_deref(), Some("shop.lab.example"));
    assert_eq!(request.user_agent.as_deref(), Some("curl/8.5.0"));
    assert_eq!(request.source.as_deref(), Some("192.0.2.20"));

    let flows = &summary.flows;
    assert!(flows.iter().any(|flow| flow.protocol == "tcp"
        && flow.destination_port == 80
        && flow.destination == "192.0.2.10"));
    assert!(flows
        .iter()
        .any(|flow| flow.protocol == "udp" && flow.destination_port == 53));
    assert!(summary
        .top_talkers
        .iter()
        .any(|talker| talker.host == "192.0.2.20" && talker.packets == 2));
}

#[test]
fn malformed_fixtures_are_refused_instead_of_panicking() {
    let context = ParseContext::new("nmap", "192.0.2.10");
    let error = parse_output(OutputFormat::NmapXml, "<nmaprun><host></nmaprun>", &context)
        .expect_err("mismatched XML must be an error");
    assert!(matches!(
        error,
        ParseError::Xml(_) | ParseError::XmlAttribute(_)
    ));

    assert!(summarize_pcap_file(fixture("sample_outputs/nmap_scan.xml")).is_err());
    assert!(aegis_parsers::summarize_pcap(b"not a capture").is_err());
}
