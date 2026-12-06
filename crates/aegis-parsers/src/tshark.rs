//! `tshark -T ek` normalizer (Wireshark's dissection engine as a subprocess).
//!
//! TShark's Elasticsearch ("EK") output is one JSON object per dissected
//! packet, with every field under `index._source.layers`. The native engine in
//! the `aegis-pcap` crate answers "what is in this capture?" without spawning
//! a process; this module is the second layer, used when a manifest asks for a
//! deep protocol tree.
//!
//! Only fields that map onto the domain model are read — addresses, DNS
//! questions, HTTP requests and transport ports — and every value is capped
//! and stripped of control characters, because packet contents are untrusted.

use std::collections::BTreeSet;

use aegis_core::model::{AssetKind, Service};
use serde_json::Value;

use crate::{check_output_records, ParseContext, ParseError, ParseOutput};

/// Upper bound on the length of one captured field.
const MAX_FIELD_LEN: usize = 512;

/// Normalizes `tshark -r capture.pcap -T ek` output.
pub fn parse_tshark_json(text: &str, context: &ParseContext) -> Result<ParseOutput, ParseError> {
    let mut output = ParseOutput::default();
    let mut services: BTreeSet<(String, u16, String)> = BTreeSet::new();

    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        // EK is JSON-lines; anything else is a notice we do not normalize.
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let record: Value = serde_json::from_str(line).map_err(|source| ParseError::Json {
            line: index + 1,
            source,
        })?;
        let Some(layers) = record.pointer("/index/_source/layers") else {
            continue;
        };

        let source =
            first(layers, "ip", "ip_ip_src").or_else(|| first(layers, "ipv6", "ipv6_ipv6_src"));
        let destination =
            first(layers, "ip", "ip_ip_dst").or_else(|| first(layers, "ipv6", "ipv6_ipv6_dst"));
        if let Some(address) = &source {
            output.push_asset(AssetKind::Ip, address, &context.tool_id);
        }
        if let Some(address) = &destination {
            output.push_asset(AssetKind::Ip, address, &context.tool_id);
        }

        let (protocol, source_port, destination_port) = transport(layers);
        if let Some(protocol) = protocol {
            for (address, port) in [
                (source.as_deref(), source_port),
                (destination.as_deref(), destination_port),
            ] {
                if let (Some(address), Some(port)) = (address, port) {
                    if services.insert((address.to_string(), port, protocol.to_string())) {
                        output.services.push(Service::new(address, port, protocol));
                    }
                }
            }
        }

        for name in values(layers, "dns", "dns_dns_qry_name") {
            output.push_asset(AssetKind::Domain, &name, &context.tool_id);
        }

        let host = first(layers, "http", "http_http_host");
        let uri = first(layers, "http", "http_http_request_uri");
        if let Some(host) = &host {
            output.push_asset(AssetKind::Domain, host, &context.tool_id);
        }
        match (&host, &uri) {
            (Some(host), Some(uri)) if uri.starts_with('/') => {
                let url = format!("http://{host}{uri}");
                output.push_asset(AssetKind::Url, &url, &context.tool_id);
            }
            (_, Some(uri)) if uri.contains("://") => {
                output.push_asset(AssetKind::Url, uri, &context.tool_id);
            }
            _ => {}
        }
        // A capture can contribute several assets and services per packet, so
        // the shared record cap is checked once per packet: a capture that
        // expands past it fails loudly instead of keeping a partial map.
        check_output_records(&output)?;
    }

    Ok(output)
}

fn transport(layers: &Value) -> (Option<&'static str>, Option<u16>, Option<u16>) {
    for (protocol, layer, source_field, destination_field) in [
        ("tcp", "tcp", "tcp_tcp_srcport", "tcp_tcp_dstport"),
        ("udp", "udp", "udp_udp_srcport", "udp_udp_dstport"),
    ] {
        let source_port = first(layers, layer, source_field).and_then(|port| port.parse().ok());
        let destination_port =
            first(layers, layer, destination_field).and_then(|port| port.parse().ok());
        if source_port.is_some() || destination_port.is_some() {
            return (Some(protocol), source_port, destination_port);
        }
    }
    (None, None, None)
}

fn first(layers: &Value, layer: &str, field: &str) -> Option<String> {
    values(layers, layer, field).into_iter().next()
}

fn values(layers: &Value, layer: &str, field: &str) -> Vec<String> {
    let mut collected = Vec::new();
    let Some(node) = layers.get(layer) else {
        return collected;
    };
    match node {
        Value::Array(items) => {
            for item in items {
                collect(item.get(field), &mut collected);
            }
        }
        other => collect(other.get(field), &mut collected),
    }
    collected
}

fn collect(value: Option<&Value>, out: &mut Vec<String>) {
    match value {
        Some(Value::String(text)) => {
            if let Some(clean) = sanitize(text) {
                out.push(clean);
            }
        }
        Some(Value::Number(number)) => out.push(number.to_string()),
        Some(Value::Array(items)) => {
            for item in items {
                collect(Some(item), out);
            }
        }
        _ => {}
    }
}

fn sanitize(value: &str) -> Option<String> {
    let clean: String = value
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_FIELD_LEN)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNS_LINE: &str = r#"{"index":{"_index":"packets-2026-01-01","_source":{"layers":{"frame":{"frame_frame_number":"1"},"ip":{"ip_ip_src":"192.0.2.10","ip_ip_dst":"192.0.2.53"},"udp":{"udp_udp_srcport":"51515","udp_udp_dstport":"53"},"dns":{"dns_dns_qry_name":"example.com","dns_dns_qry_type":"1"}}}}}"#;

    const HTTP_LINE: &str = r#"{"index":{"_index":"packets-2026-01-01","_source":{"layers":{"frame":{"frame_frame_number":"2"},"ip":{"ip_ip_src":"192.0.2.10","ip_ip_dst":"93.184.216.34"},"tcp":{"tcp_tcp_srcport":"51000","tcp_tcp_dstport":"80"},"http":{"http_http_request_method":"GET","http_http_host":"example.com","http_http_request_uri":"/admin","http_http_user_agent":"curl/8.5.0"}}}}}"#;

    fn context() -> ParseContext {
        ParseContext::new("tshark", "capture.pcap")
    }

    #[test]
    fn normalizes_dns_questions_and_addresses() {
        let output = parse_tshark_json(DNS_LINE, &context()).expect("parse");
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Domain && asset.value == "example.com"));
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Ip && asset.value == "192.0.2.53"));
        assert!(output
            .services
            .iter()
            .any(|service| service.asset == "192.0.2.53" && service.port == 53));
    }

    #[test]
    fn normalizes_http_endpoints() {
        let output = parse_tshark_json(HTTP_LINE, &context()).expect("parse");
        assert!(output.assets.iter().any(|asset| {
            asset.kind == AssetKind::Url && asset.value == "http://example.com/admin"
        }));
        assert!(output
            .services
            .iter()
            .any(|service| service.asset == "93.184.216.34"
                && service.port == 80
                && service.protocol == "tcp"));
    }

    #[test]
    fn reads_repeated_fields_without_duplicating_services() {
        let text = format!("{DNS_LINE}\n{DNS_LINE}\n{HTTP_LINE}");
        let output = parse_tshark_json(&text, &context()).expect("parse");
        let domains = output
            .assets
            .iter()
            .filter(|asset| asset.kind == AssetKind::Domain)
            .count();
        assert_eq!(domains, 1);
        let services = output
            .services
            .iter()
            .filter(|service| service.port == 53)
            .count();
        assert_eq!(services, 1);
    }

    #[test]
    fn non_json_notices_are_skipped_but_malformed_json_is_reported() {
        let output = parse_tshark_json("Running as user \"root\"\n", &context()).expect("parse");
        assert!(output.is_empty());

        let error = parse_tshark_json("{\"index\":\n", &context()).expect_err("must fail");
        match error {
            ParseError::Json { line, .. } => assert_eq!(line, 1),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn a_runaway_packet_count_is_refused() {
        let mut text = String::new();
        for index in 0..=crate::MAX_PARSER_RECORDS {
            let a = index / 65_536;
            let b = (index / 256) % 256;
            let c = index % 256;
            text.push_str(&format!(
                "{{\"index\":{{\"_source\":{{\"layers\":{{\"ip\":{{\"ip_ip_src\":\"10.{a}.{b}.{c}\"}}}}}}}}}}\n"
            ));
        }
        let error = parse_tshark_json(&text, &context()).expect_err("must fail");
        assert!(matches!(error, ParseError::Limit(_)), "{error:?}");
    }
}
