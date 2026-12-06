//! Nmap XML (`-oX`) normalizer.
//!
//! The parser streams the document with `quick-xml`, keeps only the host and
//! port state it needs, and ignores everything else. Closed and filtered
//! ports are dropped: an engagement report cares about what is reachable, not
//! about what was probed.

use aegis_core::model::{AssetKind, Service};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::{cap_field, check_output_records, ParseContext, ParseError, ParseOutput};

/// Parses an Nmap XML document into assets and open services.
pub fn parse_nmap_xml(text: &str, context: &ParseContext) -> Result<ParseOutput, ParseError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut output = ParseOutput::default();
    let mut host_address: Option<String> = None;
    let mut host_names: Vec<String> = Vec::new();
    let mut port: Option<(String, u16)> = None;
    let mut port_open = false;
    let mut service: Option<ServiceDetails> = None;

    loop {
        match reader.read_event()? {
            Event::Start(reference) | Event::Empty(reference) => match reference.name().as_ref() {
                "host" => {
                    host_address = None;
                    host_names.clear();
                }
                "address" => {
                    let address_type = attribute(&reference, "addrtype")?;
                    let address = attribute(&reference, "addr")?;
                    if let (Some(address_type), Some(address)) = (address_type, address) {
                        if address_type == "ipv4" || address_type == "ipv6" {
                            host_address = Some(address);
                        }
                    }
                }
                "hostname" => {
                    if let Some(name) = attribute(&reference, "name")? {
                        if !name.is_empty() {
                            host_names.push(name);
                        }
                    }
                }
                "port" => {
                    let protocol =
                        attribute(&reference, "protocol")?.unwrap_or_else(|| "tcp".to_string());
                    let port_id = attribute(&reference, "portid")?
                        .and_then(|value| value.parse::<u16>().ok());
                    port = port_id.map(|port_id| (protocol, port_id));
                    port_open = false;
                    service = None;
                }
                "state" => {
                    if attribute(&reference, "state")?.as_deref() == Some("open") {
                        port_open = true;
                    }
                }
                "service" => {
                    service = Some(ServiceDetails {
                        name: attribute(&reference, "name")?,
                        product: attribute(&reference, "product")?,
                        version: attribute(&reference, "version")?,
                    });
                }
                _ => {}
            },
            Event::End(reference) => match reference.name().as_ref() {
                "port" => {
                    if port_open {
                        if let (Some((protocol, port_id)), Some(asset)) =
                            (port.take(), service_asset(&host_address, &host_names))
                        {
                            let mut record = Service::new(asset, port_id, protocol);
                            if let Some(details) = service.take() {
                                record.name = details.name;
                                record.product = details.product;
                                record.version = details.version;
                            }
                            output.services.push(record);
                            check_output_records(&output)?;
                        }
                    } else {
                        port = None;
                        service = None;
                    }
                }
                "host" => {
                    if let Some(address) = &host_address {
                        output.push_asset(AssetKind::Ip, address, &context.tool_id);
                    }
                    for name in &host_names {
                        output.push_asset(AssetKind::Domain, name, &context.tool_id);
                    }
                    check_output_records(&output)?;
                    host_address = None;
                    host_names.clear();
                }
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(output)
}

struct ServiceDetails {
    name: Option<String>,
    product: Option<String>,
    version: Option<String>,
}

fn service_asset(address: &Option<String>, host_names: &[String]) -> Option<String> {
    address
        .clone()
        .or_else(|| host_names.first().cloned().filter(|name| !name.is_empty()))
}

fn attribute(element: &BytesStart<'_>, name: &str) -> Result<Option<String>, ParseError> {
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|error| ParseError::XmlAttribute(error.to_string()))?;
        if attribute.key.as_ref() == name {
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|error| ParseError::XmlAttribute(error.to_string()))?;
            return Ok(Some(cap_field(value.into_owned())));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -oX scan.xml 192.0.2.0/30">
  <host starttime="1700000000" endtime="1700000010">
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="web.example.com" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed" reason="reset"/>
      </port>
    </ports>
  </host>
  <host>
    <address addr="192.0.2.11" addrtype="ipv4"/>
    <ports>
      <port protocol="udp" portid="161">
        <state state="open" reason="udp-response"/>
        <service name="snmp"/>
      </port>
    </ports>
  </host>
</nmaprun>
"#;

    #[test]
    fn extracts_hosts_and_open_services() {
        let context = ParseContext::new("nmap-top1000", "192.0.2.0/30");
        let output = parse_nmap_xml(SAMPLE, &context).expect("parse");
        assert_eq!(output.assets.len(), 3, "{:?}", output.assets);
        assert_eq!(output.services.len(), 3);
        let https = output
            .services
            .iter()
            .find(|service| service.port == 443)
            .expect("https");
        assert_eq!(https.name.as_deref(), Some("https"));
        assert_eq!(https.product.as_deref(), Some("nginx"));
        assert_eq!(https.label(), "https (nginx 1.24.0)");
        let snmp = output
            .services
            .iter()
            .find(|service| service.port == 161)
            .expect("snmp");
        assert_eq!(snmp.protocol, "udp");
    }

    #[test]
    fn malformed_xml_is_an_error() {
        let context = ParseContext::new("nmap", "192.0.2.10");
        assert!(parse_nmap_xml("<nmaprun><host></nmaprun>", &context).is_err());
    }

    /// Builds a complete XML document with `hosts` unique host elements.
    fn xml_with_hosts(hosts: usize) -> String {
        let mut xml = String::from("<nmaprun>");
        for index in 0..hosts {
            let a = index / 65_536;
            let b = (index / 256) % 256;
            let c = index % 256;
            xml.push_str(&format!(
                "<host><address addr=\"10.{a}.{b}.{c}\" addrtype=\"ipv4\"/></host>"
            ));
        }
        xml.push_str("</nmaprun>");
        xml
    }

    #[test]
    fn a_runaway_host_count_is_refused() {
        let context = ParseContext::new("nmap", "10.0.0.0/16");
        // A document just under the cap parses normally, so the test proves the
        // limit rather than a generic failure.
        let output = parse_nmap_xml(&xml_with_hosts(crate::MAX_PARSER_RECORDS), &context)
            .expect("a document at the cap is accepted");
        assert_eq!(output.assets.len(), crate::MAX_PARSER_RECORDS);

        let error = parse_nmap_xml(&xml_with_hosts(crate::MAX_PARSER_RECORDS + 1), &context)
            .expect_err("one host over the cap must fail");
        assert!(matches!(error, ParseError::Limit(_)), "{error:?}");
    }
}
