//! PCAP and PCAPNG capture summaries.
//!
//! Captures are evidence, not a database: this module reads the file format
//! directly (no libpcap, no C toolchain, no dissector process), counts packets
//! and bytes, extracts the first/last timestamp, classifies IPv4/IPv6
//! transport protocols, ranks the busiest source addresses (top talkers) and
//! pulls out DNS questions and cleartext HTTP request headers.
//!
//! It deliberately does not reassemble streams or decode payloads: when a
//! capture needs a full protocol tree, the `tshark` manifest in
//! `aegis-parsers` pipes `-T ek` output through its own normalizer instead.
//!
//! Everything read here is attacker-controlled input, so the extraction is
//! bounded: at most [`MAX_CAPTURE_BYTES`] are loaded, only
//! [`MAX_HTTP_HEADER_BYTES`] of a TCP payload are inspected, and the summary
//! keeps at most [`MAX_DNS_NAMES`] distinct questions and
//! [`MAX_HTTP_REQUESTS`] distinct requests.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::Serialize;

mod error;

pub use error::PcapError;

/// Largest capture loaded into memory in one pass (512 MiB).
pub const MAX_CAPTURE_BYTES: u64 = 512 * 1024 * 1024;
/// Distinct DNS questions kept per summary.
const MAX_DNS_NAMES: usize = 512;
/// Distinct cleartext HTTP requests kept per summary.
const MAX_HTTP_REQUESTS: usize = 256;
/// Bytes of a TCP payload inspected for an HTTP request line.
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
/// Longest DNS name kept, matching the DNS wire limit.
const MAX_DNS_NAME_LEN: usize = 253;

/// One host ranked by packet count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Talker {
    pub host: String,
    pub packets: u64,
    pub bytes: u64,
}

/// One DNS question observed in a capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsQuery {
    /// Queried name, lowercased, without the trailing dot.
    pub name: String,
    /// Record type as a short mnemonic (`A`, `AAAA`, `TXT`, ...).
    pub record_type: String,
    /// Number of times the same question appeared.
    pub count: u64,
}

/// One cleartext HTTP request observed in a capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpRequest {
    /// Request method (`GET`, `POST`, ...).
    pub method: String,
    /// `Host` header, when present.
    pub host: Option<String>,
    /// Request target from the request line.
    pub uri: String,
    /// `User-Agent` header, when present.
    pub user_agent: Option<String>,
    /// Source address of the packet that carried the request.
    pub source: Option<String>,
}

/// One 5-tuple seen in a capture, as stored in `packet_flows`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureFlow {
    /// Source address.
    pub source: String,
    /// Destination address.
    pub destination: String,
    /// Destination port, `0` when the transport header is missing.
    pub destination_port: u16,
    /// Transport protocol (`tcp`, `udp`).
    pub protocol: String,
    /// Number of packets that carried this flow.
    pub packets: u64,
    /// Transport payload bytes carried by this flow.
    pub bytes: u64,
}

/// Aggregate view of a capture file.
#[derive(Debug, Clone, Serialize)]
pub struct PcapSummary {
    /// `pcap` or `pcapng`.
    pub format: &'static str,
    /// Link-layer type from the file header (1 = Ethernet).
    pub link_type: u32,
    /// Number of captured packets.
    pub packets: u64,
    /// Sum of captured frame lengths.
    pub bytes: u64,
    /// Timestamp of the first packet, when the format records one.
    pub first_timestamp: Option<DateTime<Utc>>,
    /// Timestamp of the last packet.
    pub last_timestamp: Option<DateTime<Utc>>,
    /// Packet count per transport protocol (`tcp`, `udp`, ...).
    pub protocols: BTreeMap<String, u64>,
    /// DNS questions, most frequent first.
    pub dns_queries: Vec<DnsQuery>,
    /// Cleartext HTTP requests in capture order.
    pub http_requests: Vec<HttpRequest>,
    /// Top five source hosts by packet count.
    pub top_talkers: Vec<Talker>,
    /// TCP/UDP flows, largest payload first, at most 256 of them.
    pub flows: Vec<CaptureFlow>,
}

impl PcapSummary {
    /// Capture duration in whole seconds, when timestamps exist.
    pub fn duration_seconds(&self) -> Option<i64> {
        match (self.first_timestamp, self.last_timestamp) {
            (Some(first), Some(last)) => Some((last - first).num_seconds()),
            _ => None,
        }
    }
}

/// Reads a capture from disk and summarizes it.
///
/// The size is checked from the file metadata before anything is read, so an
/// accidentally selected disk image cannot exhaust memory.
pub fn summarize_pcap_file(path: impl AsRef<Path>) -> Result<PcapSummary, PcapError> {
    let path = path.as_ref();
    let size = std::fs::metadata(path)?.len();
    check_capture_size(size)?;
    let bytes = std::fs::read(path)?;
    summarize_pcap(&bytes)
}

fn check_capture_size(size: u64) -> Result<(), PcapError> {
    if size > MAX_CAPTURE_BYTES {
        return Err(PcapError::CaptureTooLarge {
            bytes: size,
            limit: MAX_CAPTURE_BYTES,
        });
    }
    Ok(())
}

/// Summarizes an in-memory capture.
pub fn summarize_pcap(bytes: &[u8]) -> Result<PcapSummary, PcapError> {
    if bytes.len() < 4 {
        return Err(PcapError::NotPcap);
    }
    if bytes[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        summarize_pcapng(bytes)
    } else if let Some(endian) = classic_endianness(bytes) {
        summarize_classic(bytes, endian)
    } else {
        Err(PcapError::NotPcap)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> u16 {
        match self {
            Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
            Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Endian::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        }
    }
}

fn classic_endianness(bytes: &[u8]) -> Option<Endian> {
    print_endianness(&bytes[..4])
}

fn print_endianness(magic: &[u8]) -> Option<Endian> {
    match magic {
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => Some(Endian::Big),
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => Some(Endian::Little),
        _ => None,
    }
}

/// Accumulators that do not fit in the public summary directly.
#[derive(Debug, Default)]
struct Details {
    talkers: HashMap<String, (u64, u64)>,
    dns: HashMap<(String, String), u64>,
    http: Vec<HttpRequest>,
    http_seen: BTreeSet<String>,
    flows: HashMap<(String, String, u16, String), (u64, u64)>,
}

fn empty_summary(format: &'static str) -> PcapSummary {
    PcapSummary {
        format,
        link_type: 0,
        packets: 0,
        bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
        protocols: BTreeMap::new(),
        dns_queries: Vec::new(),
        http_requests: Vec::new(),
        top_talkers: Vec::new(),
        flows: Vec::new(),
    }
}

fn summarize_classic(bytes: &[u8], endian: Endian) -> Result<PcapSummary, PcapError> {
    if bytes.len() < 24 {
        return Err(PcapError::Truncated(bytes.len()));
    }
    let nanos = matches!(
        &bytes[..4],
        [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1]
    );
    let link_type = endian.u32(&bytes[20..24]);
    let mut summary = empty_summary("pcap");
    summary.link_type = link_type;
    let mut details = Details::default();
    let mut offset = 24usize;
    while offset + 16 <= bytes.len() {
        let seconds = endian.u32(&bytes[offset..offset + 4]) as i64;
        let fraction = endian.u32(&bytes[offset + 4..offset + 8]);
        let captured = endian.u32(&bytes[offset + 8..offset + 12]) as usize;
        offset += 16;
        let end = offset.saturating_add(captured).min(bytes.len());
        let frame = &bytes[offset..end];
        offset = end;
        summary.packets += 1;
        summary.bytes += captured as u64;
        let nanos_total = if nanos {
            fraction as u64
        } else {
            fraction as u64 * 1_000
        };
        if let Some(timestamp) = DateTime::from_timestamp(seconds, nanos_total as u32) {
            summary.first_timestamp.get_or_insert(timestamp);
            summary.last_timestamp = Some(timestamp);
        }
        record_packet(&mut summary, &mut details, link_type, frame);
    }
    finalize_details(&mut summary, details);
    Ok(summary)
}

fn summarize_pcapng(bytes: &[u8]) -> Result<PcapSummary, PcapError> {
    if bytes.len() < 12 {
        return Err(PcapError::Truncated(bytes.len()));
    }
    // Section Header Block: type, length, byte-order magic.
    let magic = &bytes[8..12];
    let endian = match magic {
        [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
        [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
        _ => return Err(PcapError::NotPcap),
    };
    let mut summary = empty_summary("pcapng");
    let mut details = Details::default();
    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let block_type = endian.u32(&bytes[offset..offset + 4]);
        let block_length = endian.u32(&bytes[offset + 4..offset + 8]) as usize;
        if block_length < 12 || offset + block_length > bytes.len() {
            break;
        }
        let block = &bytes[offset..offset + block_length];
        match (block_type, block.len()) {
            // Interface Description Block: link type at offset 8.
            (0x0000_0001, length) if length >= 12 => {
                summary.link_type = endian.u16(&block[8..10]) as u32;
            }
            // Enhanced Packet Block: interface, timestamp, captured length.
            (0x0000_0006, length) if length >= 32 => {
                let timestamp_high = endian.u32(&block[12..16]) as u64;
                let timestamp_low = endian.u32(&block[16..20]) as u64;
                let captured = endian.u32(&block[20..24]) as usize;
                let micros = (timestamp_high << 32) | timestamp_low;
                summary.packets += 1;
                summary.bytes += captured as u64;
                let seconds = (micros / 1_000_000) as i64;
                let nanos = ((micros % 1_000_000) * 1_000) as u32;
                if let Some(timestamp) = DateTime::from_timestamp(seconds, nanos) {
                    summary.first_timestamp.get_or_insert(timestamp);
                    summary.last_timestamp = Some(timestamp);
                }
                let start = 28;
                let end = (start + captured).min(block.len());
                let frame = &block[start..end];
                let link_type = summary.link_type;
                record_packet(&mut summary, &mut details, link_type, frame);
            }
            // Simple Packet Block: original length, then frame data.
            (0x0000_0003, length) if length >= 16 => {
                let captured = endian.u32(&block[8..12]) as usize;
                let captured = captured.min(length.saturating_sub(16));
                summary.packets += 1;
                summary.bytes += captured as u64;
                let frame = &block[12..12 + captured];
                let link_type = summary.link_type;
                record_packet(&mut summary, &mut details, link_type, frame);
            }
            _ => {}
        }
        offset += block_length;
    }
    finalize_details(&mut summary, details);
    Ok(summary)
}

fn record_packet(summary: &mut PcapSummary, details: &mut Details, link_type: u32, frame: &[u8]) {
    let Some(observation) = classify_frame(link_type, frame) else {
        *summary.protocols.entry("non-ip".to_string()).or_insert(0) += 1;
        return;
    };
    *summary
        .protocols
        .entry(observation.protocol.clone())
        .or_insert(0) += 1;
    if let Some(source) = &observation.source {
        let entry = details.talkers.entry(source.clone()).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += frame.len() as u64;
    }
    if let (Some(source), Some(destination)) = (&observation.source, &observation.destination) {
        if matches!(observation.protocol.as_str(), "tcp" | "udp") {
            let port = observation.destination_port.unwrap_or(0);
            let carried = observation
                .payload
                .clone()
                .and_then(|range| frame.get(range))
                .map_or(0, <[u8]>::len) as u64;
            let entry = details
                .flows
                .entry((
                    source.clone(),
                    destination.clone(),
                    port,
                    observation.protocol.clone(),
                ))
                .or_insert((0, 0));
            entry.0 += carried;
            entry.1 += 1;
        }
    }

    let Some(range) = observation.payload else {
        return;
    };
    let payload = match frame.get(range) {
        Some(payload) if !payload.is_empty() => payload,
        _ => return,
    };
    let source_port = observation.source_port.unwrap_or(0);
    let destination_port = observation.destination_port.unwrap_or(0);
    let dns = source_port == 53 || destination_port == 53;

    match observation.protocol.as_str() {
        "udp" if dns => record_dns(details, payload),
        "tcp" if dns => {
            // DNS over TCP is prefixed with a two-byte message length.
            if let Some(message) = payload.get(2..) {
                record_dns(details, message);
            }
        }
        "tcp" => record_http(details, payload, observation.source.as_deref()),
        _ => {}
    }
}

struct Observation {
    protocol: String,
    source: Option<String>,
    destination: Option<String>,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    /// Byte range of the transport payload inside the frame.
    payload: Option<Range<usize>>,
}

fn classify_frame(link_type: u32, frame: &[u8]) -> Option<Observation> {
    let (protocol, offset) = match link_type {
        1 => {
            if frame.len() < 14 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            (ethertype, 14)
        }
        101 | 228 => (0x0800, 0),
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let protocol = u16::from_be_bytes([frame[14], frame[15]]);
            (protocol, 16)
        }
        _ => return None,
    };
    match protocol {
        0x0800 => classify_ipv4(frame, offset),
        0x86dd => classify_ipv6(frame, offset),
        0x0806 => Some(Observation {
            protocol: "arp".to_string(),
            source: None,
            destination: None,
            source_port: None,
            destination_port: None,
            payload: None,
        }),
        _ => None,
    }
}

fn classify_ipv4(frame: &[u8], offset: usize) -> Option<Observation> {
    let packet = frame.get(offset..)?;
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_length = ((packet[0] & 0x0f) as usize) * 4;
    if header_length < 20 || packet.len() < header_length {
        return None;
    }
    let transport = packet[9];
    let protocol = match transport {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        47 => "gre",
        50 => "esp",
        _ => "other-ip",
    };
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let (source_port, destination_port, payload) =
        describe_transport(frame, offset + header_length, transport);
    Some(Observation {
        protocol: protocol.to_string(),
        source: Some(source.to_string()),
        destination: Some(destination.to_string()),
        source_port,
        destination_port,
        payload,
    })
}

fn classify_ipv6(frame: &[u8], offset: usize) -> Option<Observation> {
    let packet = frame.get(offset..)?;
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let transport = packet[6];
    let protocol = match transport {
        6 => "tcp",
        17 => "udp",
        58 => "icmpv6",
        _ => "other-ip",
    };
    let mut source = [0u8; 16];
    source.copy_from_slice(&packet[8..24]);
    let mut destination = [0u8; 16];
    destination.copy_from_slice(&packet[24..40]);
    let (source_port, destination_port, payload) =
        describe_transport(frame, offset + 40, transport);
    Some(Observation {
        protocol: protocol.to_string(),
        source: Some(Ipv6Addr::from(source).to_string()),
        destination: Some(Ipv6Addr::from(destination).to_string()),
        source_port,
        destination_port,
        payload,
    })
}

fn describe_transport(
    frame: &[u8],
    offset: usize,
    protocol: u8,
) -> (Option<u16>, Option<u16>, Option<Range<usize>>) {
    let header = match frame.get(offset..) {
        Some(header) => header,
        None => return (None, None, None),
    };
    match protocol {
        6 => {
            if header.len() < 20 {
                return (None, None, None);
            }
            let data_offset = ((header[12] >> 4) as usize) * 4;
            if data_offset < 20 || header.len() < data_offset {
                return (None, None, None);
            }
            (
                Some(u16::from_be_bytes([header[0], header[1]])),
                Some(u16::from_be_bytes([header[2], header[3]])),
                Some(offset + data_offset..frame.len()),
            )
        }
        17 => {
            if header.len() < 8 {
                return (None, None, None);
            }
            (
                Some(u16::from_be_bytes([header[0], header[1]])),
                Some(u16::from_be_bytes([header[2], header[3]])),
                Some(offset + 8..frame.len()),
            )
        }
        _ => (None, None, None),
    }
}

fn record_dns(details: &mut Details, message: &[u8]) {
    if message.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    // QR=1 means a response; those questions were already recorded when the
    // client asked them, so counting them again would double every name.
    if flags & 0x8000 != 0 {
        return;
    }
    let questions = u16::from_be_bytes([message[4], message[5]]).min(4) as usize;
    let mut offset = 12usize;
    for _ in 0..questions {
        let Some((name, next)) = read_dns_name(message, offset) else {
            return;
        };
        offset = next;
        let Some(header) = message.get(offset..offset + 4) else {
            return;
        };
        let record_type = dns_type(u16::from_be_bytes([header[0], header[1]]));
        offset += 4;
        if name.is_empty() {
            continue;
        }
        let key = (name, record_type);
        if let Some(count) = details.dns.get_mut(&key) {
            *count += 1;
        } else if details.dns.len() < MAX_DNS_NAMES {
            details.dns.insert(key, 1);
        }
    }
}

fn read_dns_name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut offset = start;
    let mut name = String::new();
    loop {
        let length = *message.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        // Compression pointers are not expected in a question; refusing them
        // keeps the reader from chasing untrusted offsets.
        if length > 63 {
            return None;
        }
        let label = message.get(offset..offset + length)?;
        offset += length;
        if !name.is_empty() {
            name.push('.');
        }
        for byte in label {
            let clean = if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'*') {
                (*byte as char).to_ascii_lowercase()
            } else {
                '?'
            };
            if name.len() < MAX_DNS_NAME_LEN {
                name.push(clean);
            }
        }
    }
    Some((name, offset))
}

fn dns_type(value: u16) -> String {
    let name = match value {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        other => return other.to_string(),
    };
    name.to_string()
}

fn record_http(details: &mut Details, payload: &[u8], source: Option<&str>) {
    if details.http.len() >= MAX_HTTP_REQUESTS {
        return;
    }
    let window = &payload[..payload.len().min(MAX_HTTP_HEADER_BYTES)];
    let Some(end) = window.windows(4).position(|chunk| chunk == b"\r\n\r\n") else {
        return;
    };
    let header = String::from_utf8_lossy(&window[..end]);
    let mut lines = header.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(uri), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return;
    };
    if !is_http_method(method) || !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return;
    }
    if !(uri.starts_with('/') || uri == "*" || uri.contains("://")) {
        return;
    }

    let mut host = None;
    let mut user_agent = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = clean_text(value.trim(), 255);
        if value.is_empty() {
            continue;
        }
        if host.is_none() && name.eq_ignore_ascii_case("host") {
            host = Some(value);
        } else if user_agent.is_none() && name.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(value);
        }
    }

    let request = HttpRequest {
        method: method.to_string(),
        host,
        uri: clean_text(uri, 512),
        user_agent,
        source: source.map(str::to_string),
    };
    let key = format!(
        "{}|{}|{}|{}",
        request.method,
        request.host.as_deref().unwrap_or(""),
        request.uri,
        request.source.as_deref().unwrap_or("")
    );
    if details.http_seen.insert(key) {
        details.http.push(request);
    }
}

fn is_http_method(value: &str) -> bool {
    matches!(
        value,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "CONNECT" | "TRACE"
    )
}

fn clean_text(value: &str, max: usize) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn finalize_details(summary: &mut PcapSummary, details: Details) {
    let mut ranked: Vec<Talker> = details
        .talkers
        .into_iter()
        .map(|(host, (packets, bytes))| Talker {
            host,
            packets,
            bytes,
        })
        .collect();
    ranked.sort_by(|left, right| {
        right
            .packets
            .cmp(&left.packets)
            .then_with(|| left.host.cmp(&right.host))
    });
    ranked.truncate(5);
    summary.top_talkers = ranked;

    let mut flows: Vec<CaptureFlow> = details
        .flows
        .into_iter()
        .map(
            |((source, destination, port, protocol), (bytes, packets))| CaptureFlow {
                source,
                destination,
                destination_port: port,
                protocol,
                packets,
                bytes,
            },
        )
        .collect();
    flows.sort_by(|left, right| {
        right
            .bytes
            .cmp(&left.bytes)
            .then_with(|| left.source.cmp(&right.source))
            .then_with(|| left.destination_port.cmp(&right.destination_port))
    });
    flows.truncate(256);
    summary.flows = flows;

    let mut queries: Vec<DnsQuery> = details
        .dns
        .into_iter()
        .map(|((name, record_type), count)| DnsQuery {
            name,
            record_type,
            count,
        })
        .collect();
    queries.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.record_type.cmp(&right.record_type))
    });
    summary.dns_queries = queries;
    summary.http_requests = details.http;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ethernet_ipv4(protocol: u8, payload_len: usize) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[12] = 0x08;
        frame[13] = 0x00;
        let mut ip = vec![0u8; 20 + payload_len];
        ip[0] = 0x45;
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&[10, 20, 0, 5]);
        ip[16..20].copy_from_slice(&[10, 20, 0, 6]);
        frame.extend(ip);
        frame
    }

    fn ethernet_ipv4_transport(protocol: u8, segment: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&[10, 20, 0, 5]);
        ip[16..20].copy_from_slice(&[10, 20, 0, 6]);
        frame.extend(ip);
        frame.extend_from_slice(segment);
        frame
    }

    fn udp_segment(source: u16, destination: u16, payload: &[u8]) -> Vec<u8> {
        let mut segment = Vec::with_capacity(8 + payload.len());
        segment.extend_from_slice(&source.to_be_bytes());
        segment.extend_from_slice(&destination.to_be_bytes());
        segment.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        segment.extend_from_slice(&0u16.to_be_bytes());
        segment.extend_from_slice(payload);
        segment
    }

    fn tcp_segment(source: u16, destination: u16, payload: &[u8]) -> Vec<u8> {
        let mut segment = vec![0u8; 20];
        segment[0..2].copy_from_slice(&source.to_be_bytes());
        segment[2..4].copy_from_slice(&destination.to_be_bytes());
        segment[12] = 0x50;
        segment.extend_from_slice(payload);
        segment
    }

    fn dns_query_message(name: &str, record_type: u16) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00];
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&0u16.to_be_bytes());
        message.extend_from_slice(&0u16.to_be_bytes());
        message.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&record_type.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    fn classic_pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&65_535u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        for (index, frame) in frames.iter().enumerate() {
            let seconds = 1_700_000_000u32 + index as u32;
            bytes.extend_from_slice(&seconds.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(frame);
        }
        bytes
    }

    #[test]
    fn summarizes_a_classic_capture() {
        let frames = vec![ethernet_ipv4(6, 8), ethernet_ipv4(17, 4)];
        let bytes = classic_pcap(&frames);
        let summary = summarize_pcap(&bytes).expect("summary");
        assert_eq!(summary.format, "pcap");
        assert_eq!(summary.link_type, 1);
        assert_eq!(summary.packets, 2);
        assert!(summary.bytes > 0);
        assert_eq!(summary.protocols.get("tcp"), Some(&1));
        assert_eq!(summary.protocols.get("udp"), Some(&1));
        assert_eq!(summary.top_talkers[0].host, "10.20.0.5");
        assert_eq!(summary.top_talkers[0].packets, 2);
        assert_eq!(summary.duration_seconds(), Some(1));
    }

    #[test]
    fn rejects_files_that_are_not_captures() {
        let error = summarize_pcap(b"definitely not a pcap file").expect_err("must fail");
        assert!(matches!(error, PcapError::NotPcap));
    }

    #[test]
    fn truncated_packet_data_is_tolerated() {
        let mut bytes = classic_pcap(&[ethernet_ipv4(6, 0)]);
        bytes.truncate(bytes.len() - 4);
        let summary = summarize_pcap(&bytes).expect("summary");
        assert_eq!(summary.packets, 1);
    }

    #[test]
    fn detects_pcapng_by_magic() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0xffff_ffffu64.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        let summary = summarize_pcap(&bytes).expect("summary");
        assert_eq!(summary.format, "pcapng");
        assert_eq!(summary.packets, 0);
    }

    #[test]
    fn extracts_dns_questions_without_a_dissector() {
        let message = dns_query_message("Example.COM", 1);
        let frame = ethernet_ipv4_transport(17, &udp_segment(51_515, 53, &message));
        let summary = summarize_pcap(&classic_pcap(&[frame])).expect("summary");
        assert_eq!(summary.dns_queries.len(), 1);
        assert_eq!(summary.dns_queries[0].name, "example.com");
        assert_eq!(summary.dns_queries[0].record_type, "A");
        assert_eq!(summary.dns_queries[0].count, 1);
    }

    #[test]
    fn counts_repeated_dns_questions_once_per_name() {
        let message = dns_query_message("example.com", 28);
        let frames: Vec<Vec<u8>> = (0..3)
            .map(|_| ethernet_ipv4_transport(17, &udp_segment(51_515, 53, &message)))
            .collect();
        let summary = summarize_pcap(&classic_pcap(&frames)).expect("summary");
        assert_eq!(summary.dns_queries.len(), 1);
        assert_eq!(summary.dns_queries[0].count, 3);
        assert_eq!(summary.dns_queries[0].record_type, "AAAA");
    }

    #[test]
    fn extracts_cleartext_http_requests() {
        let request = b"GET /admin HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.5.0\r\n\r\n";
        let frame = ethernet_ipv4_transport(6, &tcp_segment(51_000, 80, request));
        let summary = summarize_pcap(&classic_pcap(&[frame])).expect("summary");
        assert_eq!(summary.http_requests.len(), 1);
        let http = &summary.http_requests[0];
        assert_eq!(http.method, "GET");
        assert_eq!(http.host.as_deref(), Some("example.com"));
        assert_eq!(http.uri, "/admin");
        assert_eq!(http.user_agent.as_deref(), Some("curl/8.5.0"));
        assert_eq!(http.source.as_deref(), Some("10.20.0.5"));
    }

    #[test]
    fn ignores_dns_responses_and_encrypted_traffic() {
        let mut response = dns_query_message("example.com", 1);
        response[2] = 0x81;
        let dns_frame = ethernet_ipv4_transport(17, &udp_segment(53, 51_515, &response));
        let tls_frame = ethernet_ipv4_transport(6, &tcp_segment(51_000, 443, &[0x16, 0x03, 0x01]));
        let summary = summarize_pcap(&classic_pcap(&[dns_frame, tls_frame])).expect("summary");
        assert!(summary.dns_queries.is_empty());
        assert!(summary.http_requests.is_empty());
    }

    #[test]
    fn oversized_captures_are_refused_before_reading() {
        let error = check_capture_size(MAX_CAPTURE_BYTES + 1).expect_err("must fail");
        assert!(matches!(error, PcapError::CaptureTooLarge { .. }));
        assert!(check_capture_size(MAX_CAPTURE_BYTES).is_ok());
    }
}
