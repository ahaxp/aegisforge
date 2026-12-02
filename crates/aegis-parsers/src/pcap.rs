//! PCAP and PCAPNG capture summaries.
//!
//! Captures are evidence, not a database: this module reads the file format
//! directly (no libpcap, no C toolchain), counts packets and bytes, extracts
//! the first/last timestamp, classifies IPv4/IPv6 transport protocols and
//! ranks the busiest source addresses. It deliberately does not reassemble
//! streams or decode payloads.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::ParseError;

/// One host ranked by packet count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Talker {
    pub host: String,
    pub packets: u64,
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
    /// Top five source hosts by packet count.
    pub top_talkers: Vec<Talker>,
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
pub fn summarize_pcap_file(path: impl AsRef<Path>) -> Result<PcapSummary, ParseError> {
    let bytes = std::fs::read(path)?;
    summarize_pcap(&bytes)
}

/// Summarizes an in-memory capture.
pub fn summarize_pcap(bytes: &[u8]) -> Result<PcapSummary, ParseError> {
    if bytes.len() < 4 {
        return Err(ParseError::NotPcap);
    }
    if bytes[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        summarize_pcapng(bytes)
    } else if let Some(endian) = classic_endianness(bytes) {
        summarize_classic(bytes, endian)
    } else {
        Err(ParseError::NotPcap)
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

fn summarize_classic(bytes: &[u8], endian: Endian) -> Result<PcapSummary, ParseError> {
    if bytes.len() < 24 {
        return Err(ParseError::Truncated(bytes.len()));
    }
    let nanos = matches!(
        &bytes[..4],
        [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1]
    );
    let link_type = endian.u32(&bytes[20..24]);
    let mut summary = PcapSummary {
        format: "pcap",
        link_type,
        packets: 0,
        bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
        protocols: BTreeMap::new(),
        top_talkers: Vec::new(),
    };
    let mut talkers: HashMap<String, (u64, u64)> = HashMap::new();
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
        record_packet(&mut summary, &mut talkers, link_type, frame);
    }
    finalize_talkers(&mut summary, talkers);
    Ok(summary)
}

fn summarize_pcapng(bytes: &[u8]) -> Result<PcapSummary, ParseError> {
    if bytes.len() < 12 {
        return Err(ParseError::Truncated(bytes.len()));
    }
    // Section Header Block: type, length, byte-order magic.
    let magic = &bytes[8..12];
    let endian = match magic {
        [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
        [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
        _ => return Err(ParseError::NotPcap),
    };
    let mut summary = PcapSummary {
        format: "pcapng",
        link_type: 0,
        packets: 0,
        bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
        protocols: BTreeMap::new(),
        top_talkers: Vec::new(),
    };
    let mut talkers: HashMap<String, (u64, u64)> = HashMap::new();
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
                record_packet(&mut summary, &mut talkers, link_type, frame);
            }
            // Simple Packet Block: original length, then frame data.
            (0x0000_0003, length) if length >= 16 => {
                let captured = endian.u32(&block[8..12]) as usize;
                let captured = captured.min(length.saturating_sub(16));
                summary.packets += 1;
                summary.bytes += captured as u64;
                let frame = &block[12..12 + captured];
                let link_type = summary.link_type;
                record_packet(&mut summary, &mut talkers, link_type, frame);
            }
            _ => {}
        }
        offset += block_length;
    }
    finalize_talkers(&mut summary, talkers);
    Ok(summary)
}

fn record_packet(
    summary: &mut PcapSummary,
    talkers: &mut HashMap<String, (u64, u64)>,
    link_type: u32,
    frame: &[u8],
) {
    let Some(observation) = classify_frame(link_type, frame) else {
        *summary.protocols.entry("non-ip".to_string()).or_insert(0) += 1;
        return;
    };
    *summary.protocols.entry(observation.protocol).or_insert(0) += 1;
    if let Some(source) = observation.source {
        let entry = talkers.entry(source).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += frame.len() as u64;
    }
}

struct Observation {
    protocol: String,
    source: Option<String>,
}

fn classify_frame(link_type: u32, frame: &[u8]) -> Option<Observation> {
    let (protocol, payload) = match link_type {
        1 => {
            if frame.len() < 14 {
                return None;
            }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            (ethertype, &frame[14..])
        }
        101 | 228 => (0x0800, frame),
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let protocol = u16::from_be_bytes([frame[14], frame[15]]);
            (protocol, &frame[16..])
        }
        _ => return None,
    };
    match protocol {
        0x0800 => classify_ipv4(payload),
        0x86dd => classify_ipv6(payload),
        0x0806 => Some(Observation {
            protocol: "arp".to_string(),
            source: None,
        }),
        _ => None,
    }
}

fn classify_ipv4(packet: &[u8]) -> Option<Observation> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_length = ((packet[0] & 0x0f) as usize) * 4;
    if packet.len() < header_length {
        return None;
    }
    let protocol = match packet[9] {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        47 => "gre",
        50 => "esp",
        _ => "other-ip",
    };
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    Some(Observation {
        protocol: protocol.to_string(),
        source: Some(source.to_string()),
    })
}

fn classify_ipv6(packet: &[u8]) -> Option<Observation> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let protocol = match packet[6] {
        6 => "tcp",
        17 => "udp",
        58 => "icmpv6",
        _ => "other-ip",
    };
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&packet[8..24]);
    let source = Ipv6Addr::from(octets);
    Some(Observation {
        protocol: protocol.to_string(),
        source: Some(source.to_string()),
    })
}

fn finalize_talkers(summary: &mut PcapSummary, talkers: HashMap<String, (u64, u64)>) {
    let mut ranked: Vec<Talker> = talkers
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
        assert!(matches!(error, ParseError::NotPcap));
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
}
