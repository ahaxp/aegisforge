//! Criterion benchmark for the native capture reader.
//!
//! The TC-04 target is measured on reference hardware with a 100 MB capture.
//! This bench builds a deterministic DNS capture in memory, so a regression in
//! the parser is visible without committing a large fixture:
//!
//! ```text
//! cargo bench -p aegis-pcap --bench capture -- --sample-size 10
//! ```
#![allow(clippy::expect_used)]

use aegis_pcap::summarize_pcap;
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

/// Number of DNS query frames generated for the benchmark.
const PACKETS: usize = 100_000;

fn dns_query(name: &str) -> Vec<u8> {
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
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message
}

fn frame(name: &str) -> Vec<u8> {
    let query = dns_query(name);
    let mut frame = vec![0u8; 12];
    frame.extend_from_slice(&[0x08, 0x00]);
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + 8 + query.len()) as u16).to_be_bytes());
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 20, 0, 5]);
    ip[16..20].copy_from_slice(&[10, 20, 0, 53]);
    frame.extend(ip);

    let mut udp = Vec::with_capacity(8 + query.len());
    udp.extend_from_slice(&51_515u16.to_be_bytes());
    udp.extend_from_slice(&53u16.to_be_bytes());
    udp.extend_from_slice(&((8 + query.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(&query);
    frame.extend(udp);
    frame
}

fn capture() -> Vec<u8> {
    let frames: Vec<Vec<u8>> = (0..PACKETS)
        .map(|index| frame(&format!("host-{}.example.com", index % 1_000)))
        .collect();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&65_535u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for (index, frame) in frames.iter().enumerate() {
        bytes.extend_from_slice(&(1_700_000_000u32 + index as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
    }
    bytes
}

fn summarize(c: &mut Criterion) {
    let bytes = capture();
    eprintln!(
        "benchmark capture: {} packets, {} bytes",
        PACKETS,
        bytes.len()
    );
    let mut group = c.benchmark_group("pcap");
    group.throughput(Throughput::Bytes(bytes.len() as u64));
    group.bench_function("summarize_100k_dns_packets", |b| {
        b.iter(|| summarize_pcap(black_box(&bytes)).expect("summary"))
    });
    group.finish();
}

criterion_group!(benches, summarize);
criterion_main!(benches);
