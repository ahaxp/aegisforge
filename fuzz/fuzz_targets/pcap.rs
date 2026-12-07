//! Fuzz the native capture reader with arbitrary bytes.
//!
//! ```text
//! cargo +nightly fuzz run pcap
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = aegis_pcap::summarize_pcap(data);
});
