//! Fuzz every structured parser with the same bytes.
//!
//! A parser that panics loses evidence and aborts a run, so the contract is
//! simply "returns a Result, never panics" for arbitrary input.
//!
//! ```text
//! cargo install cargo-fuzz
//! cargo +nightly fuzz run parsers
//! ```
#![no_main]

use aegis_core::registry::OutputFormat;
use aegis_parsers::{parse_output, ParseContext};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let context = ParseContext::new("fuzz", "192.0.2.10");
    for format in [
        OutputFormat::NmapXml,
        OutputFormat::HttpxJsonl,
        OutputFormat::NucleiJsonl,
        OutputFormat::FfufJson,
        OutputFormat::TsharkJson,
        OutputFormat::Text,
    ] {
        let _ = parse_output(format, text, &context);
    }
});
