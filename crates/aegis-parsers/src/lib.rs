//! AegisForge output normalizers.
//!
//! Each tool speaks a different dialect. Parsers in this crate translate raw
//! output (Nmap XML, JSON-lines scanners, PCAP captures) into the shared
//! domain model from [`aegis_core::model`].

/// Returns the parser crate version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
