//! Errors raised while normalizing tool output.

use thiserror::Error;

/// A parser could not understand its input.
#[derive(Debug, Error)]
pub enum ParseError {
    #[error("cannot read the capture: {0}")]
    Io(#[from] std::io::Error),
    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("invalid XML attribute: {0}")]
    XmlAttribute(String),
    #[error("JSON error on line {line}: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("not a PCAP or PCAPNG capture")]
    NotPcap,
    #[error("capture is {bytes} bytes; the in-memory reader is capped at {limit} bytes")]
    CaptureTooLarge { bytes: u64, limit: u64 },
    #[error("truncated capture at byte {0}")]
    Truncated(usize),
}
