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
    #[error(transparent)]
    Pcap(#[from] aegis_pcap::PcapError),
    #[error("output mapping failed on line {line}: {message}")]
    Mapping { line: usize, message: String },
    #[error("invalid declarative parser pattern: {0}")]
    Pattern(String),
    #[error("parser output exceeds the cap: {0}")]
    Limit(String),
    #[error("external normalizer failed: {0}")]
    External(String),
}
