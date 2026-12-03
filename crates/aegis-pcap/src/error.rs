//! Errors raised while reading a capture.

use thiserror::Error;

/// A capture could not be read or understood.
#[derive(Debug, Error)]
pub enum PcapError {
    #[error("cannot read the capture: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a PCAP or PCAPNG capture")]
    NotPcap,
    #[error("capture is {bytes} bytes; the in-memory reader is capped at {limit} bytes")]
    CaptureTooLarge { bytes: u64, limit: u64 },
    #[error("truncated capture at byte {0}")]
    Truncated(usize),
}
