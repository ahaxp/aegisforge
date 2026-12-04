//! Cooperative Ctrl+C reporting.
//!
//! Installing the platform handler is the CLI's job (`ctrlc`); the handler
//! calls [`global().request()`](Interrupt::request) and the runner only reads
//! the flag. A signal therefore never tears the process down while a run
//! record or a store transaction is half-written: the runner kills and reaps
//! the child, the run is recorded as `interrupted`, and the command unwinds.
//!
//! Tests build their own [`Interrupt`] instead of touching [`global`], so one
//! test cannot leak the flag into another.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

/// A shareable interrupt flag; cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct Interrupt(Arc<AtomicBool>);

impl Interrupt {
    /// Creates a flag that has not been raised.
    pub fn new() -> Self {
        Self::default()
    }

    /// Raises the flag; idempotent.
    pub fn request(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether the flag was raised.
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The process-wide flag the Ctrl+C handler raises.
pub fn global() -> &'static Interrupt {
    static GLOBAL: OnceLock<Interrupt> = OnceLock::new();
    GLOBAL.get_or_init(Interrupt::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_visible_through_every_clone() {
        let flag = Interrupt::new();
        assert!(!flag.requested());
        let clone = flag.clone();
        clone.request();
        assert!(flag.requested());
        assert!(clone.requested());
    }

    #[test]
    fn the_global_flag_starts_lowered() {
        assert!(!global().requested());
    }
}
