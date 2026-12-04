//! Minimal terminal styling without a dependency.
//!
//! ANSI codes are only emitted when stdout is a terminal, so piped output and
//! CI logs stay clean.

use std::io::IsTerminal;

use aegis_core::model::RunStatus;

fn paint(text: &str, code: &str) -> String {
    if std::io::stdout().is_terminal() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Green `ALLOW`.
pub fn allow() -> String {
    paint("ALLOW", "1;32")
}

/// Red `DENY`.
pub fn deny() -> String {
    paint("DENY", "1;31")
}

/// Yellow `WARN`.
pub fn warn() -> String {
    paint("WARN", "1;33")
}

/// Green `[OK]` marker used by `aegis doctor`.
pub fn ok() -> String {
    paint("[OK]", "1;32")
}

/// Yellow `[MISS]` marker: a check ran, the tool is absent.
pub fn miss() -> String {
    paint("[MISS]", "1;33")
}

/// Red `[FAIL]` marker: the check itself could not run.
pub fn fail() -> String {
    paint("[FAIL]", "1;31")
}

/// Cyan `INFO`.
pub fn info() -> String {
    paint("INFO", "1;36")
}

/// Bold section heading.
pub fn heading(text: &str) -> String {
    paint(text, "1;36")
}

/// Dimmed secondary text.
pub fn dim(text: &str) -> String {
    paint(text, "2")
}

/// Colored run status.
pub fn status(status: RunStatus) -> String {
    match status {
        RunStatus::Succeeded => paint("succeeded", "32"),
        RunStatus::Failed => paint("failed", "31"),
        RunStatus::TimedOut => paint("timed-out", "33"),
        RunStatus::Interrupted => paint("interrupted", "33"),
        RunStatus::Blocked => paint("blocked", "31"),
        RunStatus::Planned => paint("planned", "36"),
        RunStatus::Running => paint("running", "36"),
    }
}
