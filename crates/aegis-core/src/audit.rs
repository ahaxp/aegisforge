//! Append-only, hash-chained audit log in JSON-lines format.
//!
//! Every scope decision and every process launch is recorded with a UTC
//! timestamp. Each record carries the hash of the previous record and its own
//! SHA-256, so deleting, reordering or editing a line breaks verification of
//! every later record. The file stays plain text so an engagement can be
//! reviewed without the tool, and it is opened in append mode so a crash
//! cannot rewrite history.
//!
//! Logs written before the chain existed are still readable. A legacy line has
//! no `seq`/`prev`/`hash`; the next chained record uses the SHA-256 of that raw
//! line as its predecessor, so `aegis audit verify` can report how many legacy
//! records were adopted without pretending they were chained.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::hash::sha256_hex;

/// Predecessor of the first record in a fresh chain.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Bytes read from the end of an existing log when a new process resumes the
/// chain. Records are small, so the tail normally holds many of them; a longer
/// final record falls back to reading the whole file.
const TAIL_WINDOW: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    at: DateTime<Utc>,
    action: String,
    detail: String,
    outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
}

/// The fields covered by the record hash, in serialization order.
#[derive(Serialize)]
struct HashableEntry<'a> {
    seq: u64,
    at: DateTime<Utc>,
    action: &'a str,
    detail: &'a str,
    outcome: &'a str,
    prev: &'a str,
}

#[derive(Debug, Default)]
struct ChainState {
    initialized: bool,
    seq: u64,
    last_hash: String,
    /// The existing file did not end with a newline, so the next record must
    /// start with one instead of being concatenated onto the last line.
    needs_newline: bool,
}

/// Last non-empty record of a log and whether the file ends with a newline.
struct LogTail {
    line: Option<String>,
    newline_terminated: bool,
}

/// A JSONL audit trail on disk.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    state: Arc<Mutex<ChainState>>,
}

/// Result of walking the whole audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditVerification {
    /// Number of records in the file.
    pub records: usize,
    /// Records written before the chain existed.
    pub legacy: usize,
    /// Whether every chained record matched its predecessor and hash.
    pub valid: bool,
    /// 1-based line number of the first broken record.
    pub broken_at: Option<usize>,
    /// Human explanation of the first break.
    pub reason: Option<String>,
}

impl AuditVerification {
    fn broken(records: usize, legacy: usize, line: usize, reason: String) -> Self {
        AuditVerification {
            records,
            legacy,
            valid: false,
            broken_at: Some(line),
            reason: Some(reason),
        }
    }
}

impl AuditLog {
    /// Points the log at a file; the file is created on first write.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        AuditLog {
            path: path.into(),
            state: Arc::new(Mutex::new(ChainState::default())),
        }
    }

    /// Where records are written.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one record and returns its chain hash.
    pub fn record(&self, action: &str, detail: &str, outcome: &str) -> Result<(), CoreError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| CoreError::Write {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.initialized {
            initialize(&self.path, &mut state)?;
        }
        let seq = state.seq + 1;
        let at = Utc::now();
        let prev = state.last_hash.clone();
        let hashable = HashableEntry {
            seq,
            at,
            action,
            detail,
            outcome,
            prev: &prev,
        };
        let encoded = serde_json::to_vec(&hashable).map_err(|source| CoreError::Json {
            context: "audit hash input".to_string(),
            source,
        })?;
        let hash = sha256_hex(&encoded);
        let entry = AuditEntry {
            seq: Some(seq),
            at,
            action: action.to_string(),
            detail: detail.to_string(),
            outcome: outcome.to_string(),
            prev: Some(prev),
            hash: Some(hash.clone()),
        };
        let mut line = serde_json::to_string(&entry).map_err(|source| CoreError::Json {
            context: "audit record".to_string(),
            source,
        })?;
        line.push('\n');
        if state.needs_newline {
            line.insert(0, '\n');
            state.needs_newline = false;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|source| CoreError::Write {
                path: self.path.clone(),
                source,
            })?;
        file.write_all(line.as_bytes())
            .map_err(|source| CoreError::Write {
                path: self.path.clone(),
                source,
            })?;
        state.initialized = true;
        state.seq = seq;
        state.last_hash = hash;
        Ok(())
    }

    /// Recomputes the chain from the first line to the last.
    pub fn verify(&self) -> Result<AuditVerification, CoreError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AuditVerification {
                    records: 0,
                    legacy: 0,
                    valid: true,
                    broken_at: None,
                    reason: None,
                })
            }
            Err(source) => {
                return Err(CoreError::Read {
                    path: self.path.clone(),
                    source,
                })
            }
        };
        let mut expected_prev = GENESIS.to_string();
        let mut expected_seq = 1u64;
        let mut records = 0usize;
        let mut legacy = 0usize;
        let mut chained = false;
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            if line.trim().is_empty() {
                continue;
            }
            records += 1;
            let entry: AuditEntry = match serde_json::from_str(line) {
                Ok(entry) => entry,
                Err(error) => {
                    return Ok(AuditVerification::broken(
                        records,
                        legacy,
                        number,
                        format!("record is not valid JSON: {error}"),
                    ))
                }
            };
            let (Some(seq), Some(prev), Some(hash)) =
                (entry.seq, entry.prev.as_deref(), entry.hash.as_deref())
            else {
                // A record without chain fields is only acceptable in the
                // pre-chain prefix. After the first chained record an
                // unchained line is an appended forgery, not a legacy entry.
                if chained || entry.seq.is_some() || entry.prev.is_some() || entry.hash.is_some() {
                    return Ok(AuditVerification::broken(
                        records,
                        legacy,
                        number,
                        "record has no chain fields after the chain started".to_string(),
                    ));
                }
                legacy += 1;
                expected_prev = sha256_hex(line.as_bytes());
                expected_seq = 1;
                continue;
            };
            chained = true;
            if seq != expected_seq {
                return Ok(AuditVerification::broken(
                    records,
                    legacy,
                    number,
                    format!("expected sequence {expected_seq}, found {seq}"),
                ));
            }
            if prev != expected_prev {
                return Ok(AuditVerification::broken(
                    records,
                    legacy,
                    number,
                    "previous hash does not match the record before it".to_string(),
                ));
            }
            let hashable = HashableEntry {
                seq,
                at: entry.at,
                action: &entry.action,
                detail: &entry.detail,
                outcome: &entry.outcome,
                prev,
            };
            let encoded = serde_json::to_vec(&hashable).map_err(|source| CoreError::Json {
                context: "audit hash input".to_string(),
                source,
            })?;
            if sha256_hex(&encoded) != hash {
                return Ok(AuditVerification::broken(
                    records,
                    legacy,
                    number,
                    "record hash does not match its contents".to_string(),
                ));
            }
            expected_prev = hash.to_string();
            expected_seq = seq + 1;
        }
        Ok(AuditVerification {
            records,
            legacy,
            valid: true,
            broken_at: None,
            reason: None,
        })
    }
}

/// Reads the tail of an existing log so a new process continues the chain.
fn initialize(path: &Path, state: &mut ChainState) -> Result<(), CoreError> {
    let tail = match last_record(path) {
        Ok(tail) => tail,
        Err(CoreError::Read { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            LogTail {
                line: None,
                newline_terminated: true,
            }
        }
        Err(error) => return Err(error),
    };
    state.needs_newline = !tail.newline_terminated;
    let Some(last) = tail.line else {
        state.last_hash = GENESIS.to_string();
        state.seq = 0;
        state.initialized = true;
        return Ok(());
    };
    let entry: AuditEntry = serde_json::from_str(&last).map_err(|source| CoreError::Json {
        context: "audit tail".to_string(),
        source,
    })?;
    match (entry.seq, entry.hash) {
        (Some(seq), Some(hash)) => {
            state.seq = seq;
            state.last_hash = hash;
        }
        _ => {
            // Legacy record: adopt the raw line hash as the predecessor.
            state.seq = 0;
            state.last_hash = sha256_hex(last.as_bytes());
        }
    }
    state.initialized = true;
    Ok(())
}

/// Returns the last non-empty line of a file, reading only its tail when the
/// final record fits in [`TAIL_WINDOW`].
///
/// A long engagement can produce a large audit log; resuming the chain must not
/// reread all of it for every command. When the window starts inside the last
/// record, contains no line break, or cuts a multibyte character, the function
/// falls back to reading the whole file so the returned line is never partial.
fn last_record(path: &Path) -> Result<LogTail, CoreError> {
    let size = std::fs::metadata(path)
        .map_err(|source| CoreError::Read {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if size == 0 {
        return Ok(LogTail {
            line: None,
            newline_terminated: true,
        });
    }
    let start = size.saturating_sub(TAIL_WINDOW);
    let window = size - start;
    let tail = {
        let mut file = std::fs::File::open(path).map_err(|source| CoreError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        file.seek(SeekFrom::Start(start))
            .map_err(|source| CoreError::Read {
                path: path.to_path_buf(),
                source,
            })?;
        let mut buffer = Vec::with_capacity(window as usize);
        file.take(window)
            .read_to_end(&mut buffer)
            .map_err(|source| CoreError::Read {
                path: path.to_path_buf(),
                source,
            })?;
        String::from_utf8(buffer).ok()
    };
    let Some(tail) = tail else {
        return last_record_from(path);
    };
    let newline_terminated = tail.ends_with('\n');
    if start == 0 {
        return Ok(LogTail {
            line: tail
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .map(str::to_string),
            newline_terminated,
        });
    }
    // The window begins mid-file, so its first line may be a fragment. The
    // last non-empty line is complete only when another non-empty line
    // precedes it inside the window.
    let mut lines = tail.lines().rev().filter(|line| !line.trim().is_empty());
    if let Some(last) = lines.next() {
        if lines.next().is_some() {
            return Ok(LogTail {
                line: Some(last.to_string()),
                newline_terminated,
            });
        }
    }
    last_record_from(path)
}

fn last_record_from(path: &Path) -> Result<LogTail, CoreError> {
    let text = std::fs::read_to_string(path).map_err(|source| CoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(LogTail {
        line: text
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(str::to_string),
        newline_terminated: text.ends_with('\n'),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_one_chained_json_object_per_line() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-test"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        log.record("scope.check", "192.0.2.10", "allowed")
            .expect("first record");
        log.record("run.start", "nmap-top1000", "planned")
            .expect("second record");
        let text = std::fs::read_to_string(&path).expect("read log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"action\":\"scope.check\""));
        assert!(lines[1].contains("\"outcome\":\"planned\""));
        assert!(lines[0].contains("\"seq\":1"));
        assert!(lines[1].contains("\"prev\":"));
        let verified = log.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 2);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn editing_a_record_breaks_the_chain() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-tamper"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        log.record("scope.allow", "10.0.0.5", "allowed")
            .expect("first");
        log.record("run.start", "nmap", "running").expect("second");
        let text = std::fs::read_to_string(&path).expect("read");
        let tampered = text.replacen("\"outcome\":\"allowed\"", "\"outcome\":\"denied\"", 1);
        std::fs::write(&path, tampered).expect("tamper");
        let verified = log.verify().expect("verify");
        assert!(!verified.valid);
        assert_eq!(verified.broken_at, Some(1));
        assert!(verified.reason.unwrap_or_default().contains("hash"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_legacy_line_is_adopted_without_pretending_it_was_chained() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-legacy"));
        let path = dir.join("audit.log");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(
            &path,
            "{\"at\":\"2026-01-01T00:00:00Z\",\"action\":\"scope.check\",\"detail\":\"x\",\"outcome\":\"allowed\"}\n",
        )
        .expect("legacy line");
        let log = AuditLog::new(&path);
        log.record("run.start", "nmap", "running").expect("append");
        let verified = log.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 2);
        assert_eq!(verified.legacy, 1);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn an_unchained_line_appended_after_the_chain_is_a_break() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-append"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        log.record("scope.allow", "10.0.0.5", "allowed")
            .expect("first");
        log.record("run.start", "nmap", "running").expect("second");
        let mut text = std::fs::read_to_string(&path).expect("read");
        // Appending a record without chain fields must not be adopted as
        // legacy: that would let anyone add entries the chain never saw.
        text.push_str(
            "{\"at\":\"2026-01-01T00:00:00Z\",\"action\":\"scope.allow\",\"detail\":\"evil\",\"outcome\":\"allowed\"}\n",
        );
        std::fs::write(&path, text).expect("append");
        let verified = log.verify().expect("verify");
        assert!(!verified.valid, "{verified:?}");
        assert_eq!(verified.broken_at, Some(3));
        assert!(verified.reason.unwrap_or_default().contains("chain fields"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_record_with_partial_chain_fields_is_a_break() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-partial"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        log.record("scope.allow", "10.0.0.5", "allowed")
            .expect("first");
        let mut text = std::fs::read_to_string(&path).expect("read");
        text.push_str(
            "{\"seq\":2,\"at\":\"2026-01-01T00:00:00Z\",\"action\":\"run.start\",\"detail\":\"nmap\",\"outcome\":\"running\"}\n",
        );
        std::fs::write(&path, text).expect("append");
        let verified = log.verify().expect("verify");
        assert!(!verified.valid, "{verified:?}");
        assert_eq!(verified.broken_at, Some(2));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_resumed_chain_reads_a_large_log_from_its_tail() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-large"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        for index in 0..300 {
            log.record("run.start", &format!("target-{index}"), "running")
                .expect("record");
        }
        let resumed = AuditLog::new(&path);
        resumed
            .record("run.finish", "target-299", "succeeded")
            .expect("append");
        let verified = resumed.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 301);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("\"seq\":301"), "the chain must continue");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn blank_lines_at_the_end_do_not_reset_the_chain() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-blank"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        log.record("scope.allow", "10.0.0.5", "allowed")
            .expect("first");
        log.record("run.start", "nmap", "running").expect("second");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        file.write_all(b"\n\n  \n").expect("blank lines");
        drop(file);
        let resumed = AuditLog::new(&path);
        resumed
            .record("run.finish", "nmap", "succeeded")
            .expect("append");
        let verified = resumed.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 3);
        assert_eq!(verified.legacy, 0);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_missing_final_newline_is_repaired_before_the_next_record() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-newline"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        log.record("scope.allow", "10.0.0.5", "allowed")
            .expect("first");
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.trim_end_matches('\n')).expect("drop newline");
        let resumed = AuditLog::new(&path);
        resumed
            .record("run.start", "nmap", "running")
            .expect("append");
        let verified = resumed.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 2);
        assert_eq!(verified.legacy, 0);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_legacy_line_without_a_final_newline_is_separated() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-legacy-noeol"));
        let path = dir.join("audit.log");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(
            &path,
            "{\"at\":\"2026-01-01T00:00:00Z\",\"action\":\"scope.check\",\"detail\":\"x\",\"outcome\":\"allowed\"}",
        )
        .expect("legacy line without newline");
        let log = AuditLog::new(&path);
        log.record("run.start", "nmap", "running").expect("append");
        let verified = log.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 2);
        assert_eq!(verified.legacy, 1);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn a_final_record_larger_than_the_tail_window_is_adopted() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-long"));
        let path = dir.join("audit.log");
        let log = AuditLog::new(&path);
        let long = "x".repeat(TAIL_WINDOW as usize + 1024);
        log.record("scope.check", &long, "allowed")
            .expect("long record");
        let resumed = AuditLog::new(&path);
        resumed
            .record("run.start", "nmap", "running")
            .expect("append");
        let verified = resumed.verify().expect("verify");
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.records, 2);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn an_empty_log_verifies_as_valid() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-audit-empty"));
        let log = AuditLog::new(dir.join("missing.jsonl"));
        let verified = log.verify().expect("verify");
        assert!(verified.valid);
        assert_eq!(verified.records, 0);
    }
}
