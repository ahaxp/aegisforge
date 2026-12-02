//! Append-only audit log in JSON-lines format.
//!
//! Every scope decision and every process launch is recorded with a UTC
//! timestamp. The file is plain text so an engagement can be reviewed without
//! the tool, and it is opened in append mode so a crash cannot rewrite
//! history.

use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::error::CoreError;

#[derive(Serialize)]
struct AuditRecord<'a> {
    at: DateTime<Utc>,
    action: &'a str,
    detail: &'a str,
    outcome: &'a str,
}

/// A JSONL audit trail on disk.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    /// Points the log at a file; the file is created on first write.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        AuditLog { path: path.into() }
    }

    /// Where records are written.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one record.
    pub fn record(&self, action: &str, detail: &str, outcome: &str) -> Result<(), CoreError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| CoreError::Write {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let record = AuditRecord {
            at: Utc::now(),
            action,
            detail,
            outcome,
        };
        let mut line = serde_json::to_string(&record).map_err(|source| CoreError::Json {
            context: "audit record".to_string(),
            source,
        })?;
        line.push('\n');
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
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_one_json_object_per_line() {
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
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
