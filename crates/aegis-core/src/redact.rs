//! Credential redaction for captured tool output.
//!
//! A tool that echoes its own token would otherwise persist it in
//! `data/runs/<id>/stdout.txt`, `stderr.txt`, the artifact and the parsed
//! findings. [`Redactor`] replaces the values of environment variables whose
//! names look like credentials before the engine writes or parses anything.
//!
//! This is a safety net, not a vault: it only catches values that the
//! operator exported into the environment. Keys that live in a tool's own
//! config file are that tool's responsibility.

use std::collections::BTreeSet;

/// Replacement written in place of a secret.
pub const REDACTED: &str = "[REDACTED]";

/// Values shorter than this are not treated as secrets: `true`, `1` or a
/// boolean switch would redact unrelated words in the output.
const MIN_SECRET_LEN: usize = 8;

/// Values of credential-like environment variables, longest first.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    /// Reads credential-like values from the environment.
    ///
    /// A name such as `SHODAN_API_KEY`, `GITHUB_TOKEN` or
    /// `NUCLEI_PASSWORD` marks its value; `PATH` or `HOME` does not.
    pub fn from_env() -> Self {
        let mut secrets = BTreeSet::new();
        for (name, value) in std::env::vars() {
            if !secret_name(&name) {
                continue;
            }
            let value = value.trim().to_string();
            if value.len() >= MIN_SECRET_LEN {
                secrets.insert(value);
            }
        }
        Redactor::new(secrets)
    }

    /// Builds a redactor from explicit values, ignoring short ones.
    pub fn new(secrets: impl IntoIterator<Item = String>) -> Self {
        let mut secrets: Vec<String> = secrets
            .into_iter()
            .filter(|secret| secret.len() >= MIN_SECRET_LEN)
            .collect();
        secrets.sort_by(|left, right| right.len().cmp(&left.len()).then(left.cmp(right)));
        secrets.dedup();
        Redactor { secrets }
    }

    /// Whether no credential-looking value is set.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Replaces every secret in a text value.
    pub fn text(&self, value: &str) -> String {
        String::from_utf8_lossy(&self.bytes(value.as_bytes())).into_owned()
    }

    /// Replaces every secret in raw bytes.
    ///
    /// Output is not always valid UTF-8 (a tool may emit a binary blob), so
    /// the substitution works on bytes and never re-encodes the rest.
    pub fn bytes(&self, value: &[u8]) -> Vec<u8> {
        let mut redacted = value.to_vec();
        for secret in &self.secrets {
            redacted = replace_bytes(&redacted, secret.as_bytes(), REDACTED.as_bytes());
        }
        redacted
    }
}

fn secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const MARKERS: [&str; 6] = [
        "_KEY",
        "_TOKEN",
        "_SECRET",
        "_PASSWORD",
        "_PASSWD",
        "_CREDENTIAL",
    ];
    MARKERS.iter().any(|marker| upper.contains(marker))
}

fn replace_bytes(value: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || value.len() < needle.len() {
        return value.to_vec();
    }
    let mut result = Vec::with_capacity(value.len());
    let mut index = 0;
    while index < value.len() {
        if value[index..].starts_with(needle) {
            result.extend_from_slice(replacement);
            index += needle.len();
        } else {
            result.push(value[index]);
            index += 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_the_exported_value() {
        let redactor = Redactor::new(vec!["s3cr3t-token-value".to_string()]);
        let text = redactor.text("GET /?token=s3cr3t-token-value HTTP/1.1");
        assert_eq!(text, "GET /?token=[REDACTED] HTTP/1.1");
    }

    #[test]
    fn ignores_short_values_and_does_not_re_encode() {
        let redactor = Redactor::new(vec!["true".to_string()]);
        assert!(redactor.is_empty());
        let redactor = Redactor::new(vec!["long-enough-secret".to_string()]);
        let bytes = redactor.bytes(b"\xff\xfelong-enough-secret\x00");
        assert_eq!(bytes, b"\xff\xfe[REDACTED]\x00");
    }

    #[test]
    fn longer_secrets_win_over_their_own_prefixes() {
        let redactor = Redactor::new(vec!["abcdefgh".to_string(), "abcdefgh-longer".to_string()]);
        assert_eq!(redactor.text("abcdefgh-longer"), "[REDACTED]");
    }
}
