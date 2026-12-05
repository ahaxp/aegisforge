//! Credential redaction for captured tool output.
//!
//! A tool that echoes its own token would otherwise persist it in
//! `data/runs/<id>/stdout.txt`, `stderr.txt`, the artifact and the parsed
//! findings. [`Redactor`] combines two safety nets before the engine writes or
//! parses anything:
//!
//! * the values of environment variables whose names look like credentials;
//! * structural patterns such as `Authorization` headers, `Cookie` headers,
//!   `token=...` / `"password": "..."` assignments, URL userinfo and common
//!   token formats.
//!
//! This is a safety net, not a vault: keys that live only in a tool's own
//! config file are that tool's responsibility.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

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
    /// exact environment values are substituted on bytes and the rest is never
    /// re-encoded. Structural patterns need text and are applied when the
    /// capture is valid UTF-8, which covers normal scanner output.
    pub fn bytes(&self, value: &[u8]) -> Vec<u8> {
        let mut redacted = value.to_vec();
        for secret in &self.secrets {
            redacted = replace_bytes(&redacted, secret.as_bytes(), REDACTED.as_bytes());
        }
        let Ok(text) = std::str::from_utf8(&redacted) else {
            return redacted;
        };
        let mut text = text.to_string();
        for (pattern, replacement) in patterns() {
            text = pattern.replace_all(&text, *replacement).into_owned();
        }
        text.into_bytes()
    }
}

/// Whether a literal value matches a structural credential pattern.
///
/// Used at manifest load time: an argument template that contains a real
/// token cannot be passed through a placeholder, so the only safe answer is to
/// refuse the manifest instead of persisting the token in `command_argv`.
pub fn looks_like_secret(value: &str) -> bool {
    patterns()
        .iter()
        .any(|(pattern, _)| pattern.is_match(value))
}

/// Compiled structural patterns, built once per process.
fn patterns() -> &'static [(Regex, &'static str)] {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        const SOURCES: [(&str, &str); 7] = [
            // Authorization: Bearer/Basic/Digest/Token <credential>
            (
                r#"(?i)(authorization["']?\s*:\s*["']?)(?:bearer|basic|digest|token)\s+[^"',;}\s\[]+"#,
                "${1}[REDACTED]",
            ),
            // Authorization: <raw credential>
            (
                r#"(?i)(authorization["']?\s*:\s*["']?)[^"',;}\s\[]+"#,
                "${1}[REDACTED]",
            ),
            // Cookie: ... and Set-Cookie: ...
            (
                r#"(?i)((?:set-)?cookie["']?\s*:\s*["']?)[^"'\r\n\[]+"#,
                "${1}[REDACTED]",
            ),
            // token=..., "password": "...", api_key: ...
            (
                r#"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret|token|session[_-]?id)(["']?)(\s*[=:]\s*)(["']?)[^"'\s&;,\]\}\[]+"#,
                "${1}${2}${3}${4}[REDACTED]",
            ),
            // scheme://user:password@host
            (
                r#"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"#,
                "${1}[REDACTED]@",
            ),
            // Standalone bearer tokens.
            (
                r#"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"#,
                "Bearer [REDACTED]",
            ),
            // Well-known token shapes: GitHub, Slack, OpenAI, AWS and JWTs.
            (
                r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}=*)",
                "[REDACTED]",
            ),
        ];
        SOURCES
            .iter()
            .filter_map(|(source, replacement)| {
                Regex::new(source)
                    .ok()
                    .map(|regex| (regex, *replacement))
            })
            .collect()
    })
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

    #[test]
    fn authorization_and_cookie_headers_are_redacted() {
        let redactor = Redactor::default();
        let text = redactor.text(
            "Authorization: Bearer abc123\nCookie: session=xyz; theme=dark\nSet-Cookie: sid=1; HttpOnly",
        );
        assert!(
            text.contains("Authorization: [REDACTED]"),
            "authorization leaked: {text}"
        );
        assert!(text.contains("Cookie: [REDACTED]"), "cookie leaked: {text}");
        assert!(
            text.contains("Set-Cookie: [REDACTED]"),
            "set-cookie leaked: {text}"
        );
        assert!(!text.contains("abc123"));
        assert!(!text.contains("session=xyz"));
    }

    #[test]
    fn assignments_and_json_fields_are_redacted() {
        let redactor = Redactor::default();
        let text = redactor
            .text(r#"GET /?access_token=abc123&page=2 {"password": "hunter2", "api_key":"k-999"}"#);
        assert!(text.contains("access_token=[REDACTED]&page=2"), "{text}");
        assert!(text.contains(r#""password": "[REDACTED]""#), "{text}");
        assert!(text.contains(r#""api_key":"[REDACTED]""#), "{text}");
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("abc123"));
    }

    #[test]
    fn url_userinfo_and_known_tokens_are_redacted() {
        let redactor = Redactor::default();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let text = redactor.text(&format!(
            "https://admin:hunter2@example.com/login ghp_abcdefghijklmnopqrstuvwxyz0123456789 {jwt}"
        ));
        assert!(
            text.contains("https://[REDACTED]@example.com/login"),
            "{text}"
        );
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("ghp_"));
        assert!(!text.contains("eyJhbGci"));
        assert!(text.contains(REDACTED));
    }

    #[test]
    fn redaction_is_idempotent() {
        let redactor = Redactor::default();
        let once = redactor.text("token=abc123&Authorization: Bearer xyz");
        let twice = redactor.text(&once);
        assert_eq!(once, twice);
    }

    #[test]
    fn detects_literal_credentials_but_not_normal_arguments() {
        assert!(looks_like_secret("Authorization: Bearer abc123"));
        assert!(looks_like_secret("token=abc123"));
        assert!(looks_like_secret("https://user:pass@example.com"));
        assert!(looks_like_secret(
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
        ));
        assert!(!looks_like_secret("-oX"));
        assert!(!looks_like_secret("{target}"));
        assert!(!looks_like_secret("--top-ports"));
    }
}
