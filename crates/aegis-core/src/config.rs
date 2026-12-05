//! `aegis.toml` — local configuration for one workspace.
//!
//! Paths are relative to the directory the command runs in. The file is
//! intentionally boring: language, storage location, where manifests live,
//! and the default timeout. Per-tool timeouts stay in the manifests.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::i18n::Lang;
use crate::runner::Sandbox;

/// Workspace configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Interface language.
    pub language: Lang,
    /// Embedded findings store file.
    pub db_path: String,
    /// Directory with tool manifests.
    pub manifests_dir: String,
    /// Directory with workflow manifests.
    pub workflows_dir: String,
    /// Engagement scope file (JSON).
    pub scope_path: String,
    /// Directory for run output and logs.
    pub data_dir: String,
    /// Directory for generated reports.
    pub reports_dir: String,
    /// Default timeout for tools that do not set one.
    pub default_timeout_secs: u64,
    /// Hard cap applied to every tool timeout.
    pub max_runtime_secs: u64,
    /// Maximum number of tool processes running at once.
    pub max_concurrency: usize,
    /// Global process starts per second; zero means unlimited.
    pub requests_per_second: u32,
    /// Optional execution sandbox; `off` keeps the direct, shell-free runner.
    pub sandbox: Sandbox,
    /// Lab platform recorded with the engagement (`thm`, `htb`, `local`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Optional allow-list of binaries; empty means "whatever manifests say".
    ///
    /// Enforced before a manifest is rendered, so a reviewed catalog cannot
    /// gain a binary through an unreviewed manifest edit.
    pub allow_binaries: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            language: Lang::Pl,
            db_path: "data/aegis.redb".to_string(),
            manifests_dir: "manifests/tools".to_string(),
            workflows_dir: "manifests/workflows".to_string(),
            scope_path: "scope.json".to_string(),
            data_dir: "data".to_string(),
            reports_dir: "reports".to_string(),
            default_timeout_secs: 600,
            max_runtime_secs: 86_400,
            max_concurrency: 4,
            requests_per_second: 0,
            sandbox: Sandbox::Off,
            platform: None,
            allow_binaries: Vec::new(),
        }
    }
}

impl Config {
    /// Loads and validates a configuration file.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Config = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Serializes the configuration as TOML.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|source| ConfigError::Serialize {
            source: Box::new(source),
        })
    }

    /// Writes the configuration, creating parent directories.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let text = self.to_toml()?;
        std::fs::write(path, text).map_err(|source| ConfigError::Write {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Validates values that serde cannot express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.default_timeout_secs == 0 || self.default_timeout_secs > 86_400 {
            return Err(ConfigError::Invalid(
                "default_timeout_secs must be between 1 and 86400".to_string(),
            ));
        }
        if self.max_runtime_secs == 0 || self.max_runtime_secs > 86_400 {
            return Err(ConfigError::Invalid(
                "max_runtime_secs must be between 1 and 86400".to_string(),
            ));
        }
        if self.max_concurrency == 0 {
            return Err(ConfigError::Invalid(
                "max_concurrency must be at least 1".to_string(),
            ));
        }
        if self.sandbox == Sandbox::Bubblewrap && !cfg!(target_os = "linux") {
            return Err(ConfigError::Invalid(
                "sandbox = \"bubblewrap\" is only available on Linux".to_string(),
            ));
        }
        for binary in &self.allow_binaries {
            let bare = !binary.is_empty()
                && binary.trim() == binary
                && binary
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'));
            if !bare {
                return Err(ConfigError::Invalid(format!(
                    "allow_binaries entry {binary:?} must be a bare binary name (no paths, no separators)"
                )));
            }
        }
        for (name, value) in [
            ("db_path", &self.db_path),
            ("manifests_dir", &self.manifests_dir),
            ("workflows_dir", &self.workflows_dir),
            ("scope_path", &self.scope_path),
            ("data_dir", &self.data_dir),
            ("reports_dir", &self.reports_dir),
        ] {
            if value.trim().is_empty() {
                return Err(ConfigError::Invalid(format!("{name} must not be empty")));
            }
        }
        Ok(())
    }

    /// Whether a manifest binary may run under this configuration.
    ///
    /// An empty allow-list trusts the manifests; otherwise only listed
    /// binaries run and every other manifest is refused.
    pub fn binary_allowed(&self, binary: &str) -> bool {
        self.allow_binaries.is_empty()
            || self
                .allow_binaries
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(binary))
    }

    /// Default tool timeout.
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.default_timeout_secs)
    }

    /// Path to the scope file.
    pub fn scope_file(&self) -> PathBuf {
        PathBuf::from(&self.scope_path)
    }

    /// Path to the findings store.
    pub fn database(&self) -> PathBuf {
        PathBuf::from(&self.db_path)
    }

    /// Path to the run directory.
    pub fn runs_dir(&self) -> PathBuf {
        PathBuf::from(&self.data_dir).join("runs")
    }

    /// Path to the audit log.
    pub fn audit_file(&self) -> PathBuf {
        PathBuf::from(&self.data_dir).join("audit.jsonl")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_round_trip_through_toml() {
        let config = Config::default();
        config.validate().expect("defaults are valid");
        let text = config.to_toml().expect("serialize");
        assert!(text.contains("language = \"pl\""));
        let parsed: Config = toml::from_str(&text).expect("parse");
        assert_eq!(parsed.db_path, config.db_path);
        assert_eq!(parsed.language, Lang::Pl);
    }

    #[test]
    fn rejects_zero_timeout() {
        let config = Config {
            default_timeout_secs: 0,
            ..Config::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn limits_must_be_usable() {
        let mut config = Config::default();
        assert_eq!(config.max_concurrency, 4);
        config.max_concurrency = 0;
        assert!(config.validate().is_err());
        config.max_concurrency = 2;
        config.max_runtime_secs = 0;
        assert!(config.validate().is_err());
        config.max_runtime_secs = 3600;
        config.requests_per_second = 10;
        config.validate().expect("valid limits");
    }

    #[test]
    fn save_creates_parent_directories() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-config-test"));
        let path = dir.join("nested").join("aegis.toml");
        let config = Config::default();
        config.save(&path).expect("save");
        let loaded = Config::load(&path).expect("load");
        assert_eq!(loaded.scope_path, "scope.json");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn an_empty_allow_list_trusts_the_manifests() {
        let mut config = Config::default();
        assert!(config.binary_allowed("nmap"));

        config.allow_binaries = vec!["nmap".to_string()];
        assert!(config.binary_allowed("nmap"));
        assert!(config.binary_allowed("NMAP"));
        assert!(!config.binary_allowed("whois"));
    }

    #[test]
    fn allow_list_rejects_paths_and_separators() {
        let mut config = Config::default();
        for entry in ["/usr/bin/nmap", "..\\nmap", "nmap ", ""] {
            config.allow_binaries = vec![entry.to_string()];
            assert!(
                config.validate().is_err(),
                "entry {entry:?} should be rejected"
            );
        }
        config.allow_binaries = vec!["nmap".to_string(), "nuclei".to_string()];
        config.validate().expect("valid allow-list");
    }

    #[test]
    fn sandbox_is_off_by_default() {
        let config = Config::default();
        assert_eq!(config.sandbox, Sandbox::Off);
        let text = config.to_toml().expect("serialize");
        assert!(text.contains("sandbox = \"off\""));
        let parsed: Config = toml::from_str(&text).expect("parse");
        assert_eq!(parsed.sandbox, Sandbox::Off);
    }

    #[test]
    fn bubblewrap_requires_linux() {
        let config = Config {
            sandbox: Sandbox::Bubblewrap,
            ..Config::default()
        };
        if cfg!(target_os = "linux") {
            config.validate().expect("bubblewrap is available");
        } else {
            let error = config.validate().expect_err("bubblewrap is Linux-only");
            assert!(error.to_string().contains("only available on Linux"));
        }
    }

    #[test]
    fn every_configured_path_must_be_non_empty() {
        for field in [
            "db_path",
            "manifests_dir",
            "workflows_dir",
            "scope_path",
            "data_dir",
            "reports_dir",
        ] {
            let mut config = Config::default();
            match field {
                "db_path" => config.db_path = "  ".to_string(),
                "manifests_dir" => config.manifests_dir = "  ".to_string(),
                "workflows_dir" => config.workflows_dir = "  ".to_string(),
                "scope_path" => config.scope_path = "  ".to_string(),
                "data_dir" => config.data_dir = "  ".to_string(),
                _ => config.reports_dir = "  ".to_string(),
            }
            let error = config.validate().expect_err(field);
            assert!(error.to_string().contains(field), "{field}: {error}");
        }
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let error = toml::from_str::<Config>("nonsense = true").expect_err("must fail");
        assert!(error.to_string().contains("nonsense"));
    }
}
