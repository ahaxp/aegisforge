//! Application context shared by every command.
//!
//! Paths in `aegis.toml` are resolved relative to the configuration file's
//! directory, so the tool behaves the same whether it is started from the
//! workspace root or from a subdirectory.

use std::path::PathBuf;

use aegis_core::{AuditLog, Config, Lang, ScopeGuard, TargetScope, ToolRegistry, Workflow};
use aegis_db::Store;

use crate::error::CliError;

/// Loaded configuration plus resolved paths.
#[derive(Debug)]
pub struct App {
    pub config: Config,
    pub lang: Lang,
    pub root: PathBuf,
    pub config_path: PathBuf,
}

impl App {
    /// Loads configuration (falling back to defaults) and the language override.
    pub fn load(config_path: PathBuf, lang: Option<String>) -> Result<Self, CliError> {
        let root = match config_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // Absolute, native separators: child tools receive clean paths on
        // Windows (a mixed `dir/sub\file` path breaks cmd built-ins).
        let root = std::path::absolute(&root).unwrap_or(root);
        let config = if config_path.is_file() {
            Config::load(&config_path)?
        } else {
            Config::default()
        };
        let language = match lang {
            Some(raw) => Lang::parse(&raw).ok_or_else(|| {
                CliError::Message(format!(
                    "unknown language {raw:?}; use `pl`, `en` or `pl-en`"
                ))
            })?,
            None => config.language,
        };
        Ok(App {
            config,
            lang: language,
            root,
            config_path,
        })
    }

    /// Translates a catalog key into the active language.
    pub fn t(&self, key: &'static str) -> &'static str {
        aegis_core::translate(self.lang, key)
    }

    /// Resolves a path relative to the configuration directory.
    pub fn resolve(&self, value: &str) -> PathBuf {
        self.absolute(PathBuf::from(value))
    }

    /// Resolves an already-built relative path.
    pub fn absolute(&self, path: PathBuf) -> PathBuf {
        if path.is_absolute() {
            path
        } else {
            self.root.join(path)
        }
    }

    /// Directory that holds per-run evidence.
    pub fn runs_dir(&self) -> PathBuf {
        self.absolute(self.config.runs_dir())
    }

    /// Directory that holds generated reports.
    pub fn reports_dir(&self) -> PathBuf {
        self.resolve(&self.config.reports_dir)
    }

    /// Loads every tool manifest.
    pub fn registry(&self) -> Result<ToolRegistry, CliError> {
        Ok(ToolRegistry::load_dir(
            &self.resolve(&self.config.manifests_dir),
        )?)
    }

    /// Loads every workflow manifest.
    pub fn workflows(&self) -> Result<std::collections::BTreeMap<String, Workflow>, CliError> {
        Ok(Workflow::load_dir(
            &self.resolve(&self.config.workflows_dir),
        )?)
    }

    /// Loads and compiles the engagement scope.
    pub fn scope(&self) -> Result<ScopeGuard, CliError> {
        let path = self.resolve(&self.config.scope_path);
        if !path.is_file() {
            return Err(CliError::Message(format!(
                "no engagement scope at {} — run `aegis init` and edit the file",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?;
        let scope: TargetScope = serde_json::from_str(&text).map_err(|source| CliError::Json {
            path: path.clone(),
            source,
        })?;
        Ok(ScopeGuard::new(scope)?)
    }

    /// Opens the findings store.
    pub fn store(&self) -> Result<Store, CliError> {
        Ok(Store::open(self.resolve(&self.config.db_path))?)
    }

    /// Opens the append-only audit log.
    pub fn audit(&self) -> AuditLog {
        AuditLog::new(self.absolute(self.config.audit_file()))
    }
}
