//! Errors surfaced by the `aegis` binary.

use std::path::PathBuf;

use thiserror::Error;

/// Anything that can go wrong before or during a command.
#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Core(#[from] aegis_core::CoreError),
    #[error(transparent)]
    Config(#[from] aegis_core::ConfigError),
    #[error(transparent)]
    Manifest(#[from] aegis_core::ManifestError),
    #[error(transparent)]
    Scope(#[from] aegis_core::ScopeError),
    #[error(transparent)]
    Runner(#[from] aegis_core::RunnerError),
    #[error(transparent)]
    Workflow(#[from] aegis_core::WorkflowError),
    #[error(transparent)]
    Db(#[from] aegis_db::DbError),
    #[error(transparent)]
    Parse(#[from] aegis_parsers::ParseError),
    #[error("terminal error: {0}")]
    Terminal(#[from] std::io::Error),
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid JSON in {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error("{0}")]
    Message(String),
}
