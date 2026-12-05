//! Error types for the core engine.
//!
//! Every module owns a focused error enum; [`CoreError`] aggregates them so
//! the CLI can use a single `Result` while still matching on details.

use std::path::PathBuf;

use thiserror::Error;

/// Aggregated error for operations that cross module boundaries.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid YAML in {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("cannot serialize {context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Scope(#[from] ScopeError),
    #[error(transparent)]
    Runner(#[from] RunnerError),
    #[error(transparent)]
    Workflow(#[from] WorkflowError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("audit log error: {0}")]
    Audit(String),
}

/// Problems with a tool manifest or with rendering one into an argv vector.
#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("{id}: {message}")]
    Invalid { id: String, message: String },
    #[error("duplicate tool id: {0}")]
    Duplicate(String),
    #[error("unknown tool id: {0}")]
    Unknown(String),
    #[error("placeholder {{{0}}} is not declared in the manifest")]
    UndeclaredPlaceholder(String),
    #[error("placeholder {{{0}}} was never closed with '}}'")]
    UnclosedPlaceholder(String),
    #[error("missing required value for placeholder {{{0}}}")]
    MissingValue(String),
    #[error("value for {{{name}}} is rejected: {reason}")]
    UnsafeValue { name: String, reason: String },
    #[error("placeholder {{{0}}} is declared but never used in args")]
    UnusedPlaceholder(String),
    #[error("tool {id} has no profile named {profile:?} (available: {available})")]
    UnknownProfile {
        id: String,
        profile: String,
        available: String,
    },
    #[error("tool {0} declares several profiles but no default_profile")]
    NoDefaultProfile(String),
    #[error("tool {id}: cannot bind the target ({binding}): {reason}")]
    BindingUnavailable {
        id: String,
        binding: String,
        reason: String,
    },
}

/// Problems while compiling or checking a target scope file.
#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("invalid CIDR {value}: {reason}")]
    InvalidCidr { value: String, reason: String },
    #[error("invalid address {value}: {reason}")]
    InvalidAddress { value: String, reason: String },
    #[error("invalid domain {value}: {reason}")]
    InvalidDomain { value: String, reason: String },
    #[error("invalid target {value}: {reason}")]
    InvalidTarget { value: String, reason: String },
}

/// Problems while validating or executing a command plan.
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("program path is empty")]
    EmptyProgram,
    #[error("program path contains a NUL byte")]
    NulInProgram,
    #[error("argument {index} contains a NUL byte")]
    NulInArgument { index: usize },
    #[error("argument vector is too long ({bytes} bytes, limit {limit})")]
    ArgsTooLong { bytes: usize, limit: usize },
    #[error("cannot start {program}: {source}")]
    Spawn {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot wait for {program}: {source}")]
    Wait {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("sandbox error: {0}")]
    Sandbox(String),
}

/// Problems with a workflow definition.
#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error("{name}: {message}")]
    Invalid { name: String, message: String },
    #[error("{name}: dependency cycle involving step {step}")]
    Cycle { name: String, step: String },
}

/// Problems loading or serializing `aegis.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: PathBuf,
        // Boxed: `toml` errors are over 128 bytes and would otherwise make
        // every `Result<_, ConfigError>` (and every enum wrapping it) huge.
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("cannot serialize configuration: {source}")]
    Serialize {
        #[source]
        source: Box<toml::ser::Error>,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}
