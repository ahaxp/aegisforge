//! AegisForge core engine.
//!
//! Everything in this crate is deliberately boring and owned: no borrowed
//! lifetimes in public types, no shell execution and no network access.
//!
//! * [`scope`] — deny-by-default target scope guard
//! * [`runner`] — shell-free process execution with timeouts
//! * [`registry`] — declarative YAML tool manifests and safe argv rendering
//! * [`workflow`] — DAG pipelines with deterministic ordering
//! * [`i18n`] — Polish/English message catalog
//! * [`interrupt`] — cooperative Ctrl+C flag read by the runner
//! * [`model`] — shared domain types
//! * [`audit`] — append-only JSONL audit trail
//! * [`privilege`] — declared capabilities and a best-effort probe
//! * [`config`] — `aegis.toml`
//! * [`hash`] — SHA-256 fingerprints for evidence
//!
//! See `docs/ARCHITECTURE.md` for the design rationale.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod audit;
pub mod config;
pub mod error;
pub mod hash;
pub mod i18n;
pub mod interrupt;
pub mod limits;
pub mod model;
pub mod params;
pub mod privilege;
pub mod redact;
pub mod registry;
pub mod runner;
pub mod scope;
pub mod workflow;

/// Platform version, taken from the workspace manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use audit::{AuditLog, AuditVerification};
pub use config::Config;
pub use error::{ConfigError, CoreError, ManifestError, RunnerError, ScopeError, WorkflowError};
pub use hash::{sha256_file, sha256_hex};
pub use i18n::{translate, Lang};
pub use interrupt::Interrupt;
pub use limits::Limiter;
pub use model::{
    new_id, Artifact, Asset, AssetKind, Finding, RunStatus, Service, Severity, ToolRun,
};
pub use params::{ParamKind, ParamScope, ParamSource, ParamSpec};
pub use privilege::{Privilege, PrivilegeStatus};
pub use redact::Redactor;
pub use registry::{
    EmitKind, InstallHints, LocalizedText, OutputFormat, OutputSpec, ParserKind, ParserSpec,
    ParserTier, Placeholder, PlaceholderKind, RiskLevel, ToolManifest, ToolProfile, ToolRegistry,
    MANIFEST_SCHEMA_VERSION,
};
pub use runner::{CommandPlan, RunOutcome, Sandbox};
pub use scope::{
    normalize_domain, validate_target_syntax, AuthorizedTarget, DenialReason, ScopeDecision,
    ScopeGuard, TargetBinding, TargetKind, TargetScope, MAX_TARGET_LEN,
};
pub use workflow::{StepRun, StepState, Workflow, WorkflowRun, WorkflowState, WorkflowStep};
