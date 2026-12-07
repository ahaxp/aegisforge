//! Store layout.
//!
//! The findings store is an embedded, transactional key/value engine. Each
//! table maps a stable key to a JSON document from `aegis-core`'s domain
//! model, which keeps the persisted shape readable with any text editor and
//! makes schema migrations explicit instead of implicit.
//!
//! Records are written one document per key: `runs/<run id>`,
//! `assets/<kind>:<value>`, `findings/<finding id>`, and so on. Lists are
//! produced by scanning the table, which is fine at engagement scale (tens of
//! thousands of rows) and keeps the layer dependency-free.

use redb::TableDefinition;

/// Version written to the `meta` table on first open.
///
/// This is the store's `user_version`: [`crate::Store::open`] applies every
/// step above the version it finds and refuses a store written by a newer
/// build instead of guessing at its shape.
pub const SCHEMA_VERSION: u32 = 4;

/// Schema history. Append an entry whenever [`SCHEMA_VERSION`] changes; the
/// migration runner refuses to open a store written by a newer build.
pub const SCHEMA_HISTORY: &[(u32, &str)] = &[
    (
        1,
        "runs, assets, services, findings, artifacts and meta tables",
    ),
    (
        2,
        "engagements, scope_rules, hosts and packet_flows; the deny side of \
         the scope guard is mirrored into scope_rules",
    ),
    (
        3,
        "workflow_runs and step_runs: DAG progress persisted on every \
         transition, keyed by run id and `run/step`",
    ),
    (
        4,
        "data model v2: finding fingerprints and last_seen, artifact run/mime/\
         redaction columns, engagement and params on workflow runs, and the \
         uniqueness indexes for findings and services",
    ),
];

/// Store metadata: schema version, creation time and engine name.
pub const META: TableDefinition<&str, &str> = TableDefinition::new("meta");

/// One JSON `ToolRun` per tool execution.
pub const RUNS: TableDefinition<&str, &str> = TableDefinition::new("runs");

/// One JSON `Asset` per `kind:value` pair.
pub const ASSETS: TableDefinition<&str, &str> = TableDefinition::new("assets");

/// One JSON `Service` per port observation.
pub const SERVICES: TableDefinition<&str, &str> = TableDefinition::new("services");

/// One JSON `Finding` per observation.
pub const FINDINGS: TableDefinition<&str, &str> = TableDefinition::new("findings");

/// One JSON `Artifact` per captured output file.
pub const ARTIFACTS: TableDefinition<&str, &str> = TableDefinition::new("artifacts");

/// One JSON `Engagement` per project, keyed by engagement id.
pub const ENGAGEMENTS: TableDefinition<&str, &str> = TableDefinition::new("engagements");

/// One JSON `ScopeRule` per rule, keyed by `engagement:rule`.
///
/// This mirrors the engagement file, so a query can explain *why* a target was
/// allowed or denied without re-reading the JSON file.
pub const SCOPE_RULES: TableDefinition<&str, &str> = TableDefinition::new("scope_rules");

/// One JSON `Host` per address, keyed by `engagement:address`.
pub const HOSTS: TableDefinition<&str, &str> = TableDefinition::new("hosts");

/// One JSON `PacketFlow` per 5-tuple, keyed by the deterministic flow id.
pub const PACKET_FLOWS: TableDefinition<&str, &str> = TableDefinition::new("packet_flows");

/// One JSON `WorkflowRun` header per run, keyed by run id.
///
/// The header carries identity and timing; step state lives in `STEP_RUNS`,
/// so a resume reads one small record per step instead of rewriting a list.
pub const WORKFLOW_RUNS: TableDefinition<&str, &str> = TableDefinition::new("workflow_runs");

/// One JSON `StepRun` per step, keyed by `run id/step id`.
pub const STEP_RUNS: TableDefinition<&str, &str> = TableDefinition::new("step_runs");

/// Uniqueness index for findings: `fingerprint -> finding id`.
///
/// This is the engine's `UNIQUE(fingerprint)`: a rescan finds the row it
/// already wrote and updates `last_seen` instead of appending a duplicate.
pub const FINDING_INDEX: TableDefinition<&str, &str> = TableDefinition::new("finding_index");

/// Uniqueness index for services: `asset:port:protocol -> service id`.
///
/// The analogue of `UNIQUE(host_id, port, protocol)`: one row per exposed
/// port, however many scans observe it.
pub const SERVICE_INDEX: TableDefinition<&str, &str> = TableDefinition::new("service_index");
