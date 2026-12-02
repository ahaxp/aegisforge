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
pub const SCHEMA_VERSION: u32 = 1;

/// Schema history. Append an entry whenever [`SCHEMA_VERSION`] changes; the
/// migration runner refuses to open a store written by a newer build.
pub const SCHEMA_HISTORY: &[(u32, &str)] = &[(
    1,
    "runs, assets, services, findings, artifacts and meta tables",
)];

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
