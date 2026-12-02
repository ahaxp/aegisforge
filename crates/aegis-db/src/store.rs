//! The embedded findings store.
//!
//! [`Store`] is a thin, typed repository over the tables in
//! [`crate::schema`]. It opens (and migrates) the database once and then
//! offers `save_*` / `list_*` methods for the domain model. All writes are
//! transactional: a crash never leaves a half-written run behind.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aegis_core::model::{Artifact, Asset, Finding, Service, Severity, ToolRun};
use chrono::Utc;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::models::{asset_key, Stats};
use crate::schema;

/// Errors raised by the store.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("cannot prepare directory {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot open the store: {0}")]
    Database(#[from] redb::DatabaseError),
    #[error("store transaction failed: {0}")]
    Transaction(#[from] redb::TransactionError),
    #[error("store table failed: {0}")]
    Table(#[from] redb::TableError),
    #[error("store operation failed: {0}")]
    Storage(#[from] redb::StorageError),
    #[error("store commit failed: {0}")]
    Commit(#[from] redb::CommitError),
    #[error("corrupt record in {table}: {source}")]
    Corrupt {
        table: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("store schema v{found} is newer than this build (v{supported})")]
    SchemaTooNew { found: u32, supported: u32 },
}

/// Embedded findings store.
#[derive(Debug)]
pub struct Store {
    db: Database,
    schema_version: u32,
}

impl Store {
    /// Opens (creating if needed) and migrates a store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DbError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| DbError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let db = Database::create(path)?;
        let schema_version = migrate(&db)?;
        Ok(Store { db, schema_version })
    }

    /// Schema version of the open store.
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Records or replaces a tool run.
    pub fn save_run(&self, run: &ToolRun) -> Result<(), DbError> {
        put(&self.db, schema::RUNS, "runs", &run.id, run)
    }

    /// Loads one run by id.
    pub fn get_run(&self, id: &str) -> Result<Option<ToolRun>, DbError> {
        get(&self.db, schema::RUNS, "runs", id)
    }

    /// Lists runs ordered by start time.
    pub fn list_runs(&self) -> Result<Vec<ToolRun>, DbError> {
        let mut runs: Vec<ToolRun> = read_all(&self.db, schema::RUNS, "runs")?;
        runs.sort_by(|left, right| left.started_at.cmp(&right.started_at));
        Ok(runs)
    }

    /// Records an asset under its `kind:value` key.
    pub fn save_asset(&self, asset: &Asset) -> Result<(), DbError> {
        let key = asset_key(asset.kind, &asset.value);
        put(&self.db, schema::ASSETS, "assets", &key, asset)
    }

    /// Records an asset only if this `kind:value` pair is new.
    ///
    /// Returns `true` when the asset was inserted.
    pub fn upsert_asset(&self, asset: &Asset) -> Result<bool, DbError> {
        let key = asset_key(asset.kind, &asset.value);
        if get::<Asset>(&self.db, schema::ASSETS, "assets", &key)?.is_some() {
            return Ok(false);
        }
        put(&self.db, schema::ASSETS, "assets", &key, asset)?;
        Ok(true)
    }

    /// Lists assets ordered by value.
    pub fn list_assets(&self) -> Result<Vec<Asset>, DbError> {
        let mut assets: Vec<Asset> = read_all(&self.db, schema::ASSETS, "assets")?;
        assets.sort_by(|left, right| left.value.cmp(&right.value));
        Ok(assets)
    }

    /// Records a service observation.
    pub fn save_service(&self, service: &Service) -> Result<(), DbError> {
        put(&self.db, schema::SERVICES, "services", &service.id, service)
    }

    /// Lists services ordered by asset and port.
    pub fn list_services(&self) -> Result<Vec<Service>, DbError> {
        let mut services: Vec<Service> = read_all(&self.db, schema::SERVICES, "services")?;
        services.sort_by(|left, right| {
            left.asset
                .cmp(&right.asset)
                .then_with(|| left.port.cmp(&right.port))
        });
        Ok(services)
    }

    /// Records a finding.
    pub fn save_finding(&self, finding: &Finding) -> Result<(), DbError> {
        put(&self.db, schema::FINDINGS, "findings", &finding.id, finding)
    }

    /// Lists findings, most severe first, then newest first.
    pub fn list_findings(&self) -> Result<Vec<Finding>, DbError> {
        let mut findings: Vec<Finding> = read_all(&self.db, schema::FINDINGS, "findings")?;
        findings.sort_by(|left, right| {
            right
                .severity
                .rank()
                .cmp(&left.severity.rank())
                .then_with(|| right.created_at.cmp(&left.created_at))
        });
        Ok(findings)
    }

    /// Records a captured artifact.
    pub fn save_artifact(&self, artifact: &Artifact) -> Result<(), DbError> {
        put(
            &self.db,
            schema::ARTIFACTS,
            "artifacts",
            &artifact.id,
            artifact,
        )
    }

    /// Lists artifacts ordered by creation time.
    pub fn list_artifacts(&self) -> Result<Vec<Artifact>, DbError> {
        let mut artifacts: Vec<Artifact> = read_all(&self.db, schema::ARTIFACTS, "artifacts")?;
        artifacts.sort_by(|left, right| left.created_at.cmp(&right.created_at));
        Ok(artifacts)
    }

    /// Aggregates every table into one [`Stats`] snapshot.
    pub fn stats(&self) -> Result<Stats, DbError> {
        let findings = self.list_findings()?;
        let mut by_severity: BTreeMap<String, usize> = Severity::ALL
            .iter()
            .map(|severity| (severity.as_str().to_string(), 0))
            .collect();
        for finding in &findings {
            *by_severity
                .entry(finding.severity.as_str().to_string())
                .or_insert(0) += 1;
        }
        Ok(Stats {
            runs: self.list_runs()?.len(),
            assets: self.list_assets()?.len(),
            services: self.list_services()?.len(),
            artifacts: self.list_artifacts()?.len(),
            findings: findings.len(),
            by_severity,
        })
    }
}

fn migrate(db: &Database) -> Result<u32, DbError> {
    let found = match read_meta(db, "schema_version")? {
        Some(value) => value.parse::<u32>().unwrap_or(0),
        None => 0,
    };
    if found > schema::SCHEMA_VERSION {
        return Err(DbError::SchemaTooNew {
            found,
            supported: schema::SCHEMA_VERSION,
        });
    }
    if found < schema::SCHEMA_VERSION {
        let version = schema::SCHEMA_VERSION.to_string();
        let created = Utc::now().to_rfc3339();
        let transaction = db.begin_write()?;
        {
            let mut meta = transaction.open_table(schema::META)?;
            meta.insert("schema_version", version.as_str())?;
            meta.insert("engine", "redb")?;
            if found == 0 {
                meta.insert("created_at", created.as_str())?;
            }
        }
        transaction.commit()?;
    }
    Ok(schema::SCHEMA_VERSION)
}

fn read_meta(db: &Database, key: &str) -> Result<Option<String>, DbError> {
    let transaction = db.begin_read()?;
    let table = match transaction.open_table(schema::META) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let value = table.get(key)?.map(|value| value.value().to_string());
    Ok(value)
}

fn put<T: Serialize>(
    db: &Database,
    table: TableDefinition<&str, &str>,
    name: &'static str,
    key: &str,
    value: &T,
) -> Result<(), DbError> {
    let json = serde_json::to_string(value).map_err(|source| DbError::Corrupt {
        table: name,
        source,
    })?;
    let transaction = db.begin_write()?;
    {
        let mut writer = transaction.open_table(table)?;
        writer.insert(key, json.as_str())?;
    }
    transaction.commit()?;
    Ok(())
}

fn get<T: DeserializeOwned>(
    db: &Database,
    table: TableDefinition<&str, &str>,
    name: &'static str,
    key: &str,
) -> Result<Option<T>, DbError> {
    let transaction = db.begin_read()?;
    let table = match transaction.open_table(table) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(value) = table.get(key)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_str(value.value()).map_err(|source| DbError::Corrupt {
        table: name,
        source,
    })?;
    Ok(Some(parsed))
}

fn read_all<T: DeserializeOwned>(
    db: &Database,
    definition: TableDefinition<&str, &str>,
    name: &'static str,
) -> Result<Vec<T>, DbError> {
    let transaction = db.begin_read()?;
    let table = match transaction.open_table(definition) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut values = Vec::new();
    for entry in table.iter()? {
        let (_, value) = entry?;
        let parsed = serde_json::from_str(value.value()).map_err(|source| DbError::Corrupt {
            table: name,
            source,
        })?;
        values.push(parsed);
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use aegis_core::model::{new_id, AssetKind, RunStatus};
    use chrono::Duration;

    use super::*;

    struct TempStore {
        store: Option<Store>,
        path: PathBuf,
    }

    impl TempStore {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(new_id("aegis-store-test"))
                .with_extension("redb");
            let store = Store::open(&path).expect("open store");
            TempStore {
                store: Some(store),
                path,
            }
        }

        fn store(&self) -> &Store {
            self.store.as_ref().expect("store is open")
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn close(&mut self) {
            self.store.take();
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            // Close the database handle before deleting the file on Windows.
            self.store.take();
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn finding(title: &str, severity: Severity) -> Finding {
        Finding::new(title, severity, "nuclei-scan", "https://example.com")
            .with_description("test finding")
    }

    #[test]
    fn schema_is_created_and_versioned() {
        let temp = TempStore::new();
        assert_eq!(temp.store().schema_version(), schema::SCHEMA_VERSION);
    }

    #[test]
    fn runs_round_trip_and_reopen() {
        let mut temp = TempStore::new();
        let mut run = ToolRun::planned("nmap-top1000", "192.0.2.10").with_command("nmap -sT");
        run.mark_running();
        run.finish(RunStatus::Succeeded, Some(0), None);
        temp.store().save_run(&run).expect("save");
        assert_eq!(
            temp.store()
                .get_run(&run.id)
                .expect("get")
                .map(|item| item.id),
            Some(run.id.clone())
        );
        assert_eq!(temp.store().list_runs().expect("list").len(), 1);

        temp.close();
        {
            let reopened = Store::open(temp.path()).expect("reopen");
            assert_eq!(reopened.list_runs().expect("list").len(), 1);
        }
    }

    #[test]
    fn assets_are_deduplicated_by_kind_and_value() {
        let temp = TempStore::new();
        let first = Asset::new(AssetKind::Url, "HTTPS://Example.com", "httpx-probe");
        let second = Asset::new(AssetKind::Url, "https://example.com", "nuclei-scan");
        assert!(temp.store().upsert_asset(&first).expect("first"));
        assert!(!temp.store().upsert_asset(&second).expect("second"));
        assert_eq!(temp.store().list_assets().expect("list").len(), 1);
    }

    #[test]
    fn findings_are_sorted_by_severity() {
        let temp = TempStore::new();
        temp.store()
            .save_finding(&finding("info", Severity::Info))
            .expect("info");
        temp.store()
            .save_finding(&finding("critical", Severity::Critical))
            .expect("critical");
        let ordered = temp.store().list_findings().expect("list");
        assert_eq!(ordered[0].severity, Severity::Critical);
        assert_eq!(ordered[1].severity, Severity::Info);
    }

    #[test]
    fn services_and_artifacts_round_trip() {
        let temp = TempStore::new();
        let mut service = Service::new("192.0.2.10", 443, "tcp");
        service.name = Some("https".to_string());
        service.product = Some("nginx".to_string());
        temp.store().save_service(&service).expect("service");
        assert_eq!(temp.store().list_services().expect("list").len(), 1);

        let artifact = Artifact::new(
            "nmap-xml",
            "data/runs/x/nmap.xml",
            42,
            "abc",
            "nmap-top1000",
        );
        temp.store().save_artifact(&artifact).expect("artifact");
        assert_eq!(temp.store().list_artifacts().expect("list").len(), 1);
    }

    #[test]
    fn stats_aggregate_every_table() {
        let temp = TempStore::new();
        temp.store()
            .save_finding(&finding("medium", Severity::Medium))
            .expect("finding");
        temp.store()
            .upsert_asset(&Asset::new(AssetKind::Ip, "192.0.2.10", "nmap"))
            .expect("asset");
        let stats = temp.store().stats().expect("stats");
        assert_eq!(stats.findings, 1);
        assert_eq!(stats.assets, 1);
        assert_eq!(stats.by_severity.get("medium"), Some(&1));
        assert_eq!(stats.by_severity.get("critical"), Some(&0));
        assert_eq!(stats.high_or_critical(), 0);
        assert_eq!(stats.total_records(), 2);
    }

    #[test]
    fn runs_sort_by_start_time() {
        let temp = TempStore::new();
        let mut older = ToolRun::planned("nmap", "192.0.2.10");
        older.started_at = Some(Utc::now() - Duration::minutes(5));
        let mut newer = ToolRun::planned("httpx", "192.0.2.10");
        newer.started_at = Some(Utc::now());
        temp.store().save_run(&newer).expect("newer");
        temp.store().save_run(&older).expect("older");
        let ordered = temp.store().list_runs().expect("list");
        assert_eq!(ordered[0].tool_id, "nmap");
    }
}
