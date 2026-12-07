//! The embedded findings store.
//!
//! [`Store`] is a thin, typed repository over the tables in
//! [`crate::schema`]. It opens (and migrates) the database once and then
//! offers `save_*` / `list_*` methods for the domain model. All writes are
//! transactional: a crash never leaves a half-written run behind.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aegis_core::model::{
    mime_for_kind, Artifact, Asset, AssetKind, Engagement, Finding, Host, PacketFlow, Platform,
    RuleKind, ScopeRule, Service, Severity, ToolRun,
};
use aegis_core::{StepRun, TargetScope, WorkflowRun};
use chrono::Utc;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::models::{asset_key, service_key, Stats};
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
        runs.sort_by_key(|run| run.started_at);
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

    /// Removes one asset, keyed by its `kind:value` pair.
    ///
    /// Returns whether the row existed. Only `aegis seed --clear` uses this: an
    /// engagement keeps every observation it ever made, so removal has to be
    /// asked for explicitly and by a caller that knows what it wrote.
    pub fn remove_asset(&self, kind: AssetKind, value: &str) -> Result<bool, DbError> {
        remove(&self.db, schema::ASSETS, &asset_key(kind, value))
    }

    /// Lists assets ordered by value.
    pub fn list_assets(&self) -> Result<Vec<Asset>, DbError> {
        let mut assets: Vec<Asset> = read_all(&self.db, schema::ASSETS, "assets")?;
        assets.sort_by(|left, right| left.value.cmp(&right.value));
        Ok(assets)
    }

    /// Records a service observation under its own id.
    pub fn save_service(&self, service: &Service) -> Result<(), DbError> {
        put(&self.db, schema::SERVICES, "services", &service.id, service)
    }

    /// Records a service, or refreshes the row with the same asset, port and
    /// protocol.
    ///
    /// Returns `true` when a new row was inserted. The service keeps its first
    /// id, so a rescan updates the banner and product fields without orphaning
    /// the row a workflow already referenced.
    pub fn upsert_service(&self, service: &Service) -> Result<bool, DbError> {
        let key = service_key(service);
        let transaction = self.db.begin_write()?;
        let inserted = {
            let existing_id = {
                let index = transaction.open_table(schema::SERVICE_INDEX)?;
                let id = index
                    .get(key.as_str())?
                    .map(|value| value.value().to_string());
                id
            };
            match existing_id {
                Some(id) => {
                    let mut stored: Service = {
                        let table = transaction.open_table(schema::SERVICES)?;
                        let found = match table.get(id.as_str())? {
                            Some(value) => Some(decode::<Service>("services", value.value())?),
                            None => None,
                        };
                        found.unwrap_or_else(|| service.clone())
                    };
                    stored.name = service.name.clone();
                    stored.product = service.product.clone();
                    stored.version = service.version.clone();
                    let json = encode("services", &stored)?;
                    let mut table = transaction.open_table(schema::SERVICES)?;
                    table.insert(id.as_str(), json.as_str())?;
                    false
                }
                None => {
                    let json = encode("services", service)?;
                    {
                        let mut table = transaction.open_table(schema::SERVICES)?;
                        table.insert(service.id.as_str(), json.as_str())?;
                    }
                    {
                        let mut index = transaction.open_table(schema::SERVICE_INDEX)?;
                        index.insert(key.as_str(), service.id.as_str())?;
                    }
                    true
                }
            }
        };
        transaction.commit()?;
        Ok(inserted)
    }

    /// Removes one service by id. Returns whether the row existed.
    pub fn remove_service(&self, id: &str) -> Result<bool, DbError> {
        remove(&self.db, schema::SERVICES, id)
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

    /// Records a finding, or refreshes the row with the same fingerprint.
    ///
    /// A rescan of the same target reports the same observation, so the store
    /// updates `last_seen` instead of appending a duplicate. The fingerprint
    /// is computed when the record carries none.
    pub fn save_finding(&self, finding: &Finding) -> Result<(), DbError> {
        self.upsert_finding(finding).map(|_| ())
    }

    /// Records a finding and reports whether it was new.
    pub fn upsert_finding(&self, finding: &Finding) -> Result<bool, DbError> {
        let mut incoming = finding.clone();
        // Recompute rather than trust the value: a caller that edits a field
        // after construction must not create a second row for the same
        // observation.
        incoming.fingerprint = incoming.compute_fingerprint();
        let fingerprint = incoming.fingerprint.clone();
        let transaction = self.db.begin_write()?;
        let inserted = {
            let existing_id = {
                let index = transaction.open_table(schema::FINDING_INDEX)?;
                let id = index
                    .get(fingerprint.as_str())?
                    .map(|value| value.value().to_string());
                id
            };
            match existing_id {
                Some(id) => {
                    let mut stored: Finding = {
                        let table = transaction.open_table(schema::FINDINGS)?;
                        let found = match table.get(id.as_str())? {
                            Some(value) => Some(decode::<Finding>("findings", value.value())?),
                            None => None,
                        };
                        found.unwrap_or_else(|| incoming.clone())
                    };
                    stored.last_seen = Utc::now();
                    let json = encode("findings", &stored)?;
                    let mut table = transaction.open_table(schema::FINDINGS)?;
                    table.insert(id.as_str(), json.as_str())?;
                    false
                }
                None => {
                    let json = encode("findings", &incoming)?;
                    {
                        let mut table = transaction.open_table(schema::FINDINGS)?;
                        table.insert(incoming.id.as_str(), json.as_str())?;
                    }
                    {
                        let mut index = transaction.open_table(schema::FINDING_INDEX)?;
                        index.insert(fingerprint.as_str(), incoming.id.as_str())?;
                    }
                    true
                }
            }
        };
        transaction.commit()?;
        Ok(inserted)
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
        artifacts.sort_by_key(|artifact| artifact.created_at);
        Ok(artifacts)
    }

    /// Records or replaces an engagement.
    pub fn save_engagement(&self, engagement: &Engagement) -> Result<(), DbError> {
        put(
            &self.db,
            schema::ENGAGEMENTS,
            "engagements",
            &engagement.id,
            engagement,
        )
    }

    /// Loads one engagement by id.
    pub fn get_engagement(&self, id: &str) -> Result<Option<Engagement>, DbError> {
        get(&self.db, schema::ENGAGEMENTS, "engagements", id)
    }

    /// Lists engagements ordered by creation time.
    pub fn list_engagements(&self) -> Result<Vec<Engagement>, DbError> {
        let mut engagements: Vec<Engagement> =
            read_all(&self.db, schema::ENGAGEMENTS, "engagements")?;
        engagements.sort_by_key(|engagement| engagement.created_at);
        Ok(engagements)
    }

    /// Mirrors an engagement file into the store: the engagement row plus
    /// one `scope_rules` row per allow and deny rule.
    ///
    /// Returns the number of rules written. Re-running keeps the original
    /// creation time and rewrites rules instead of appending duplicates.
    pub fn sync_scope(
        &self,
        scope: &TargetScope,
        platform: Platform,
        lang: &str,
    ) -> Result<usize, DbError> {
        let created_at = self
            .get_engagement(&scope.engagement)?
            .map(|existing| existing.created_at)
            .unwrap_or_else(Utc::now);
        let engagement = Engagement {
            created_at,
            ..Engagement::new(
                scope.engagement.clone(),
                scope.engagement.clone(),
                platform,
                lang,
            )
        };
        self.save_engagement(&engagement)?;
        let rules = scope_rules_of(scope);
        self.replace_scope_rules(&scope.engagement, &rules)?;
        Ok(rules.len())
    }

    /// Lists the mirrored rules of one engagement, allow before deny.
    pub fn list_scope_rules(&self, engagement: &str) -> Result<Vec<ScopeRule>, DbError> {
        let stored: Vec<ScopeRule> = read_all(&self.db, schema::SCOPE_RULES, "scope_rules")?;
        let mut rules: Vec<ScopeRule> = stored
            .into_iter()
            .filter(|rule| rule.engagement_id == engagement)
            .collect();
        rules.sort_by_key(|rule| (rule.rule_type.as_str(), rule.target.clone()));
        Ok(rules)
    }

    fn replace_scope_rules(&self, engagement: &str, rules: &[ScopeRule]) -> Result<(), DbError> {
        let prefix = format!("{engagement}:");
        let transaction = self.db.begin_write()?;
        {
            let mut table = transaction.open_table(schema::SCOPE_RULES)?;
            let mut stale = Vec::new();
            for entry in table.iter()? {
                let (key, _) = entry?;
                let key = key.value().to_string();
                if key.starts_with(&prefix) {
                    stale.push(key);
                }
            }
            for key in stale {
                table.remove(key.as_str())?;
            }
            for rule in rules {
                let json = serde_json::to_string(rule).map_err(|source| DbError::Corrupt {
                    table: "scope_rules",
                    source,
                })?;
                let key = format!("{prefix}{}", rule.id);
                table.insert(key.as_str(), json.as_str())?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Records a host; an existing row keeps its first observation.
    ///
    /// Returns `true` when the host was inserted.
    pub fn upsert_host(&self, host: &Host) -> Result<bool, DbError> {
        let key = format!("{}:{}", host.engagement_id, host.ip_address);
        if get::<Host>(&self.db, schema::HOSTS, "hosts", &key)?.is_some() {
            return Ok(false);
        }
        put(&self.db, schema::HOSTS, "hosts", &key, host)?;
        Ok(true)
    }

    /// Removes one host by engagement and address.
    ///
    /// Returns whether the row existed.
    pub fn remove_host(&self, engagement: &str, ip: &str) -> Result<bool, DbError> {
        remove(&self.db, schema::HOSTS, &format!("{engagement}:{ip}"))
    }

    /// Lists hosts ordered by engagement and address.
    pub fn list_hosts(&self) -> Result<Vec<Host>, DbError> {
        let mut hosts: Vec<Host> = read_all(&self.db, schema::HOSTS, "hosts")?;
        hosts.sort_by(|left, right| {
            left.engagement_id
                .cmp(&right.engagement_id)
                .then_with(|| left.ip_address.cmp(&right.ip_address))
        });
        Ok(hosts)
    }

    /// Stores a service observation and, when the asset is an address, the
    /// host row that owns it. A later step then queries `services` instead of
    /// copying a port from one tool's output into the next tool's command.
    pub fn record_service(&self, engagement: &str, service: &Service) -> Result<(), DbError> {
        if let Ok(ip) = service.asset.parse::<std::net::IpAddr>() {
            let host = Host::new(engagement, ip.to_string());
            self.upsert_host(&host)?;
        }
        self.upsert_service(service)?;
        Ok(())
    }

    /// Records one flow. The id is deterministic, so re-importing the same
    /// capture rewrites its rows instead of appending a second copy.
    pub fn save_flow(&self, flow: &PacketFlow) -> Result<(), DbError> {
        self.save_flows(std::slice::from_ref(flow)).map(|_| ())
    }

    /// Writes a page of flows in one transaction.
    ///
    /// A capture can yield millions of flows; committing per row would pay
    /// the durability cost millions of times. This is the batched write the
    /// SQLite model spends a transaction on, expressed for redb.
    pub fn save_flows(&self, flows: &[PacketFlow]) -> Result<usize, DbError> {
        if flows.is_empty() {
            return Ok(0);
        }
        let transaction = self.db.begin_write()?;
        {
            let mut table = transaction.open_table(schema::PACKET_FLOWS)?;
            for flow in flows {
                let json = encode("packet_flows", flow)?;
                table.insert(flow.id.as_str(), json.as_str())?;
            }
        }
        transaction.commit()?;
        Ok(flows.len())
    }

    /// Lists flows ordered by capture, destination address and port.
    pub fn list_flows(&self) -> Result<Vec<PacketFlow>, DbError> {
        let mut flows: Vec<PacketFlow> = read_all(&self.db, schema::PACKET_FLOWS, "packet_flows")?;
        flows.sort_by(|left, right| {
            left.pcap_file
                .cmp(&right.pcap_file)
                .then_with(|| left.dst_ip.cmp(&right.dst_ip))
                .then_with(|| left.dst_port.cmp(&right.dst_port))
        });
        Ok(flows)
    }

    /// Services that speak HTTP; the input of the next workflow step.
    pub fn http_services(&self) -> Result<Vec<Service>, DbError> {
        Ok(self
            .list_services()?
            .into_iter()
            .filter(Service::is_http)
            .collect())
    }

    /// HTTP(S) endpoints built from those services, one URL per endpoint.
    pub fn http_endpoints(&self) -> Result<Vec<String>, DbError> {
        let mut endpoints = std::collections::BTreeSet::new();
        for service in self.http_services()? {
            endpoints.insert(service.http_url());
        }
        Ok(endpoints.into_iter().collect())
    }

    /// Records or replaces a workflow run and every step record it carries.
    ///
    /// The header and the step records are written separately: a resume reads
    /// one small document per step, and a status query never has to parse the
    /// evidence file next to the run.
    pub fn save_workflow_run(&self, run: &WorkflowRun) -> Result<(), DbError> {
        let mut header = run.clone();
        let steps = std::mem::take(&mut header.steps);
        put(
            &self.db,
            schema::WORKFLOW_RUNS,
            "workflow_runs",
            &run.id,
            &header,
        )?;
        for (step_id, step) in &steps {
            self.save_step_run(&run.id, step_id, step)?;
        }
        Ok(())
    }

    /// Records one step transition, keyed by `run id/step id`.
    pub fn save_step_run(
        &self,
        run_id: &str,
        step_id: &str,
        step: &StepRun,
    ) -> Result<(), DbError> {
        let key = format!("{run_id}/{step_id}");
        put(&self.db, schema::STEP_RUNS, "step_runs", &key, step)
    }

    /// Loads one step record.
    pub fn get_step_run(&self, run_id: &str, step_id: &str) -> Result<Option<StepRun>, DbError> {
        get(
            &self.db,
            schema::STEP_RUNS,
            "step_runs",
            &format!("{run_id}/{step_id}"),
        )
    }

    /// Loads a run header together with its step records.
    pub fn load_workflow_run(&self, id: &str) -> Result<Option<WorkflowRun>, DbError> {
        let Some(mut run) =
            get::<WorkflowRun>(&self.db, schema::WORKFLOW_RUNS, "workflow_runs", id)?
        else {
            return Ok(None);
        };
        let prefix = format!("{id}/");
        let transaction = self.db.begin_read()?;
        let table = match transaction.open_table(schema::STEP_RUNS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Some(run)),
            Err(error) => return Err(error.into()),
        };
        for entry in table.iter()? {
            let (key, value) = entry?;
            let key = key.value();
            let Some(step_id) = key.strip_prefix(&prefix) else {
                continue;
            };
            let step: StepRun =
                serde_json::from_str(value.value()).map_err(|source| DbError::Corrupt {
                    table: "step_runs",
                    source,
                })?;
            run.steps.insert(step_id.to_string(), step);
        }
        Ok(Some(run))
    }

    /// Lists workflow runs, oldest first, with their step records loaded.
    pub fn list_workflow_runs(&self) -> Result<Vec<WorkflowRun>, DbError> {
        let mut runs: Vec<WorkflowRun> =
            read_all(&self.db, schema::WORKFLOW_RUNS, "workflow_runs")?;
        runs.sort_by_key(|run| run.started_at);
        for run in &mut runs {
            if let Some(loaded) = self.load_workflow_run(&run.id)? {
                *run = loaded;
            }
        }
        Ok(runs)
    }

    /// Newest run of a workflow that never reached its end, for `--resume`.
    pub fn latest_unfinished_workflow_run(
        &self,
        name: &str,
    ) -> Result<Option<WorkflowRun>, DbError> {
        let runs = self.list_workflow_runs()?;
        Ok(runs
            .into_iter()
            .rev()
            .find(|run| run.name == name && run.finished_at.is_none()))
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
            hosts: self.list_hosts()?.len(),
            flows: self.list_flows()?.len(),
            by_severity,
        })
    }
}

/// One step of the schema history.
///
/// redb creates tables lazily, so versions 1–3 only added tables and their
/// documents already deserialize with defaults. Version 4 is the first step
/// with a data transform, which is why the runner keeps a function per
/// version instead of stamping the newest number onto any older store.
struct Migration {
    version: u32,
    apply: fn(&redb::WriteTransaction) -> Result<(), DbError>,
}

/// Steps applied in order on open, once each.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 4,
    apply: backfill_v2_records,
}];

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
    if found == schema::SCHEMA_VERSION {
        return Ok(found);
    }
    let created = Utc::now().to_rfc3339();
    let transaction = db.begin_write()?;
    for migration in MIGRATIONS.iter().filter(|step| step.version > found) {
        (migration.apply)(&transaction)?;
    }
    {
        let mut meta = transaction.open_table(schema::META)?;
        // Record every step that was applied, so a reviewed export can show
        // how an old store reached the current shape.
        for (version, note) in schema::SCHEMA_HISTORY {
            if *version > found {
                meta.insert(format!("migration:{version}").as_str(), *note)?;
            }
        }
        let version = schema::SCHEMA_VERSION.to_string();
        meta.insert("schema_version", version.as_str())?;
        // The SQLite model's `PRAGMA user_version`, mirrored for tools that
        // read the meta table instead of this API.
        meta.insert("user_version", version.as_str())?;
        meta.insert("engine", "redb")?;
        if found == 0 {
            meta.insert("created_at", created.as_str())?;
        }
    }
    transaction.commit()?;
    Ok(schema::SCHEMA_VERSION)
}

/// v4: adds the fields the data model v2 introduced and rebuilds the unique
/// indexes a rescan needs.
fn backfill_v2_records(transaction: &redb::WriteTransaction) -> Result<(), DbError> {
    backfill_findings(transaction)?;
    backfill_artifacts(transaction)?;
    backfill_workflow_runs(transaction)?;
    backfill_service_index(transaction)?;
    Ok(())
}

/// Recomputes fingerprints and gives every old finding a `last_seen`.
fn backfill_findings(transaction: &redb::WriteTransaction) -> Result<(), DbError> {
    let mut updates = Vec::new();
    let mut index = Vec::new();
    for (key, json) in rows(transaction, schema::FINDINGS)? {
        let mut value: serde_json::Value = decode("findings", &json)?;
        let finding: Finding = decode("findings", &json)?;
        let mut fingerprint = finding.fingerprint.clone();
        if fingerprint.is_empty() {
            fingerprint = finding.compute_fingerprint();
            value["fingerprint"] = serde_json::Value::String(fingerprint.clone());
        }
        if value.get("last_seen").is_none() {
            let created =
                serde_json::to_value(finding.created_at).map_err(|source| DbError::Corrupt {
                    table: "findings",
                    source,
                })?;
            value["last_seen"] = created;
        }
        updates.push((
            key.clone(),
            serde_json::to_string(&value).map_err(|source| DbError::Corrupt {
                table: "findings",
                source,
            })?,
        ));
        index.push((fingerprint, key));
    }
    if updates.is_empty() {
        return Ok(());
    }
    {
        let mut table = transaction.open_table(schema::FINDINGS)?;
        for (key, json) in updates {
            table.insert(key.as_str(), json.as_str())?;
        }
    }
    {
        let mut table = transaction.open_table(schema::FINDING_INDEX)?;
        for (fingerprint, id) in index {
            table.insert(fingerprint.as_str(), id.as_str())?;
        }
    }
    Ok(())
}

/// Adds the run link, media type and redaction flag to stored artifacts.
fn backfill_artifacts(transaction: &redb::WriteTransaction) -> Result<(), DbError> {
    let mut updates = Vec::new();
    for (key, json) in rows(transaction, schema::ARTIFACTS)? {
        let mut value: serde_json::Value = decode("artifacts", &json)?;
        if value.get("mime").is_none() {
            let kind = value
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            value["mime"] = serde_json::Value::String(mime_for_kind(kind).to_string());
        }
        if value.get("redacted").is_none() {
            value["redacted"] = serde_json::Value::Bool(false);
        }
        if value.get("execution_run_id").is_none() {
            value["execution_run_id"] = serde_json::Value::Null;
        }
        updates.push((key, value));
    }
    if updates.is_empty() {
        return Ok(());
    }
    let mut table = transaction.open_table(schema::ARTIFACTS)?;
    for (key, value) in updates {
        let json = serde_json::to_string(&value).map_err(|source| DbError::Corrupt {
            table: "artifacts",
            source,
        })?;
        table.insert(key.as_str(), json.as_str())?;
    }
    Ok(())
}

/// Gives an old workflow run its explicit `workflow_id` and empty params.
fn backfill_workflow_runs(transaction: &redb::WriteTransaction) -> Result<(), DbError> {
    let mut updates = Vec::new();
    for (key, json) in rows(transaction, schema::WORKFLOW_RUNS)? {
        let mut value: serde_json::Value = decode("workflow_runs", &json)?;
        if value.get("workflow_id").is_none() {
            let name = value
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            value["workflow_id"] = serde_json::Value::String(name);
        }
        if value.get("params").is_none() {
            value["params"] = serde_json::json!({});
        }
        updates.push((key, value));
    }
    if updates.is_empty() {
        return Ok(());
    }
    let mut table = transaction.open_table(schema::WORKFLOW_RUNS)?;
    for (key, value) in updates {
        let json = serde_json::to_string(&value).map_err(|source| DbError::Corrupt {
            table: "workflow_runs",
            source,
        })?;
        table.insert(key.as_str(), json.as_str())?;
    }
    Ok(())
}

/// Builds the service uniqueness index from rows written before v4.
fn backfill_service_index(transaction: &redb::WriteTransaction) -> Result<(), DbError> {
    let mut entries = Vec::new();
    for (key, json) in rows(transaction, schema::SERVICES)? {
        let service: Service = decode("services", &json)?;
        entries.push((service_key(&service), key));
    }
    if entries.is_empty() {
        return Ok(());
    }
    let mut table = transaction.open_table(schema::SERVICE_INDEX)?;
    for (service_key, id) in entries {
        if table.get(service_key.as_str())?.is_none() {
            table.insert(service_key.as_str(), id.as_str())?;
        }
    }
    Ok(())
}

fn rows(
    transaction: &redb::WriteTransaction,
    definition: TableDefinition<&str, &str>,
) -> Result<Vec<(String, String)>, DbError> {
    let table = transaction.open_table(definition)?;
    let mut rows = Vec::new();
    for entry in table.iter()? {
        let (key, value) = entry?;
        rows.push((key.value().to_string(), value.value().to_string()));
    }
    Ok(rows)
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

fn encode<T: Serialize>(name: &'static str, value: &T) -> Result<String, DbError> {
    serde_json::to_string(value).map_err(|source| DbError::Corrupt {
        table: name,
        source,
    })
}

fn decode<T: DeserializeOwned>(name: &'static str, json: &str) -> Result<T, DbError> {
    serde_json::from_str(json).map_err(|source| DbError::Corrupt {
        table: name,
        source,
    })
}

fn put<T: Serialize>(
    db: &Database,
    table: TableDefinition<&str, &str>,
    name: &'static str,
    key: &str,
    value: &T,
) -> Result<(), DbError> {
    let json = encode(name, value)?;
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

/// Flattens an engagement file into the rows of the `scope_rules` table.
fn scope_rules_of(scope: &TargetScope) -> Vec<ScopeRule> {
    let mut rules = Vec::new();
    for net in &scope.cidrs {
        rules.push(ScopeRule::new(
            &scope.engagement,
            RuleKind::Allow,
            format!("cidr:{net}"),
            scope.expires_at,
        ));
    }
    for ip in &scope.ips {
        rules.push(ScopeRule::new(
            &scope.engagement,
            RuleKind::Allow,
            format!("ip:{ip}"),
            scope.expires_at,
        ));
    }
    for domain in &scope.domains {
        rules.push(ScopeRule::new(
            &scope.engagement,
            RuleKind::Allow,
            format!("domain:{domain}"),
            scope.expires_at,
        ));
    }
    for net in &scope.deny_cidrs {
        rules.push(ScopeRule::new(
            &scope.engagement,
            RuleKind::Deny,
            format!("cidr:{net}"),
            scope.expires_at,
        ));
    }
    for ip in &scope.deny_ips {
        rules.push(ScopeRule::new(
            &scope.engagement,
            RuleKind::Deny,
            format!("ip:{ip}"),
            scope.expires_at,
        ));
    }
    for domain in &scope.deny_domains {
        rules.push(ScopeRule::new(
            &scope.engagement,
            RuleKind::Deny,
            format!("domain:{domain}"),
            scope.expires_at,
        ));
    }
    rules
}

fn remove(db: &Database, table: TableDefinition<&str, &str>, key: &str) -> Result<bool, DbError> {
    let transaction = db.begin_write()?;
    let removed = {
        let mut writer = match transaction.open_table(table) {
            Ok(writer) => writer,
            // A table that was never written has nothing to remove; redb
            // aborts the transaction when it is dropped here.
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        // The guard returned by `remove` borrows `writer`, so it must be
        // dropped before the block ends and `writer` goes away.
        let existed = writer.remove(key)?.is_some();
        existed
    };
    transaction.commit()?;
    Ok(removed)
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
    fn workflow_runs_persist_every_step_transition() {
        use aegis_core::StepState;

        let temp = TempStore::new();
        let mut run = WorkflowRun::new(
            "workflow-1",
            "web-recon",
            Some("192.0.2.10".to_string()),
            false,
            false,
            "data/runs/workflow-1",
        );
        run.begin("probe");
        temp.store().save_workflow_run(&run).expect("save");
        let loaded = temp
            .store()
            .load_workflow_run("workflow-1")
            .expect("load")
            .expect("present");
        assert_eq!(loaded.state("probe"), StepState::Running);
        assert_eq!(loaded.steps["probe"].attempts, 1);

        run.finish("probe", StepState::Succeeded, None);
        run.begin("fingerprint");
        run.finish("fingerprint", StepState::Failed, Some("exit 4".to_string()));
        run.mark_finished();
        temp.store().save_workflow_run(&run).expect("save");

        let loaded = temp
            .store()
            .load_workflow_run("workflow-1")
            .expect("load")
            .expect("present");
        assert_eq!(loaded.state("probe"), StepState::Succeeded);
        assert_eq!(loaded.steps["fingerprint"].error.as_deref(), Some("exit 4"));
        assert!(loaded.is_finished());
        assert_eq!(temp.store().list_workflow_runs().expect("list").len(), 1);
    }

    #[test]
    fn the_latest_unfinished_run_is_the_one_resumed() {
        let temp = TempStore::new();
        let mut done = WorkflowRun::new("a", "web-recon", None, false, false, "runs/a");
        done.mark_finished();
        temp.store().save_workflow_run(&done).expect("save");
        let open = WorkflowRun::new("b", "web-recon", None, false, false, "runs/b");
        temp.store().save_workflow_run(&open).expect("save");
        let other = WorkflowRun::new("c", "tls-audit", None, false, false, "runs/c");
        temp.store().save_workflow_run(&other).expect("save");

        let latest = temp
            .store()
            .latest_unfinished_workflow_run("web-recon")
            .expect("query")
            .expect("a pending run");
        assert_eq!(latest.id, "b");
        assert!(temp
            .store()
            .latest_unfinished_workflow_run("missing")
            .expect("query")
            .is_none());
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
    fn scope_file_is_mirrored_into_engagement_and_rules() {
        let temp = TempStore::new();
        let mut scope = TargetScope::new("LAB-7", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("*.example.com").expect("domain");
        scope.deny_ips.push("10.20.0.5".parse().expect("deny"));

        let rules = temp
            .store()
            .sync_scope(&scope, Platform::Local, "pl")
            .expect("sync");
        assert_eq!(rules, 3);
        let engagement = temp
            .store()
            .get_engagement("LAB-7")
            .expect("get")
            .expect("row");
        assert_eq!(engagement.platform, Platform::Local);
        assert_eq!(engagement.lang, "pl");

        // A second sync rewrites the rules and keeps one engagement row.
        temp.store()
            .sync_scope(&scope, Platform::Htb, "en")
            .expect("resync");
        let stored = temp.store().list_scope_rules("LAB-7").expect("rules");
        assert_eq!(stored.len(), 3);
        assert!(stored.iter().any(|rule| rule.rule_type == RuleKind::Deny));
        assert_eq!(temp.store().list_engagements().expect("list").len(), 1);
    }

    #[test]
    fn http_services_become_endpoints_for_the_next_step() {
        let temp = TempStore::new();
        let mut https = Service::new("10.20.0.5", 443, "tcp");
        https.name = Some("https".to_string());
        let mut http = Service::new("10.20.0.5", 80, "tcp");
        http.name = Some("http".to_string());
        let mut ssh = Service::new("10.20.0.5", 22, "tcp");
        ssh.name = Some("ssh".to_string());
        for service in [&https, &http, &ssh] {
            temp.store()
                .record_service("LAB-7", service)
                .expect("service");
        }

        assert_eq!(
            temp.store().http_endpoints().expect("endpoints"),
            vec![
                "http://10.20.0.5:80".to_string(),
                "https://10.20.0.5:443".to_string()
            ]
        );
        assert_eq!(temp.store().list_hosts().expect("hosts").len(), 1);
    }

    #[test]
    fn flows_are_rewritten_by_deterministic_id() {
        let temp = TempStore::new();
        let flow = PacketFlow::new(
            "LAB-7",
            "a.pcap",
            "10.20.0.5",
            "93.184.216.34",
            443,
            "tcp",
            1200,
        );
        temp.store().save_flow(&flow).expect("flow");
        let mut updated = flow.clone();
        updated.bytes = 900;
        temp.store().save_flow(&updated).expect("update");

        let flows = temp.store().list_flows().expect("list");
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].bytes, 900);
        assert_eq!(temp.store().stats().expect("stats").flows, 1);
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
    fn a_rescan_updates_last_seen_instead_of_duplicating() {
        let temp = TempStore::new();
        let first = finding("Open redirect", Severity::Medium);
        assert!(temp.store().upsert_finding(&first).expect("first"));
        let mut second = finding("Open redirect", Severity::High);
        second.severity = Severity::High;
        assert!(!temp.store().upsert_finding(&second).expect("second"));

        let stored = temp.store().list_findings().expect("list");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].id, first.id);
        assert_eq!(stored[0].created_at, first.created_at);
        assert!(stored[0].last_seen >= first.last_seen);

        let other = finding("SQL injection", Severity::High);
        assert!(temp.store().upsert_finding(&other).expect("other"));
        assert_eq!(temp.store().list_findings().expect("list").len(), 2);
    }

    #[test]
    fn services_deduplicate_on_asset_port_and_protocol() {
        let temp = TempStore::new();
        let mut first = Service::new("10.20.0.5", 443, "tcp");
        first.name = Some("https".to_string());
        assert!(temp.store().upsert_service(&first).expect("first"));

        let mut second = Service::new("10.20.0.5", 443, "TCP");
        second.product = Some("nginx".to_string());
        assert!(!temp.store().upsert_service(&second).expect("second"));

        let services = temp.store().list_services().expect("list");
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].id, first.id);
        assert_eq!(services[0].product.as_deref(), Some("nginx"));

        temp.store()
            .record_service("LAB-7", &second)
            .expect("record");
        assert_eq!(temp.store().list_services().expect("list").len(), 1);
    }

    #[test]
    fn flows_are_written_in_one_batch() {
        let temp = TempStore::new();
        let flows = vec![
            PacketFlow::new(
                "LAB-7",
                "a.pcap",
                "10.20.0.5",
                "93.184.216.34",
                443,
                "tcp",
                1200,
            ),
            PacketFlow::new(
                "LAB-7",
                "a.pcap",
                "10.20.0.5",
                "93.184.216.34",
                80,
                "tcp",
                400,
            ),
        ];
        assert_eq!(temp.store().save_flows(&flows).expect("batch"), 2);
        assert_eq!(temp.store().list_flows().expect("list").len(), 2);
        assert_eq!(temp.store().save_flows(&[]).expect("empty"), 0);
    }

    #[test]
    fn a_store_written_by_a_newer_build_is_refused() {
        let mut temp = TempStore::new();
        temp.close();
        let path = temp.path().to_path_buf();
        {
            let db = Database::create(&path).expect("raw open");
            let transaction = db.begin_write().expect("write");
            {
                let mut meta = transaction.open_table(schema::META).expect("meta");
                meta.insert("schema_version", "99").expect("newer");
            }
            transaction.commit().expect("commit");
        }
        match Store::open(&path) {
            Err(DbError::SchemaTooNew { found, supported }) => {
                assert_eq!(found, 99);
                assert_eq!(supported, schema::SCHEMA_VERSION);
            }
            other => panic!("expected SchemaTooNew, got {other:?}"),
        }
    }

    #[test]
    fn opening_an_old_store_backfills_the_v2_columns_and_indexes() {
        let mut temp = TempStore::new();
        let original = finding("legacy finding", Severity::Low);
        temp.store().save_finding(&original).expect("save");
        temp.close();
        let path = temp.path().to_path_buf();

        // Rewrite the store as v3 wrote it: no fingerprint, no last_seen and
        // no uniqueness index.
        {
            let db = Database::create(&path).expect("raw open");
            let transaction = db.begin_write().expect("write");
            {
                let mut meta = transaction.open_table(schema::META).expect("meta");
                meta.insert("schema_version", "3").expect("downgrade");
            }
            let raw: Vec<(String, String)> = {
                let table = transaction.open_table(schema::FINDINGS).expect("findings");
                table
                    .iter()
                    .expect("iter")
                    .map(|entry| {
                        let (key, value) = entry.expect("row");
                        (key.value().to_string(), value.value().to_string())
                    })
                    .collect()
            };
            {
                let mut table = transaction.open_table(schema::FINDINGS).expect("findings");
                for (key, json) in raw {
                    let mut value: serde_json::Value = serde_json::from_str(&json).expect("json");
                    let object = value.as_object_mut().expect("object");
                    object.remove("fingerprint");
                    object.remove("last_seen");
                    let json = serde_json::to_string(&value).expect("encode");
                    table.insert(key.as_str(), json.as_str()).expect("write");
                }
            }
            let indexed: Vec<String> = {
                let table = transaction
                    .open_table(schema::FINDING_INDEX)
                    .expect("index");
                table
                    .iter()
                    .expect("iter")
                    .map(|entry| entry.expect("row").0.value().to_string())
                    .collect()
            };
            {
                let mut table = transaction
                    .open_table(schema::FINDING_INDEX)
                    .expect("index");
                for key in indexed {
                    table.remove(key.as_str()).expect("remove");
                }
            }
            transaction.commit().expect("commit");
        }

        let reopened = Store::open(&path).expect("reopen");
        let stored = reopened.list_findings().expect("list");
        assert_eq!(stored.len(), 1);
        assert!(!stored[0].fingerprint.is_empty());
        assert_eq!(stored[0].last_seen, stored[0].created_at);
        assert!(!reopened.upsert_finding(&original).expect("rescan"));
        assert_eq!(reopened.list_findings().expect("list").len(), 1);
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
