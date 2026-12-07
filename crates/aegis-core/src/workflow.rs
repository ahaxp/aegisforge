//! Multi-stage pipelines (a DAG of tool steps).
//!
//! A workflow only names tools and dependencies; the engine decides *when* a
//! step may run. [`Workflow::execution_order`] returns a deterministic
//! topological order (ties broken by declaration order), and a cycle is a
//! hard validation error rather than a runtime surprise.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, WorkflowError};
use crate::model::new_id;
use crate::params::ParamSource;
use crate::redact::looks_like_secret;
use crate::registry::{EmitKind, LocalizedText, ToolRegistry};

/// One step in a workflow.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStep {
    /// Step identifier, unique inside the workflow.
    pub id: String,
    /// Tool id from the manifest registry.
    pub tool: String,
    /// Profile of that tool; defaults to the manifest's `default_profile`.
    #[serde(default)]
    pub profile: Option<String>,
    /// Placeholder values supplied by the operator or the engine.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    /// Steps that must finish before this one starts.
    #[serde(default)]
    pub needs: Vec<String>,
    /// Store queries this step reads, for example `services[where=http|https]`.
    /// A step with `consumes` runs once per matching record instead of once
    /// per CLI target.
    #[serde(default)]
    pub consumes: Vec<String>,
    /// Domain records this step writes, for example `service_http` or
    /// `finding`. Declared so a plan can be reviewed before it runs.
    #[serde(default)]
    pub produces: Vec<String>,
}

/// A named pipeline of tool steps.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    /// Workflow schema version: 1 is the legacy shape, 2 adds `consumes` and
    /// `produces` on every step.
    #[serde(default = "default_workflow_schema_version")]
    pub schema_version: u32,
    /// Stable kebab-case workflow name.
    pub name: String,
    /// Bilingual description.
    pub description: LocalizedText,
    /// Steps, in declaration order.
    #[serde(default)]
    pub steps: Vec<WorkflowStep>,
}

impl Workflow {
    /// Validates the workflow against a tool registry.
    pub fn validate(&self, registry: &ToolRegistry) -> Result<(), WorkflowError> {
        if self.name.trim().is_empty() {
            return Err(invalid(&self.name, "name must not be empty"));
        }
        if self.steps.is_empty() {
            return Err(invalid(&self.name, "a workflow needs at least one step"));
        }
        if !(1..=2).contains(&self.schema_version) {
            return Err(invalid(
                &self.name,
                &format!(
                    "schema_version must be between 1 and 2, not {}",
                    self.schema_version
                ),
            ));
        }
        let mut seen = BTreeMap::new();
        for step in &self.steps {
            if step.id.trim().is_empty() {
                return Err(invalid(&self.name, "step id must not be empty"));
            }
            if seen.insert(step.id.as_str(), ()).is_some() {
                return Err(invalid(
                    &self.name,
                    &format!("duplicate step id {}", step.id),
                ));
            }
            let tool = registry.require(&step.tool).map_err(|error| {
                invalid(&self.name, &format!("step {} references {error}", step.id))
            })?;
            tool.profile(step.profile.as_deref()).map_err(|error| {
                invalid(
                    &self.name,
                    &format!("step {} selects an invalid profile: {error}", step.id),
                )
            })?;
            for need in &step.needs {
                if need == &step.id {
                    return Err(invalid(
                        &self.name,
                        &format!("step {} depends on itself", step.id),
                    ));
                }
                if !self.steps.iter().any(|other| &other.id == need) {
                    return Err(invalid(
                        &self.name,
                        &format!("step {} needs unknown step {}", step.id, need),
                    ));
                }
            }
            if (!step.consumes.is_empty() || !step.produces.is_empty()) && self.schema_version < 2 {
                return Err(invalid(
                    &self.name,
                    &format!(
                        "step {} declares consumes/produces, which needs schema_version: 2",
                        step.id
                    ),
                ));
            }
            for consume in &step.consumes {
                ParamSource::parse(consume).map_err(|message| {
                    invalid(&self.name, &format!("step {} consumes: {message}", step.id))
                })?;
            }
            for produce in &step.produces {
                if EmitKind::parse(produce).is_none() {
                    let known: Vec<&str> = EmitKind::ALL.iter().map(|kind| kind.as_str()).collect();
                    return Err(invalid(
                        &self.name,
                        &format!(
                            "step {} produces unknown record {produce:?}; use {}",
                            step.id,
                            known.join(", ")
                        ),
                    ));
                }
            }
            for (key, value) in &step.inputs {
                if !tool.placeholders.contains_key(key) {
                    return Err(invalid(
                        &self.name,
                        &format!(
                            "step {} supplies input {key} which {} does not declare",
                            step.id, step.tool
                        ),
                    ));
                }
                if looks_like_secret(value) {
                    return Err(invalid(
                        &self.name,
                        &format!(
                            "step {} input {key} looks like a credential; keep secrets out of workflow files",
                            step.id
                        ),
                    ));
                }
            }
        }
        self.execution_order()?;
        Ok(())
    }

    /// Returns step indices in a deterministic topological order.
    pub fn execution_order(&self) -> Result<Vec<usize>, WorkflowError> {
        let indices: BTreeMap<&str, usize> = self
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| (step.id.as_str(), index))
            .collect();
        let mut indegree = vec![0usize; self.steps.len()];
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); self.steps.len()];
        for (index, step) in self.steps.iter().enumerate() {
            for need in &step.needs {
                let parent = match indices.get(need.as_str()) {
                    Some(index) => *index,
                    None => {
                        return Err(invalid(
                            &self.name,
                            &format!("step {} needs unknown step {need}", step.id),
                        ))
                    }
                };
                indegree[index] += 1;
                dependents[parent].push(index);
            }
        }
        let mut ready = BinaryHeap::new();
        for (index, degree) in indegree.iter().enumerate() {
            if *degree == 0 {
                ready.push(Reverse(index));
            }
        }
        let mut order = Vec::with_capacity(self.steps.len());
        while let Some(Reverse(index)) = ready.pop() {
            order.push(index);
            for &child in &dependents[index] {
                indegree[child] -= 1;
                if indegree[child] == 0 {
                    ready.push(Reverse(child));
                }
            }
        }
        if order.len() != self.steps.len() {
            let stuck = indegree
                .iter()
                .position(|degree| *degree > 0)
                .map(|index| self.steps[index].id.clone())
                .unwrap_or_else(|| "unknown".to_string());
            return Err(WorkflowError::Cycle {
                name: self.name.clone(),
                step: stuck,
            });
        }
        Ok(order)
    }

    /// Loads every workflow file in a directory, keyed by workflow name.
    pub fn load_dir(dir: &Path) -> Result<BTreeMap<String, Workflow>, CoreError> {
        let entries = std::fs::read_dir(dir).map_err(|source| CoreError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| CoreError::Read {
                path: dir.to_path_buf(),
                source,
            })?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .map(|extension| {
                        extension.eq_ignore_ascii_case("yaml")
                            || extension.eq_ignore_ascii_case("yml")
                    })
                    .unwrap_or(false)
            {
                paths.push(path);
            }
        }
        paths.sort();
        let mut workflows = BTreeMap::new();
        for path in paths {
            let text = std::fs::read_to_string(&path).map_err(|source| CoreError::Read {
                path: path.clone(),
                source,
            })?;
            let workflow: Workflow =
                serde_yaml::from_str(&text).map_err(|source| CoreError::Yaml {
                    path: path.clone(),
                    source,
                })?;
            if workflows
                .insert(workflow.name.clone(), workflow.clone())
                .is_some()
            {
                return Err(WorkflowError::Invalid {
                    name: workflow.name,
                    message: format!("duplicate workflow name in {}", path.display()),
                }
                .into());
            }
        }
        Ok(workflows)
    }
}

/// Progress of one workflow run, mirrored as `workflow.json` next to the step
/// evidence so a run folder is readable without the database. The store's
/// [`WorkflowRun`] is authoritative; `--resume` never trusts this file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowState {
    /// Workflow name this run belongs to.
    pub name: String,
    /// Target the run was started with; reused by `--resume`.
    pub target: Option<String>,
    /// Whether the steps took their targets from the store.
    pub from_store: bool,
    /// When the run started; `--resume` picks the newest unfinished one.
    pub started_at: DateTime<Utc>,
    /// Set once every step ended without an interrupt.
    pub finished_at: Option<DateTime<Utc>>,
    /// State of each step, keyed by step id; a missing step is pending.
    pub steps: BTreeMap<String, StepState>,
}

impl WorkflowState {
    /// Creates a state with every step still pending.
    pub fn new(name: &str, target: Option<String>, from_store: bool) -> Self {
        WorkflowState {
            name: name.to_string(),
            target,
            from_store,
            started_at: Utc::now(),
            finished_at: None,
            steps: BTreeMap::new(),
        }
    }

    /// State recorded for one step; a missing step is [`StepState::Pending`].
    pub fn step(&self, id: &str) -> StepState {
        self.steps.get(id).copied().unwrap_or_default()
    }

    /// Whether the step already finished successfully.
    pub fn succeeded(&self, id: &str) -> bool {
        self.step(id) == StepState::Succeeded
    }

    /// Records the state of one step.
    pub fn mark(&mut self, id: &str, state: StepState) {
        self.steps.insert(id.to_string(), state);
    }

    /// Whether every step of the workflow finished successfully.
    pub fn all_succeeded(&self, flow: &Workflow) -> bool {
        flow.steps.iter().all(|step| self.succeeded(&step.id))
    }

    /// Writes the state as pretty JSON.
    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        let text = serde_json::to_string_pretty(self).map_err(|source| CoreError::Json {
            context: format!("workflow state {}", path.display()),
            source,
        })?;
        std::fs::write(path, format!("{text}\n")).map_err(|source| CoreError::Write {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Reads a state file written by [`WorkflowState::save`].
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let text = std::fs::read_to_string(path).map_err(|source| CoreError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|source| CoreError::Json {
            context: path.display().to_string(),
            source,
        })
    }
}

/// State of one workflow step; `pending` until a run records an outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    /// Nothing ran yet.
    #[default]
    Pending,
    /// Rendered and recorded, but deliberately not executed (dry run).
    Planned,
    /// Recorded as running before the first target starts, so a crash leaves
    /// a visible in-flight step instead of a silent pending one.
    Running,
    /// Every target finished with exit code 0.
    Succeeded,
    /// Skipped on resume because an earlier attempt already succeeded.
    Skipped,
    /// At least one target failed or timed out.
    Failed,
    /// The scope guard refused the target.
    Blocked,
    /// Ctrl+C stopped the step.
    Interrupted,
}

impl StepState {
    /// Stable name used in `workflow.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            StepState::Pending => "pending",
            StepState::Planned => "planned",
            StepState::Running => "running",
            StepState::Succeeded => "succeeded",
            StepState::Skipped => "skipped",
            StepState::Failed => "failed",
            StepState::Blocked => "blocked",
            StepState::Interrupted => "interrupted",
        }
    }
}

fn default_workflow_schema_version() -> u32 {
    1
}

/// State of one step inside a persisted run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRun {
    /// Latest state; a step record starts pending.
    #[serde(default)]
    pub state: StepState,
    /// How many times the step was started, including resumes and retries.
    #[serde(default)]
    pub attempts: u32,
    /// When the first attempt of the current run started.
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    /// When the step last reached a terminal state.
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    /// Why the step failed, when it did.
    #[serde(default)]
    pub error: Option<String>,
    /// `ToolRun` ids produced by the step, newest last.
    #[serde(default)]
    pub run_ids: Vec<String>,
    /// Most recent `ToolRun` id, kept as one column so a status query does
    /// not have to walk the list.
    #[serde(default)]
    pub execution_run_id: Option<String>,
}

/// One persisted workflow run.
///
/// A run owns the step records, so a status query never has to read the JSON
/// file next to the evidence. `directory` points at that evidence, and the
/// same id is used for both.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRun {
    /// Run id; also the name of the evidence directory.
    pub id: String,
    /// Workflow name this run belongs to.
    pub name: String,
    /// Engagement the run belongs to, mirrored from the scope file.
    #[serde(default)]
    pub engagement_id: Option<String>,
    /// Workflow manifest id; equal to `name` today and explicit for the
    /// v2 model, where a display name and a manifest id need not match.
    #[serde(default)]
    pub workflow_id: String,
    /// Step input values the run was started with, persisted as
    /// `params_json` by the store.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// Target the run was started with, reused by resume and retry.
    #[serde(default)]
    pub target: Option<String>,
    /// Whether step targets came from the store instead of the CLI.
    #[serde(default)]
    pub from_store: bool,
    /// Whether this run only plans its steps.
    #[serde(default)]
    pub dry_run: bool,
    /// Evidence directory, relative to the workspace when possible.
    pub directory: String,
    /// When the run started.
    pub started_at: DateTime<Utc>,
    /// Last state transition.
    pub updated_at: DateTime<Utc>,
    /// Set once the last step reached a terminal state.
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    /// Step records, keyed by step id.
    #[serde(default)]
    pub steps: BTreeMap<String, StepRun>,
}

impl WorkflowRun {
    /// Creates a run with every step still pending.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        target: Option<String>,
        from_store: bool,
        dry_run: bool,
        directory: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        let name = name.into();
        WorkflowRun {
            id: id.into(),
            workflow_id: name.clone(),
            name,
            engagement_id: None,
            params: BTreeMap::new(),
            target,
            from_store,
            dry_run,
            directory: directory.into(),
            started_at: now,
            updated_at: now,
            finished_at: None,
            steps: BTreeMap::new(),
        }
    }

    /// Creates a run id that sorts by time and is unique per process.
    pub fn new_id() -> String {
        new_id("workflow")
    }

    /// State of one step; a step without a record is pending.
    pub fn state(&self, id: &str) -> StepState {
        self.steps
            .get(id)
            .map(|step| step.state)
            .unwrap_or_default()
    }

    /// Whether the step already finished successfully.
    pub fn succeeded(&self, id: &str) -> bool {
        self.state(id) == StepState::Succeeded
    }

    /// Whether the run reached its end, successful or not.
    pub fn is_finished(&self) -> bool {
        self.finished_at.is_some()
    }

    /// One-word status of the whole run.
    ///
    /// A finished run reports the worst step outcome, so `workflow status`
    /// does not call a run successful because its last step happened to pass.
    pub fn status(&self) -> StepState {
        if self.finished_at.is_none() {
            return StepState::Running;
        }
        let mut status = StepState::Succeeded;
        for step in self.steps.values() {
            match step.state {
                StepState::Failed => return StepState::Failed,
                StepState::Blocked => status = StepState::Blocked,
                StepState::Interrupted => {
                    if status == StepState::Succeeded {
                        status = StepState::Interrupted;
                    }
                }
                StepState::Pending | StepState::Running | StepState::Planned => {
                    status = StepState::Pending;
                }
                StepState::Succeeded | StepState::Skipped => {}
            }
        }
        status
    }

    /// Records a step as running and counts the attempt.
    pub fn begin(&mut self, id: &str) {
        self.touch();
        let step = self.steps.entry(id.to_string()).or_default();
        step.state = StepState::Running;
        step.attempts += 1;
        step.started_at = Some(Utc::now());
        step.finished_at = None;
        step.error = None;
    }

    /// Records a terminal state for a step.
    pub fn finish(&mut self, id: &str, state: StepState, error: Option<String>) {
        self.touch();
        let step = self.steps.entry(id.to_string()).or_default();
        step.state = state;
        step.finished_at = Some(Utc::now());
        step.error = error;
        if step.started_at.is_none() {
            step.started_at = step.finished_at;
        }
    }

    /// Marks a step skipped: an earlier attempt already succeeded.
    pub fn skip(&mut self, id: &str) {
        self.finish(id, StepState::Skipped, None);
    }

    /// Records the `ToolRun` ids a step produced.
    pub fn record_runs(&mut self, id: &str, run_ids: Vec<String>) {
        self.touch();
        let step = self.steps.entry(id.to_string()).or_default();
        if let Some(last) = run_ids.last() {
            step.execution_run_id = Some(last.clone());
        }
        step.run_ids.extend(run_ids);
    }

    /// Resets one step to pending, keeping its attempt history.
    pub fn reset(&mut self, id: &str) {
        self.touch();
        let step = self.steps.entry(id.to_string()).or_default();
        step.state = StepState::Pending;
        step.finished_at = None;
        step.error = None;
    }

    /// Resets every failed, blocked or interrupted step.
    ///
    /// Returns how many were reset, so `workflow retry` can say whether it
    /// will do anything before it starts a process.
    pub fn reset_failed(&mut self) -> usize {
        let stale: Vec<String> = self
            .steps
            .iter()
            .filter(|(_, step)| {
                matches!(
                    step.state,
                    StepState::Failed | StepState::Blocked | StepState::Interrupted
                )
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stale {
            self.reset(id);
        }
        stale.len()
    }

    /// Marks the whole run finished.
    pub fn mark_finished(&mut self) {
        let now = Utc::now();
        self.finished_at = Some(now);
        self.updated_at = now;
    }

    /// Whether every step of the workflow finished successfully.
    pub fn all_succeeded(&self, flow: &Workflow) -> bool {
        flow.steps.iter().all(|step| self.succeeded(&step.id))
    }

    fn touch(&mut self) {
        self.updated_at = Utc::now();
    }
}

fn invalid(name: &str, message: &str) -> WorkflowError {
    WorkflowError::Invalid {
        name: name.to_string(),
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::ToolManifest;

    fn registry() -> ToolRegistry {
        let yaml = r#"
id: nmap
binary: nmap
category: network-discovery
phase: 1
name: { en: Nmap, pl: Nmap }
description: { en: scan, pl: skan }
profiles:
  default:
    description: { en: scan, pl: skan }
    args: ["-sT", "{target}", "-oX", "{output}"]
placeholders:
  target: { kind: scope_target, required: true }
  output: { kind: output_path, required: true }
"#;
        ToolRegistry::new(vec![
            serde_yaml::from_str::<ToolManifest>(yaml).expect("tool")
        ])
        .expect("registry")
    }

    fn workflow(steps: &str) -> Workflow {
        serde_yaml::from_str(&format!(
            r#"
name: web-recon
description: {{ en: recon, pl: rekonesans }}
steps:
{steps}
"#
        ))
        .expect("workflow")
    }

    fn workflow_v2(steps: &str) -> Workflow {
        serde_yaml::from_str(&format!(
            r#"
schema_version: 2
name: web-recon
description: {{ en: recon, pl: rekonesans }}
steps:
{steps}
"#
        ))
        .expect("workflow")
    }

    #[test]
    fn run_records_track_attempts_and_retries() {
        let flow = workflow_v2("  - id: probe\n    tool: nmap\n");
        let mut run = WorkflowRun::new(
            "workflow-1",
            "web-recon",
            Some("192.0.2.10".to_string()),
            false,
            false,
            "data/runs/workflow-1",
        );
        assert!(!run.is_finished());
        run.begin("probe");
        assert_eq!(run.state("probe"), StepState::Running);
        run.begin("probe");
        assert_eq!(run.steps["probe"].attempts, 2);
        run.finish("probe", StepState::Failed, Some("exit 4".to_string()));
        assert!(!run.all_succeeded(&flow));
        assert_eq!(run.reset_failed(), 1);
        assert_eq!(run.state("probe"), StepState::Pending);
        run.begin("probe");
        run.finish("probe", StepState::Succeeded, None);
        assert!(run.all_succeeded(&flow));
        run.mark_finished();
        assert!(run.is_finished());
    }

    #[test]
    fn consumes_and_produces_are_validated() {
        let flow = workflow_v2(
            "  - id: probe\n    tool: nmap\n    consumes: [\"services[where=http|https]\"]\n    produces: [service_http]\n",
        );
        flow.validate(&registry()).expect("valid declarations");

        let broken = workflow_v2("  - id: probe\n    tool: nmap\n    produces: [service_htp]\n");
        let error = broken.validate(&registry()).expect_err("must fail");
        assert!(error.to_string().contains("service_htp"), "{error}");

        let bad_source = workflow_v2(
            "  - id: probe\n    tool: nmap\n    consumes: [\"services[colour=red]\"]\n",
        );
        assert!(bad_source.validate(&registry()).is_err());

        let legacy = workflow("  - id: probe\n    tool: nmap\n    consumes: [hosts]\n");
        assert!(
            legacy.validate(&registry()).is_err(),
            "consumes needs schema_version: 2"
        );
    }

    #[test]
    fn topological_order_respects_dependencies() {
        let flow = workflow(
            r#"  - id: enumerate
    tool: nmap
    needs: [resolve]
  - id: resolve
    tool: nmap
"#,
        );
        let order = flow.execution_order().expect("order");
        let ids: Vec<&str> = order.iter().map(|i| flow.steps[*i].id.as_str()).collect();
        assert_eq!(ids, vec!["resolve", "enumerate"]);
    }

    #[test]
    fn cycles_are_rejected() {
        let flow = workflow(
            r#"  - id: a
    tool: nmap
    needs: [b]
  - id: b
    tool: nmap
    needs: [a]
"#,
        );
        let error = flow.execution_order().expect_err("cycle");
        assert!(matches!(error, WorkflowError::Cycle { .. }));
    }

    #[test]
    fn unknown_tools_and_steps_are_validation_errors() {
        let registry = registry();
        let unknown_tool = workflow(
            r#"  - id: one
    tool: does-not-exist
"#,
        );
        assert!(unknown_tool.validate(&registry).is_err());
        let unknown_step = workflow(
            r#"  - id: one
    tool: nmap
    needs: [ghost]
"#,
        );
        assert!(unknown_step.validate(&registry).is_err());
    }

    #[test]
    fn unknown_profiles_are_validation_errors() {
        let registry = registry();
        let flow = workflow(
            r#"  - id: one
    tool: nmap
    profile: udp
"#,
        );
        assert!(flow.validate(&registry).is_err());
    }

    #[test]
    fn a_state_round_trips_and_remembers_finished_steps() {
        let flow = workflow(
            r#"  - id: resolve
    tool: nmap
  - id: enumerate
    tool: nmap
    needs: [resolve]
"#,
        );
        let mut state = WorkflowState::new("web-recon", Some("127.0.0.1".to_string()), false);
        assert_eq!(state.step("resolve"), StepState::Pending);
        assert!(!state.all_succeeded(&flow));

        state.mark("resolve", StepState::Succeeded);
        assert!(state.succeeded("resolve"));
        assert!(!state.all_succeeded(&flow));

        let encoded = serde_json::to_string(&state).expect("encode");
        let decoded: WorkflowState = serde_json::from_str(&encoded).expect("decode");
        assert!(decoded.succeeded("resolve"));
        assert_eq!(decoded.step("enumerate"), StepState::Pending);
        assert_eq!(decoded.target.as_deref(), Some("127.0.0.1"));

        state.mark("enumerate", StepState::Succeeded);
        assert!(state.all_succeeded(&flow));
    }

    #[test]
    fn step_states_serialize_as_snake_case() {
        assert_eq!(StepState::Interrupted.as_str(), "interrupted");
        assert_eq!(
            serde_json::to_string(&StepState::Pending).expect("encode"),
            "\"pending\""
        );
    }

    #[test]
    fn state_files_round_trip_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-workflow-state-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("workflow.json");
        let state = WorkflowState::new("web-recon", None, true);
        state.save(&path).expect("save");
        let loaded = WorkflowState::load(&path).expect("load");
        assert_eq!(loaded.name, "web-recon");
        assert!(loaded.from_store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn literal_credentials_in_step_inputs_are_rejected() {
        let registry = registry();
        let flow = workflow(
            r#"  - id: one
    tool: nmap
    inputs:
      target: "Authorization: Bearer abc123"
"#,
        );
        let error = flow
            .validate(&registry)
            .expect_err("a literal token must be rejected");
        assert!(
            error.to_string().contains("looks like a credential"),
            "{error}"
        );
    }

    #[test]
    fn valid_workflow_passes_validation() {
        let registry = registry();
        let flow = workflow(
            r#"  - id: one
    tool: nmap
    inputs:
      target: "{target}"
      output: "{output}"
"#,
        );
        flow.validate(&registry).expect("valid");
    }
}
