//! Multi-stage pipelines (a DAG of tool steps).
//!
//! A workflow only names tools and dependencies; the engine decides *when* a
//! step may run. [`Workflow::execution_order`] returns a deterministic
//! topological order (ties broken by declaration order), and a cycle is a
//! hard validation error rather than a runtime surprise.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, WorkflowError};
use crate::registry::{LocalizedText, ToolRegistry};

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
}

/// A named pipeline of tool steps.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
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
            for key in step.inputs.keys() {
                if !tool.placeholders.contains_key(key) {
                    return Err(invalid(
                        &self.name,
                        &format!(
                            "step {} supplies input {key} which {} does not declare",
                            step.id, step.tool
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
