//! Guards the shipped YAML catalog: every manifest must validate and every
//! workflow must reference only tools and placeholders that exist.

use std::path::PathBuf;

use aegis_core::{ToolRegistry, Workflow};

fn manifests_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("manifests")
}

#[test]
fn every_tool_manifest_is_valid() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    assert!(
        registry.len() >= 15,
        "expected a useful starter catalog, found {}",
        registry.len()
    );
    for tool in registry.iter() {
        assert!(!tool.description.en.trim().is_empty(), "{}", tool.id);
        assert!(!tool.description.pl.trim().is_empty(), "{}", tool.id);
    }
}

#[test]
fn every_workflow_is_valid() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    let workflows =
        Workflow::load_dir(&manifests_root().join("workflows")).expect("workflows should load");
    assert!(!workflows.is_empty());
    for workflow in workflows.values() {
        workflow
            .validate(&registry)
            .unwrap_or_else(|error| panic!("{}: {error}", workflow.name));
        workflow
            .execution_order()
            .unwrap_or_else(|error| panic!("{}: {error}", workflow.name));
    }
}
