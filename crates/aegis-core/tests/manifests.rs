//! Guards the shipped YAML catalog: every manifest must validate and every
//! workflow must reference only tools and placeholders that exist.

use std::collections::BTreeMap;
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
    assert!(
        registry.profile_count() >= registry.len(),
        "every tool needs at least one profile"
    );
    for tool in registry.iter() {
        assert!(!tool.description.en.trim().is_empty(), "{}", tool.id);
        assert!(!tool.description.pl.trim().is_empty(), "{}", tool.id);
        assert!(!tool.name.en.trim().is_empty(), "{}", tool.id);
        assert!(!tool.name.pl.trim().is_empty(), "{}", tool.id);
        tool.profile(None)
            .unwrap_or_else(|error| panic!("{}: {error}", tool.id));
    }
}

#[test]
fn every_profile_renders_a_complete_command() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    let mut values = BTreeMap::new();
    values.insert("target".to_string(), "192.0.2.10".to_string());
    values.insert(
        "output".to_string(),
        "data/runs/example/output.txt".to_string(),
    );
    values.insert(
        "wordlist".to_string(),
        "/usr/share/wordlists/common.txt".to_string(),
    );
    values.insert(
        "input_pcap".to_string(),
        "/evidence/engagement.pcapng".to_string(),
    );

    let mut rendered = 0;
    for tool in registry.iter() {
        for profile in tool.profiles.keys() {
            let plan = tool
                .render(Some(profile), &values)
                .unwrap_or_else(|error| panic!("{}/{profile}: {error}", tool.id));
            assert_eq!(plan.program, tool.binary, "{}", tool.id);
            assert!(!plan.args.is_empty(), "{}/{profile}", tool.id);
            for arg in &plan.args {
                assert!(
                    !arg.contains('{') && !arg.contains('}'),
                    "{}/{profile}: rendered argument {arg:?} still holds a placeholder",
                    tool.id
                );
                assert!(!arg.is_empty(), "{}/{profile}: empty argument", tool.id);
            }
            rendered += 1;
        }
    }
    assert_eq!(rendered, registry.profile_count());
    assert!(
        rendered >= 30,
        "expected every reviewed profile to be exercised, found {rendered}"
    );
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
