//! Guards the shipped YAML catalog: every manifest must validate and every
//! workflow must reference only tools and placeholders that exist.
// A test crate is its own crate root, so the `cfg_attr(test)` allowance in
// `lib.rs` cannot reach it; a failed expectation must still panic.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use aegis_core::registry::PlaceholderKind;
use aegis_core::{OutputFormat, ParserTier, ToolRegistry, Workflow};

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
        "targets".to_string(),
        "data/runs/example/targets.txt".to_string(),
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

/// One vocabulary for a tool that scans either one endpoint or a page: `target`
/// for the single case, `targets` for the file. Without this test each new bulk
/// manifest would pick its own names and the engine's page detection would
/// drift with them.
#[test]
fn every_bulk_profile_follows_the_page_pattern() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    let mut checked = 0usize;
    for tool in registry.iter() {
        let page_slots: Vec<&str> = tool
            .placeholders
            .iter()
            .filter(|(_, spec)| spec.kind == PlaceholderKind::TargetsFile)
            .map(|(name, _)| name.as_str())
            .collect();
        if page_slots.is_empty() {
            continue;
        }
        checked += 1;
        assert_eq!(
            page_slots,
            vec!["targets"],
            "{}: the page slot is named `targets`",
            tool.id
        );
        let page = &tool.placeholders["targets"];
        assert!(
            !page.required,
            "{}: the page slot is never required",
            tool.id
        );

        let target = tool.placeholders.get("target").unwrap_or_else(|| {
            panic!("{}: the bulk pattern needs a `target` placeholder", tool.id)
        });
        assert_eq!(target.kind, PlaceholderKind::ScopeTarget, "{}", tool.id);
        assert!(
            !target.required,
            "{}: `target` must be optional so the page profile can omit it",
            tool.id
        );

        let param = tool
            .params
            .get("targets")
            .unwrap_or_else(|| panic!("{}: the page slot needs a `targets` param", tool.id));
        assert!(
            param.kind.is_list(),
            "{}: `targets` must be a list, not {}",
            tool.id,
            param.kind.as_str()
        );
        assert!(
            param.source.is_some(),
            "{}: `targets` needs a source, otherwise nothing fills the page",
            tool.id
        );

        for (name, profile) in &tool.profiles {
            let args = profile.args.join(" ");
            let single = args.contains("{target}");
            let page_use = args.contains("{targets}");
            assert!(
                single ^ page_use,
                "{}:{name} must use either {{target}} or {{{{targets}}}}, not both and not neither",
                tool.id
            );
        }
    }
    assert!(
        checked >= 2,
        "expected at least httpx and nuclei to follow the pattern, found {checked}"
    );
}

/// nuclei follows redirects unless it is told not to, and a redirect leaves the
/// authorized scope after the guard has passed. The manifest must keep the flag
/// that turns that off, or every scan silently follows a link out of scope.
#[test]
fn a_scanner_that_follows_redirects_by_default_carries_the_disable_flag() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    let nuclei = registry.require("nuclei").expect("nuclei manifest");
    assert!(
        !nuclei.follow_redirects,
        "nuclei must not opt into redirects"
    );
    assert_eq!(
        nuclei.no_redirect_args,
        vec!["-dr".to_string()],
        "nuclei follows redirects by default; `-dr` must reach every profile"
    );
}

/// The handbook asks for 200–300 reviewed manifests covering the ten
/// engagement domains; a shrinking or runaway catalog is a review failure.
#[test]
fn the_catalog_covers_the_ten_domains() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    assert!(
        (200..=300).contains(&registry.len()),
        "catalog size {} is outside 200–300",
        registry.len()
    );
    let categories = registry.categories();
    assert_eq!(
        categories.values().sum::<usize>(),
        registry.len(),
        "category counts must add up to the catalog"
    );
    assert_eq!(categories.len(), 10, "expected ten domains: {categories:?}");
}

/// Every declared output dialect must name a parser the parser crate knows.
/// The exhaustive match below is the review gate: adding a dialect without
/// giving it a stable name does not compile.
#[test]
fn every_declared_output_dialect_is_stable() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    let mut declared = 0usize;
    for tool in registry.iter() {
        let Some(spec) = tool.output.as_ref() else {
            continue;
        };
        declared += 1;
        let name = match spec.format {
            OutputFormat::NmapXml => "nmap-xml",
            OutputFormat::HttpxJsonl => "httpx-jsonl",
            OutputFormat::NucleiJsonl => "nuclei-jsonl",
            OutputFormat::FfufJson => "ffuf-json",
            OutputFormat::TsharkJson => "tshark-json",
            OutputFormat::Text => "text",
        };
        assert_eq!(name, spec.format.as_str(), "{}", tool.id);
        let json = serde_json::to_string(&spec.format).expect("serialize dialect");
        let parsed: OutputFormat = serde_json::from_str(&json).expect("deserialize dialect");
        assert_eq!(parsed, spec.format, "{}: {json}", tool.id);
    }
    assert!(
        declared >= 150,
        "expected most tools to declare an output dialect, found {declared}"
    );
}

/// The runner must never elevate: a manifest cannot smuggle `sudo`, `doas`
/// or `su` into its argv, and a workflow cannot name one as a tool.
#[test]
fn the_catalog_never_invokes_sudo() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    for tool in registry.iter() {
        for (profile, spec) in &tool.profiles {
            for arg in &spec.args {
                let first = arg.split_whitespace().next().unwrap_or_default();
                assert!(
                    !matches!(first, "sudo" | "doas" | "su"),
                    "{}/{profile}: {arg:?} asks the runner to elevate",
                    tool.id
                );
            }
        }
    }
    let workflows =
        Workflow::load_dir(&manifests_root().join("workflows")).expect("workflows should load");
    for workflow in workflows.values() {
        for step in &workflow.steps {
            assert!(
                !matches!(step.tool.as_str(), "sudo" | "doas" | "su"),
                "{}: step {} names an elevation binary",
                workflow.name,
                step.id
            );
        }
    }
}

/// A declarative parser is only trustworthy when it normalizes a real
/// fixture, so every tier A profile must ship one and the file must exist.
#[test]
fn every_declarative_parser_ships_its_fixture() {
    let registry = ToolRegistry::load_dir(&manifests_root().join("tools"))
        .expect("tool manifests should load");
    let mut fixtures = 0usize;
    for tool in registry.iter() {
        for fixture in &tool.fixtures {
            let path = tool.fixture_path(fixture);
            assert!(
                path.is_file(),
                "{}: fixture {fixture:?} is declared but {} does not exist",
                tool.id,
                path.display()
            );
            fixtures += 1;
        }
        for (name, profile) in &tool.profiles {
            let Some(parser) = profile.parser.as_ref() else {
                continue;
            };
            if parser.tier() == ParserTier::Generic {
                assert!(
                    !tool.fixtures.is_empty(),
                    "{}/{}: a declarative parser needs a fixture",
                    tool.id,
                    name
                );
            }
        }
    }
    assert!(fixtures >= 1, "expected at least one parser fixture");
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
