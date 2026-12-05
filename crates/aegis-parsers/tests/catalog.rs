//! Tier A catalog gate: every declarative parser normalizes its fixture.
//!
//! A manifest that declares `kind: jsonl` and a `map` is data, so the only
//! honest test is to run the real parser over the committed fixture and check
//! that something came out. This catches a renamed field, an empty fixture and
//! a mapping that points at a path the tool never emits.
// A test crate is its own crate root, so the `cfg_attr(test)` allowance in
// `lib.rs` cannot reach it; a failed expectation must still panic.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use aegis_core::registry::ParserKind;
use aegis_core::ToolRegistry;
use aegis_parsers::{parse_profile_output, ParseContext};

fn manifests_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("manifests")
        .join("tools")
}

#[test]
fn every_declarative_parser_normalizes_its_fixture() {
    let registry = ToolRegistry::load_dir(&manifests_root()).expect("catalog should load");
    let mut checked = 0usize;
    for tool in registry.iter() {
        for (name, profile) in &tool.profiles {
            let Some(parser) = profile.parser.as_ref() else {
                continue;
            };
            if parser.kind == ParserKind::External {
                // Tier C needs a process; its contract is tested separately.
                continue;
            }
            let fixture = tool.fixtures.first().unwrap_or_else(|| {
                panic!("{}/{}: declarative parser without a fixture", tool.id, name)
            });
            let text = std::fs::read_to_string(tool.fixture_path(fixture))
                .unwrap_or_else(|error| panic!("{}/{}: {error}", tool.id, name));
            let context = ParseContext::new(tool.id.clone(), "192.0.2.10");
            let output = parse_profile_output(tool, profile, &text, &context)
                .unwrap_or_else(|error| panic!("{}/{}: {error}", tool.id, name));
            assert!(
                !output.is_empty(),
                "{}/{}: the fixture parsed to nothing",
                tool.id,
                name
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 1,
        "expected at least one declarative parser in the catalog"
    );
}
