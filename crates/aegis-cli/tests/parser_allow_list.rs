//! A tier C normalizer is a child process too: `allow_binaries` must cover it.
//!
//! The manifest here runs an allowed tool binary but declares a different
//! normalizer command. Without the check, a reviewed catalog could smuggle an
//! unreviewed binary in through the parser.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MANIFEST: &str = r#"
id: external-demo
binary: nmap
category: web
phase: 1
schema_version: 2
name:
  en: External demo
  pl: External demo
description:
  en: A tool whose normalizer runs as a separate process.
  pl: Narzędzie, którego normalizer działa jako osobny proces.
risk_level: low
default_profile: run
profiles:
  run:
    description:
      en: Dry-run profile for the parser allow-list.
      pl: Profil dry-run dla listy parserów.
    args: ["-sT", "{target}"]
    parser:
      kind: external
      command: demo-normalizer
      args: ["--contract", "v1"]
placeholders:
  target: { kind: scope_target, required: true }
"#;

const SCOPE: &str = r#"{
  "engagement": "LAB-2026-777",
  "authorized_by": "local lab rules of engagement",
  "cidrs": ["192.0.2.10/32"],
  "verify_dns": false
}
"#;

fn lab_dir(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("aegis-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("manifests/tools")).expect("lab directory");
    std::fs::write(root.join("manifests/tools/external-demo.yaml"), MANIFEST).expect("manifest");
    std::fs::write(root.join("scope.json"), SCOPE).expect("scope");
    root
}

fn write_config(lab: &Path, allow_binaries: &str) {
    let config = format!(
        "language = \"en\"\n\
         db_path = \"data/aegis.redb\"\n\
         manifests_dir = \"manifests/tools\"\n\
         workflows_dir = \"manifests/workflows\"\n\
         scope_path = \"scope.json\"\n\
         data_dir = \"data\"\n\
         reports_dir = \"reports\"\n\
         default_timeout_secs = 60\n\
         allow_binaries = [{allow_binaries}]\n"
    );
    std::fs::write(lab.join("aegis.toml"), config).expect("aegis.toml");
}

fn aegis(lab: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegis"))
        .arg("--config")
        .arg(lab.join("aegis.toml"))
        .args(args)
        .current_dir(lab)
        .output()
        .expect("aegis should start")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn exit_code(output: &Output) -> i32 {
    output
        .status
        .code()
        .unwrap_or_else(|| panic!("aegis was killed by a signal: {output:?}"))
}

#[test]
fn a_tier_c_normalizer_must_pass_the_binary_allow_list() {
    let lab = lab_dir("parser-allow-list");
    write_config(&lab, "\"nmap\"");
    let blocked = aegis(
        &lab,
        &[
            "run",
            "external-demo",
            "--target",
            "192.0.2.10",
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&blocked), 3, "{}", stdout(&blocked));
    assert!(
        stdout(&blocked).contains("parser binary demo-normalizer"),
        "{}",
        stdout(&blocked)
    );
    assert!(
        !stderr(&blocked).contains("cannot start"),
        "the tool must not be spawned: {}",
        stderr(&blocked)
    );
    assert!(
        !lab.join("data").join("runs").exists(),
        "a blocked parser must not create a run directory"
    );

    write_config(&lab, "\"nmap\", \"demo-normalizer\"");
    let allowed = aegis(
        &lab,
        &[
            "run",
            "external-demo",
            "--target",
            "192.0.2.10",
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&allowed), 0, "{}", stdout(&allowed));
    assert!(
        !stdout(&allowed).contains("parser binary"),
        "{}",
        stdout(&allowed)
    );
    let _ = std::fs::remove_dir_all(&lab);
}
