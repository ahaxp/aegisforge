//! Tier 1: `aegis audit verify` accepts an intact chain and reports tampering.
//!
//! Every scope decision writes a hash-chained JSON line to `data/audit.jsonl`.
//! The test drives the real binary so it also covers the CLI wiring, the
//! bilingual header and the exit codes.
// A test crate is its own crate root, so the `cfg_attr(test)` allowance in
// `lib.rs` cannot reach it; a failed expectation must still panic.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Creates a throw-away engagement directory with an authorized lab address.
fn lab_dir(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("aegis-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("lab directory");
    let repo = workspace_root();
    let config = format!(
        "language = \"en\"\n\
         db_path = \"data/aegis.redb\"\n\
         manifests_dir = \"{}\"\n\
         workflows_dir = \"{}\"\n\
         scope_path = \"scope.json\"\n\
         data_dir = \"data\"\n\
         reports_dir = \"reports\"\n\
         default_timeout_secs = 60\n\
         allow_binaries = [\"nmap\"]\n",
        slashes(&repo.join("manifests/tools")),
        slashes(&repo.join("manifests/workflows")),
    );
    std::fs::write(root.join("aegis.toml"), config).expect("aegis.toml");
    let scope = r#"{
  "engagement": "LAB-2026-001",
  "authorized_by": "local lab rules of engagement",
  "cidrs": ["10.10.11.24/32"],
  "domains": ["shop.lab.example"]
}
"#;
    std::fs::write(root.join("scope.json"), scope).expect("scope.json");
    root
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

fn exit_code(output: &Output) -> i32 {
    output
        .status
        .code()
        .unwrap_or_else(|| panic!("aegis was killed by a signal: {output:?}"))
}

#[test]
fn an_intact_chain_verifies_and_tampering_exits_two() {
    let lab = lab_dir("audit-chain");
    for target in ["10.10.11.24", "8.8.8.8"] {
        let decision = aegis(&lab, &["scope", "check", target]);
        assert!(
            exit_code(&decision) == 0 || exit_code(&decision) == 3,
            "{target}: {}",
            stdout(&decision)
        );
    }
    let path = lab.join("data").join("audit.jsonl");
    assert!(path.exists(), "scope decisions must be audited");

    let intact = aegis(&lab, &["audit", "verify"]);
    assert_eq!(exit_code(&intact), 0, "{}", stdout(&intact));
    assert!(stdout(&intact).contains("2 records"), "{}", stdout(&intact));
    assert!(
        stdout(&intact).contains("audit chain is intact"),
        "{}",
        stdout(&intact)
    );

    let text = std::fs::read_to_string(&path).expect("read audit log");
    let tampered = text.replacen("\"outcome\":\"not_listed\"", "\"outcome\":\"allowed\"", 1);
    assert_ne!(text, tampered, "the fixture must contain a denied record");
    std::fs::write(&path, tampered).expect("tamper audit log");

    let broken = aegis(&lab, &["audit", "verify"]);
    assert_eq!(exit_code(&broken), 2, "{}", stdout(&broken));
    assert!(stdout(&broken).contains("line 2"), "{}", stdout(&broken));
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn a_missing_log_verifies_as_empty() {
    let lab = lab_dir("audit-empty");
    let output = aegis(&lab, &["audit", "verify"]);
    assert_eq!(exit_code(&output), 0, "{}", stdout(&output));
    assert!(
        stdout(&output).contains("audit log is empty"),
        "{}",
        stdout(&output)
    );
    let _ = std::fs::remove_dir_all(&lab);
}
