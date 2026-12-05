//! Tier 1: the CLI refuses an out-of-scope target before a process exists.
//!
//! The lab engagement authorizes only `10.10.11.24/32`. `nmap` is not
//! installed here on purpose: if the guard were skipped, the run would fail
//! while starting the binary instead of reporting a scope refusal, so the
//! assertions below also prove that nothing was spawned.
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
         allow_binaries = [\"nmap\", \"sqlmap\"]\n",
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
fn an_out_of_scope_target_exits_three_without_spawning_a_tool() {
    let lab = lab_dir("scope-refusal");
    for target in ["8.8.8.8", "https://8.8.8.8/", "10.10.0.1"] {
        let output = aegis(&lab, &["run", "nmap", "--target", target]);
        assert_eq!(exit_code(&output), 3, "{target}: {}", stdout(&output));
        assert!(
            stdout(&output).contains("Blocked by the scope guard"),
            "{target}: {}",
            stdout(&output)
        );
        assert!(
            !stderr(&output).contains("cannot start nmap"),
            "{target} reached the spawn path: {}",
            stderr(&output)
        );
    }
    assert!(
        !lab.join("data").join("runs").exists(),
        "a refused target must not create a run directory"
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn medium_risk_needs_confirm_and_lab_safe_refuses_high_risk() {
    let lab = lab_dir("risk-gate");
    let unconfirmed = aegis(&lab, &["run", "nmap", "--target", "10.10.11.24"]);
    assert_eq!(exit_code(&unconfirmed), 3, "{}", stdout(&unconfirmed));
    assert!(
        stdout(&unconfirmed).contains("pass --confirm"),
        "{}",
        stdout(&unconfirmed)
    );

    let high = aegis(&lab, &["run", "sqlmap", "--target", "10.10.11.24"]);
    assert_eq!(exit_code(&high), 3, "{}", stdout(&high));
    assert!(stdout(&high).contains("high risk"), "{}", stdout(&high));

    let lab_safe = aegis(
        &lab,
        &[
            "run",
            "sqlmap",
            "--target",
            "10.10.11.24",
            "--confirm",
            "--lab-safe",
        ],
    );
    assert_eq!(exit_code(&lab_safe), 3, "{}", stdout(&lab_safe));
    assert!(
        stdout(&lab_safe).contains("lab-safe"),
        "{}",
        stdout(&lab_safe)
    );

    // A dry run creates no process, so lab-safe may still plan the profile.
    let planned = aegis(
        &lab,
        &[
            "run",
            "sqlmap",
            "--target",
            "10.10.11.24",
            "--dry-run",
            "--lab-safe",
        ],
    );
    assert_eq!(exit_code(&planned), 0, "{}", stdout(&planned));
    assert!(
        !stdout(&planned).contains("lab-safe"),
        "{}",
        stdout(&planned)
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn scope_check_uses_the_same_verdict_and_exit_codes() {
    let lab = lab_dir("scope-check");
    let allowed = aegis(&lab, &["scope", "check", "10.10.11.24"]);
    assert_eq!(exit_code(&allowed), 0, "{}", stdout(&allowed));
    assert!(stdout(&allowed).contains("Target is inside the engagement scope"));

    for target in ["8.8.8.8", "10.10.0.1", "https://10.10.0.1/"] {
        let denied = aegis(&lab, &["scope", "check", target]);
        assert_eq!(exit_code(&denied), 3, "{target}: {}", stdout(&denied));
        assert!(
            stdout(&denied).contains("Outside of the engagement scope"),
            "{target}: {}",
            stdout(&denied)
        );
    }
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn an_authorized_target_can_reach_the_spawn_path() {
    let lab = lab_dir("scope-allowed");
    let output = aegis(
        &lab,
        &["run", "nmap", "--target", "10.10.11.24", "--confirm"],
    );
    let code = exit_code(&output);
    assert_ne!(
        code,
        3,
        "the authorized address was refused: {}",
        stdout(&output)
    );
    assert!(
        !stdout(&output).contains("Blocked by the scope guard"),
        "{}",
        stdout(&output)
    );
    let _ = std::fs::remove_dir_all(&lab);
}
