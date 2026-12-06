//! Tier 1: the commands the handbook uses to drive a lab engagement.
//!
//! Everything runs in a throw-away directory against the reviewed catalog;
//! `--dry-run` stands in for tools that are not installed.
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
         default_timeout_secs = 60\n",
        slashes(&repo.join("manifests/tools")),
        slashes(&repo.join("manifests/workflows")),
    );
    std::fs::write(root.join("aegis.toml"), config).expect("aegis.toml");
    let scope = r#"{
  "engagement": "LAB-2026-001",
  "authorized_by": "local lab rules of engagement",
  "cidrs": ["192.0.2.0/24"],
  "verify_dns": false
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

fn text(lab: &Path, name: &str) -> String {
    let path = lab.join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Every file with this name below `root`, sorted, so a test never depends on
/// the order the filesystem returns entries.
fn files_named(root: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|value| value.to_str()) == Some(name) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Path of the newest `workflow.json` written under the lab's run directory.
fn workflow_state_path(lab: &Path) -> PathBuf {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(lab.join("data/runs")).expect("runs directory") {
        let path = entry.expect("run entry").path().join("workflow.json");
        if path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    paths.pop().expect("a workflow run recorded its state")
}

fn workflow_state(lab: &Path) -> String {
    let path = workflow_state_path(lab);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn engagement_create_writes_aewla_platform_and_language() {
    let lab = lab_dir("engagement-create");
    std::fs::remove_file(lab.join("scope.json")).expect("fresh scope");
    let output = aegis(
        &lab,
        &[
            "engagement",
            "create",
            "--name",
            "thm-network-services",
            "--platform",
            "thm",
            "--lang",
            "pl-en",
            "--force",
        ],
    );
    assert_eq!(exit_code(&output), 0, "{}", stdout(&output));

    let config = text(&lab, "aegis.toml");
    assert!(config.contains("platform = \"thm\""), "{config}");
    assert!(config.contains("language = \"pl-en\""), "{config}");
    assert!(text(&lab, "scope.json").contains("thm-network-services"));
    assert!(
        !workspace_root().join("manifests/tools/nmap.yaml").exists(),
        "engagement create must not duplicate the reviewed nmap manifest"
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn scope_add_and_deny_rewrite_the_engagement_file() {
    let lab = lab_dir("scope-update");
    let added = aegis(&lab, &["scope", "add", "10.10.11.24/32"]);
    assert_eq!(exit_code(&added), 0, "{}", stdout(&added));

    let allowed = aegis(&lab, &["scope", "check", "10.10.11.24"]);
    assert_eq!(exit_code(&allowed), 0, "{}", stdout(&allowed));

    let denied = aegis(&lab, &["scope", "deny", "10.10.0.1/32"]);
    assert_eq!(exit_code(&denied), 0, "{}", stdout(&denied));
    let refused = aegis(&lab, &["scope", "check", "10.10.0.1"]);
    assert_eq!(exit_code(&refused), 3, "{}", stdout(&refused));

    let domain = aegis(&lab, &["scope", "add", "shop.lab.example"]);
    assert_eq!(exit_code(&domain), 0, "{}", stdout(&domain));
    let scope = text(&lab, "scope.json");
    assert!(scope.contains("10.10.11.24/32"), "{scope}");
    assert!(scope.contains("deny_cidrs"), "{scope}");

    let invalid = aegis(&lab, &["scope", "add", "not a host"]);
    assert_eq!(exit_code(&invalid), 2, "{}", stdout(&invalid));
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn report_generate_results_summary_and_pcap_inspect_work() {
    let lab = lab_dir("report");
    let report = aegis(
        &lab,
        &[
            "report", "generate", "--format", "markdown", "--out", "r.md",
        ],
    );
    assert_eq!(exit_code(&report), 0, "{}", stdout(&report));
    assert!(text(&lab, "r.md").contains("engagement report"));

    let results = aegis(&lab, &["results", "summary"]);
    assert_eq!(exit_code(&results), 0, "{}", stdout(&results));
    assert!(stdout(&results).contains("Engagement counters"));

    let capture = workspace_root().join("labs/sample_pcaps/http_dns.pcap");
    let inspect = aegis(&lab, &["pcap", "inspect", &capture.display().to_string()]);
    assert_eq!(exit_code(&inspect), 0, "{}", stdout(&inspect));
    assert!(
        stdout(&inspect).contains("packets 2"),
        "{}",
        stdout(&inspect)
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn the_handbook_workflows_render_for_a_lab_target() {
    let lab = lab_dir("workflows");
    let add = aegis(&lab, &["scope", "add", "127.0.0.1/32"]);
    assert_eq!(exit_code(&add), 0, "{}", stdout(&add));

    for workflow in ["web-surface-map", "full-network-audit"] {
        let output = aegis(
            &lab,
            &[
                "workflow",
                "run",
                workflow,
                "--target",
                "127.0.0.1",
                "--dry-run",
            ],
        );
        assert_eq!(exit_code(&output), 0, "{workflow}: {}", stdout(&output));
        assert!(
            stdout(&output).contains("dry run"),
            "{workflow}: {}",
            stdout(&output)
        );
    }
    let _ = std::fs::remove_dir_all(&lab);
}

/// The bulk profile is only worth a manifest if the step really hands it a
/// file: `web-recon` probes the resolved domains with `httpx -l`, one process
/// for the page, and the file holds the authorized target.
#[test]
fn the_bulk_probe_reads_its_page_from_a_file() {
    let lab = lab_dir("bulk-probe");
    let add = aegis(&lab, &["scope", "add", "192.0.2.0/24"]);
    assert_eq!(exit_code(&add), 0, "{}", stdout(&add));
    // The last step (ffuf content discovery) needs a wordlist to render at all.
    let wordlist = lab.join("words.txt");
    std::fs::write(&wordlist, "admin\n").expect("wordlist");

    let output = aegis(
        &lab,
        &[
            "workflow",
            "run",
            "web-recon",
            "--target",
            "192.0.2.10",
            "--wordlist",
            &wordlist.display().to_string(),
            "--dry-run",
        ],
    );
    assert_eq!(
        exit_code(&output),
        0,
        "{}\n{}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(text.contains("httpx/probe_list"), "{text}");
    assert!(
        text.contains("-l") && text.contains("targets.txt"),
        "the bulk profile receives one file: {text}"
    );

    let pages = files_named(&lab.join("data/runs"), "targets.txt");
    assert!(!pages.is_empty(), "no step wrote a targets file");
    assert!(
        pages.iter().any(|path| std::fs::read_to_string(path)
            .expect("page")
            .contains("192.0.2.10")),
        "the file holds the authorized target: {pages:?}"
    );
    let _ = std::fs::remove_dir_all(&lab);
}

/// A seeded surface is what makes a bulk run reviewable without a scanner: the
/// two stored HTTP endpoints become one page, fed to a single httpx process,
/// and a workflow plans against the same rows.
#[test]
fn a_seeded_surface_drives_a_batch_probe_without_a_scan() {
    let lab = lab_dir("seed");
    let dry = aegis(&lab, &["seed", "--target", "192.0.2.10", "--dry-run"]);
    assert_eq!(exit_code(&dry), 0, "{}", stdout(&dry));
    assert!(stdout(&dry).contains("would seed"), "{}", stdout(&dry));
    let stats = aegis(&lab, &["stats"]);
    assert_eq!(exit_code(&stats), 0, "{}", stdout(&stats));
    assert!(
        stdout(&stats).contains("assets 0"),
        "a dry seed writes nothing: {}",
        stdout(&stats)
    );

    let seed = aegis(&lab, &["seed", "--target", "192.0.2.10"]);
    assert_eq!(exit_code(&seed), 0, "{}\n{}", stdout(&seed), stderr(&seed));
    assert!(
        stdout(&seed).contains("1 asset(s), 3 service(s)"),
        "{}",
        stdout(&seed)
    );

    let targets = aegis(&lab, &["targets"]);
    assert_eq!(exit_code(&targets), 0, "{}", stdout(&targets));
    assert!(
        stdout(&targets).contains("2 endpoint(s)"),
        "the seeded services are HTTP endpoints: {}",
        stdout(&targets)
    );

    // The page param reads the store, so one process covers both endpoints.
    let bulk = aegis(
        &lab,
        &[
            "run",
            "httpx",
            "--profile",
            "probe_list",
            "--target",
            "192.0.2.10",
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&bulk), 0, "{}\n{}", stdout(&bulk), stderr(&bulk));
    let text = stdout(&bulk);
    assert_eq!(
        text.matches("httpx -l").count(),
        1,
        "one bulk process for the page: {text}"
    );
    let page = files_named(&lab.join("data/runs"), "targets.txt")
        .into_iter()
        .find(|path| {
            std::fs::read_to_string(path)
                .map(|body| body.lines().count() == 2)
                .unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("no two-line page under data/runs"));
    let body = std::fs::read_to_string(&page).expect("page");
    assert!(body.contains("192.0.2.10:8080"), "{body}");
    assert!(body.contains("192.0.2.10:8443"), "{body}");

    // A workflow plans against the same rows instead of the CLI target only.
    let output = aegis(
        &lab,
        &[
            "workflow",
            "run",
            "web-surface-map",
            "--target",
            "192.0.2.10",
            "--dry-run",
        ],
    );
    assert_eq!(
        exit_code(&output),
        0,
        "{}\n{}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("2 record(s) from services[where=http|https]"),
        "the store fed the workflow without a scan: {}",
        stdout(&output)
    );

    // A domain target seeds its siblings; the lab scope decides what lands.
    for rule in ["lab.example", "*.lab.example"] {
        let add = aegis(&lab, &["scope", "add", rule]);
        assert_eq!(exit_code(&add), 0, "{}", stdout(&add));
    }
    let domain = aegis(&lab, &["seed", "--target", "lab.example"]);
    assert_eq!(exit_code(&domain), 0, "{}", stdout(&domain));
    assert!(
        stdout(&domain).contains("3 asset(s), 0 service(s)"),
        "a domain seed writes the family, not services: {}",
        stdout(&domain)
    );

    // With `target_binding: name` the passive steps accept an offline lab, and
    // the three seeded domains reach the bulk probe as one page.
    let wordlist = lab.join("words.txt");
    std::fs::write(&wordlist, "admin\n").expect("wordlist");
    let run = aegis(
        &lab,
        &[
            "workflow",
            "run",
            "web-recon",
            "--target",
            "lab.example",
            "--wordlist",
            &wordlist.display().to_string(),
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&run), 0, "{}\n{}", stdout(&run), stderr(&run));
    let text = stdout(&run);
    assert_eq!(
        text.matches("httpx -l").count(),
        1,
        "the seeded page costs one process: {text}"
    );
    let page = files_named(&lab.join("data/runs"), "targets.txt")
        .into_iter()
        .find(|path| {
            std::fs::read_to_string(path)
                .map(|body| body.lines().count() == 3)
                .unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("no three-line page under data/runs"));
    let body = std::fs::read_to_string(&page).expect("page");
    for host in ["lab.example", "www.lab.example", "api.lab.example"] {
        assert!(body.contains(host), "{host} is missing from {body}");
    }

    // Clearing withdraws the surface and nothing else, so a real engagement
    // never inherits synthetic rows.
    let dry_clear = aegis(&lab, &["seed", "--clear", "--dry-run"]);
    assert_eq!(exit_code(&dry_clear), 0, "{}", stdout(&dry_clear));
    assert!(
        stdout(&dry_clear).contains("would clear 4 asset(s), 3 service(s), 1 host(s)"),
        "{}",
        stdout(&dry_clear)
    );
    let clear = aegis(&lab, &["seed", "--clear"]);
    assert_eq!(exit_code(&clear), 0, "{}", stdout(&clear));
    assert!(
        stdout(&clear).contains("cleared 4 asset(s), 3 service(s), 1 host(s)"),
        "{}",
        stdout(&clear)
    );
    let stats = aegis(&lab, &["stats"]);
    assert_eq!(exit_code(&stats), 0, "{}", stdout(&stats));
    assert!(stdout(&stats).contains("assets 0"), "{}", stdout(&stats));
    assert!(stdout(&stats).contains("services 0"), "{}", stdout(&stats));
    let again = aegis(&lab, &["seed", "--clear"]);
    assert_eq!(exit_code(&again), 0, "{}", stdout(&again));
    assert!(
        stdout(&again).contains("nothing to clear"),
        "{}",
        stdout(&again)
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn workflow_resume_reuses_the_run_and_skips_finished_steps() {
    let lab = lab_dir("resume");
    let add = aegis(&lab, &["scope", "add", "127.0.0.1/32"]);
    assert_eq!(exit_code(&add), 0, "{}", stdout(&add));

    let missing = aegis(
        &lab,
        &[
            "workflow",
            "run",
            "network-triage",
            "--target",
            "127.0.0.1",
            "--resume",
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&missing), 1, "{}", stdout(&missing));
    assert!(
        stderr(&missing).contains("no interrupted run"),
        "{}",
        stderr(&missing)
    );

    let first = aegis(
        &lab,
        &[
            "workflow",
            "run",
            "network-triage",
            "--target",
            "127.0.0.1",
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&first), 0, "{}", stdout(&first));

    // Model an interruption after the first step: the state file records it.
    let state = workflow_state(&lab);
    let finished = state.replace("\"tcp\": \"planned\"", "\"tcp\": \"succeeded\"");
    assert_ne!(finished, state, "the run must record its steps: {state}");
    std::fs::write(workflow_state_path(&lab), finished).expect("state");

    let resumed = aegis(
        &lab,
        &["workflow", "run", "network-triage", "--resume", "--dry-run"],
    );
    assert_eq!(exit_code(&resumed), 0, "{}", stdout(&resumed));
    assert!(
        stdout(&resumed).contains("already succeeded, skipping"),
        "{}",
        stdout(&resumed)
    );
    assert!(
        !stdout(&resumed).contains("tcp (nmap"),
        "{}",
        stdout(&resumed)
    );
    assert!(
        stdout(&resumed).contains("udp (nmap"),
        "{}",
        stdout(&resumed)
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn workflow_status_resume_and_retry_use_the_store() {
    let lab = lab_dir("stateful");
    let add = aegis(&lab, &["scope", "add", "127.0.0.1/32"]);
    assert_eq!(exit_code(&add), 0, "{}", stdout(&add));

    let first = aegis(
        &lab,
        &[
            "workflow",
            "run",
            "network-triage",
            "--target",
            "127.0.0.1",
            "--dry-run",
        ],
    );
    assert_eq!(exit_code(&first), 0, "{}", stdout(&first));

    let status = aegis(&lab, &["workflow", "status"]);
    assert_eq!(exit_code(&status), 0, "{}", stderr(&status));
    let report = stdout(&status);
    assert!(report.contains("network-triage"), "{report}");
    assert!(report.contains("planned"), "{report}");
    let run_id = report
        .split_whitespace()
        .next()
        .expect("a run id on the first line")
        .to_string();

    let one = aegis(&lab, &["workflow", "status", &run_id, "--json"]);
    assert_eq!(exit_code(&one), 0, "{}", stderr(&one));
    let encoded: serde_json::Value = serde_json::from_str(&stdout(&one)).expect("run json");
    assert_eq!(encoded["name"], "network-triage");
    assert_eq!(encoded["dry_run"], true);
    assert!(encoded["steps"].is_object());

    // Resuming a specific run reuses its directory and counts the attempt.
    let resumed = aegis(&lab, &["workflow", "resume", &run_id, "--dry-run"]);
    assert_eq!(
        exit_code(&resumed),
        0,
        "stdout: {}\nstderr: {}",
        stdout(&resumed),
        stderr(&resumed)
    );
    let after = aegis(&lab, &["workflow", "status", &run_id, "--json"]);
    let after: serde_json::Value = serde_json::from_str(&stdout(&after)).expect("run json");
    assert_eq!(after["id"], run_id.as_str());
    let attempts = after["steps"]
        .as_object()
        .expect("steps")
        .values()
        .filter_map(|step| step["attempts"].as_u64())
        .max()
        .unwrap_or(0);
    assert!(attempts >= 1, "a resumed step records its attempt: {after}");

    // Nothing failed in a dry run, so retry refuses to invent work.
    let retry = aegis(&lab, &["workflow", "retry", &run_id]);
    assert_eq!(exit_code(&retry), 0, "{}", stderr(&retry));
    assert!(
        stdout(&retry).contains("nothing to retry"),
        "{}",
        stdout(&retry)
    );

    let unknown = aegis(&lab, &["workflow", "status", "workflow-missing"]);
    assert_eq!(exit_code(&unknown), 1, "{}", stdout(&unknown));
    assert!(
        stderr(&unknown).contains("unknown workflow run"),
        "{}",
        stderr(&unknown)
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn doctor_reports_the_handbook_checks_and_install_hints() {
    let lab = lab_dir("doctor");
    let output = aegis(&lab, &["doctor"]);
    assert_eq!(exit_code(&output), 0, "{}", stdout(&output));
    let report = stdout(&output);
    assert!(report.starts_with("[AegisForge v"), "{report}");
    assert!(report.contains("Environment Diagnostics"), "{report}");
    assert!(report.contains("Embedded store (redb)"), "{report}");
    assert!(report.contains("Manifests"), "{report}");
    assert!(report.contains("Native PCAP"), "{report}");
    assert!(report.contains("Privileges"), "{report}");
    assert!(report.contains("net_raw"), "{report}");
    // nmap is either resolved with its version or flagged with a fix command.
    assert!(
        report
            .lines()
            .any(|line| line.contains(" nmap ") && line.contains(" : ")),
        "{report}"
    );
    assert!(
        !report.contains("Nie znaleziono w PATH"),
        "missing tools must name the install command, not just an error: {report}"
    );
    let _ = std::fs::remove_dir_all(&lab);
}

#[test]
fn from_store_refuses_when_nothing_was_discovered_yet() {
    let lab = lab_dir("from-store");
    let output = aegis(&lab, &["run", "httpx", "--from-store"]);
    assert_eq!(exit_code(&output), 1, "{}", stdout(&output));
    assert!(
        stderr(&output).contains("found no in-scope HTTP endpoints"),
        "{}",
        stderr(&output)
    );
    let _ = std::fs::remove_dir_all(&lab);
}
