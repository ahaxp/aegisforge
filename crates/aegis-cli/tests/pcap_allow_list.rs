//! The capture helper has the same safety rails as `aegis run`: the binary
//! allow-list covers the `tshark` it spawns, and `--save` refuses records the
//! engagement never authorized.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aegis_db::Store;

const TSHARK: &str = include_str!("../../../manifests/tools/04_traffic_wireshark/tshark.yaml");

const SCOPE: &str = r#"{
  "engagement": "LAB-2026-778",
  "authorized_by": "local lab rules of engagement",
  "cidrs": ["192.0.2.10/32"],
  "verify_dns": false
}
"#;

fn lab_dir(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("aegis-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("manifests/tools")).expect("lab directory");
    std::fs::write(root.join("manifests/tools/tshark.yaml"), TSHARK).expect("manifest");
    std::fs::write(root.join("scope.json"), SCOPE).expect("scope");
    // The allow-list must be consulted before the file or the binary is
    // touched, so an empty capture is enough to prove the refusal.
    std::fs::write(root.join("empty.pcap"), b"not a capture").expect("capture");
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
fn pcap_tshark_must_pass_the_binary_allow_list() {
    let lab = lab_dir("pcap-allow-list");
    write_config(&lab, "\"nmap\"");
    let blocked = aegis(
        &lab,
        &[
            "pcap",
            "inspect",
            lab.join("empty.pcap").to_str().expect("path"),
            "--use-tshark",
        ],
    );
    assert_eq!(exit_code(&blocked), 3, "{}", stdout(&blocked));
    assert!(
        stdout(&blocked).contains("allow_binaries"),
        "{}",
        stdout(&blocked)
    );
    assert!(stdout(&blocked).contains("tshark"), "{}", stdout(&blocked));
    assert!(
        !stderr(&blocked).contains("cannot start"),
        "tshark must not be spawned: {}",
        stderr(&blocked)
    );
    // A direct spawn outside `aegis run` still has to leave a trace.
    let audit = std::fs::read_to_string(lab.join("data/audit.jsonl")).expect("audit log");
    assert!(audit.contains("run.blocked"), "{audit}");
    assert!(audit.contains("tshark"), "{audit}");
    let _ = std::fs::remove_dir_all(&lab);
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn pcap_save_refuses_out_of_scope_hosts_and_flows() {
    let lab = lab_dir("pcap-scope");
    write_config(&lab, "");
    let capture = workspace_root().join("labs/sample_pcaps/http_dns.pcap");
    let saved = aegis(
        &lab,
        &[
            "pcap",
            "inspect",
            capture.to_str().expect("capture path"),
            "--save",
        ],
    );
    assert_eq!(exit_code(&saved), 0, "{}", stdout(&saved));
    assert!(
        stdout(&saved).contains("outside the engagement"),
        "{}",
        stdout(&saved)
    );
    // The sample talks from 192.0.2.20 to 192.0.2.10 and 192.0.2.53; only the
    // .10 address is authorized here, so neither flow and no host may survive.
    let store = Store::open(lab.join("data/aegis.redb")).expect("store");
    assert!(
        store.list_flows().expect("flows").is_empty(),
        "an out-of-scope flow must not become evidence"
    );
    assert!(
        store.list_hosts().expect("hosts").is_empty(),
        "an out-of-scope host must not become evidence"
    );
    let _ = std::fs::remove_dir_all(&lab);
}
