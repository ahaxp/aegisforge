//! Tier 2 guard: the lab compose file must only publish loopback ports.
//!
//! The container images are vulnerable by design, so a single `"3000:3000"`
//! mapping would expose them to every network the host is attached to. Docker
//! is not required to run this test: it reads the YAML file only.
// A test crate is its own crate root, so the `cfg_attr(test)` allowance in
// `lib.rs` cannot reach it; a failed expectation must still panic.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use serde_yaml::Value;

fn compose() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join("docker-compose.yml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_yaml::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn every_lab_port_is_bound_to_loopback() {
    let document = compose();
    let services = document
        .get("services")
        .and_then(Value::as_mapping)
        .expect("services mapping");

    let names: Vec<&str> = services
        .keys()
        .map(|name| name.as_str().expect("service name"))
        .collect();
    for expected in ["juice-shop", "dvwa"] {
        assert!(
            names.contains(&expected),
            "{expected} missing from {names:?}"
        );
    }

    let mut published = 0usize;
    for (name, service) in services {
        let name = name.as_str().expect("service name");
        let ports = service
            .get("ports")
            .and_then(Value::as_sequence)
            .unwrap_or_else(|| panic!("{name} has no ports"));
        assert!(!ports.is_empty(), "{name} publishes nothing");
        for port in ports {
            let port = port
                .as_str()
                .unwrap_or_else(|| panic!("{name}: port mapping must be a string"));
            assert!(
                port.starts_with("127.0.0.1:"),
                "{name}: {port:?} is not bound to loopback"
            );
            published += 1;
        }
    }
    assert_eq!(published, 2, "both lab targets publish exactly one port");
}

#[test]
fn the_committed_lab_authorizes_loopback_only() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("labs")
        .join("scope.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let scope: aegis_core::TargetScope =
        serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

    // `httpx` and `nuclei` default to a pinned binding, so the guard must turn
    // the name into the addresses the tool is given. The only authorized name
    // is `localhost`, which the hosts file answers, so the lookup never leaves
    // the machine. Both families are authorized because `localhost` resolves
    // to `::1` as well as `127.0.0.1`, and every answer has to be checked.
    assert!(
        scope.verify_dns,
        "the lab's pinned tools need a verified address"
    );
    assert!(
        scope.cidrs.iter().all(|net| net.addr().is_loopback()),
        "only loopback networks may be authorized: {:?}",
        scope.cidrs
    );
    assert!(
        scope.cidrs.iter().any(|net| net.addr().is_ipv4()),
        "IPv4 loopback missing: {:?}",
        scope.cidrs
    );
    assert!(
        scope.cidrs.iter().any(|net| net.addr().is_ipv6()),
        "IPv6 loopback missing: {:?}",
        scope.cidrs
    );
    assert!(
        scope.ips.iter().all(std::net::IpAddr::is_loopback),
        "only loopback addresses may be authorized: {:?}",
        scope.ips
    );
    for domain in &scope.domains {
        let name = domain.trim_start_matches("*.");
        assert_eq!(name, "localhost", "{domain} is not a local name");
    }
}

/// The lab runs deliberately vulnerable images, so a floating tag is a
/// supply-chain hole: today's `latest` is not the image that was reviewed.
#[test]
fn the_lab_images_are_the_reviewed_targets() {
    let document = compose();
    let services = document
        .get("services")
        .and_then(Value::as_mapping)
        .expect("services mapping");
    for (name, image) in [
        (
            "juice-shop",
            "bkimminich/juice-shop:v20.5.0@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09",
        ),
        (
            "dvwa",
            "ghcr.io/digininja/dvwa:latest@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115",
        ),
    ] {
        let actual = services
            .get(name)
            .and_then(|service| service.get("image"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert_eq!(actual, image, "{name}");
        assert!(
            actual.contains("@sha256:"),
            "{name}: {actual:?} is not pinned by digest"
        );
    }
}
