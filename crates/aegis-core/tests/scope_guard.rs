//! Tier 1: the scope guard refuses out-of-scope targets before any network
//! work happens.
//!
//! The engagement below authorizes a single lab address, `10.10.11.24/32`, the
//! way a THM or HTB room does. The guards in these tests install a resolver
//! that panics (or returns a forged answer) whenever it is called, so a check
//! that passes without panicking also proves that no DNS query was made: an
//! address is decided from the engagement file alone.
// A test crate is its own crate root, so the `cfg_attr(test)` allowance in
// `lib.rs` cannot reach it; a failed expectation must still panic.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::IpAddr;

use aegis_core::scope::{DenialReason, ScopeDecision, ScopeGuard, TargetScope};

fn lab_scope() -> TargetScope {
    let mut scope = TargetScope::new("LAB-2026-001", "Rules of engagement");
    scope
        .allow_cidr("10.10.11.24/32")
        .expect("lab CIDR should parse");
    scope
        .allow_domain("shop.lab.example")
        .expect("lab domain should parse");
    scope
}

/// A guard whose resolver panics: IP targets must never reach DNS.
fn offline_guard() -> ScopeGuard {
    ScopeGuard::with_resolver(lab_scope(), |domain| {
        panic!("resolver must not be called for an IP target ({domain})")
    })
    .expect("lab scope should compile")
}

#[test]
fn public_resolver_is_refused_offline() {
    let guard = offline_guard();
    for target in ["8.8.8.8", "https://8.8.8.8/", "8.8.8.8:53", "1.1.1.1"] {
        let decision = guard.check(target);
        assert!(!decision.is_allowed(), "{target} must be refused");
        assert_eq!(
            decision.reason(),
            Some(DenialReason::NotListed),
            "{target}: {decision:?}"
        );
    }
}

#[test]
fn vpn_gateway_is_refused_offline() {
    let guard = offline_guard();
    for target in [
        "10.10.0.1",
        "https://10.10.0.1:443/",
        "10.10.0.1/32",
        "10.10.0.0/16",
    ] {
        let decision = guard.check(target);
        assert!(!decision.is_allowed(), "{target} must be refused");
        assert_eq!(
            decision.reason(),
            Some(DenialReason::NotListed),
            "{target}: {decision:?}"
        );
    }
}

#[test]
fn the_authorized_lab_address_is_allowed_offline() {
    let guard = offline_guard();
    for target in ["10.10.11.24", "http://10.10.11.24:8080/"] {
        let decision = guard.check(target);
        assert!(decision.is_allowed(), "{target}: {decision:?}");
        assert_eq!(
            decision.rule(),
            Some("cidr:10.10.11.24/32"),
            "{target}: {decision:?}"
        );
    }
}

#[test]
fn deny_rules_beat_allow_rules() {
    let mut scope = TargetScope::new("LAB-2026-001", "Rules of engagement");
    scope.allow_cidr("10.10.0.0/16").expect("CIDR");
    scope.deny_ips.push("10.10.0.1".parse().expect("IP"));
    let guard = ScopeGuard::with_resolver(scope, |_| None).expect("scope");

    let denied = guard.check("10.10.0.1");
    assert!(!denied.is_allowed());
    assert_eq!(denied.reason(), Some(DenialReason::DeniedByRule));
    assert!(guard.check("10.10.11.24").is_allowed());
}

#[test]
fn an_expired_engagement_denies_everything() {
    let mut scope = lab_scope();
    scope.expires_at = Some(chrono::Utc::now() - chrono::Duration::seconds(60));
    let guard = ScopeGuard::with_resolver(scope, |_| None).expect("scope");

    for target in ["10.10.11.24", "http://10.10.11.24:8080/"] {
        let decision = guard.check(target);
        assert!(!decision.is_allowed());
        assert_eq!(decision.reason(), Some(DenialReason::Expired));
    }
}

#[test]
fn empty_and_malformed_targets_are_refused() {
    let guard = offline_guard();
    assert_eq!(guard.check("   ").reason(), Some(DenialReason::Empty));
    assert_eq!(guard.check("").reason(), Some(DenialReason::Empty));
    assert_eq!(
        guard.check("not a host name").reason(),
        Some(DenialReason::Invalid)
    );
    assert_eq!(
        guard.check("https://").reason(),
        Some(DenialReason::Invalid)
    );
}

#[test]
fn a_typo_that_resolves_outside_the_scope_is_refused() {
    let scope = lab_scope();
    let hijacked = ScopeGuard::with_resolver(scope.clone(), |_| {
        Some(vec!["8.8.8.8".parse::<IpAddr>().expect("IP")])
    })
    .expect("scope");
    let decision = hijacked.check("shop.lab.example");
    assert!(!decision.is_allowed());
    assert_eq!(decision.reason(), Some(DenialReason::ResolvedOutsideScope));

    let silent = ScopeGuard::with_resolver(scope, |_| None).expect("scope");
    let decision = silent.check("shop.lab.example");
    assert!(!decision.is_allowed());
    assert_eq!(decision.reason(), Some(DenialReason::Unresolved));
}

#[test]
fn an_allowed_domain_is_accepted_only_when_every_answer_is_inside() {
    let guard = ScopeGuard::with_resolver(lab_scope(), |_| {
        Some(vec![
            "10.10.11.24".parse::<IpAddr>().expect("IP"),
            "10.10.11.24".parse::<IpAddr>().expect("IP"),
        ])
    })
    .expect("scope");
    let decision = guard.check("shop.lab.example");
    assert!(decision.is_allowed(), "{decision:?}");
    assert_eq!(decision.rule(), Some("shop.lab.example"));
}

#[test]
fn an_offline_lab_may_disable_dns_verification() {
    let mut scope = lab_scope();
    scope.verify_dns = false;
    let guard = ScopeGuard::new(scope).expect("scope");
    assert!(guard.check("shop.lab.example").is_allowed());
}

/// A denial is a value, not a side effect: nothing in it can have started a
/// process, so no tool can be spawned for a refused target.
#[test]
fn refusals_carry_no_side_effects() {
    let guard = offline_guard();
    let decisions: Vec<ScopeDecision> = ["8.8.8.8", "10.10.0.1"]
        .into_iter()
        .map(|target| guard.check(target))
        .collect();
    assert_eq!(decisions.len(), 2);
    assert!(decisions.iter().all(|decision| !decision.is_allowed()));
}
