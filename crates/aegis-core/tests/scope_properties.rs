//! Property tests for the scope guard's invariants.
//!
//! The examples in `scope.rs` pin named regressions; these tests pin the
//! rules themselves over generated addresses, networks and spellings:
//!
//! * nothing outside every allow rule is ever authorized;
//! * a deny rule always beats an allow, including inside a broad CIDR;
//! * an IPv4-mapped IPv6 target is checked as the IPv4 address it denotes;
//! * non-canonical IPv4 spellings (decimal, hex, octal) never pass an allow;
//! * a name is allowed only when *every* answer stays inside the networks.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr};

use aegis_core::scope::{DenialReason, ScopeDecision, ScopeGuard, TargetScope};
use ipnet::{IpNet, Ipv4Net};
use proptest::prelude::*;

fn v4_net(bits: u32, prefix: u8) -> IpNet {
    IpNet::V4(
        Ipv4Net::new(Ipv4Addr::from(bits), prefix)
            .expect("a prefix up to 32 is valid")
            .trunc(),
    )
}

fn guard_with(cidrs: Vec<IpNet>, deny_cidrs: Vec<IpNet>, deny_ips: Vec<IpAddr>) -> ScopeGuard {
    let mut scope = TargetScope::new("PROP", "property test");
    scope.verify_dns = false;
    scope.cidrs = cidrs;
    scope.deny_cidrs = deny_cidrs;
    scope.deny_ips = deny_ips;
    ScopeGuard::new(scope).expect("the generated scope compiles")
}

proptest! {
    #[test]
    fn nothing_outside_every_allow_rule_is_authorized(
        allow_a in any::<u32>(),
        prefix_a in 8u8..=32,
        allow_b in any::<u32>(),
        prefix_b in 8u8..=32,
        deny_bits in any::<u32>(),
        deny_prefix in 8u8..=32,
        probe in any::<u32>(),
    ) {
        let allowed = vec![v4_net(allow_a, prefix_a), v4_net(allow_b, prefix_b)];
        let denied = v4_net(deny_bits, deny_prefix);
        let target = IpAddr::V4(Ipv4Addr::from(probe));
        let guard = guard_with(allowed.clone(), vec![denied], Vec::new());

        let decision = guard.check(&target.to_string());
        let inside_allow = allowed.iter().any(|net| net.contains(&target));
        let inside_deny = denied.contains(&target);
        let expected = inside_allow && !inside_deny;

        prop_assert_eq!(
            decision.is_allowed(),
            expected,
            "{} against {:?} with deny {}",
            target,
            allowed,
            denied
        );
        if inside_deny {
            prop_assert_eq!(decision.reason(), Some(DenialReason::DeniedByRule));
        }
    }

    #[test]
    fn a_deny_rule_beats_an_allow_that_contains_it(
        allow_bits in any::<u32>(),
        allow_prefix in 8u8..=32,
        offset in any::<u32>(),
    ) {
        let allow = v4_net(allow_bits, allow_prefix);
        // Generate a target *inside* the allow rule instead of rejecting
        // outside draws: `prop_assume!` would throw away almost every case.
        let host_bits = 32 - u32::from(allow_prefix);
        let host_mask = (1u32 << host_bits) - 1;
        let target_bits = (allow_bits & !host_mask) | (offset & host_mask);
        let target = IpAddr::V4(Ipv4Addr::from(target_bits));
        prop_assert!(allow.contains(&target));

        let by_ip = guard_with(vec![allow], Vec::new(), vec![target]);
        prop_assert_eq!(
            by_ip.check(&target.to_string()).reason(),
            Some(DenialReason::DeniedByRule)
        );

        let by_net = guard_with(vec![allow], vec![v4_net(target_bits, 32)], Vec::new());
        prop_assert_eq!(
            by_net.check(&target.to_string()).reason(),
            Some(DenialReason::DeniedByRule)
        );
    }

    #[test]
    fn an_ipv4_mapped_target_is_checked_as_ipv4(
        bits in any::<u32>(),
        denied in any::<bool>(),
    ) {
        let ip = Ipv4Addr::from(bits);
        let mut scope = TargetScope::new("PROP", "property test");
        scope.verify_dns = false;
        scope.cidrs = vec![v4_net(bits, 32)];
        if denied {
            scope.deny_ips = vec![IpAddr::V4(ip)];
        }
        let guard = ScopeGuard::new(scope).expect("scope compiles");

        let mapped = format!("::ffff:{ip}");
        prop_assert_eq!(
            guard.check(&mapped).is_allowed(),
            !denied,
            "mapped form {}",
            mapped
        );
        prop_assert_eq!(guard.check(&ip.to_string()).is_allowed(), !denied);
    }

    #[test]
    fn non_canonical_spellings_of_an_allowed_address_are_refused(bits in any::<u32>()) {
        // The allow rule covers every IPv4 address, so only the parser stands
        // between a decimal/hex/octal spelling and an authorized process.
        let guard = guard_with(vec![v4_net(0, 0)], Vec::new(), Vec::new());
        let [a, b, c, d] = Ipv4Addr::from(bits).octets();
        let forms = [
            bits.to_string(),
            format!("0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}"),
            format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
        ];
        for form in forms {
            let decision = guard.check(&form);
            prop_assert!(
                !decision.is_allowed(),
                "{form:?} passed a 0.0.0.0/0 allow as {:?}",
                decision
            );
        }
    }

    #[test]
    fn a_name_is_allowed_only_when_every_answer_is_inside(
        allow_bits in any::<u32>(),
        first in any::<u32>(),
        second in any::<u32>(),
    ) {
        let allow = v4_net(allow_bits, 24);
        let answers = vec![
            IpAddr::V4(Ipv4Addr::from(first)),
            IpAddr::V4(Ipv4Addr::from(second)),
        ];

        let mut scope = TargetScope::new("PROP", "property test");
        scope.allow_cidr(&allow.to_string()).expect("cidr");
        scope.allow_domain("*.example.com").expect("domain");
        let resolver_answers = answers.clone();
        let guard = ScopeGuard::with_resolver(scope, move |_| Some(resolver_answers.clone()))
            .expect("guard compiles");

        let decision: ScopeDecision = guard.check("lab.example.com");
        let expected = answers.iter().all(|ip| allow.contains(ip));
        prop_assert_eq!(
            decision.is_allowed(),
            expected,
            "answers {:?} against {}",
            answers,
            allow
        );
    }
}
