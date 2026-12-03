//! Deny-by-default target scope guard.
//!
//! Every tool invocation resolves its target through [`ScopeGuard::check`].
//! Targets are addresses, networks, domain names or URLs; anything that
//! cannot be normalized is denied rather than guessed. An expired engagement
//! denies *everything*, because an expired authorization is no authorization.
//! An allowed domain is resolved before it is accepted: every answer must stay
//! inside the allowed networks and outside the deny rules, so a typo or a
//! hijacked DNS answer cannot point a scan at a VPN gateway.

use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::ScopeError;

/// Engagement file: the written authorization that drives the guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetScope {
    /// Engagement or ticket identifier.
    pub engagement: String,
    /// Who signed the rules of engagement.
    pub authorized_by: String,
    /// Hard stop after which every target is denied.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Authorized networks in CIDR notation.
    #[serde(default)]
    pub cidrs: Vec<IpNet>,
    /// Authorized single addresses.
    #[serde(default)]
    pub ips: Vec<IpAddr>,
    /// Authorized domain names; `*.example.com` matches subdomains only.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Networks refused even when an allow rule matches.
    #[serde(default)]
    pub deny_cidrs: Vec<IpNet>,
    /// Addresses refused even when an allow rule matches.
    #[serde(default)]
    pub deny_ips: Vec<IpAddr>,
    /// Domain names refused even when an allow rule matches.
    #[serde(default)]
    pub deny_domains: Vec<String>,
    /// Resolve allowed domains and require an answer inside the allowed
    /// networks. Disable it only for an offline lab with no DNS.
    #[serde(default = "verify_dns_by_default")]
    pub verify_dns: bool,
}

fn verify_dns_by_default() -> bool {
    true
}

impl TargetScope {
    /// Creates an empty scope for the given engagement.
    pub fn new(engagement: impl Into<String>, authorized_by: impl Into<String>) -> Self {
        TargetScope {
            engagement: engagement.into(),
            authorized_by: authorized_by.into(),
            expires_at: None,
            cidrs: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            deny_cidrs: Vec::new(),
            deny_ips: Vec::new(),
            deny_domains: Vec::new(),
            verify_dns: true,
        }
    }

    /// Adds an authorized CIDR, returning a readable error on bad input.
    pub fn allow_cidr(&mut self, value: &str) -> Result<(), ScopeError> {
        let net: IpNet = value
            .trim()
            .parse()
            .map_err(|error: ipnet::AddrParseError| ScopeError::InvalidCidr {
                value: value.to_string(),
                reason: error.to_string(),
            })?;
        self.cidrs.push(net);
        Ok(())
    }

    /// Adds an authorized address.
    pub fn allow_ip(&mut self, value: &str) -> Result<(), ScopeError> {
        let ip: IpAddr = value
            .trim()
            .parse()
            .map_err(
                |error: std::net::AddrParseError| ScopeError::InvalidAddress {
                    value: value.to_string(),
                    reason: error.to_string(),
                },
            )?;
        self.ips.push(ip);
        Ok(())
    }

    /// Adds an authorized domain, validating (but keeping) a `*.` wildcard.
    pub fn allow_domain(&mut self, value: &str) -> Result<(), ScopeError> {
        let domain = normalize_domain(value)?;
        self.domains.push(domain);
        Ok(())
    }
}

/// Why a target was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    /// The target was empty or whitespace only.
    Empty,
    /// The engagement expired.
    Expired,
    /// The target is not a valid address, network or domain.
    Invalid,
    /// The target is valid but not listed in the engagement file.
    NotListed,
    /// An explicit deny rule matched; a deny always beats an allow.
    DeniedByRule,
    /// The allowed domain did not resolve, so no address was confirmed.
    Unresolved,
    /// The domain resolves, but no answer is inside the allowed networks.
    ResolvedOutsideScope,
}

impl DenialReason {
    /// Stable identifier, also used as an i18n key suffix.
    pub fn as_str(self) -> &'static str {
        match self {
            DenialReason::Empty => "empty",
            DenialReason::Expired => "expired",
            DenialReason::Invalid => "invalid",
            DenialReason::NotListed => "not_listed",
            DenialReason::DeniedByRule => "denied_by_rule",
            DenialReason::Unresolved => "unresolved",
            DenialReason::ResolvedOutsideScope => "resolved_outside_scope",
        }
    }
}

/// Result of checking one target against the engagement file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeDecision {
    /// Explicitly authorized, with the matching rule for the audit trail.
    Allowed { rule: String, target: String },
    /// Refused; no process may be spawned for this target.
    Denied {
        reason: DenialReason,
        target: String,
    },
}

impl ScopeDecision {
    /// Whether the target may be used.
    pub fn is_allowed(&self) -> bool {
        matches!(self, ScopeDecision::Allowed { .. })
    }

    /// The matching scope rule, if allowed.
    pub fn rule(&self) -> Option<&str> {
        match self {
            ScopeDecision::Allowed { rule, .. } => Some(rule),
            ScopeDecision::Denied { .. } => None,
        }
    }

    /// The denial reason, if denied.
    pub fn reason(&self) -> Option<DenialReason> {
        match self {
            ScopeDecision::Allowed { .. } => None,
            ScopeDecision::Denied { reason, .. } => Some(*reason),
        }
    }

    /// The normalized target that was checked.
    pub fn target(&self) -> &str {
        match self {
            ScopeDecision::Allowed { target, .. } | ScopeDecision::Denied { target, .. } => target,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledDomain {
    /// Normalized domain, without the `*.` prefix.
    domain: String,
    /// Whether this rule matches subdomains only.
    wildcard: bool,
    /// The rule as written in the engagement file.
    label: String,
}

type ResolveFn = Arc<dyn Fn(&str) -> Option<Vec<IpAddr>> + Send + Sync>;

/// Compiled, validated scope guard.
#[derive(Clone)]
pub struct ScopeGuard {
    scope: TargetScope,
    domains: Vec<CompiledDomain>,
    denied_domains: Vec<CompiledDomain>,
    /// `None` when DNS verification is disabled for an offline lab.
    resolver: Option<ResolveFn>,
}

impl std::fmt::Debug for ScopeGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeGuard")
            .field("scope", &self.scope)
            .field("domains", &self.domains)
            .field("denied_domains", &self.denied_domains)
            .field("resolver", &self.resolver.is_some())
            .finish()
    }
}

impl ScopeGuard {
    /// Compiles an engagement file, validating every domain entry.
    pub fn new(scope: TargetScope) -> Result<Self, ScopeError> {
        let resolver: Option<ResolveFn> = if scope.verify_dns {
            Some(Arc::new(system_resolver))
        } else {
            None
        };
        Self::with_scope(scope, resolver)
    }

    /// Builds a guard with a custom resolver, so tests never touch DNS.
    pub fn with_resolver(
        scope: TargetScope,
        resolver: impl Fn(&str) -> Option<Vec<IpAddr>> + Send + Sync + 'static,
    ) -> Result<Self, ScopeError> {
        Self::with_scope(scope, Some(Arc::new(resolver)))
    }

    fn with_scope(scope: TargetScope, resolver: Option<ResolveFn>) -> Result<Self, ScopeError> {
        let domains = compile_domains(&scope.domains)?;
        let denied_domains = compile_domains(&scope.deny_domains)?;
        Ok(ScopeGuard {
            scope,
            domains,
            denied_domains,
            resolver,
        })
    }

    /// The engagement this guard was compiled from.
    pub fn scope(&self) -> &TargetScope {
        &self.scope
    }

    /// Number of scope rules (allow and deny: networks, addresses, domains).
    pub fn rule_count(&self) -> usize {
        self.scope.cidrs.len()
            + self.scope.ips.len()
            + self.domains.len()
            + self.scope.deny_cidrs.len()
            + self.scope.deny_ips.len()
            + self.denied_domains.len()
    }

    /// Checks a target; denial is the default outcome.
    pub fn check(&self, raw: &str) -> ScopeDecision {
        let target = raw.trim();
        if target.is_empty() {
            return ScopeDecision::Denied {
                reason: DenialReason::Empty,
                target: String::new(),
            };
        }
        if let Some(expires) = self.scope.expires_at {
            if Utc::now() > expires {
                return ScopeDecision::Denied {
                    reason: DenialReason::Expired,
                    target: target.to_string(),
                };
            }
        }
        let has_scheme = target.contains("://");
        let stripped = match strip_scheme(target) {
            Some(value) => value,
            None => {
                return ScopeDecision::Denied {
                    reason: DenialReason::Invalid,
                    target: target.to_string(),
                }
            }
        };
        if !has_scheme {
            // Check the whole value first so `10.20.0.0/16` is a network,
            // not the address `10.20.0.0` followed by a path.
            if let Ok(ip) = stripped.parse::<IpAddr>() {
                return self.check_ip(ip, target);
            }
            if let Ok(net) = stripped.parse::<IpNet>() {
                return self.check_net(net, target);
            }
        }
        let authority = stripped.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() {
            return ScopeDecision::Denied {
                reason: DenialReason::Invalid,
                target: target.to_string(),
            };
        }
        if let Ok(ip) = authority.parse::<IpAddr>() {
            return self.check_ip(ip, target);
        }
        if let Ok(net) = authority.parse::<IpNet>() {
            return self.check_net(net, target);
        }
        let host = match host_of(authority) {
            Some(host) if !host.is_empty() => host,
            _ => {
                return ScopeDecision::Denied {
                    reason: DenialReason::Invalid,
                    target: target.to_string(),
                }
            }
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.check_ip(ip, target);
        }
        self.check_domain(&host, target)
    }

    fn denied_ip(&self, ip: IpAddr) -> bool {
        self.scope.deny_ips.contains(&ip)
            || self.scope.deny_cidrs.iter().any(|net| net.contains(&ip))
    }

    fn check_ip(&self, ip: IpAddr, original: &str) -> ScopeDecision {
        if self.denied_ip(ip) {
            return ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: ip.to_string(),
            };
        }
        if self.scope.ips.contains(&ip) {
            return ScopeDecision::Allowed {
                rule: format!("ip:{ip}"),
                target: ip.to_string(),
            };
        }
        for net in &self.scope.cidrs {
            if net.contains(&ip) {
                return ScopeDecision::Allowed {
                    rule: format!("cidr:{net}"),
                    target: ip.to_string(),
                };
            }
        }
        ScopeDecision::Denied {
            reason: DenialReason::NotListed,
            target: if original.parse::<IpAddr>().is_ok() {
                ip.to_string()
            } else {
                original.to_string()
            },
        }
    }

    fn check_net(&self, net: IpNet, original: &str) -> ScopeDecision {
        let denied = self.scope.deny_cidrs.iter().any(|deny| covers(deny, &net));
        if denied {
            return ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: net.to_string(),
            };
        }
        for allowed in &self.scope.cidrs {
            if covers(allowed, &net) {
                return ScopeDecision::Allowed {
                    rule: format!("cidr:{allowed}"),
                    target: net.to_string(),
                };
            }
        }
        ScopeDecision::Denied {
            reason: DenialReason::NotListed,
            target: if original.parse::<IpNet>().is_ok() {
                net.to_string()
            } else {
                original.to_string()
            },
        }
    }

    fn check_domain(&self, raw: &str, original: &str) -> ScopeDecision {
        let domain = match normalize_domain(raw) {
            Ok(domain) => domain,
            Err(_) => {
                return ScopeDecision::Denied {
                    reason: DenialReason::Invalid,
                    target: original.to_string(),
                }
            }
        };
        if matching_domain(&self.denied_domains, &domain).is_some() {
            return ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: domain,
            };
        }
        if let Some(label) = matching_domain(&self.domains, &domain) {
            return self.verified(label, &domain);
        }
        ScopeDecision::Denied {
            reason: DenialReason::NotListed,
            target: domain,
        }
    }

    /// Accepts an allowed name only when every resolved address agrees.
    ///
    /// A name rule alone cannot protect against a typo or a forged DNS answer
    /// when the engagement lists networks, so each answer must be allowed and
    /// none may match a deny rule. An engagement with name rules only has no
    /// network to verify against and is accepted by name.
    fn verified(&self, rule: String, domain: &str) -> ScopeDecision {
        let allowed_by_name = ScopeDecision::Allowed {
            rule,
            target: domain.to_string(),
        };
        let Some(resolver) = &self.resolver else {
            return allowed_by_name;
        };
        if self.scope.cidrs.is_empty() && self.scope.ips.is_empty() {
            return allowed_by_name;
        }
        let Some(addresses) = resolver(domain).filter(|addresses| !addresses.is_empty()) else {
            return ScopeDecision::Denied {
                reason: DenialReason::Unresolved,
                target: domain.to_string(),
            };
        };
        let mut inside = false;
        for ip in addresses {
            if self.denied_ip(ip) {
                return ScopeDecision::Denied {
                    reason: DenialReason::DeniedByRule,
                    target: domain.to_string(),
                };
            }
            if self.allows_ip(ip) {
                inside = true;
            }
        }
        if inside {
            allowed_by_name
        } else {
            ScopeDecision::Denied {
                reason: DenialReason::ResolvedOutsideScope,
                target: domain.to_string(),
            }
        }
    }

    fn allows_ip(&self, ip: IpAddr) -> bool {
        self.scope.ips.contains(&ip) || self.scope.cidrs.iter().any(|net| net.contains(&ip))
    }
}

/// Resolves a domain through the system resolver, deduplicating answers.
fn system_resolver(domain: &str) -> Option<Vec<IpAddr>> {
    use std::net::ToSocketAddrs;

    let host = domain.strip_prefix("*.").unwrap_or(domain);
    let mut addresses = Vec::new();
    for address in (host, 443u16).to_socket_addrs().ok()? {
        let ip = address.ip();
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    if addresses.is_empty() {
        None
    } else {
        Some(addresses)
    }
}

/// Validates and lowercases a domain; keeps a leading `*.` wildcard.
pub fn normalize_domain(raw: &str) -> Result<String, ScopeError> {
    let trimmed = raw.trim();
    let (wildcard, bare) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    let bare = bare.trim_end_matches('.');
    if bare.is_empty() {
        return Err(ScopeError::InvalidDomain {
            value: raw.to_string(),
            reason: "empty domain".to_string(),
        });
    }
    // IP-shaped names would be accepted as `a.b.c.d` labels and then never
    // match, because addresses are checked before domains. Rejecting them
    // turns a silently useless rule into a load-time error.
    if bare.parse::<IpAddr>().is_ok() {
        return Err(ScopeError::InvalidDomain {
            value: raw.to_string(),
            reason: "addresses belong in `ips` or `cidrs`".to_string(),
        });
    }
    let lowered = bare.to_ascii_lowercase();
    if lowered.len() > 253 {
        return Err(ScopeError::InvalidDomain {
            value: raw.to_string(),
            reason: "domain longer than 253 characters".to_string(),
        });
    }
    for label in lowered.split('.') {
        let invalid = label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if invalid {
            return Err(ScopeError::InvalidDomain {
                value: raw.to_string(),
                reason: format!("invalid label {label:?}"),
            });
        }
    }
    if !lowered.contains('.') && lowered != "localhost" {
        return Err(ScopeError::InvalidDomain {
            value: raw.to_string(),
            reason: "a domain needs a dot (or must be `localhost`)".to_string(),
        });
    }
    Ok(if wildcard {
        format!("*.{lowered}")
    } else {
        lowered
    })
}

/// Compiles domain entries, keeping the label as written in the file.
fn compile_domains(entries: &[String]) -> Result<Vec<CompiledDomain>, ScopeError> {
    let mut compiled = Vec::with_capacity(entries.len());
    for entry in entries {
        let (wildcard, bare) = match entry.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, entry.as_str()),
        };
        compiled.push(CompiledDomain {
            domain: normalize_domain(bare)?,
            wildcard,
            label: entry.clone(),
        });
    }
    Ok(compiled)
}

/// Returns the label of the first matching domain rule.
fn matching_domain(rules: &[CompiledDomain], domain: &str) -> Option<String> {
    for rule in rules {
        let matches = if rule.wildcard {
            match domain.strip_suffix(&rule.domain) {
                Some(prefix) => prefix.len() > 1 && prefix.ends_with('.'),
                None => false,
            }
        } else {
            domain == rule.domain
        };
        if matches {
            return Some(rule.label.clone());
        }
    }
    None
}

/// Whether `outer` fully covers `inner`, family included.
fn covers(outer: &IpNet, inner: &IpNet) -> bool {
    outer.contains(&inner.network())
        && outer.prefix_len() <= inner.prefix_len()
        && outer.addr().is_ipv4() == inner.addr().is_ipv4()
}

fn strip_scheme(target: &str) -> Option<&str> {
    match target.split_once("://") {
        Some((scheme, rest)) => {
            let valid = !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
            if valid {
                Some(rest)
            } else {
                None
            }
        }
        None => Some(target),
    }
}

/// Extracts the host from `user@host:port`, `[::1]:443` or `2001:db8::1`.
fn host_of(authority: &str) -> Option<String> {
    let after_user = match authority.rsplit_once('@') {
        Some((_, rest)) => rest,
        None => authority,
    };
    if let Some(rest) = after_user.strip_prefix('[') {
        let (inside, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        return Some(inside.to_string());
    }
    if after_user.matches(':').count() > 1 {
        return Some(after_user.to_string());
    }
    if let Some((host, port)) = after_user.rsplit_once(':') {
        let numeric = !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
        if numeric {
            return Some(host.to_string());
        }
        return None;
    }
    Some(after_user.to_string())
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn guard() -> ScopeGuard {
        let mut scope = TargetScope::new("ENG-2026-014", "client security team");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_ip("192.0.2.10").expect("ip");
        scope.allow_domain("example.com").expect("domain");
        scope.allow_domain("*.corp.example.com").expect("wildcard");
        scope.verify_dns = false;
        ScopeGuard::new(scope).expect("guard")
    }

    #[test]
    fn address_inside_cidr_is_allowed_with_matching_rule() {
        let decision = guard().check("10.20.0.55");
        assert!(decision.is_allowed());
        assert_eq!(decision.rule(), Some("cidr:10.20.0.0/24"));
        assert_eq!(decision.target(), "10.20.0.55");
    }

    #[test]
    fn address_outside_scope_is_denied() {
        let decision = guard().check("10.20.1.55");
        assert!(!decision.is_allowed());
        assert_eq!(decision.reason(), Some(DenialReason::NotListed));
    }

    #[test]
    fn single_address_and_url_hosts_are_checked() {
        let guard = guard();
        assert!(guard.check("192.0.2.10").is_allowed());
        assert!(guard.check("https://192.0.2.10:8443/login").is_allowed());
        assert!(guard.check("http://example.com/health").is_allowed());
        assert!(!guard.check("http://example.org/health").is_allowed());
    }

    #[test]
    fn wildcard_domains_match_subdomains_only() {
        let guard = guard();
        assert!(guard.check("vpn.corp.example.com").is_allowed());
        assert!(guard.check("deep.vpn.corp.example.com").is_allowed());
        assert!(!guard.check("corp.example.com").is_allowed());
        // A lookalike suffix must not match: the dot is required.
        assert!(!guard.check("evilcorp.example.com").is_allowed());
    }

    #[test]
    fn domain_with_port_is_normalized() {
        let decision = guard().check("Example.COM:443");
        assert!(decision.is_allowed());
        assert_eq!(decision.target(), "example.com");
    }

    #[test]
    fn networks_must_be_fully_contained() {
        let guard = guard();
        assert!(guard.check("10.20.0.128/25").is_allowed());
        assert!(!guard.check("10.0.0.0/8").is_allowed());
        assert!(!guard.check("10.20.0.0/16").is_allowed());
    }

    #[test]
    fn deny_rules_beat_allow_rules() {
        let mut scope = TargetScope::new("ENG-2026-017", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("example.com").expect("domain");
        scope.verify_dns = false;
        scope
            .deny_cidrs
            .push("10.20.0.64/26".parse().expect("deny cidr"));
        scope.deny_ips.push("10.20.0.5".parse().expect("deny ip"));
        scope.deny_domains.push("admin.example.com".to_string());
        let guard = ScopeGuard::new(scope).expect("guard");

        assert!(guard.check("10.20.0.10").is_allowed());
        assert_eq!(
            guard.check("10.20.0.5").reason(),
            Some(DenialReason::DeniedByRule)
        );
        assert_eq!(
            guard.check("10.20.0.70").reason(),
            Some(DenialReason::DeniedByRule)
        );
        assert_eq!(
            guard.check("admin.example.com").reason(),
            Some(DenialReason::DeniedByRule)
        );
        assert!(guard.check("example.com").is_allowed());
        assert!(!guard.check("www.example.com").is_allowed());
        assert_eq!(guard.rule_count(), 5);
    }

    #[test]
    fn allowed_domains_must_resolve_inside_the_networks() {
        let mut scope = TargetScope::new("ENG-2026-020", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");

        let inside = ScopeGuard::with_resolver(scope.clone(), |_| {
            Some(vec!["10.20.0.77".parse().expect("ip")])
        })
        .expect("guard");
        assert!(inside.check("app.example.com").is_allowed());

        let outside = ScopeGuard::with_resolver(scope.clone(), |_| {
            Some(vec!["203.0.113.9".parse().expect("ip")])
        })
        .expect("guard");
        assert_eq!(
            outside.check("app.example.com").reason(),
            Some(DenialReason::ResolvedOutsideScope)
        );

        let unresolved = ScopeGuard::with_resolver(scope, |_| None).expect("guard");
        assert_eq!(
            unresolved.check("app.example.com").reason(),
            Some(DenialReason::Unresolved)
        );
    }

    #[test]
    fn a_denied_resolved_address_beats_the_name_rule() {
        let mut scope = TargetScope::new("ENG-2026-021", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        scope.deny_ips.push("10.20.0.13".parse().expect("deny ip"));

        let guard =
            ScopeGuard::with_resolver(scope, |_| Some(vec!["10.20.0.13".parse().expect("ip")]))
                .expect("guard");
        assert_eq!(
            guard.check("app.example.com").reason(),
            Some(DenialReason::DeniedByRule)
        );
    }

    #[test]
    fn expired_engagement_denies_everything() {
        let mut scope = TargetScope::new("ENG-2026-014", "client");
        scope.allow_ip("192.0.2.10").expect("ip");
        scope.expires_at = Some(Utc::now() - Duration::minutes(1));
        let guard = ScopeGuard::new(scope).expect("guard");
        let decision = guard.check("192.0.2.10");
        assert_eq!(decision.reason(), Some(DenialReason::Expired));
    }

    #[test]
    fn empty_garbage_and_credentials_are_denied() {
        let guard = guard();
        assert_eq!(guard.check("   ").reason(), Some(DenialReason::Empty));
        assert_eq!(
            guard.check("not a target").reason(),
            Some(DenialReason::Invalid)
        );
        assert_eq!(guard.check("http://").reason(), Some(DenialReason::Invalid));
        assert_eq!(
            guard
                .check("https://user:secret@example.com/login")
                .target(),
            "example.com"
        );
    }

    #[test]
    fn addresses_belong_in_ips_not_domains() {
        let mut scope = TargetScope::new("ENG-2026-016", "client");
        let error = scope.allow_domain("192.0.2.10").expect_err("must fail");
        assert!(matches!(error, ScopeError::InvalidDomain { .. }));
        let error = scope.allow_domain("2001:db8::5").expect_err("must fail");
        assert!(matches!(error, ScopeError::InvalidDomain { .. }));

        // A hand-edited scope file is validated on load, not ignored.
        let mut scope = TargetScope::new("ENG-2026-016", "client");
        scope.domains.push("10.20.0.1".to_string());
        assert!(ScopeGuard::new(scope).is_err());
    }

    #[test]
    fn ipv6_hosts_and_brackets_work() {
        let mut scope = TargetScope::new("ENG-2026-015", "client");
        scope.allow_cidr("2001:db8::/32").expect("cidr");
        let guard = ScopeGuard::new(scope).expect("guard");
        assert!(guard.check("2001:db8::5").is_allowed());
        assert!(guard.check("http://[2001:db8::5]:8080/ui").is_allowed());
        assert!(!guard.check("2001:db9::5").is_allowed());
    }
}
