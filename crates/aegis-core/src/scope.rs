//! Deny-by-default target scope guard.
//!
//! Every tool invocation resolves its target through [`ScopeGuard::check`].
//! Targets are addresses, networks, domain names or URLs; anything that
//! cannot be normalized is denied rather than guessed. An expired engagement
//! denies *everything*, because an expired authorization is no authorization.

use std::net::IpAddr;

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
}

impl DenialReason {
    /// Stable identifier, also used as an i18n key suffix.
    pub fn as_str(self) -> &'static str {
        match self {
            DenialReason::Empty => "empty",
            DenialReason::Expired => "expired",
            DenialReason::Invalid => "invalid",
            DenialReason::NotListed => "not_listed",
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

/// Compiled, validated scope guard.
#[derive(Debug, Clone)]
pub struct ScopeGuard {
    scope: TargetScope,
    domains: Vec<CompiledDomain>,
}

impl ScopeGuard {
    /// Compiles an engagement file, validating every domain entry.
    pub fn new(scope: TargetScope) -> Result<Self, ScopeError> {
        let mut domains = Vec::with_capacity(scope.domains.len());
        for entry in &scope.domains {
            let (wildcard, bare) = match entry.strip_prefix("*.") {
                Some(rest) => (true, rest),
                None => (false, entry.as_str()),
            };
            let domain = normalize_domain(bare)?;
            domains.push(CompiledDomain {
                domain,
                wildcard,
                label: entry.clone(),
            });
        }
        Ok(ScopeGuard { scope, domains })
    }

    /// The engagement this guard was compiled from.
    pub fn scope(&self) -> &TargetScope {
        &self.scope
    }

    /// Number of scope rules (networks + addresses + domains).
    pub fn rule_count(&self) -> usize {
        self.scope.cidrs.len() + self.scope.ips.len() + self.domains.len()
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

    fn check_ip(&self, ip: IpAddr, original: &str) -> ScopeDecision {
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
        for allowed in &self.scope.cidrs {
            let contains_network = allowed.contains(&net.network())
                && allowed.prefix_len() <= net.prefix_len()
                && allowed.addr().is_ipv4() == net.addr().is_ipv4();
            if contains_network {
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
        for rule in &self.domains {
            let matches = if rule.wildcard {
                match domain.strip_suffix(&rule.domain) {
                    Some(prefix) => prefix.len() > 1 && prefix.ends_with('.'),
                    None => false,
                }
            } else {
                domain == rule.domain
            };
            if matches {
                return ScopeDecision::Allowed {
                    rule: rule.label.clone(),
                    target: domain,
                };
            }
        }
        ScopeDecision::Denied {
            reason: DenialReason::NotListed,
            target: domain,
        }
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
