//! Deny-by-default target scope guard.
//!
//! Every tool invocation resolves its target through [`ScopeGuard::authorize`].
//! Targets are addresses, networks, domain names or URLs; anything that
//! cannot be normalized is denied rather than guessed. An expired engagement
//! denies *everything*, because an expired authorization is no authorization.
//!
//! A domain is resolved exactly once. Every returned A/AAAA answer must stay
//! inside the allowed networks and outside the deny rules, and the verified
//! addresses are carried in [`AuthorizedTarget`] so the runner can substitute
//! a pinned address into the tool arguments instead of letting the tool make
//! its own, independent DNS lookup. A typo or a hijacked DNS answer therefore
//! cannot point a scan at a VPN gateway after the check passed.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use crate::error::ScopeError;

/// Longest target accepted before parsing; a URL or name longer than this is
/// a mistake or an attempt to exhaust the parser.
pub const MAX_TARGET_LEN: usize = 4_096;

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
    /// The domain resolves, but at least one answer is outside the allowed
    /// networks.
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

/// What kind of target the engagement authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// A single IPv4 or IPv6 address.
    Ip,
    /// A network in CIDR notation.
    Network,
    /// A domain name without a scheme.
    Domain,
    /// A URL with a scheme, host and optional path.
    Url,
}

/// How a tool receives its target.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TargetBinding {
    /// Substitute the verified address (or network) into the argument vector.
    /// The tool cannot perform a second DNS lookup because it never sees the
    /// name.
    #[default]
    Pinned,
    /// Keep the host name for TLS/SNI and add a resolve-style mapping such as
    /// `--resolve host:port:ip`. The manifest declares the mapping arguments.
    Resolve,
    /// Keep the host name and pin nothing.
    ///
    /// Only for a passive tool whose own query *is* that name, such as
    /// `subfinder -d domain` or `dnsx -d domain`. Such a tool never asks the
    /// system for an address, so there is no second lookup to prevent, and an
    /// engagement without DNS (an offline lab) can still run it.
    Name,
}

impl TargetBinding {
    /// Stable name used in manifests and audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            TargetBinding::Pinned => "pinned",
            TargetBinding::Resolve => "resolve",
            TargetBinding::Name => "name",
        }
    }
}

/// A target that passed the scope guard, with the verified addresses pinned.
///
/// The fields are private: only [`ScopeGuard::authorize`] can build one, so a
/// caller cannot skip the check and hand the runner an unchecked target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorizedTarget {
    /// Sanitized value the operator typed (credentials removed from URLs).
    original: String,
    /// What kind of target this is.
    kind: TargetKind,
    /// Normalized host: an address, a network or a lower-case domain.
    host: String,
    /// URL scheme, if the target was written as a URL.
    scheme: Option<String>,
    /// Explicit port, if the target carried one.
    port: Option<u16>,
    /// URL path, query and fragment, including the leading `/`.
    path: String,
    /// Every verified A/AAAA answer, sorted and deduplicated. Empty for an
    /// IP/network target or an offline name check.
    ips: Vec<IpAddr>,
    /// The authorized network, when the target is a CIDR.
    network: Option<IpNet>,
    /// The scope rule that matched, for the audit trail.
    rule: String,
}

impl AuthorizedTarget {
    /// Sanitized value the operator typed.
    pub fn original(&self) -> &str {
        &self.original
    }

    /// What kind of target was authorized.
    pub fn kind(&self) -> TargetKind {
        self.kind
    }

    /// Whether the target names a host rather than an address.
    ///
    /// A pinned name is rendered as an address, so an HTTP tool needs the name
    /// separately to keep a virtual host's `Host` header.
    pub fn is_named(&self) -> bool {
        match self.kind {
            TargetKind::Domain => true,
            TargetKind::Url => self.host.parse::<IpAddr>().is_err(),
            TargetKind::Ip | TargetKind::Network => false,
        }
    }

    /// Normalized host or network.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Every verified address, sorted and deduplicated.
    pub fn ips(&self) -> &[IpAddr] {
        &self.ips
    }

    /// The first pinned address, if any.
    pub fn pinned_ip(&self) -> Option<IpAddr> {
        self.ips.first().copied()
    }

    /// The authorized network, when the target is a CIDR.
    pub fn network(&self) -> Option<IpNet> {
        self.network
    }

    /// The matching scope rule.
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// Explicit port, or the scheme default (80/443).
    pub fn port(&self) -> Option<u16> {
        self.port.or_else(|| default_port(self.scheme.as_deref()))
    }

    /// The value the guard itself matched: an address, a network or a name.
    pub fn decision_target(&self) -> &str {
        &self.host
    }

    /// Whether this target was pinned to at least one verified address.
    pub fn is_pinned(&self) -> bool {
        !self.ips.is_empty() || self.kind == TargetKind::Ip || self.kind == TargetKind::Network
    }

    /// The sanitized URL (credentials removed), for evidence and reports.
    pub fn url(&self) -> String {
        match self.kind {
            TargetKind::Url => self.render_url(&self.host),
            _ => self.host.clone(),
        }
    }

    /// The value to substitute into `{target}` for the selected binding.
    pub fn tool_target(&self, binding: TargetBinding) -> String {
        match binding {
            TargetBinding::Pinned => self.pinned_value(),
            TargetBinding::Resolve | TargetBinding::Name => self.host_value(),
        }
    }

    /// Reserved placeholders available to a resolve-style mapping.
    ///
    /// `target_ip` is empty when the engagement has no DNS (offline lab) or
    /// the target is a network; a manifest that requires a mapping is then
    /// rejected before spawning.
    pub fn reserved_values(&self) -> BTreeMap<String, String> {
        let mut values = BTreeMap::new();
        values.insert("target_ip".to_string(), self.target_ip());
        values.insert("target_host".to_string(), self.host.clone());
        values.insert("target_hostport".to_string(), self.target_hostport());
        values.insert(
            "target_port".to_string(),
            self.port().map(|port| port.to_string()).unwrap_or_default(),
        );
        values.insert("target_url".to_string(), self.url());
        values.insert("target_rule".to_string(), self.rule.clone());
        values
    }

    /// The first pinned address as text, or an empty string.
    pub fn target_ip(&self) -> String {
        self.pinned_ip()
            .map(|ip| ip.to_string())
            .unwrap_or_default()
    }

    /// Host and port in `host:port` form, for resolve-style mappings.
    pub fn target_hostport(&self) -> String {
        let host = bracket_host(&self.host);
        match self.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        }
    }

    fn pinned_value(&self) -> String {
        match self.kind {
            TargetKind::Ip => self.host.clone(),
            TargetKind::Network => self
                .network
                .map(|net| net.to_string())
                .unwrap_or_else(|| self.host.clone()),
            TargetKind::Domain => self
                .pinned_ip()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| self.host.clone()),
            TargetKind::Url => match self.pinned_ip() {
                Some(ip) => self.render_url(&bracket(ip)),
                None => self.render_url(&self.host),
            },
        }
    }

    fn host_value(&self) -> String {
        match self.kind {
            TargetKind::Url => self.render_url(&self.host),
            TargetKind::Domain => match self.port {
                Some(port) => format!("{}:{port}", self.host),
                None => self.host.clone(),
            },
            _ => self.host.clone(),
        }
    }

    fn render_url(&self, host: &str) -> String {
        let scheme = self.scheme.as_deref().unwrap_or("http");
        let mut rendered = format!("{scheme}://{}", bracket_host(host));
        if let Some(port) = self.port {
            rendered.push(':');
            rendered.push_str(&port.to_string());
        }
        rendered.push_str(&self.path);
        rendered
    }
}

fn default_port(scheme: Option<&str>) -> Option<u16> {
    match scheme {
        Some("http") => Some(80),
        Some("https") => Some(443),
        _ => None,
    }
}

fn bracket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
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

    fn with_scope(mut scope: TargetScope, resolver: Option<ResolveFn>) -> Result<Self, ScopeError> {
        // An IPv4-mapped IPv6 address is an IPv4 address to the operating
        // system. Canonicalize rules and targets so `::ffff:10.0.0.5` cannot
        // bypass a deny rule written as `10.0.0.5`, or match a broad IPv6
        // allow rule that the operator never meant to cover IPv4 loopback.
        for net in scope.cidrs.iter_mut().chain(scope.deny_cidrs.iter_mut()) {
            *net = canonical_net(*net);
        }
        for ip in scope.ips.iter_mut().chain(scope.deny_ips.iter_mut()) {
            *ip = canonical_ip(*ip);
        }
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

    /// Authorizes a target, resolving an allowed name exactly once.
    ///
    /// On success the returned [`AuthorizedTarget`] carries every verified
    /// address; on failure the [`ScopeDecision`] explains the refusal. No
    /// process may be spawned for an `Err` value.
    pub fn authorize(&self, raw: &str) -> Result<AuthorizedTarget, ScopeDecision> {
        let parsed = parse_target(raw)?;
        if let Some(expires) = self.scope.expires_at {
            if Utc::now() > expires {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::Expired,
                    target: parsed.original.clone(),
                });
            }
        }
        // A URL whose host is an address is an address target with a path;
        // only a URL with a name needs the domain rules and one DNS lookup.
        if parsed.ip.is_some() {
            return self.authorize_ip(&parsed);
        }
        match parsed.kind {
            TargetKind::Ip => self.authorize_ip(&parsed),
            TargetKind::Network => self.authorize_net(&parsed),
            TargetKind::Domain | TargetKind::Url => self.authorize_domain(&parsed),
        }
    }

    /// Checks a target; denial is the default outcome.
    ///
    /// This is the compatibility wrapper around [`ScopeGuard::authorize`] for
    /// callers that only need a verdict. The runner path uses `authorize` so
    /// it can pin the verified addresses.
    pub fn check(&self, raw: &str) -> ScopeDecision {
        match self.authorize(raw) {
            Ok(target) => ScopeDecision::Allowed {
                rule: target.rule.clone(),
                target: target.decision_target().to_string(),
            },
            Err(denial) => denial,
        }
    }

    /// Reviews a value a tool reported, without resolving or pinning it.
    ///
    /// A parser can meet a name that a redirect, a crawl or a certificate
    /// pulled in, and the store must not keep a surface nobody authorized. The
    /// check is rule-only on purpose: a discovered name need not resolve — a
    /// subdomain listed in a certificate is evidence even when it has no A
    /// record — so a DNS lookup here would throw away what the engagement
    /// allowed. Nothing on this path can reach a tool: only
    /// [`ScopeGuard::authorize`] builds an [`AuthorizedTarget`].
    pub fn review(&self, raw: &str) -> ScopeDecision {
        let parsed = match parse_target(raw) {
            Ok(parsed) => parsed,
            Err(denial) => return denial,
        };
        if let Some(expires) = self.scope.expires_at {
            if Utc::now() > expires {
                return ScopeDecision::Denied {
                    reason: DenialReason::Expired,
                    target: parsed.original.clone(),
                };
            }
        }
        if let Some(ip) = parsed.ip {
            return self.review_ip(ip);
        }
        if let Some(net) = parsed.network {
            return self.review_net(net);
        }
        let domain = match normalize_domain(&parsed.host) {
            Ok(domain) => domain,
            Err(_) => {
                return ScopeDecision::Denied {
                    reason: DenialReason::Invalid,
                    target: parsed.original,
                }
            }
        };
        if matching_domain(&self.denied_domains, &domain).is_some() {
            return ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: domain,
            };
        }
        match matching_domain(&self.domains, &domain) {
            Some(rule) => ScopeDecision::Allowed {
                rule,
                target: domain,
            },
            None => ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                target: domain,
            },
        }
    }

    fn review_ip(&self, ip: IpAddr) -> ScopeDecision {
        if self.denied_ip(ip) {
            return ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: ip.to_string(),
            };
        }
        let rule = if self.scope.ips.contains(&ip) {
            format!("ip:{ip}")
        } else if let Some(net) = self.scope.cidrs.iter().find(|net| net.contains(&ip)) {
            format!("cidr:{net}")
        } else {
            return ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                target: ip.to_string(),
            };
        };
        ScopeDecision::Allowed {
            rule,
            target: ip.to_string(),
        }
    }

    fn review_net(&self, net: IpNet) -> ScopeDecision {
        if self.network_is_denied(&net) {
            return ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: net.to_string(),
            };
        }
        match self
            .scope
            .cidrs
            .iter()
            .find(|allowed| covers(allowed, &net))
        {
            Some(allowed) => ScopeDecision::Allowed {
                rule: format!("cidr:{allowed}"),
                target: net.to_string(),
            },
            None => ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                target: net.to_string(),
            },
        }
    }

    fn denied_ip(&self, ip: IpAddr) -> bool {
        self.scope.deny_ips.contains(&ip)
            || self.scope.deny_cidrs.iter().any(|net| net.contains(&ip))
    }

    /// Whether any deny rule touches the target network.
    fn network_is_denied(&self, net: &IpNet) -> bool {
        self.scope.deny_ips.iter().any(|ip| net.contains(ip))
            || self
                .scope
                .deny_cidrs
                .iter()
                .any(|deny| intersects(deny, net))
    }

    fn authorize_ip(&self, parsed: &ParsedTarget) -> Result<AuthorizedTarget, ScopeDecision> {
        let ip = parsed.ip.ok_or_else(|| ScopeDecision::Denied {
            reason: DenialReason::Invalid,
            target: parsed.original.clone(),
        })?;
        if self.denied_ip(ip) {
            return Err(ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: ip.to_string(),
            });
        }
        let rule = if self.scope.ips.contains(&ip) {
            format!("ip:{ip}")
        } else if let Some(net) = self.scope.cidrs.iter().find(|net| net.contains(&ip)) {
            format!("cidr:{net}")
        } else {
            return Err(ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                target: ip.to_string(),
            });
        };
        Ok(AuthorizedTarget {
            original: parsed.original.clone(),
            kind: parsed.kind,
            host: ip.to_string(),
            scheme: parsed.scheme.clone(),
            port: parsed.port,
            path: parsed.path.clone(),
            ips: vec![ip],
            network: None,
            rule,
        })
    }

    fn authorize_net(&self, parsed: &ParsedTarget) -> Result<AuthorizedTarget, ScopeDecision> {
        let net = parsed.network.ok_or_else(|| ScopeDecision::Denied {
            reason: DenialReason::Invalid,
            target: parsed.original.clone(),
        })?;
        // A deny rule protects its addresses even when the target network is
        // broader: authorizing `10.0.0.0/24` must not scan the denied
        // `10.0.0.64/26` slice, and a denied single address inside the range
        // is just as binding.
        if self.network_is_denied(&net) {
            return Err(ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: net.to_string(),
            });
        }
        let rule = match self
            .scope
            .cidrs
            .iter()
            .find(|allowed| covers(allowed, &net))
        {
            Some(allowed) => format!("cidr:{allowed}"),
            None => {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::NotListed,
                    target: net.to_string(),
                })
            }
        };
        Ok(AuthorizedTarget {
            original: parsed.original.clone(),
            kind: TargetKind::Network,
            host: net.to_string(),
            scheme: None,
            port: None,
            path: String::new(),
            ips: Vec::new(),
            network: Some(net),
            rule,
        })
    }

    fn authorize_domain(&self, parsed: &ParsedTarget) -> Result<AuthorizedTarget, ScopeDecision> {
        let domain = match normalize_domain(&parsed.host) {
            Ok(domain) => domain,
            Err(_) => {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::Invalid,
                    target: parsed.original.clone(),
                })
            }
        };
        if matching_domain(&self.denied_domains, &domain).is_some() {
            return Err(ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                target: domain,
            });
        }
        let rule = match matching_domain(&self.domains, &domain) {
            Some(rule) => rule,
            None => {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::NotListed,
                    target: domain,
                })
            }
        };
        let ips = self.resolve_and_verify(&domain)?;
        Ok(AuthorizedTarget {
            original: parsed.original.clone(),
            kind: parsed.kind,
            host: domain,
            scheme: parsed.scheme.clone(),
            port: parsed.port,
            path: parsed.path.clone(),
            ips,
            network: None,
            rule,
        })
    }

    /// Resolves an allowed name once and requires every answer to be in scope.
    ///
    /// A name rule alone cannot protect against a typo or a forged DNS answer
    /// when the engagement lists networks, so each answer must be allowed and
    /// none may match a deny rule. An engagement with name rules only has no
    /// network to verify against; the answer is still pinned for the runner
    /// when a resolver is available.
    fn resolve_and_verify(&self, domain: &str) -> Result<Vec<IpAddr>, ScopeDecision> {
        let must_verify = !self.scope.cidrs.is_empty() || !self.scope.ips.is_empty();
        let Some(resolver) = &self.resolver else {
            // `verify_dns: false` is an explicit offline-lab switch. The name
            // is accepted by rule, but there is no address to pin.
            return Ok(Vec::new());
        };
        let Some(addresses) = resolver(domain).filter(|addresses| !addresses.is_empty()) else {
            if must_verify {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::Unresolved,
                    target: domain.to_string(),
                });
            }
            return Ok(Vec::new());
        };
        let mut unique: Vec<IpAddr> = Vec::with_capacity(addresses.len());
        for ip in addresses {
            let ip = canonical_ip(ip);
            if !unique.contains(&ip) {
                unique.push(ip);
            }
        }
        unique.sort();
        for ip in &unique {
            if self.denied_ip(*ip) {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::DeniedByRule,
                    target: domain.to_string(),
                });
            }
            if must_verify && !self.allows_ip(*ip) {
                return Err(ScopeDecision::Denied {
                    reason: DenialReason::ResolvedOutsideScope,
                    target: domain.to_string(),
                });
            }
        }
        Ok(unique)
    }

    fn allows_ip(&self, ip: IpAddr) -> bool {
        self.scope.ips.contains(&ip) || self.scope.cidrs.iter().any(|net| net.contains(&ip))
    }
}

/// Parsed target before the scope rules are applied.
#[derive(Debug, Clone)]
struct ParsedTarget {
    /// Sanitized target text; URL credentials are removed.
    original: String,
    kind: TargetKind,
    /// Host as written, before domain normalization.
    host: String,
    scheme: Option<String>,
    port: Option<u16>,
    path: String,
    ip: Option<IpAddr>,
    network: Option<IpNet>,
}

/// Validates target syntax before any parsing or resolution happens.
///
/// The allowed character set is the RFC 3986 set plus the characters a bare
/// host, CIDR or IPv6 literal needs. Whitespace, control characters, quotes,
/// backslashes, `{}`, `|`, `^` and backticks are refused, and a target may
/// never start with `-` (argument injection).
pub fn validate_target_syntax(raw: &str) -> Result<(), ScopeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ScopeError::InvalidTarget {
            value: raw.to_string(),
            reason: "target is empty".to_string(),
        });
    }
    if trimmed.len() > MAX_TARGET_LEN {
        return Err(ScopeError::InvalidTarget {
            value: raw.to_string(),
            reason: format!("target is longer than {MAX_TARGET_LEN} characters"),
        });
    }
    if trimmed.starts_with('-') {
        return Err(ScopeError::InvalidTarget {
            value: raw.to_string(),
            reason: "a target cannot start with '-' (argument injection)".to_string(),
        });
    }
    if trimmed
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(ScopeError::InvalidTarget {
            value: raw.to_string(),
            reason: "a target cannot contain whitespace or control characters".to_string(),
        });
    }
    if !trimmed.chars().all(is_target_character) {
        return Err(ScopeError::InvalidTarget {
            value: raw.to_string(),
            reason: "target contains a character outside the URL/host whitelist".to_string(),
        });
    }
    if let Some((scheme, _)) = trimmed.split_once("://") {
        let valid = !scheme.is_empty()
            && scheme.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
            });
        if !valid {
            return Err(ScopeError::InvalidTarget {
                value: raw.to_string(),
                reason: format!("invalid URL scheme {scheme:?}"),
            });
        }
    }
    Ok(())
}

fn is_target_character(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '-' | '.'
                | '_'
                | '~'
                | ':'
                | '/'
                | '?'
                | '#'
                | '['
                | ']'
                | '@'
                | '!'
                | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | ';'
                | '='
                | '%'
        )
}

/// Collapses an IPv4-mapped IPv6 address to the IPv4 address the OS uses.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Collapses a fully mapped `/96` or longer IPv6 network to IPv4.
fn canonical_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    let prefix = v6.prefix_len();
    if prefix < 96 {
        return IpNet::V6(v6);
    }
    let Some(v4) = v6.addr().to_ipv4_mapped() else {
        return IpNet::V6(v6);
    };
    match Ipv4Net::new(v4, prefix - 96) {
        Ok(canonical) => IpNet::V4(canonical.trunc()),
        Err(_) => IpNet::V6(v6),
    }
}

/// Removes URL credentials from a target before it reaches a log or a record.
///
/// [`AuthorizedTarget::original`] is already sanitized, but a denied or invalid
/// target never produces one and a run record or audit line must not keep a
/// password that the operator embedded in a URL. This only strips userinfo; it
/// does not validate and never changes the host that will be authorized.
pub fn sanitize_target(raw: &str) -> String {
    let trimmed = raw.trim();
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, trimmed),
    };
    let (authority, path) = split_path(rest);
    let host = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    match scheme {
        Some(scheme) => format!("{scheme}://{host}{path}"),
        None => format!("{host}{path}"),
    }
}

fn parse_target(raw: &str) -> Result<ParsedTarget, ScopeDecision> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ScopeDecision::Denied {
            reason: DenialReason::Empty,
            target: String::new(),
        });
    }
    if let Err(error) = validate_target_syntax(trimmed) {
        return Err(ScopeDecision::Denied {
            reason: DenialReason::Invalid,
            target: error.to_string(),
        });
    }
    let has_scheme = trimmed.contains("://");
    let stripped = strip_scheme(trimmed).ok_or_else(|| ScopeDecision::Denied {
        reason: DenialReason::Invalid,
        target: trimmed.to_string(),
    })?;
    if !has_scheme {
        // Check the whole value first so `10.20.0.0/16` is a network, not
        // the address `10.20.0.0` followed by a path.
        if let Ok(net) = stripped.parse::<IpNet>() {
            let net = canonical_net(net);
            return Ok(ParsedTarget {
                original: trimmed.to_string(),
                kind: TargetKind::Network,
                host: net.to_string(),
                scheme: None,
                port: None,
                path: String::new(),
                ip: None,
                network: Some(net),
            });
        }
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            let ip = canonical_ip(ip);
            return Ok(ParsedTarget {
                original: trimmed.to_string(),
                kind: TargetKind::Ip,
                host: ip.to_string(),
                scheme: None,
                port: None,
                path: String::new(),
                ip: Some(ip),
                network: None,
            });
        }
    }
    let (authority, path) = split_path(stripped);
    let (host_raw, port) = match split_authority(authority) {
        Some(parts) => parts,
        None => {
            return Err(ScopeDecision::Denied {
                reason: DenialReason::Invalid,
                target: trimmed.to_string(),
            })
        }
    };
    if host_raw.is_empty() {
        return Err(ScopeDecision::Denied {
            reason: DenialReason::Invalid,
            target: trimmed.to_string(),
        });
    }
    let sanitized_authority = match port {
        Some(port) => format!("{}:{port}", bracket_host(&host_raw)),
        None => bracket_host(&host_raw),
    };
    let original = match &has_scheme {
        true => {
            let scheme = trimmed
                .split_once("://")
                .map(|(scheme, _)| scheme)
                .unwrap_or("");
            format!("{scheme}://{sanitized_authority}{path}")
        }
        false => format!("{sanitized_authority}{path}"),
    };
    if let Ok(ip) = host_raw.parse::<IpAddr>() {
        let ip = canonical_ip(ip);
        return Ok(ParsedTarget {
            original,
            kind: if has_scheme {
                TargetKind::Url
            } else {
                TargetKind::Ip
            },
            host: ip.to_string(),
            scheme: has_scheme.then(|| {
                trimmed
                    .split_once("://")
                    .map(|(scheme, _)| scheme.to_string())
                    .unwrap_or_default()
            }),
            port,
            path,
            ip: Some(ip),
            network: None,
        });
    }
    match normalize_domain(&host_raw) {
        Ok(host) => Ok(ParsedTarget {
            original,
            kind: if has_scheme {
                TargetKind::Url
            } else {
                TargetKind::Domain
            },
            host,
            scheme: has_scheme.then(|| {
                trimmed
                    .split_once("://")
                    .map(|(scheme, _)| scheme.to_string())
                    .unwrap_or_default()
            }),
            port,
            path,
            ip: None,
            network: None,
        }),
        Err(_) => Err(ScopeDecision::Denied {
            reason: DenialReason::Invalid,
            target: original,
        }),
    }
}

fn bracket_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => host.to_string(),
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
            || !label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-');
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

/// Whether two networks share at least one address, family included.
fn intersects(left: &IpNet, right: &IpNet) -> bool {
    left.addr().is_ipv4() == right.addr().is_ipv4()
        && (left.contains(&right.network()) || right.contains(&left.network()))
}

fn strip_scheme(target: &str) -> Option<&str> {
    match target.split_once("://") {
        Some((scheme, rest)) => {
            let valid = !scheme.is_empty()
                && scheme.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
                });
            if valid {
                Some(rest)
            } else {
                None
            }
        }
        None => Some(target),
    }
}

/// Splits `authority/path?query#fragment` into the authority and the rest.
fn split_path(value: &str) -> (&str, String) {
    match value.find(['/', '?', '#']) {
        Some(index) => (&value[..index], value[index..].to_string()),
        None => (value, String::new()),
    }
}

/// Splits `user@host:port`, `[::1]:443` or `2001:db8::1` into host and port.
fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let after_user = match authority.rsplit_once('@') {
        Some((_, rest)) => rest,
        None => authority,
    };
    if let Some(rest) = after_user.strip_prefix('[') {
        let (inside, tail) = rest.split_once(']')?;
        if tail.is_empty() {
            return Some((inside.to_string(), None));
        }
        let port = tail.strip_prefix(':')?;
        return parse_port(port).map(|port| (inside.to_string(), port));
    }
    if after_user.matches(':').count() > 1 {
        return Some((after_user.to_string(), None));
    }
    if let Some((host, port)) = after_user.rsplit_once(':') {
        return parse_port(port).map(|port| (host.to_string(), port));
    }
    Some((after_user.to_string(), None))
}

fn parse_port(raw: &str) -> Option<Option<u16>> {
    if raw.is_empty() {
        return None;
    }
    if !raw.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().map(Some)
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
    fn a_network_target_may_not_touch_a_deny_rule() {
        let mut scope = TargetScope::new("ENG-2026-044", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope
            .deny_cidrs
            .push("10.20.0.64/26".parse().expect("deny cidr"));
        scope.deny_ips.push("10.20.0.200".parse().expect("deny ip"));
        let guard = ScopeGuard::new(scope).expect("guard");

        assert_eq!(
            guard.check("10.20.0.0/25").reason(),
            Some(DenialReason::DeniedByRule),
            "a target overlapping the denied /26 must be refused"
        );
        assert_eq!(
            guard.check("10.20.0.0/24").reason(),
            Some(DenialReason::DeniedByRule),
            "a denied address inside the range must be refused"
        );
        assert!(guard.check("10.20.0.128/26").is_allowed());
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
    fn review_checks_the_rules_without_a_lookup() {
        let mut scope = TargetScope::new("ENG-2026-046", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        scope
            .allow_domain("*.app.example.com")
            .expect("wildcard domain");
        scope.deny_ips.push("10.20.0.66".parse().expect("deny ip"));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let guard = ScopeGuard::with_resolver(scope, move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            None
        })
        .expect("guard");

        // A discovered name is evidence even when it has no address right now.
        assert!(guard.review("api.app.example.com").is_allowed());
        assert!(guard.review("http://10.20.0.10:8080/admin").is_allowed());
        assert!(guard.review("10.20.0.0/26").is_allowed());
        // A deny rule protects its address even inside a narrower slice.
        assert!(matches!(
            guard.review("10.20.0.64/26"),
            ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                ..
            }
        ));
        assert!(matches!(
            guard.review("cdn.example.net"),
            ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                ..
            }
        ));
        assert!(matches!(
            guard.review("http://198.51.100.7/"),
            ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                ..
            }
        ));
        assert!(matches!(
            guard.review("10.20.0.66"),
            ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                ..
            }
        ));
        assert!(matches!(
            guard.review("10.20.0.0/16"),
            ScopeDecision::Denied {
                reason: DenialReason::DeniedByRule,
                ..
            }
        ));
        assert!(matches!(
            guard.review("10.99.0.0/16"),
            ScopeDecision::Denied {
                reason: DenialReason::NotListed,
                ..
            }
        ));
        // The whole point of `review`: not one DNS lookup, so an offline
        // engagement can still ingest what its tools reported.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn review_still_honours_an_expired_engagement() {
        let mut scope = TargetScope::new("ENG-2026-047", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.expires_at = Some(Utc::now() - Duration::days(1));
        let guard = ScopeGuard::new(scope).expect("guard");
        assert!(matches!(
            guard.review("10.20.0.10"),
            ScopeDecision::Denied {
                reason: DenialReason::Expired,
                ..
            }
        ));
    }

    #[test]
    fn every_resolved_address_must_be_inside_the_networks() {
        let mut scope = TargetScope::new("ENG-2026-020", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");

        let mixed = ScopeGuard::with_resolver(scope, |_| {
            Some(vec![
                "10.20.0.77".parse().expect("inside"),
                "203.0.113.9".parse().expect("outside"),
            ])
        })
        .expect("guard");
        assert_eq!(
            mixed.check("app.example.com").reason(),
            Some(DenialReason::ResolvedOutsideScope)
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

    #[test]
    fn authorize_resolves_a_name_exactly_once_and_pins_every_answer() {
        let mut scope = TargetScope::new("ENG-2026-030", "client");
        scope.allow_cidr("10.20.0.0/24").expect("cidr");
        scope.allow_domain("app.example.com").expect("domain");
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let guard = ScopeGuard::with_resolver(scope, move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(vec![
                "10.20.0.77".parse().expect("ip"),
                "10.20.0.76".parse().expect("ip"),
                "10.20.0.77".parse().expect("ip"),
            ])
        })
        .expect("guard");

        let target = guard
            .authorize("https://app.example.com:8443/login")
            .expect("authorized");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            target.ips(),
            &[
                "10.20.0.76".parse::<IpAddr>().expect("ip"),
                "10.20.0.77".parse::<IpAddr>().expect("ip")
            ]
        );
        assert_eq!(
            target.tool_target(TargetBinding::Pinned),
            "https://10.20.0.76:8443/login"
        );
        assert_eq!(
            target.tool_target(TargetBinding::Resolve),
            "https://app.example.com:8443/login"
        );
        assert_eq!(target.target_ip(), "10.20.0.76");
        assert_eq!(target.target_hostport(), "app.example.com:8443");
    }

    #[test]
    fn pinned_targets_drop_url_credentials() {
        let mut scope = TargetScope::new("ENG-2026-031", "client");
        scope.allow_ip("192.0.2.10").expect("ip");
        let guard = ScopeGuard::new(scope).expect("guard");
        let target = guard
            .authorize("https://user:secret@192.0.2.10:8443/login?q=1")
            .expect("authorized");
        assert_eq!(target.original(), "https://192.0.2.10:8443/login?q=1");
        assert_eq!(target.url(), "https://192.0.2.10:8443/login?q=1");
    }

    #[test]
    fn sanitizing_removes_credentials_even_from_a_refused_target() {
        assert_eq!(
            sanitize_target("  https://user:secret@example.com:8443/a?b=c  "),
            "https://example.com:8443/a?b=c"
        );
        assert_eq!(sanitize_target("user:secret@example.com"), "example.com");
        assert_eq!(sanitize_target("10.0.0.0/24"), "10.0.0.0/24");
        assert_eq!(
            sanitize_target("https://[2001:db8::5]:8443/x"),
            "https://[2001:db8::5]:8443/x"
        );
    }

    #[test]
    fn target_syntax_rejects_argument_injection_and_unsafe_characters() {
        for raw in [
            "--target=8.8.8.8",
            "example.com;rm -rf /",
            "example.com|cat",
            "example.com`id`",
            "example.com\\path",
            "example.com/{x}",
        ] {
            assert!(
                validate_target_syntax(raw).is_err(),
                "{raw:?} should be rejected"
            );
        }
        validate_target_syntax("https://user:secret@example.com:8443/a?b=c#d").expect("valid URL");
    }

    #[test]
    fn a_domain_without_verified_addresses_is_not_pinned() {
        let mut scope = TargetScope::new("ENG-2026-032", "client");
        scope.allow_domain("offline.lab.example").expect("domain");
        scope.verify_dns = false;
        let guard = ScopeGuard::new(scope).expect("guard");
        let target = guard.authorize("offline.lab.example").expect("authorized");
        assert!(target.ips().is_empty());
        assert!(!target.is_pinned());
        assert_eq!(
            target.tool_target(TargetBinding::Pinned),
            "offline.lab.example"
        );
    }

    #[test]
    fn resolved_mapped_answers_are_canonicalized_before_pinning() {
        let mut scope = TargetScope::new("ENG-2026-042", "client");
        scope.allow_domain("mapped.example").expect("domain");
        scope.allow_cidr("192.0.2.0/24").expect("cidr");
        let guard = ScopeGuard::with_resolver(scope, |_| {
            Some(vec!["::ffff:192.0.2.7"
                .parse()
                .expect("mapped resolver answer")])
        })
        .expect("guard");
        let target = guard.authorize("mapped.example").expect("authorized");
        assert_eq!(target.target_ip(), "192.0.2.7");
        assert_eq!(target.tool_target(TargetBinding::Pinned), "192.0.2.7");
    }

    #[test]
    fn ipv4_mapped_targets_are_checked_as_ipv4() {
        let mut scope = TargetScope::new("ENG-2026-040", "client");
        scope.allow_cidr("192.0.2.0/24").expect("cidr");
        scope.deny_ips.push("192.0.2.5".parse().expect("deny ip"));
        let guard = ScopeGuard::with_resolver(scope, |_| {
            panic!("a mapped address is an address, not a domain")
        })
        .expect("guard");

        let allowed = guard
            .authorize("::ffff:192.0.2.10")
            .expect("mapped address is IPv4");
        assert_eq!(allowed.tool_target(TargetBinding::Pinned), "192.0.2.10");

        let denied = guard
            .authorize("::ffff:192.0.2.5")
            .expect_err("the IPv4 deny rule must apply");
        assert_eq!(denied.reason(), Some(DenialReason::DeniedByRule));
    }

    #[test]
    fn ipv4_mapped_networks_are_canonicalized_on_both_sides() {
        let mut scope = TargetScope::new("ENG-2026-041", "client");
        scope
            .allow_cidr("::ffff:198.51.100.0/120")
            .expect("mapped cidr");
        let guard = ScopeGuard::new(scope).expect("guard");
        let target = guard.authorize("198.51.100.7").expect("authorized");
        assert_eq!(target.rule(), "cidr:198.51.100.0/24");
    }

    #[test]
    fn ipv6_url_targets_keep_brackets_in_every_rendering() {
        let mut scope = TargetScope::new("ENG-2026-043", "client");
        scope.allow_cidr("2001:db8::/32").expect("cidr");
        let guard = ScopeGuard::new(scope).expect("guard");
        let target = guard
            .authorize("https://[2001:db8::5]:8443/login")
            .expect("authorized");
        assert_eq!(target.url(), "https://[2001:db8::5]:8443/login");
        assert_eq!(target.target_hostport(), "[2001:db8::5]:8443");
        assert_eq!(
            target.tool_target(TargetBinding::Resolve),
            "https://[2001:db8::5]:8443/login"
        );
        assert_eq!(
            target.tool_target(TargetBinding::Pinned),
            "https://[2001:db8::5]:8443/login"
        );
    }
}
