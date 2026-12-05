//! Privileges a manifest can declare and a best-effort probe for them.
//!
//! A manifest that sends raw packets, changes interfaces or needs root says so
//! up front. `aegis doctor` probes the current process so an operator learns
//! about a missing capability before a scan silently degrades into a slower
//! fallback. The probe is advisory: a binary may carry file capabilities or be
//! setuid, which the process itself cannot see.
//!
//! Linux reads `/proc/self/status`, so the probe needs no `unsafe` FFI. Other
//! platforms report `Unknown` instead of guessing.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One privileged capability a tool may need.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    /// `CAP_NET_RAW`: raw and packet sockets (SYN scans, ARP, captures).
    NetRaw,
    /// `CAP_NET_ADMIN`: interface, routing and firewall changes.
    NetAdmin,
    /// Effective user ID zero.
    Root,
}

impl Privilege {
    /// Every privilege in report order.
    pub const ALL: [Privilege; 3] = [Privilege::NetRaw, Privilege::NetAdmin, Privilege::Root];

    /// The stable manifest spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Privilege::NetRaw => "net_raw",
            Privilege::NetAdmin => "net_admin",
            Privilege::Root => "root",
        }
    }

    /// Probes whether the current process holds this privilege.
    pub fn check(self) -> PrivilegeStatus {
        #[cfg(target_os = "linux")]
        {
            let Some(status) = linux_status() else {
                return PrivilegeStatus::Unknown {
                    reason: "cannot read /proc/self/status".to_string(),
                };
            };
            let granted = match self {
                Privilege::Root => status.effective_uid == 0,
                Privilege::NetRaw => status.capability(13),
                Privilege::NetAdmin => status.capability(12),
            };
            if granted {
                PrivilegeStatus::Granted
            } else {
                PrivilegeStatus::Denied
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            PrivilegeStatus::Unknown {
                reason: format!(
                    "privilege probing is not implemented on {}",
                    std::env::consts::OS
                ),
            }
        }
    }
}

/// Outcome of probing one privilege.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "reason")]
pub enum PrivilegeStatus {
    /// The current process holds the privilege.
    Granted,
    /// The current process does not hold the privilege.
    Denied,
    /// The platform or a missing kernel interface prevented a verdict.
    Unknown { reason: String },
}

#[cfg(target_os = "linux")]
struct LinuxStatus {
    effective_uid: u32,
    effective_caps: u64,
}

#[cfg(target_os = "linux")]
impl LinuxStatus {
    fn capability(&self, bit: u32) -> bool {
        bit < 64 && self.effective_caps & (1u64 << bit) != 0
    }
}

#[cfg(target_os = "linux")]
fn linux_status() -> Option<LinuxStatus> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut effective_uid = None;
    let mut effective_caps = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            effective_uid = rest
                .split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            effective_caps = u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    Some(LinuxStatus {
        effective_uid: effective_uid?,
        effective_caps: effective_caps?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_spellings_are_stable() {
        assert_eq!(Privilege::NetRaw.as_str(), "net_raw");
        assert_eq!(Privilege::NetAdmin.as_str(), "net_admin");
        assert_eq!(Privilege::Root.as_str(), "root");
        assert_eq!(
            serde_yaml::to_string(&Privilege::NetRaw)
                .expect("serialize")
                .trim(),
            "net_raw"
        );
    }

    #[test]
    fn every_privilege_returns_a_verdict() {
        for privilege in Privilege::ALL {
            match privilege.check() {
                PrivilegeStatus::Granted | PrivilegeStatus::Denied => {}
                PrivilegeStatus::Unknown { reason } => {
                    assert!(!reason.is_empty(), "unknown needs a reason");
                }
            }
        }
    }
}
