//! Routes learned from DNS answers for domain rules.
//!
//! IP routing cannot tell two names apart when they resolve to the same
//! address (shared hosting, CDNs). When an address is claimed by a VPN-routed
//! name *and* a directly-routed name, the address is routed through the VPN to
//! protect the traffic that needs the tunnel, and the conflict is reported.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::rules::{RuleAction, normalize_query_name};

/// Minimum lifetime for a learned route, regardless of the DNS TTL.
pub const MIN_TTL: Duration = Duration::from_secs(30);
/// Maximum TTL honoured before expiry (bounds stale routes).
pub const MAX_TTL: Duration = Duration::from_secs(24 * 3600);
/// Extra lifetime after TTL expiry so established connections keep working.
pub const GRACE: Duration = Duration::from_secs(300);

/// A DNS resource record in a protocol-independent form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    pub data: DnsData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsData {
    Address(IpAddr),
    Cname(String),
}

/// Follows the CNAME chain from `query` through `answers` and returns each
/// final address with the smallest TTL along its chain.
pub fn resolve_chain(query: &str, answers: &[DnsRecord]) -> Vec<(IpAddr, u32)> {
    let Some(start) = normalize_query_name(query) else {
        return Vec::new();
    };
    let norm = |n: &str| normalize_query_name(n).unwrap_or_default();
    let mut current = vec![(start, u32::MAX)];
    let mut visited = std::collections::HashSet::new();
    let mut out = Vec::new();
    // Bounded walk guards against CNAME loops.
    for _ in 0..16 {
        let mut next = Vec::new();
        for (name, ttl) in current {
            if !visited.insert(name.clone()) {
                continue;
            }
            for rec in answers.iter().filter(|r| norm(&r.name) == name) {
                let t = ttl.min(rec.ttl);
                match &rec.data {
                    DnsData::Address(ip) => out.push((*ip, t)),
                    DnsData::Cname(target) => next.push((norm(target), t)),
                }
            }
        }
        if next.is_empty() {
            break;
        }
        current = next;
    }
    out.sort();
    out.dedup_by_key(|(ip, _)| *ip);
    out
}

#[derive(Debug, Clone)]
struct Claim {
    action: RuleAction,
    rule_id: String,
    expires: Instant,
}

/// Address claims learned from DNS, keyed by address then by queried name.
#[derive(Debug, Default, Clone)]
pub struct DynamicRoutes {
    claims: HashMap<IpAddr, BTreeMap<String, Claim>>,
}

/// Effective state of one learned address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedAddress {
    pub ip: IpAddr,
    pub action: RuleAction,
    pub names: Vec<String>,
    pub conflict: bool,
}

/// An address claimed by names with different actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressConflict {
    pub ip: IpAddr,
    pub vpn_names: Vec<String>,
    pub direct_names: Vec<String>,
    /// The action actually applied (VPN, to protect required traffic).
    pub applied: RuleAction,
}

impl DynamicRoutes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the answer for `query` routed by `rule_id` with `action`.
    /// Returns true when the effective route set may have changed.
    pub fn record(
        &mut self,
        query: &str,
        rule_id: &str,
        action: RuleAction,
        addrs: &[(IpAddr, u32)],
        now: Instant,
    ) -> bool {
        let Some(name) = normalize_query_name(query) else {
            return false;
        };
        let mut changed = false;
        for (ip, ttl) in addrs {
            let ttl = Duration::from_secs(u64::from(*ttl)).clamp(MIN_TTL, MAX_TTL);
            let expires = now + ttl + GRACE;
            let entry = self.claims.entry(*ip).or_default();
            let before = entry.values().map(|c| c.action).collect::<Vec<_>>();
            let prev = entry.insert(
                name.clone(),
                Claim {
                    action,
                    rule_id: rule_id.to_string(),
                    expires,
                },
            );
            let after = entry.values().map(|c| c.action).collect::<Vec<_>>();
            if prev.is_none() || before != after {
                changed = true;
            }
        }
        changed
    }

    /// Drops expired claims. Returns true when any address disappeared or
    /// changed its effective action.
    pub fn expire(&mut self, now: Instant) -> bool {
        let before = self.effective();
        for claims in self.claims.values_mut() {
            claims.retain(|_, c| c.expires > now);
        }
        self.claims.retain(|_, c| !c.is_empty());
        before != self.effective()
    }

    /// Removes claims made by rules that no longer exist or changed.
    pub fn retain_rules(&mut self, keep: impl Fn(&str, RuleAction) -> bool) -> bool {
        let before = self.effective();
        for claims in self.claims.values_mut() {
            claims.retain(|_, c| keep(&c.rule_id, c.action));
        }
        self.claims.retain(|_, c| !c.is_empty());
        before != self.effective()
    }

    /// Re-evaluate cached DNS answers after a policy edit, preserving their original expiry.
    pub fn reclassify(&mut self, policy: &crate::policy::RoutingPolicy) {
        for names in self.claims.values_mut() {
            names.retain(|name, claim| {
                let Some(matched) = policy.match_domain(name) else {
                    return false;
                };
                claim.rule_id = matched.rule_id;
                claim.action = matched.action;
                true
            });
        }
        self.claims.retain(|_, names| !names.is_empty());
    }

    pub fn clear(&mut self) {
        self.claims.clear();
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    /// Effective action per address. Conflicting claims resolve to VPN.
    pub fn effective(&self) -> Vec<LearnedAddress> {
        let mut out: Vec<LearnedAddress> = self
            .claims
            .iter()
            .map(|(ip, claims)| {
                let has_vpn = claims.values().any(|c| c.action == RuleAction::Vpn);
                let has_direct = claims.values().any(|c| c.action == RuleAction::Direct);
                LearnedAddress {
                    ip: *ip,
                    action: if has_vpn {
                        RuleAction::Vpn
                    } else {
                        RuleAction::Direct
                    },
                    names: claims.keys().cloned().collect(),
                    conflict: has_vpn && has_direct,
                }
            })
            .collect();
        out.sort_by_key(|a| a.ip);
        out
    }

    pub fn conflicts(&self) -> Vec<AddressConflict> {
        let mut out: Vec<AddressConflict> = self
            .claims
            .iter()
            .filter_map(|(ip, claims)| {
                let vpn: Vec<String> = claims
                    .iter()
                    .filter(|(_, c)| c.action == RuleAction::Vpn)
                    .map(|(n, _)| n.clone())
                    .collect();
                let direct: Vec<String> = claims
                    .iter()
                    .filter(|(_, c)| c.action == RuleAction::Direct)
                    .map(|(n, _)| n.clone())
                    .collect();
                (!vpn.is_empty() && !direct.is_empty()).then_some(AddressConflict {
                    ip: *ip,
                    vpn_names: vpn,
                    direct_names: direct,
                    applied: RuleAction::Vpn,
                })
            })
            .collect();
        out.sort_by_key(|c| c.ip);
        out
    }

    /// Names that resolved to `ip`, with their actions.
    pub fn names_for(&self, ip: IpAddr) -> Vec<(String, RuleAction)> {
        self.claims
            .get(&ip)
            .map(|c| c.iter().map(|(n, c)| (n.clone(), c.action)).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, ttl: u32, data: DnsData) -> DnsRecord {
        DnsRecord {
            name: name.into(),
            ttl,
            data,
        }
    }
    fn a(s: &str) -> DnsData {
        DnsData::Address(s.parse().unwrap())
    }

    #[test]
    fn follows_cname_chains_with_min_ttl() {
        let answers = vec![
            rec(
                "www.example.com.",
                300,
                DnsData::Cname("edge.cdn.net.".into()),
            ),
            rec("edge.cdn.net.", 60, DnsData::Cname("e1.cdn.net".into())),
            rec("e1.cdn.net.", 20, a("203.0.113.5")),
            rec("e1.cdn.net.", 20, a("2001:db8::5")),
            rec("unrelated.net.", 5, a("198.51.100.1")),
        ];
        let got = resolve_chain("WWW.example.com", &answers);
        assert_eq!(
            got,
            vec![
                ("203.0.113.5".parse().unwrap(), 20),
                ("2001:db8::5".parse().unwrap(), 20)
            ]
        );
    }

    #[test]
    fn cname_loops_terminate() {
        let answers = vec![
            rec("a.test.", 60, DnsData::Cname("b.test.".into())),
            rec("b.test.", 60, DnsData::Cname("a.test.".into())),
        ];
        assert!(resolve_chain("a.test", &answers).is_empty());
    }

    #[test]
    fn shared_addresses_prefer_vpn_and_report_conflicts() {
        let mut d = DynamicRoutes::new();
        let now = Instant::now();
        let ip: IpAddr = "141.223.5.5".parse().unwrap();
        assert!(d.record(
            "example.postech.ac.kr",
            "ext",
            RuleAction::Direct,
            &[(ip, 60)],
            now
        ));
        assert_eq!(d.effective()[0].action, RuleAction::Direct);
        assert!(d.record(
            "www.postech.ac.kr",
            "postech-domain",
            RuleAction::Vpn,
            &[(ip, 60)],
            now
        ));
        let eff = d.effective();
        assert_eq!(eff[0].action, RuleAction::Vpn);
        assert!(eff[0].conflict);
        assert_eq!(d.conflicts().len(), 1);
    }

    #[test]
    fn claims_expire_after_ttl_plus_grace() {
        let mut d = DynamicRoutes::new();
        let now = Instant::now();
        d.record(
            "a.example.com",
            "r",
            RuleAction::Vpn,
            &[("203.0.113.1".parse().unwrap(), 1)],
            now,
        );
        assert!(!d.expire(now + MIN_TTL));
        assert_eq!(d.len(), 1);
        assert!(d.expire(now + MIN_TTL + GRACE + Duration::from_secs(1)));
        assert!(d.is_empty());
    }

    #[test]
    fn refresh_extends_lifetime() {
        let mut d = DynamicRoutes::new();
        let now = Instant::now();
        let ip = ("203.0.113.1".parse().unwrap(), 60);
        d.record("a.example.com", "r", RuleAction::Vpn, &[ip], now);
        assert!(!d.record(
            "a.example.com",
            "r",
            RuleAction::Vpn,
            &[ip],
            now + Duration::from_secs(300)
        ));
        d.expire(now + Duration::from_secs(60) + GRACE + Duration::from_secs(1));
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn retain_rules_drops_removed_rules() {
        let mut d = DynamicRoutes::new();
        let now = Instant::now();
        d.record(
            "a.example.com",
            "gone",
            RuleAction::Vpn,
            &[("203.0.113.1".parse().unwrap(), 60)],
            now,
        );
        assert!(d.retain_rules(|id, _| id != "gone"));
        assert!(d.is_empty());
    }
}
