//! Split-routing, local Docker subnet bypass, corporate VPN policy routing,
//! and CIDR / domain matchers for Mord's per-app networking engine.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{NetworkInterface, ProxyConfig};

/// Parsed IPv4 or IPv6 CIDR network block (e.g. `172.17.0.0/16`, `10.200.0.0/16`, `fd00::/8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() {
            bail!("CIDR cannot be empty");
        }
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_str
            .parse()
            .with_context(|| format!("invalid IP address in CIDR `{s}`"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .with_context(|| format!("invalid IPv4 prefix length in `{s}`"))?,
                    None => 32,
                };
                if prefix_len > 32 {
                    bail!("IPv4 prefix length /{prefix_len} out of range (0..=32)");
                }
                let mask = ipv4_mask(prefix_len);
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .with_context(|| format!("invalid IPv6 prefix length in `{s}`"))?,
                    None => 128,
                };
                if prefix_len > 128 {
                    bail!("IPv6 prefix length /{prefix_len} out of range (0..=128)");
                }
                let mask = ipv6_mask(prefix_len);
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix_len,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(prefix_len)) == network,
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(prefix_len)) == network,
            // Also match IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) against IPv4 CIDRs.
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & ipv4_mask(prefix_len)) == network),
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// Destination match condition for a split-routing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteMatcher {
    /// IPv4 or IPv6 subnet CIDR (e.g. `172.17.0.0/16`, `10.200.0.0/16`, `fd00::/8`).
    Cidr { cidr: String },
    /// Exact hostname or wildcard domain suffix (e.g. `*.corp.internal`, `host.docker.internal`).
    Domain { pattern: String },
}

impl RouteMatcher {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Cidr { cidr } => {
                IpCidr::parse(cidr)?;
                Ok(())
            }
            Self::Domain { pattern } => {
                let p = pattern.trim();
                if p.is_empty() {
                    bail!("domain pattern cannot be empty");
                }
                if p.contains(char::is_whitespace) || p.contains('/') {
                    bail!("invalid domain pattern `{p}`");
                }
                Ok(())
            }
        }
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match self {
            Self::Cidr { cidr } => IpCidr::parse(cidr).is_ok_and(|c| c.contains(ip)),
            Self::Domain { .. } => false,
        }
    }

    pub fn matches_domain(&self, host: &str) -> bool {
        match self {
            Self::Domain { pattern } => match_domain_pattern(host, pattern),
            Self::Cidr { .. } => false,
        }
    }

    pub fn display_text(&self) -> &str {
        match self {
            Self::Cidr { cidr } => cidr.as_str(),
            Self::Domain { pattern } => pattern.as_str(),
        }
    }

    pub fn kind_badge(&self) -> &'static str {
        match self {
            Self::Cidr { .. } => "CIDR",
            Self::Domain { .. } => "DOMAIN",
        }
    }
}

/// Match a destination hostname against an exact domain or wildcard/suffix pattern
/// (e.g. `*.corp.internal`, `.corp.internal`, or `host.docker.internal`).
pub fn match_domain_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else if let Some(suffix) = p.strip_prefix('.') {
        if suffix.is_empty() {
            return false;
        }
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

/// Action taken when a destination matches a [`RouteRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RouteAction {
    /// Bypass the default VPN/proxy cage and dial directly on the host routing table
    /// (ideal for local Docker bridges, OrbStack/Colima, localhost, and LAN subnets).
    Direct,
    /// Route matching traffic through a specific OS interface or corporate VPN tunnel,
    /// optionally using that tunnel's scoped DNS servers.
    Interface {
        interface: String,
        #[serde(default)]
        connection_id: Option<Uuid>,
        #[serde(default)]
        connection_name: Option<String>,
        #[serde(default)]
        dns_servers: Vec<IpAddr>,
    },
    /// Route matching traffic through a specific upstream HTTP or SOCKS5 proxy.
    Proxy(ProxyConfig),
    /// Unconditionally drop matching traffic (Moon Door block).
    Block,
}

impl RouteAction {
    pub fn short_badge(&self) -> String {
        match self {
            Self::Direct => "DIRECT".to_string(),
            Self::Interface {
                interface,
                connection_name,
                ..
            } => connection_name
                .clone()
                .unwrap_or_else(|| interface.clone()),
            Self::Proxy(cfg) => format!("{} {}:{}", cfg.protocol.badge(), cfg.host, cfg.port),
            Self::Block => "BLOCK".to_string(),
        }
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            Self::Direct => "badge-green",
            Self::Interface { .. } => "badge-vpn",
            Self::Proxy(_) => "badge-proxy",
            Self::Block => "badge-red",
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Direct => "Direct (Host)".to_string(),
            Self::Interface {
                interface,
                connection_name,
                ..
            } => match connection_name {
                Some(name) if name != interface => format!("{name} ({interface})"),
                Some(name) => name.clone(),
                None => interface.clone(),
            },
            Self::Proxy(cfg) => cfg.redacted_url(),
            Self::Block => "Block (Moon Door)".to_string(),
        }
    }
}

/// Ordered split-routing policy entry attached to a [`crate::LaunchSpec`] or live bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub id: Uuid,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub matcher: RouteMatcher,
    pub action: RouteAction,
}

impl RouteRule {
    pub fn new(label: impl Into<String>, matcher: RouteMatcher, action: RouteAction) -> Self {
        Self {
            id: Uuid::new_v4(),
            label: label.into(),
            enabled: true,
            matcher,
            action,
        }
    }

    pub fn is_docker_related(&self) -> bool {
        let lbl = self.label.to_ascii_lowercase();
        let m = self.matcher.display_text().to_ascii_lowercase();
        lbl.contains("docker")
            || lbl.contains("orbstack")
            || m.contains("docker")
            || m.contains("orb.local")
            || m.starts_with("172.17.")
            || m.starts_with("172.18.")
            || m.starts_with("192.168.65.")
    }
}

fn default_true() -> bool {
    true
}

/// Auto-detect local Docker / OrbStack / Colima / Podman bridge subnets from live host
/// interfaces, returning canonical CIDR strings ready for one-click direct-access rules.
pub fn detect_docker_subnets(interfaces: &[NetworkInterface]) -> Vec<String> {
    let mut subnets: Vec<String> = Vec::new();
    let mut push_unique = |cidr: String| {
        if !subnets.iter().any(|s| s == &cidr) {
            subnets.push(cidr);
        }
    };

    for iface in interfaces {
        let lower = iface.name.to_ascii_lowercase();
        let is_container_bridge = lower == "docker0"
            || lower.starts_with("br-")
            || lower.starts_with("podman")
            || lower.starts_with("cni")
            || lower.starts_with("vmenet")
            || lower.starts_with("colima")
            || lower.starts_with("orb")
            || lower == "bridge100";
        if !is_container_bridge {
            continue;
        }
        for &ip in &iface.ipv4 {
            let oct = ip.octets();
            let cidr = if oct[0] == 172 && (16..=31).contains(&oct[1]) {
                format!("{}.{}.0.0/16", oct[0], oct[1])
            } else {
                format!("{}.{}.{}.0/24", oct[0], oct[1], oct[2])
            };
            push_unique(cidr);
        }
    }

    // Standard Docker Engine / Docker Compose / Docker Desktop subnets
    for std_cidr in ["172.17.0.0/16", "172.18.0.0/15", "192.168.65.0/24"] {
        push_unique(std_cidr.to_string());
    }
    subnets
}

/// Build the one-click "Allow Local Docker" preset rules (detected container bridge CIDRs +
/// standard Docker subnets + `*.docker.internal` + `*.orb.local` → Direct).
pub fn docker_preset_rules(interfaces: &[NetworkInterface]) -> Vec<RouteRule> {
    let mut rules = Vec::new();
    for cidr in detect_docker_subnets(interfaces) {
        let label = match cidr.as_str() {
            "172.17.0.0/16" => "Docker Bridge (default)".to_string(),
            "172.18.0.0/15" => "Docker Compose".to_string(),
            "192.168.65.0/24" => "Docker Desktop VM".to_string(),
            _ => format!("Docker Subnet ({cidr})"),
        };
        rules.push(RouteRule::new(
            label,
            RouteMatcher::Cidr { cidr },
            RouteAction::Direct,
        ));
    }
    rules.push(RouteRule::new(
        "Docker Internal DNS",
        RouteMatcher::Domain {
            pattern: "*.docker.internal".to_string(),
        },
        RouteAction::Direct,
    ));
    rules.push(RouteRule::new(
        "OrbStack Local",
        RouteMatcher::Domain {
            pattern: "*.orb.local".to_string(),
        },
        RouteAction::Direct,
    ));
    rules
}

/// Build the one-click "Allow Local LAN" preset rules (RFC1918 private ranges + `*.local` → Direct).
pub fn lan_preset_rules() -> Vec<RouteRule> {
    vec![
        RouteRule::new(
            "Local LAN (192.168/16)",
            RouteMatcher::Cidr {
                cidr: "192.168.0.0/16".to_string(),
            },
            RouteAction::Direct,
        ),
        RouteRule::new(
            "Private LAN (10/8)",
            RouteMatcher::Cidr {
                cidr: "10.0.0.0/8".to_string(),
            },
            RouteAction::Direct,
        ),
        RouteRule::new(
            "mDNS Local",
            RouteMatcher::Domain {
                pattern: "*.local".to_string(),
            },
            RouteAction::Direct,
        ),
    ]
}

/// Merge preset rules into an existing rule list without duplicating matchers.
pub fn merge_unique_rules(existing: &mut Vec<RouteRule>, incoming: Vec<RouteRule>) -> usize {
    let mut added = 0;
    for rule in incoming {
        let dup = existing.iter().any(|r| {
            r.matcher
                .display_text()
                .eq_ignore_ascii_case(rule.matcher.display_text())
        });
        if !dup {
            existing.push(rule);
            added += 1;
        }
    }
    added
}

/// Parse a CLI `--route` specification:
/// - `172.17.0.0/16=direct`
/// - `*.corp.internal=iface:utun5`
/// - `10.200.0.0/16=proxy:socks5://127.0.0.1:1080`
/// - `telemetry.example.com=block`
pub fn parse_cli_route_rule(raw: &str) -> Result<RouteRule> {
    let (lhs, rhs) = raw
        .split_once('=')
        .with_context(|| format!("route `{raw}` must use MATCH=ACTION format (e.g. 172.17.0.0/16=direct)"))?;
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if lhs.is_empty() || rhs.is_empty() {
        bail!("route `{raw}` has empty matcher or action");
    }

    let matcher = if lhs.contains('/') || lhs.parse::<IpAddr>().is_ok() {
        let parsed = IpCidr::parse(lhs)?;
        RouteMatcher::Cidr {
            cidr: parsed.to_string(),
        }
    } else {
        let m = RouteMatcher::Domain {
            pattern: lhs.to_string(),
        };
        m.validate()?;
        m
    };

    let lower_rhs = rhs.to_ascii_lowercase();
    let action = if lower_rhs == "direct" {
        RouteAction::Direct
    } else if lower_rhs == "block" || lower_rhs == "drop" {
        RouteAction::Block
    } else if let Some(ifname) = rhs
        .strip_prefix("iface:")
        .or_else(|| rhs.strip_prefix("interface:"))
    {
        let ifname = ifname.trim();
        if ifname.is_empty() {
            bail!("missing interface name in route `{raw}`");
        }
        RouteAction::Interface {
            interface: ifname.to_string(),
            connection_id: None,
            connection_name: None,
            dns_servers: Vec::new(),
        }
    } else if let Some(proxy_url) = rhs.strip_prefix("proxy:") {
        let cfg = ProxyConfig::parse_url(proxy_url.trim())?;
        RouteAction::Proxy(cfg)
    } else {
        bail!(
            "unsupported route action `{rhs}` (expected `direct`, `block`, `iface:<name>`, or `proxy:<url>`)"
        );
    };

    let label = format!("{} -> {}", matcher.display_text(), action.short_badge());
    Ok(RouteRule::new(label, matcher, action))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_and_ipv6_cidr_matching() {
        let docker = IpCidr::parse("172.17.0.0/16").unwrap();
        assert!(docker.contains("172.17.0.1".parse().unwrap()));
        assert!(docker.contains("172.17.255.254".parse().unwrap()));
        assert!(!docker.contains("172.18.0.1".parse().unwrap()));
        assert!(docker.contains("::ffff:172.17.0.5".parse().unwrap()));

        let single = IpCidr::parse("10.200.5.42").unwrap();
        assert_eq!(single.to_string(), "10.200.5.42/32");
        assert!(single.contains("10.200.5.42".parse().unwrap()));
        assert!(!single.contains("10.200.5.43".parse().unwrap()));

        let v6 = IpCidr::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12:3456::1".parse().unwrap()));
        assert!(!v6.contains("fe80::1".parse().unwrap()));

        let all_v4 = IpCidr::parse("0.0.0.0/0").unwrap();
        assert!(all_v4.contains("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn test_domain_pattern_matching() {
        assert!(match_domain_pattern("gitlab.corp.internal", "*.corp.internal"));
        assert!(match_domain_pattern("a.b.corp.internal", "*.corp.internal"));
        assert!(match_domain_pattern("corp.internal", "*.corp.internal"));
        assert!(!match_domain_pattern("notcorp.internal", "*.corp.internal"));
        assert!(match_domain_pattern("HOST.DOCKER.INTERNAL.", "host.docker.internal"));
        assert!(!match_domain_pattern("sub.host.docker.internal", "host.docker.internal"));
    }

    #[test]
    fn test_parse_cli_route_rules() {
        let r1 = parse_cli_route_rule("172.17.0.0/16=direct").unwrap();
        assert_eq!(r1.matcher.display_text(), "172.17.0.0/16");
        assert_eq!(r1.action, RouteAction::Direct);

        let r2 = parse_cli_route_rule("*.corp.internal=iface:utun5").unwrap();
        assert!(r2.matcher.matches_domain("jira.corp.internal"));
        assert!(matches!(r2.action, RouteAction::Interface { ref interface, .. } if interface == "utun5"));

        let r3 = parse_cli_route_rule("10.200.0.0/16=proxy:socks5://127.0.0.1:1080").unwrap();
        assert!(matches!(r3.action, RouteAction::Proxy(_)));

        let r4 = parse_cli_route_rule("ads.example.com=block").unwrap();
        assert_eq!(r4.action, RouteAction::Block);
    }
}
