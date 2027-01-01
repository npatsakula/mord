use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{
    DnsConfig, EgressTarget, InterfaceKind, LaunchSpec, NetworkInterface, ProxyConfig,
};
use crate::tunnel::ManagedTunnel;
use crate::vpn::VpnProvider;

/// A user-configured, human-named network connection bound to an OS interface
/// (e.g., "Home Wi-Fi" -> `en0`, or "Work VPN" -> `utun6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfiguredConnection {
    pub id: Uuid,
    pub name: String,
    pub interface: String,
    #[serde(default)]
    pub default_dns: DnsConfig,
    #[serde(default)]
    pub vpn_provider: Option<VpnProvider>,
    pub created_at: DateTime<Utc>,
}

impl ConfiguredConnection {
    pub fn new(
        name: String,
        interface: String,
        default_dns: DnsConfig,
        vpn_provider: Option<VpnProvider>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.trim().to_string(),
            interface: interface.trim().to_string(),
            default_dns,
            vpn_provider,
            created_at: Utc::now(),
        }
    }
}

/// Origin of a configured connection entry in [`ConnectionCatalog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionSource {
    /// User-configured & named host interface (`ConfiguredConnection`).
    NamedInterface,
    /// Mord-managed scoped AmneziaWG / WireGuard tunnel (`ManagedTunnel`).
    ScopedTunnel,
}

/// Unified, resolved representation of a configured & named connection, with
/// automatic duplicate-name disambiguation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnection {
    pub id: Uuid,
    pub source: ConnectionSource,
    /// Raw human-readable name configured by the user.
    pub name: String,
    /// Display name: equals `name` when unique across configured connections,
    /// or `"<name> (<interface>)"` when two or more configured connections share
    /// the same display name (case-insensitive).
    pub display_label: String,
    /// `true` when another configured connection shares this same name.
    pub is_name_ambiguous: bool,
    /// Underlying OS interface name (`en0`, `utun20`, etc.). `None` for offline scoped tunnels
    /// or in-process proxy tunnels (such as pure-Rust SSH dynamic tunnels).
    pub interface: Option<String>,
    /// Live local proxy endpoint when this connection is an in-process dynamic tunnel (e.g. SSH).
    pub proxy: Option<ProxyConfig>,
    /// Whether this connection is currently up and ready to cage applications.
    pub online: bool,
    /// Live host interface metadata when currently present.
    pub live_interface: Option<NetworkInterface>,
    /// VPN provider metadata, if this is a VPN tunnel.
    pub vpn_provider: Option<VpnProvider>,
    /// Default DNS preference associated with this connection.
    pub default_dns: DnsConfig,
    /// Short status string ("Connected (-ifscope)", "Online", "Offline", etc.).
    pub status_text: String,
    /// Secondary detail line (IP address or tunnel endpoint).
    pub subtitle: String,
}

impl ResolvedConnection {
    /// Case-insensitive search across human name, display label, interface name, IP, provider, and DNS.
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        self.name.to_ascii_lowercase().contains(&q)
            || self.display_label.to_ascii_lowercase().contains(&q)
            || self
                .interface
                .as_deref()
                .is_some_and(|i| i.to_ascii_lowercase().contains(&q))
            || self.subtitle.to_ascii_lowercase().contains(&q)
            || self.status_text.to_ascii_lowercase().contains(&q)
            || self.vpn_provider.is_some_and(|p| {
                p.display_name().to_ascii_lowercase().contains(&q)
                    || p.short_tag().to_ascii_lowercase().contains(&q)
            })
            || self
                .live_interface
                .as_ref()
                .is_some_and(|i| i.matches_query(&q))
    }

    pub fn is_vpn(&self) -> bool {
        self.source == ConnectionSource::ScopedTunnel
            || self.vpn_provider.is_some()
            || self
                .live_interface
                .as_ref()
                .is_some_and(|i| i.kind == InterfaceKind::Vpn)
    }
}

/// Resolved registry of all configured connections (both Mord scoped tunnels and
/// user-named host interfaces), providing:
/// - Separation of configured connections vs unconfigured raw OS interfaces
/// - Uniqueness-aware human display names (appending `(iface)` only on duplicate names)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionCatalog {
    entries: Vec<ResolvedConnection>,
    configured_iface_names: HashSet<String>,
}

impl ConnectionCatalog {
    pub fn build(
        configured: &[ConfiguredConnection],
        tunnels: &[ManagedTunnel],
        live_interfaces: &[NetworkInterface],
    ) -> Self {
        let live_by_name: HashMap<&str, &NetworkInterface> = live_interfaces
            .iter()
            .map(|i| (i.name.as_str(), i))
            .collect();

        // Count normalized names across ALL configured connections (tunnels + named interfaces).
        let mut name_counts: HashMap<String, usize> = HashMap::new();
        for t in tunnels {
            *name_counts
                .entry(t.name.trim().to_ascii_lowercase())
                .or_insert(0) += 1;
        }
        for c in configured {
            *name_counts
                .entry(c.name.trim().to_ascii_lowercase())
                .or_insert(0) += 1;
        }

        let mut entries = Vec::with_capacity(tunnels.len() + configured.len());
        let mut configured_iface_names = HashSet::new();

        // 1. Mord-managed scoped tunnels
        for t in tunnels {
            let norm = t.name.trim().to_ascii_lowercase();
            let ambiguous = name_counts.get(&norm).copied().unwrap_or(0) > 1;
            let live = t
                .active_interface
                .as_deref()
                .and_then(|ifn| live_by_name.get(ifn).copied())
                .cloned();
            if let Some(ref ifn) = t.active_interface {
                configured_iface_names.insert(ifn.clone());
            }

            let disambig_hint = t
                .active_interface
                .clone()
                .or_else(|| t.active_proxy.as_ref().map(|p| format!(":{}", p.port)))
                .or_else(|| t.is_ssh().then(|| t.endpoint_summary()));
            let display_label =
                format_disambiguated_name(&t.name, disambig_hint.as_deref(), ambiguous);
            let (online, status_text, subtitle) = if t.is_ssh() {
                let online = t.connected && t.active_proxy.is_some();
                let status = if let Some(ref p) = t.active_proxy
                    && online
                {
                    format!("Connected (SOCKS5 :{})", p.port)
                } else {
                    "Ready (Disconnected)".to_string()
                };
                let sub = format!("SSH Tunnel • {}", t.endpoint_summary());
                (online, status, sub)
            } else {
                let online = t.connected && t.active_interface.is_some();
                let status = if online {
                    "Connected (-ifscope)".to_string()
                } else {
                    "Ready (Disconnected)".to_string()
                };
                let sub = format!("Mord Scoped • {}", t.endpoint_summary());
                (online, status, sub)
            };
            let (eff_dns, eff_domains) = t.effective_dns();
            let default_dns = if eff_dns.is_empty() {
                DnsConfig::InterfaceDefault
            } else {
                DnsConfig::Custom {
                    servers: eff_dns,
                    search_domains: eff_domains,
                }
            };

            entries.push(ResolvedConnection {
                id: t.id,
                source: ConnectionSource::ScopedTunnel,
                name: t.name.clone(),
                display_label,
                is_name_ambiguous: ambiguous,
                interface: t.active_interface.clone(),
                proxy: t.active_proxy.clone(),
                online,
                live_interface: live,
                vpn_provider: Some(t.provider),
                default_dns,
                status_text,
                subtitle,
            });
        }

        // 2. User-configured & named host interfaces
        for c in configured {
            let norm = c.name.trim().to_ascii_lowercase();
            let ambiguous = name_counts.get(&norm).copied().unwrap_or(0) > 1;
            let live = live_by_name.get(c.interface.as_str()).copied().cloned();
            configured_iface_names.insert(c.interface.clone());

            let display_label =
                format_disambiguated_name(&c.name, Some(&c.interface), ambiguous);
            let online = live.as_ref().is_some_and(|i| i.is_usable());
            let vpn_provider = live
                .as_ref()
                .and_then(|i| i.vpn_provider)
                .or(c.vpn_provider);
            let status_text = match &live {
                Some(i) if i.is_usable() && i.has_routable_address() => "Online".to_string(),
                Some(i) if i.is_usable() => "Up (No IP)".to_string(),
                Some(_) => "Down".to_string(),
                None => "Offline".to_string(),
            };
            let subtitle = match &live {
                Some(i) if i.has_routable_address() => {
                    let kind_label = vpn_provider
                        .map(|p| p.display_name())
                        .unwrap_or_else(|| i.kind.label());
                    format!("{kind_label} • {}", i.primary_ip_display())
                }
                Some(i) => i.kind.label().to_string(),
                None => vpn_provider
                    .map(|p| format!("{} • Interface offline", p.display_name()))
                    .unwrap_or_else(|| "Interface offline".to_string()),
            };

            entries.push(ResolvedConnection {
                id: c.id,
                source: ConnectionSource::NamedInterface,
                name: c.name.clone(),
                display_label,
                is_name_ambiguous: ambiguous,
                interface: Some(c.interface.clone()),
                proxy: None,
                online,
                live_interface: live,
                vpn_provider,
                default_dns: c.default_dns.clone(),
                status_text,
                subtitle,
            });
        }

        Self {
            entries,
            configured_iface_names,
        }
    }

    pub fn entries(&self) -> &[ResolvedConnection] {
        &self.entries
    }

    pub fn is_interface_configured(&self, iface_name: &str) -> bool {
        self.configured_iface_names.contains(iface_name)
    }

    /// Returns only the raw OS interfaces that are NOT yet covered by any configured
    /// connection or connected Mord scoped tunnel.
    pub fn unconfigured_interfaces(
        &self,
        live_interfaces: &[NetworkInterface],
    ) -> Vec<NetworkInterface> {
        live_interfaces
            .iter()
            .filter(|i| !self.configured_iface_names.contains(&i.name))
            .cloned()
            .collect()
    }

    pub fn find_by_id(&self, id: Uuid) -> Option<&ResolvedConnection> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn find_by_interface(&self, iface_name: &str) -> Option<&ResolvedConnection> {
        self.entries
            .iter()
            .find(|e| e.interface.as_deref() == Some(iface_name))
    }

    pub fn find_by_name_or_interface(&self, query: &str) -> Option<&ResolvedConnection> {
        let q = query.trim();
        self.entries
            .iter()
            .find(|e| e.display_label.eq_ignore_ascii_case(q) || e.name.eq_ignore_ascii_case(q))
            .or_else(|| self.find_by_interface(q))
    }

    /// Resolve the user-facing display label for an OS interface name.
    /// Uses the configured display name (with `(iface)` only if duplicate), falling
    /// back to the raw interface name only when unconfigured.
    pub fn display_label_for_interface(&self, iface_name: &str) -> String {
        self.find_by_interface(iface_name)
            .map(|e| e.display_label.clone())
            .unwrap_or_else(|| iface_name.to_string())
    }

    /// Resolve the user-facing egress badge text for a [`LaunchSpec`].
    pub fn display_label_for_spec(&self, spec: &LaunchSpec) -> String {
        if let Some(cid) = spec.connection_id
            && let Some(entry) = self.find_by_id(cid)
        {
            return entry.display_label.clone();
        }
        match spec.effective_egress() {
            EgressTarget::Proxy(cfg) => {
                if let Some(ref saved_name) = spec.connection_name
                    && !saved_name.trim().is_empty()
                {
                    return saved_name.clone();
                }
                format!("{} {}:{}", cfg.protocol.badge(), cfg.host, cfg.port)
            }
            EgressTarget::Interface { name } => {
                if let Some(entry) = self.find_by_interface(&name) {
                    return entry.display_label.clone();
                }
                if let Some(ref saved_name) = spec.connection_name
                    && !saved_name.trim().is_empty()
                {
                    return saved_name.clone();
                }
                name
            }
        }
    }

    /// Resolve the full user-facing egress summary (e.g. for ConfigDrawer and toasts).
    pub fn display_summary_for_spec(&self, spec: &LaunchSpec) -> String {
        if let Some(cid) = spec.connection_id
            && let Some(entry) = self.find_by_id(cid)
            && entry.proxy.is_some()
        {
            return format!("{} ({})", entry.display_label, entry.subtitle);
        }
        match spec.effective_egress() {
            EgressTarget::Proxy(cfg) => {
                if let Some(ref via) = cfg.via_interface {
                    let via_label = self.display_label_for_interface(via);
                    format!("{} (via {via_label})", cfg.redacted_url())
                } else {
                    cfg.redacted_url()
                }
            }
            EgressTarget::Interface { .. } => self.display_label_for_spec(spec),
        }
    }

    /// Resolve the VPN provider icon/metadata for a [`LaunchSpec`].
    pub fn vpn_provider_for_spec(
        &self,
        spec: &LaunchSpec,
        live_interfaces: &[NetworkInterface],
    ) -> Option<VpnProvider> {
        if let Some(cid) = spec.connection_id
            && let Some(entry) = self.find_by_id(cid)
        {
            return entry.vpn_provider;
        }
        if let Some(iface_name) = spec.effective_egress().interface_name() {
            if let Some(entry) = self.find_by_interface(iface_name)
                && entry.vpn_provider.is_some()
            {
                return entry.vpn_provider;
            }
            return live_interfaces
                .iter()
                .find(|i| i.name == iface_name)
                .and_then(|i| i.vpn_provider);
        }
        None
    }

    /// Suggest a clean human-readable default name when configuring a raw OS interface.
    pub fn suggested_name_for_interface(iface: &NetworkInterface) -> String {
        if let Some(ref svc) = iface.vpn_service_name
            && !svc.trim().is_empty()
        {
            return svc.trim().to_string();
        }
        if let Some(prov) = iface.vpn_provider {
            return prov.display_name().to_string();
        }
        match iface.kind {
            InterfaceKind::Wifi => "Wi-Fi".to_string(),
            InterfaceKind::Ethernet => "Ethernet".to_string(),
            InterfaceKind::Bridge => "Bridge".to_string(),
            InterfaceKind::Vpn => "VPN Tunnel".to_string(),
            InterfaceKind::Loopback => "Loopback".to_string(),
            InterfaceKind::Other => iface.name.clone(),
        }
    }
}

fn format_disambiguated_name(name: &str, interface: Option<&str>, ambiguous: bool) -> String {
    let clean = name.trim();
    if ambiguous
        && let Some(ifn) = interface
        && !ifn.trim().is_empty()
    {
        return format!("{clean} ({})", ifn.trim());
    }
    clean.to_string()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use super::*;
    use crate::model::{AppTarget, RouteScope};

    fn make_iface(name: &str, kind: InterfaceKind, prov: Option<VpnProvider>) -> NetworkInterface {
        NetworkInterface {
            name: name.into(),
            index: 1,
            display_name: name.into(),
            kind,
            ipv4: vec![Ipv4Addr::new(10, 0, 0, 2)],
            ipv6: vec![],
            peer_ip: None,
            gateway: None,
            dns_servers: vec![],
            dns_domains: vec![],
            is_up: true,
            is_running: true,
            is_point_to_point: kind == InterfaceKind::Vpn,
            mtu: Some(1500),
            vpn_provider: prov,
            vpn_service_name: None,
            route_scope: RouteScope::ScopedDefault,
        }
    }

    #[test]
    fn test_unique_names_hide_interface_and_duplicates_append_interface() {
        let live = vec![
            make_iface("en0", InterfaceKind::Wifi, None),
            make_iface("utun6", InterfaceKind::Vpn, Some(VpnProvider::Amnezia)),
            make_iface("utun20", InterfaceKind::Vpn, Some(VpnProvider::WireGuard)),
            make_iface("en5", InterfaceKind::Ethernet, None),
        ];

        let configured = vec![
            ConfiguredConnection::new(
                "Home Wi-Fi".into(),
                "en0".into(),
                DnsConfig::InterfaceDefault,
                None,
            ),
            ConfiguredConnection::new(
                "Work VPN".into(),
                "utun6".into(),
                DnsConfig::InterfaceDefault,
                Some(VpnProvider::Amnezia),
            ),
            ConfiguredConnection::new(
                "work vpn".into(),
                "utun20".into(),
                DnsConfig::InterfaceDefault,
                Some(VpnProvider::WireGuard),
            ),
        ];

        let catalog = ConnectionCatalog::build(&configured, &[], &live);
        assert_eq!(catalog.display_label_for_interface("en0"), "Home Wi-Fi");
        assert_eq!(
            catalog.display_label_for_interface("utun6"),
            "Work VPN (utun6)"
        );
        assert_eq!(
            catalog.display_label_for_interface("utun20"),
            "work vpn (utun20)"
        );

        let unconfigured = catalog.unconfigured_interfaces(&live);
        assert_eq!(unconfigured.len(), 1);
        assert_eq!(unconfigured[0].name, "en5");
    }

    #[test]
    fn test_display_label_for_spec_uses_configured_name() {
        let live = vec![make_iface(
            "utun20",
            InterfaceKind::Vpn,
            Some(VpnProvider::Amnezia),
        )];
        let conn = ConfiguredConnection::new(
            "Eyrie Tunnel".into(),
            "utun20".into(),
            DnsConfig::InterfaceDefault,
            Some(VpnProvider::Amnezia),
        );
        let catalog = ConnectionCatalog::build(std::slice::from_ref(&conn), &[], &live);

        let spec = LaunchSpec {
            display_name: "Chrome".into(),
            target: AppTarget::CustomCommand {
                program: "chrome".into(),
                args: vec![],
            },
            extra_args: vec![],
            working_dir: None,
            env: BTreeMap::new(),
            interface: "utun20".into(),
            egress: Some(EgressTarget::Interface {
                name: "utun20".into(),
            }),
            connection_id: Some(conn.id),
            connection_name: Some("Old Name".into()),
            dns: DnsConfig::InterfaceDefault,
            kill_switch: true,
            routes: vec![],
            start_sealed: false,
            profile_id: None,
        };

        // Live configured name takes precedence over snapshot name and raw interface name
        assert_eq!(catalog.display_label_for_spec(&spec), "Eyrie Tunnel");

        // If connection is later deleted, falls back to snapshot name instead of raw interface
        let empty_catalog = ConnectionCatalog::build(&[], &[], &live);
        assert_eq!(empty_catalog.display_label_for_spec(&spec), "Old Name");
    }
}
