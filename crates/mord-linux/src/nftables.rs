use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;

use anyhow::{Context, Result, bail};
use mord_core::{IpCidr, NetworkInterface, RouteAction, RouteMatcher, RouteRule};
use serde::Deserialize;
use uuid::Uuid;

use crate::cgroup::CgroupScope;

pub const NFT_TABLE: &str = "mord";
pub const FWMARK_BASE: u32 = 0x4d00_0000;
pub const ROUTE_TABLE_BASE: u32 = 1000;

/// Policy-routing metadata for a secondary network interface referenced by a per-app
/// `RouteAction::Interface` split-routing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondaryInterfaceRoute {
    pub interface_name: String,
    pub interface_index: u32,
    pub fwmark: u32,
    pub route_table: u32,
    pub gateway: Option<IpAddr>,
    pub is_point_to_point: bool,
    pub has_global_ipv6: bool,
}

impl SecondaryInterfaceRoute {
    pub fn from_interface(iface: &NetworkInterface) -> Self {
        let idx = iface.index.max(1);
        Self {
            interface_name: iface.name.clone(),
            interface_index: idx,
            fwmark: FWMARK_BASE | (idx & 0x0000_ffff),
            route_table: ROUTE_TABLE_BASE + idx,
            gateway: iface.gateway,
            is_point_to_point: iface.is_point_to_point,
            has_global_ipv6: iface.has_global_ipv6(),
        }
    }
}

/// Represents the routing & nftables binding state for a single managed app.
/// Supports direct interface/VPN binding, transparent HTTP/SOCKS5 proxy enforcement,
/// per-app CIDR split-routing (Docker/LAN Direct bypass, secondary VPNs, Block),
/// interactive Sky Cell sealing, live atomic rule replacement, and per-app RX/TX counters.
#[derive(Debug, Clone)]
pub struct RoutingPlan {
    pub app_id: Uuid,
    pub cgroup_rel_path: String,
    pub interface_name: Option<String>,
    pub interface_ipv4: Option<Ipv4Addr>,
    pub interface_index: u32,
    pub has_global_ipv6: bool,
    pub fwmark: u32,
    pub route_table: u32,
    pub gateway: Option<IpAddr>,
    pub is_point_to_point: bool,
    pub kill_switch: bool,
    pub network_sealed: bool,
    pub dns_forwarder_addr: Option<SocketAddr>,
    /// When set, all non-loopback TCP from this cgroup is transparently redirected to this local proxy relay.
    pub proxy_relay_addr: Option<SocketAddr>,
    /// Ordered per-app split-routing rules (CIDR rules enforced directly in nftables).
    pub routes: Vec<RouteRule>,
    /// Secondary interfaces referenced by `RouteAction::Interface` rules.
    pub extra_interfaces: BTreeMap<String, SecondaryInterfaceRoute>,
}

impl RoutingPlan {
    pub fn build_for_interface(
        app_id: Uuid,
        scope: &CgroupScope,
        iface: &NetworkInterface,
        kill_switch: bool,
        dns_forwarder_addr: Option<SocketAddr>,
    ) -> Self {
        let idx = iface.index.max(1);
        Self {
            app_id,
            cgroup_rel_path: scope.relative_path.clone(),
            interface_name: Some(iface.name.clone()),
            interface_ipv4: iface.ipv4.first().copied(),
            interface_index: idx,
            has_global_ipv6: iface.has_global_ipv6(),
            fwmark: FWMARK_BASE | (idx & 0x0000_ffff),
            route_table: ROUTE_TABLE_BASE + idx,
            gateway: iface.gateway,
            is_point_to_point: iface.is_point_to_point,
            kill_switch,
            network_sealed: false,
            dns_forwarder_addr,
            proxy_relay_addr: None,
            routes: Vec::new(),
            extra_interfaces: BTreeMap::new(),
        }
    }

    pub fn build_for_proxy(
        app_id: Uuid,
        scope: &CgroupScope,
        proxy_relay_addr: SocketAddr,
        kill_switch: bool,
        dns_forwarder_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            app_id,
            cgroup_rel_path: scope.relative_path.clone(),
            interface_name: None,
            interface_ipv4: None,
            interface_index: 0,
            has_global_ipv6: false,
            fwmark: 0,
            route_table: 0,
            gateway: None,
            is_point_to_point: false,
            kill_switch,
            network_sealed: false,
            dns_forwarder_addr,
            proxy_relay_addr: Some(proxy_relay_addr),
            routes: Vec::new(),
            extra_interfaces: BTreeMap::new(),
        }
    }

    /// Strict fail-closed cage used when the requested interface is currently DOWN or missing:
    /// drops ALL non-loopback IPv4 & IPv6 egress so the app cannot fall back to any other NIC.
    pub fn build_closed_cage(app_id: Uuid, scope: &CgroupScope) -> Self {
        Self {
            app_id,
            cgroup_rel_path: scope.relative_path.clone(),
            interface_name: None,
            interface_ipv4: None,
            interface_index: 0,
            has_global_ipv6: false,
            fwmark: 0,
            route_table: 0,
            gateway: None,
            is_point_to_point: false,
            kill_switch: true,
            network_sealed: false,
            dns_forwarder_addr: None,
            proxy_relay_addr: None,
            routes: Vec::new(),
            extra_interfaces: BTreeMap::new(),
        }
    }

    /// Attach ordered per-app split-routing rules and resolve any secondary VPN interfaces.
    pub fn with_routes(mut self, routes: Vec<RouteRule>, interfaces: &[NetworkInterface]) -> Self {
        for rule in &routes {
            if !rule.enabled {
                continue;
            }
            if let RouteAction::Interface { interface, .. } = &rule.action
                && self.interface_name.as_deref() != Some(interface.as_str())
                && !self.extra_interfaces.contains_key(interface)
                && let Some(live) = interfaces
                    .iter()
                    .find(|i| i.name == *interface && i.is_up && i.is_running)
            {
                self.extra_interfaces
                    .insert(interface.clone(), SecondaryInterfaceRoute::from_interface(live));
            }
        }
        self.routes = routes;
        self
    }

    /// Mark whether the interactive Sky Cell kill-switch seal is engaged.
    pub fn with_sealed(mut self, sealed: bool) -> Self {
        self.network_sealed = sealed;
        self
    }

    pub fn rule_comment(&self) -> String {
        format!("mord-app-{}", self.app_id.simple())
    }

    pub fn tx_counter_comment(&self) -> String {
        format!("mord-tx-{}", self.app_id.simple())
    }

    pub fn rx_counter_comment(&self) -> String {
        format!("mord-rx-{}", self.app_id.simple())
    }

    /// Generate the base nftables table & chains (idempotent).
    pub fn render_base_nft_script() -> String {
        format!(
            r#"add table inet {NFT_TABLE}
add chain inet {NFT_TABLE} output {{ type route hook output priority mangle; policy accept; }}
add chain inet {NFT_TABLE} filter_output {{ type filter hook output priority 0; policy accept; }}
add chain inet {NFT_TABLE} filter_input {{ type filter hook input priority 0; policy accept; }}
add chain inet {NFT_TABLE} filter_postrouting {{ type filter hook postrouting priority 0; policy accept; }}
add chain inet {NFT_TABLE} nat_output {{ type nat hook output priority dstnat; policy accept; }}
add chain inet {NFT_TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}
"#
        )
    }

    /// Render ONLY the per-app `add rule` statements (without base table declarations).
    pub fn render_app_nft_rules(&self) -> String {
        let comment = self.rule_comment();
        let tx_comment = self.tx_counter_comment();
        let rx_comment = self.rx_counter_comment();
        let cg = &self.cgroup_rel_path;
        let mut script = String::new();

        // Inbound byte counter for this app's cgroup v2 scope (non-loopback RX).
        script.push_str(&format!(
            "add rule inet {NFT_TABLE} filter_input socket cgroupv2 level 2 \"{cg}\" iifname != \"lo\" counter comment \"{rx_comment}\"\n"
        ));

        // Sky Cell Seal: immediately block ALL non-loopback egress while sealed.
        if self.network_sealed {
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" oifname != \"lo\" drop comment \"{comment}\"\n"
            ));
            return script;
        }

        // Split-routing rules (evaluated in exact priority order before the default egress).
        for rule in &self.routes {
            if !rule.enabled {
                continue;
            }
            let RouteMatcher::Cidr { cidr: cidr_str } = &rule.matcher else {
                continue;
            };
            let Ok(cidr) = IpCidr::parse(cidr_str) else {
                continue;
            };
            let daddr_expr = match cidr {
                IpCidr::V4 { .. } => format!("ip daddr {cidr}"),
                IpCidr::V6 { .. } => format!("ip6 daddr {cidr}"),
            };

            match &rule.action {
                RouteAction::Block => {
                    script.push_str(&format!(
                        "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} drop comment \"{comment}\"\n"
                    ));
                }
                RouteAction::Direct => {
                    // Bypass VPN fwmark and transparent proxy redirect; let host main table route it
                    // (ideal for local Docker bridges like 172.17.0.0/16 and LAN subnets).
                    script.push_str(&format!(
                        "add rule inet {NFT_TABLE} output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} accept comment \"{comment}\"\n"
                    ));
                    script.push_str(&format!(
                        "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} accept comment \"{comment}\"\n"
                    ));
                    script.push_str(&format!(
                        "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} counter accept comment \"{tx_comment}\"\n"
                    ));
                }
                RouteAction::Interface { interface, .. } => {
                    if let Some(sec) = self.extra_interfaces.get(interface) {
                        let mark_hex = format!("0x{:08x}", sec.fwmark);
                        script.push_str(&format!(
                            "add rule inet {NFT_TABLE} output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} meta mark set {mark_hex} accept comment \"{comment}\"\n"
                        ));
                        script.push_str(&format!(
                            "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} accept comment \"{comment}\"\n"
                        ));
                        script.push_str(&format!(
                            "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} counter accept comment \"{tx_comment}\"\n"
                        ));
                        if self.kill_switch {
                            script.push_str(&format!(
                                "add rule inet {NFT_TABLE} filter_postrouting meta mark {mark_hex} oifname != \"lo\" oifname != \"{}\" counter drop comment \"{comment}\"\n",
                                sec.interface_name
                            ));
                        }
                    } else if self.interface_name.as_deref() == Some(interface.as_str()) {
                        // Already matches the default interface; let it fall through to Mode B.
                    } else if self.kill_switch {
                        // Secondary VPN is currently DOWN — fail closed for this CIDR.
                        script.push_str(&format!(
                            "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" {daddr_expr} drop comment \"{comment}\"\n"
                        ));
                    }
                }
                RouteAction::Proxy(_) => {
                    // Proxy-specific per-CIDR overrides are handled by the transparent proxy relay.
                }
            }
        }

        // Postrouting masquerade for any active secondary VPN interfaces.
        for sec in self.extra_interfaces.values() {
            let mark_hex = format!("0x{:08x}", sec.fwmark);
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} postrouting meta mark {mark_hex} oifname \"{}\" masquerade comment \"{comment}\"\n",
                sec.interface_name
            ));
        }

        // Mode A: Transparent HTTP/SOCKS5 proxy enforcement (defeats `env -i` / proxy-ignoring apps)
        if let Some(relay_addr) = self.proxy_relay_addr {
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr != 127.0.0.0/8 tcp dport != 53 redirect to :{} comment \"{comment}\"\n",
                relay_addr.port()
            ));
            if self.kill_switch {
                // Prevent hostile apps from leaking via direct UDP (e.g. QUIC/443) or raw IPv6 around the TCP proxy.
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" ip daddr != 127.0.0.0/8 udp dport != 53 drop comment \"{comment}\"\n"
                ));
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" meta nfproto ipv6 ip6 daddr != ::1 drop comment \"{comment}\"\n"
                ));
            }
        }

        // Mode B: Direct Network Interface / VPN Tunnel enforcement
        if let Some(ref iface_name) = self.interface_name {
            let mark_hex = format!("0x{:08x}", self.fwmark);

            // When a local DNS forwarder is active, let port 53 skip fwmark so `nat_output`
            // intercepts it directly into `InterfaceDnsForwarder` (which binds `SO_BINDTODEVICE`).
            if self.dns_forwarder_addr.is_some() {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} output socket cgroupv2 level 2 \"{cg}\" udp dport 53 accept comment \"{comment}\"\n"
                ));
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} output socket cgroupv2 level 2 \"{cg}\" tcp dport 53 accept comment \"{comment}\"\n"
                ));
            }

            // Mark all non-loopback traffic from this cgroup v2 scope (defeats explicit bind(default_nic_ip)).
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} output socket cgroupv2 level 2 \"{cg}\" oifname != \"lo\" counter meta mark set {mark_hex} comment \"{comment}\"\n"
            ));

            // Strict interface egress whitelist enforced in `filter_postrouting` (where `oifname`
            // reflects the true post-reroute egress interface after `type route` rerouting, unlike
            // `filter_output` which sees the stale pre-reroute `state->out`). Unconditionally drops
            // any marked packet attempting to exit via ANY interface other than `lo` or `<iface_name>`
            // (defeating `SO_BINDTODEVICE` escapes or VPN-down fallback).
            if self.kill_switch {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_postrouting meta mark {mark_hex} oifname != \"lo\" oifname != \"{iface_name}\" counter drop comment \"{comment}\"\n"
                ));
            }

            // Rewrite source IP to match the bound VPN / physical interface.
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} postrouting meta mark {mark_hex} oifname \"{iface_name}\" counter masquerade comment \"{comment}\"\n"
            ));

            // IPv6 leak guard: if kill-switch is ON and the VPN interface has no global IPv6,
            // drop non-loopback IPv6 so hostile apps cannot escape via the host's IPv6 default route.
            if self.kill_switch && !self.has_global_ipv6 {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" meta nfproto ipv6 ip6 daddr != ::1 drop comment \"{comment}\"\n"
                ));
            }
        } else if self.proxy_relay_addr.is_none() && self.kill_switch {
            // Mode C: Closed Cage (target interface is currently unavailable/DOWN) -> block ALL non-loopback egress!
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" oifname != \"lo\" drop comment \"{comment}\"\n"
            ));
        }

        // Hardcoded DNS leak defense: intercept ALL UDP/TCP port 53 (including 8.8.8.8:53 and
        // 127.0.0.53:53) from this cgroup into the interface-bound DNS forwarder, and drop DoT (853).
        // DNATing external `:53` to `<iface_ipv4>:<dns_port>` (which is in the `local` routing table)
        // avoids `route_localnet=1`, while `filter_input` blocks any non-loopback access to `<dns_port>`.
        if let Some(dns_addr) = self.dns_forwarder_addr {
            let dns_port = dns_addr.port();
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} filter_input iifname != \"lo\" udp dport {dns_port} drop comment \"{comment}\"\n"
            ));
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} filter_input iifname != \"lo\" tcp dport {dns_port} drop comment \"{comment}\"\n"
            ));
            if let Some(iface_ip4) = self.interface_ipv4 {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr != 127.0.0.0/8 udp dport 53 dnat ip to {iface_ip4}:{dns_port} comment \"{comment}\"\n"
                ));
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr != 127.0.0.0/8 tcp dport 53 dnat ip to {iface_ip4}:{dns_port} comment \"{comment}\"\n"
                ));
            } else {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr != 127.0.0.0/8 udp dport 53 redirect to :{dns_port} comment \"{comment}\"\n"
                ));
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr != 127.0.0.0/8 tcp dport 53 redirect to :{dns_port} comment \"{comment}\"\n"
                ));
            }
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr 127.0.0.53 udp dport 53 redirect to :{dns_port} comment \"{comment}\"\n"
            ));
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{cg}\" ip daddr 127.0.0.53 tcp dport 53 redirect to :{dns_port} comment \"{comment}\"\n"
            ));
            if self.kill_switch {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" tcp dport 853 drop comment \"{comment}\"\n"
                ));
            }
        }

        // Final TX byte counter for allowed default-egress traffic from this app.
        if self.interface_name.is_some() || self.proxy_relay_addr.is_some() {
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{cg}\" oifname != \"lo\" counter comment \"{tx_comment}\"\n"
            ));
        }

        script
    }

    /// Generate nftables rules that bind this app's cgroup v2 traffic + DNS to the interface or proxy.
    pub fn render_apply_nft_script(&self) -> String {
        let mut script = Self::render_base_nft_script();
        script.push_str(&self.render_app_nft_rules());
        script
    }

    /// Generate `ip route` & `ip rule` arguments to route marked packets out the primary and
    /// any secondary split-route interfaces.
    pub fn render_ip_commands(&self) -> Vec<Vec<String>> {
        let mut cmds = Vec::new();

        if let Some(ref iface_name) = self.interface_name {
            append_interface_ip_commands(
                &mut cmds,
                iface_name,
                self.fwmark,
                self.route_table,
                self.gateway,
                self.is_point_to_point,
                self.has_global_ipv6,
                self.kill_switch,
            );
        }

        for sec in self.extra_interfaces.values() {
            append_interface_ip_commands(
                &mut cmds,
                &sec.interface_name,
                sec.fwmark,
                sec.route_table,
                sec.gateway,
                sec.is_point_to_point,
                sec.has_global_ipv6,
                self.kill_switch,
            );
        }

        cmds
    }

    /// Apply routing tables, ip rules, and nftables rules on a Linux host (requires CAP_NET_ADMIN).
    pub fn apply(&self) -> Result<()> {
        self.apply_ip_rules()?;
        let script = self.render_apply_nft_script();
        run_nft_script(&script)?;
        Ok(())
    }

    /// Atomically replace all existing nftables rules for this app with the updated plan
    /// in a single kernel `nft -f -` transaction (zero packet-leak window during live hot-swap
    /// or seal/unseal!).
    pub fn replace_nft_rules(&self) -> Result<()> {
        self.apply_ip_rules()?;
        let delete_lines = collect_delete_lines_for_app(self.app_id)?;
        let mut script = Self::render_base_nft_script();
        script.push_str(&delete_lines);
        script.push_str(&self.render_app_nft_rules());
        run_nft_script(&script)?;
        Ok(())
    }

    fn apply_ip_rules(&self) -> Result<()> {
        // Policy-routed interfaces (VPN tunnels, secondary NICs) receive return packets whose
        // source IPs are not routed via that interface in the `main` table. Setting RFC3704
        // loose reverse-path filtering (`rp_filter = 2`) strictly on the bound interface prevents
        // the Linux kernel from silently dropping return traffic as martians.
        if let Some(ref iface) = self.interface_name {
            enable_loose_rp_filter(iface);
        }
        for iface in self.extra_interfaces.keys() {
            enable_loose_rp_filter(iface);
        }

        #[cfg(target_os = "linux")]
        {
            apply_ip_rules_rtnetlink(self)?;
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = self.render_ip_commands();
        }
        Ok(())
    }

    /// Remove all nftables rules tagged with this app's comment (including TX/RX counters).
    pub fn remove_nft_rules(&self) -> Result<()> {
        let delete_script = collect_delete_lines_for_app(self.app_id)?;
        if !delete_script.is_empty() {
            run_nft_script(&delete_script)?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn append_interface_ip_commands(
    cmds: &mut Vec<Vec<String>>,
    iface_name: &str,
    fwmark: u32,
    route_table: u32,
    gateway: Option<IpAddr>,
    is_point_to_point: bool,
    has_global_ipv6: bool,
    kill_switch: bool,
) {
    let mark_hex = format!("0x{fwmark:08x}");
    let table = route_table.to_string();

    // 1. Ensure default IPv4 route exists in the interface's dedicated routing table.
    let mut route_cmd = vec!["route".into(), "replace".into(), "default".into()];
    if !is_point_to_point
        && let Some(IpAddr::V4(gw)) = gateway
    {
        route_cmd.push("via".into());
        route_cmd.push(gw.to_string());
    }
    route_cmd.push("dev".into());
    route_cmd.push(iface_name.to_string());
    route_cmd.push("table".into());
    route_cmd.push(table.clone());
    cmds.push(route_cmd);

    // 2. Policy rule sending marked IPv4 packets to the dedicated table.
    cmds.push(vec![
        "rule".into(),
        "add".into(),
        "fwmark".into(),
        mark_hex.clone(),
        "lookup".into(),
        table.clone(),
        "priority".into(),
        "5000".into(),
    ]);

    // 3. Kill-switch: if the interface/VPN drops, blackhole marked packets instead of leaking to main.
    if kill_switch {
        cmds.push(vec![
            "rule".into(),
            "add".into(),
            "fwmark".into(),
            mark_hex.clone(),
            "blackhole".into(),
            "priority".into(),
            "5010".into(),
        ]);
    }

    // 4. IPv6 policy routing when the interface has global IPv6.
    if has_global_ipv6 {
        cmds.push(vec![
            "-6".into(),
            "route".into(),
            "replace".into(),
            "default".into(),
            "dev".into(),
            iface_name.to_string(),
            "table".into(),
            table.clone(),
        ]);
        cmds.push(vec![
            "-6".into(),
            "rule".into(),
            "add".into(),
            "fwmark".into(),
            mark_hex.clone(),
            "lookup".into(),
            table,
            "priority".into(),
            "5000".into(),
        ]);
        if kill_switch {
            cmds.push(vec![
                "-6".into(),
                "rule".into(),
                "add".into(),
                "fwmark".into(),
                mark_hex,
                "blackhole".into(),
                "priority".into(),
                "5010".into(),
            ]);
        }
    }
}

/// Apply IPv4/IPv6 policy routes and fwmark rules directly via `rtnetlink` (`NETLINK_ROUTE`),
/// with zero `iproute2` CLI subprocesses.
#[cfg(target_os = "linux")]
fn apply_ip_rules_rtnetlink(plan: &RoutingPlan) -> Result<()> {
    use std::net::Ipv6Addr;

    use futures::TryStreamExt;
    use netlink_packet_route::rule::{RuleAction, RuleAttribute};
    use rtnetlink::{IpVersion, RouteMessageBuilder};

    #[derive(Clone)]
    struct TargetSpec {
        iface_name: String,
        ifindex: u32,
        fwmark: u32,
        route_table: u32,
        gateway: Option<IpAddr>,
        is_point_to_point: bool,
        has_global_ipv6: bool,
        kill_switch: bool,
    }

    let mut targets = Vec::new();
    if let Some(ref iface_name) = plan.interface_name {
        targets.push(TargetSpec {
            iface_name: iface_name.clone(),
            ifindex: resolve_linux_ifindex(iface_name, plan.interface_index)?,
            fwmark: plan.fwmark,
            route_table: plan.route_table,
            gateway: plan.gateway,
            is_point_to_point: plan.is_point_to_point,
            has_global_ipv6: plan.has_global_ipv6,
            kill_switch: plan.kill_switch,
        });
    }
    for sec in plan.extra_interfaces.values() {
        targets.push(TargetSpec {
            iface_name: sec.interface_name.clone(),
            ifindex: resolve_linux_ifindex(&sec.interface_name, sec.interface_index)?,
            fwmark: sec.fwmark,
            route_table: sec.route_table,
            gateway: sec.gateway,
            is_point_to_point: sec.is_point_to_point,
            has_global_ipv6: sec.has_global_ipv6,
            kill_switch: plan.kill_switch,
        });
    }
    if targets.is_empty() {
        return Ok(());
    }

    let fut = async move {
        let (conn, handle, _) =
            rtnetlink::new_connection().context("failed to open NETLINK_ROUTE socket")?;
        let conn_task = tokio::spawn(conn);

        async fn ensure_fwmark_rule(
            handle: &rtnetlink::Handle,
            ip_ver: IpVersion,
            fwmark: u32,
            priority: u32,
            table: Option<u32>,
            action: RuleAction,
        ) -> Result<()> {
            let is_v4 = matches!(ip_ver, IpVersion::V4);
            // Delete any existing identical rule to stay idempotent without duplicates.
            let mut rules = handle.rule().get(ip_ver).execute();
            let mut to_delete = Vec::new();
            while let Some(rule) = rules.try_next().await? {
                if rule.header.action != action {
                    continue;
                }
                let has_mark = rule
                    .attributes
                    .iter()
                    .any(|a| matches!(a, RuleAttribute::FwMark(m) if *m == fwmark));
                let has_prio = rule
                    .attributes
                    .iter()
                    .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == priority));
                if has_mark && has_prio {
                    to_delete.push(rule);
                }
            }
            for rule in to_delete {
                let _ = handle.rule().del(rule).execute().await;
            }

            if is_v4 {
                let req = handle
                    .rule()
                    .add()
                    .v4()
                    .fw_mark(fwmark)
                    .priority(priority)
                    .action(action);
                let req = if let Some(t) = table {
                    req.table_id(t)
                } else {
                    req
                };
                req.execute().await
            } else {
                let req = handle
                    .rule()
                    .add()
                    .v6()
                    .fw_mark(fwmark)
                    .priority(priority)
                    .action(action);
                let req = if let Some(t) = table {
                    req.table_id(t)
                } else {
                    req
                };
                req.execute().await
            }
            .with_context(|| format!("rtnetlink rule add fwmark 0x{fwmark:08x} failed"))?;
            Ok(())
        }

        let res: Result<()> = async {
            for t in &targets {
                // 1. Default IPv4 route in dedicated table (NLM_F_REPLACE)
                let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                    .output_interface(t.ifindex)
                    .table_id(t.route_table);
                if !t.is_point_to_point
                    && let Some(IpAddr::V4(gw)) = t.gateway
                {
                    builder = builder.gateway(gw);
                }
                handle
                    .route()
                    .add(builder.build())
                    .replace()
                    .execute()
                    .await
                    .with_context(|| {
                        format!(
                            "rtnetlink IPv4 route replace dev {} table {} failed",
                            t.iface_name, t.route_table
                        )
                    })?;

                // 2. IPv4 fwmark lookup rule (prio 5000)
                ensure_fwmark_rule(
                    &handle,
                    IpVersion::V4,
                    t.fwmark,
                    5000,
                    Some(t.route_table),
                    RuleAction::ToTable,
                )
                .await?;

                // 3. IPv4 kill-switch blackhole rule (prio 5010)
                if t.kill_switch {
                    ensure_fwmark_rule(
                        &handle,
                        IpVersion::V4,
                        t.fwmark,
                        5010,
                        None,
                        RuleAction::Blackhole,
                    )
                    .await?;
                }

                // 4. Optional IPv6 policy routing
                if t.has_global_ipv6 {
                    let builder6 = RouteMessageBuilder::<Ipv6Addr>::new()
                        .output_interface(t.ifindex)
                        .table_id(t.route_table);
                    handle
                        .route()
                        .add(builder6.build())
                        .replace()
                        .execute()
                        .await
                        .with_context(|| {
                            format!(
                                "rtnetlink IPv6 route replace dev {} table {} failed",
                                t.iface_name, t.route_table
                            )
                        })?;

                    ensure_fwmark_rule(
                        &handle,
                        IpVersion::V6,
                        t.fwmark,
                        5000,
                        Some(t.route_table),
                        RuleAction::ToTable,
                    )
                    .await?;

                    if t.kill_switch {
                        ensure_fwmark_rule(
                            &handle,
                            IpVersion::V6,
                            t.fwmark,
                            5010,
                            None,
                            RuleAction::Blackhole,
                        )
                        .await?;
                    }
                }
            }
            Ok(())
        }
        .await;

        conn_task.abort();
        res
    };

    let run = move || -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed to build tokio runtime for rtnetlink")?;
        rt.block_on(fut)
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(run)
            .join()
            .map_err(|_| anyhow::anyhow!("rtnetlink worker thread panicked"))?
    } else {
        run()
    }
}

#[cfg(target_os = "linux")]
fn resolve_linux_ifindex(iface_name: &str, fallback: u32) -> Result<u32> {
    let c = std::ffi::CString::new(iface_name)?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx > 0 {
        Ok(idx)
    } else if fallback > 0 {
        Ok(fallback)
    } else {
        bail!("Linux interface `{iface_name}` not found")
    }
}

/// Strongly-typed `nft -j list table inet mord` JSON response schema.
#[derive(Debug, Deserialize)]
struct NftListRoot {
    #[serde(default)]
    nftables: Vec<NftEntry>,
}

#[derive(Debug, Deserialize)]
struct NftEntry {
    rule: Option<NftRuleObj>,
}

#[derive(Debug, Deserialize)]
struct NftRuleObj {
    chain: String,
    handle: u64,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    expr: Vec<NftExprObj>,
}

#[derive(Debug, Deserialize)]
struct NftExprObj {
    counter: Option<NftCounterObj>,
}

#[derive(Debug, Deserialize)]
struct NftCounterObj {
    #[serde(default)]
    bytes: u64,
}

fn collect_delete_lines_for_app(app_id: Uuid) -> Result<String> {
    let out = Command::new("nft")
        .args(["-j", "list", "table", "inet", NFT_TABLE])
        .output()
        .context("failed to run `nft -j list table inet mord`")?;
    if !out.status.success() {
        return Ok(String::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_delete_lines_json(&text, app_id))
}

/// Typed JSON parser for deleting all nftables rules belonging to `app_id`.
pub fn parse_delete_lines_json(nft_json: &str, app_id: Uuid) -> String {
    let Ok(root) = serde_json::from_str::<NftListRoot>(nft_json) else {
        return String::new();
    };
    let simple = app_id.simple().to_string();
    let app_tag = format!("mord-app-{simple}");
    let tx_tag = format!("mord-tx-{simple}");
    let rx_tag = format!("mord-rx-{simple}");

    let mut delete_script = String::new();
    for entry in root.nftables {
        let Some(rule) = entry.rule else {
            continue;
        };
        if let Some(ref c) = rule.comment
            && (c == &app_tag || c == &tx_tag || c == &rx_tag)
        {
            delete_script.push_str(&format!(
                "delete rule inet {NFT_TABLE} {} handle {}\n",
                rule.chain, rule.handle
            ));
        }
    }
    delete_script
}

/// Read live cumulative `(bytes_rx, bytes_tx)` counters for a managed app from nftables
/// using the typed `nft -j` JSON API.
pub fn read_app_traffic_counters(app_id: Uuid) -> Result<(u64, u64)> {
    let out = Command::new("nft")
        .args(["-j", "list", "table", "inet", NFT_TABLE])
        .output()
        .context("failed to run `nft -j list table inet mord`")?;
    if !out.status.success() {
        return Ok((0, 0));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_app_traffic_counters_json(&text, app_id))
}

/// Typed JSON parser for nftables `counter { bytes }` expressions tagged `mord-{rx,tx}-<uuid>`.
pub fn parse_app_traffic_counters_json(nft_json: &str, app_id: Uuid) -> (u64, u64) {
    let Ok(root) = serde_json::from_str::<NftListRoot>(nft_json) else {
        return (0, 0);
    };
    let simple = app_id.simple().to_string();
    let rx_tag = format!("mord-rx-{simple}");
    let tx_tag = format!("mord-tx-{simple}");
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;

    for entry in root.nftables {
        let Some(rule) = entry.rule else {
            continue;
        };
        let Some(ref comment) = rule.comment else {
            continue;
        };
        let is_rx = comment == &rx_tag;
        let is_tx = comment == &tx_tag;
        if !is_rx && !is_tx {
            continue;
        }
        let bytes: u64 = rule
            .expr
            .iter()
            .filter_map(|e| e.counter.as_ref().map(|c| c.bytes))
            .sum();
        if is_rx {
            rx_bytes = rx_bytes.saturating_add(bytes);
        }
        if is_tx {
            tx_bytes = tx_bytes.saturating_add(bytes);
        }
    }
    (rx_bytes, tx_bytes)
}

/// A parsed established non-loopback TCP socket tuple owned by a PID inside a cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketTuple {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

/// Sever all active non-loopback TCP sockets belonging to the given PIDs directly via Linux
/// `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY` + `SOCK_DESTROY`), with zero `ss` subprocesses.
/// Returns the number of sockets destroyed.
pub fn sever_cgroup_sockets(pids: &[u32]) -> usize {
    #[cfg(target_os = "linux")]
    {
        sever_cgroup_sockets_netlink(pids)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pids;
        0
    }
}

/// Collect Linux socket inode numbers owned by `pids` directly from `/proc/<pid>/fd/*`.
#[cfg(target_os = "linux")]
fn collect_socket_inodes_for_pids(pids: &[u32]) -> HashSet<u32> {
    let mut inodes = HashSet::new();
    for &pid in pids {
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(entries) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path())
                && let Some(s) = target.to_str()
                && let Some(rest) = s.strip_prefix("socket:[")
                && let Some(num) = rest.strip_suffix(']')
                && let Ok(inode) = num.parse::<u32>()
            {
                inodes.insert(inode);
            }
        }
    }
    inodes
}

/// Query Linux `NETLINK_SOCK_DIAG` for active TCP sockets whose inode is in `inodes`.
#[cfg(target_os = "linux")]
fn dump_tcp_sockets_netlink(
    inodes: &HashSet<u32>,
    include_loopback: bool,
) -> Vec<(u8, netlink_packet_sock_diag::inet::SocketId)> {
    use netlink_packet_core::{
        NLM_F_DUMP, NLM_F_REQUEST, NetlinkBuffer, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_sock_diag::{
        SockDiagMessage,
        constants::{AF_INET, AF_INET6, IPPROTO_TCP},
        inet::{ExtensionFlags, InetRequest, SocketId, StateFlags},
    };
    use netlink_sys::{Socket, SocketAddr as NetlinkAddr, protocols::NETLINK_SOCK_DIAG};

    if inodes.is_empty() {
        return Vec::new();
    }

    let Ok(mut sock) = Socket::new(NETLINK_SOCK_DIAG) else {
        tracing::warn!("failed to open NETLINK_SOCK_DIAG socket");
        return Vec::new();
    };
    if sock.bind_auto().is_err() || sock.connect(&NetlinkAddr::new(0, 0)).is_err() {
        tracing::warn!("failed to bind/connect NETLINK_SOCK_DIAG socket");
        return Vec::new();
    }

    let active_states = StateFlags::ESTABLISHED
        | StateFlags::SYN_SENT
        | StateFlags::SYN_RECV
        | StateFlags::FIN_WAIT1
        | StateFlags::FIN_WAIT2
        | StateFlags::CLOSE_WAIT;

    let mut targets: Vec<(u8, SocketId)> = Vec::new();

    for (seq, family) in (1u32..).zip([AF_INET, AF_INET6]) {
        let req = InetRequest {
            family,
            protocol: IPPROTO_TCP,
            extensions: ExtensionFlags::empty(),
            states: active_states,
            socket_id: if family == AF_INET {
                SocketId::new_v4()
            } else {
                SocketId::new_v6()
            },
        };
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        header.sequence_number = seq;

        let mut msg = NetlinkMessage::new(
            header,
            NetlinkPayload::from(SockDiagMessage::InetRequest(req)),
        );
        msg.finalize();

        let mut tx_buf = vec![0u8; msg.header.length as usize];
        msg.serialize(&mut tx_buf);
        if let Err(err) = sock.send(&tx_buf, 0) {
            tracing::warn!(family, %err, "NETLINK_SOCK_DIAG dump send failed");
            continue;
        }

        'recv_loop: while let Ok((rx_buf, _)) = sock.recv_from_full() {
            let size = rx_buf.len();
            if size == 0 {
                break;
            }
            let mut offset = 0;
            while offset + 16 <= size {
                let slice = &rx_buf[offset..size];
                let Ok(nl_buf) = NetlinkBuffer::new_checked(slice) else {
                    tracing::warn!(offset, size, "NETLINK_SOCK_DIAG truncated header");
                    break 'recv_loop;
                };
                let pkt_len = nl_buf.length() as usize;
                let step = (pkt_len + 3) & !3;
                if step == 0 || offset + pkt_len > size {
                    break 'recv_loop;
                }
                match NetlinkMessage::<SockDiagMessage>::deserialize(&slice[..pkt_len]) {
                    Ok(packet) => match packet.payload {
                        NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(resp)) => {
                            let is_lo = resp.header.socket_id.source_address.is_loopback()
                                || resp.header.socket_id.destination_address.is_loopback();
                            if inodes.contains(&resp.header.inode) && (include_loopback || !is_lo) {
                                targets.push((resp.header.family, resp.header.socket_id));
                            }
                        }
                        NetlinkPayload::Done(_) => break 'recv_loop,
                        NetlinkPayload::Error(err) => {
                            tracing::warn!(family, ?err, "NETLINK_SOCK_DIAG dump returned error");
                            break 'recv_loop;
                        }
                        _ => {}
                    },
                    Err(err) => {
                        tracing::warn!(family, %err, "NETLINK_SOCK_DIAG response deserialize failed");
                    }
                }
                offset += step;
            }
        }
    }

    targets
}

#[cfg(target_os = "linux")]
fn sever_cgroup_sockets_netlink(pids: &[u32]) -> usize {
    use netlink_packet_core::{
        NLM_F_ACK, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_sock_diag::{
        SockDiagMessage,
        constants::{IPPROTO_TCP, SOCK_DESTROY},
        inet::{ExtensionFlags, InetRequest, StateFlags},
    };
    use netlink_sys::{Socket, SocketAddr as NetlinkAddr, protocols::NETLINK_SOCK_DIAG};

    if pids.is_empty() {
        return 0;
    }
    let inodes = collect_socket_inodes_for_pids(pids);
    if inodes.is_empty() {
        tracing::debug!(?pids, "no socket inodes found in /proc/<pid>/fd");
        return 0;
    }

    let targets = dump_tcp_sockets_netlink(&inodes, false);
    if targets.is_empty() {
        tracing::debug!(
            ?pids,
            inode_count = inodes.len(),
            "no active non-loopback TCP sockets matched cgroup inodes"
        );
        return 0;
    }

    let Ok(mut sock) = Socket::new(NETLINK_SOCK_DIAG) else {
        return 0;
    };
    if sock.bind_auto().is_err() || sock.connect(&NetlinkAddr::new(0, 0)).is_err() {
        return 0;
    }

    // Issue kernel `SOCK_DESTROY` netlink messages directly for every matched socket.
    let mut killed = 0usize;
    for (seq, (family, socket_id)) in (1u32..).zip(targets) {
        let req = InetRequest {
            family,
            protocol: IPPROTO_TCP,
            extensions: ExtensionFlags::empty(),
            states: StateFlags::empty(),
            socket_id,
        };
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | NLM_F_ACK;
        header.sequence_number = seq;

        let mut msg = NetlinkMessage::new(
            header,
            NetlinkPayload::from(SockDiagMessage::InetRequest(req)),
        );
        msg.finalize();
        // Preserve `SOCK_DESTROY` message type (finalize sets `SOCK_DIAG_BY_FAMILY` on inner payload).
        msg.header.message_type = SOCK_DESTROY;

        let mut tx_buf = vec![0u8; msg.header.length as usize];
        msg.serialize(&mut tx_buf);
        if let Err(err) = sock.send(&tx_buf, 0) {
            tracing::warn!(%err, "SOCK_DESTROY send failed");
            continue;
        }
        match sock.recv_from_full() {
            Ok((rx_buf, _)) if !rx_buf.is_empty() => {
                match NetlinkMessage::<SockDiagMessage>::deserialize(&rx_buf) {
                    Ok(ack) => match ack.payload {
                        NetlinkPayload::Error(ref e) if e.code.is_none() => {
                            killed += 1;
                        }
                        NetlinkPayload::Error(ref e) => {
                            tracing::warn!(code = ?e.code, "SOCK_DESTROY kernel NACK");
                        }
                        other => {
                            tracing::warn!(?other, "unexpected SOCK_DESTROY response");
                        }
                    },
                    Err(err) => {
                        tracing::warn!(%err, "failed to deserialize SOCK_DESTROY ACK");
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(%err, "SOCK_DESTROY recv failed");
            }
        }
    }

    killed
}

fn enable_loose_rp_filter(iface: &str) {
    let path = format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter");
    if let Err(err) = std::fs::write(&path, "2\n") {
        tracing::debug!(interface = iface, error = %err, "could not set rp_filter=2");
    }
}

fn run_nft_script(script: &str) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `nft -f -`")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "nftables error: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mord_core::InterfaceKind;

    fn sample_vpn_iface(name: &str, index: u32) -> NetworkInterface {
        NetworkInterface {
            name: name.into(),
            index,
            display_name: format!("{name} (VPN Tunnel)"),
            kind: InterfaceKind::Vpn,
            ipv4: vec![Ipv4Addr::new(10, 8, index as u8, 2)],
            ipv6: vec![],
            peer_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 8, index as u8, 1))),
            gateway: None,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 8, index as u8, 1))],
            dns_domains: vec!["corp.internal".into()],
            is_up: true,
            is_running: true,
            is_point_to_point: true,
            mtu: Some(1420),
            vpn_provider: Some(mord_core::VpnProvider::WireGuard),
            vpn_service_name: Some(name.into()),
            route_scope: mord_core::RouteScope::ScopedDefault,
        }
    }

    #[test]
    fn test_render_nft_and_ip_rules_with_ipv6_and_dot_guards() {
        let app_id = Uuid::nil();
        let scope = CgroupScope::for_app(app_id);
        let iface = sample_vpn_iface("wg0", 7);
        let dns_addr: SocketAddr = "127.0.0.1:53530".parse().unwrap();
        let plan = RoutingPlan::build_for_interface(app_id, &scope, &iface, true, Some(dns_addr));

        let nft = plan.render_apply_nft_script();
        assert!(nft.contains("socket cgroupv2 level 2 \"mord.slice/mord-000000000000.scope\""));
        assert!(nft.contains("meta mark set 0x4d000007"));
        assert!(nft.contains("oifname \"wg0\" counter masquerade"));
        assert!(nft.contains("udp dport 53 dnat ip to 10.8.7.2:53530"));
        assert!(nft.contains("iifname != \"lo\" udp dport 53530 drop"));
        assert!(nft.contains("meta nfproto ipv6 ip6 daddr != ::1 drop"));
        assert!(nft.contains("tcp dport 853 drop"));
        assert!(nft.contains("mord-tx-00000000000000000000000000000000"));
        assert!(nft.contains("mord-rx-00000000000000000000000000000000"));

        let ip_cmds = plan.render_ip_commands();
        assert_eq!(ip_cmds.len(), 3);
        assert_eq!(
            ip_cmds[0],
            vec!["route", "replace", "default", "dev", "wg0", "table", "1007"]
        );
        assert!(ip_cmds[2].contains(&"blackhole".to_string()));
    }

    #[test]
    fn test_render_split_routing_docker_direct_secondary_vpn_and_block() {
        let app_id = Uuid::nil();
        let scope = CgroupScope::for_app(app_id);
        let wg0 = sample_vpn_iface("wg0", 7);
        let wg1 = sample_vpn_iface("wg1", 9);

        let rules = vec![
            RouteRule::new(
                "Docker bridge",
                RouteMatcher::Cidr {
                    cidr: "172.17.0.0/16".into(),
                },
                RouteAction::Direct,
            ),
            RouteRule::new(
                "Corp subnet",
                RouteMatcher::Cidr {
                    cidr: "10.50.0.0/16".into(),
                },
                RouteAction::Interface {
                    interface: "wg1".into(),
                    connection_id: None,
                    connection_name: Some("Corp WG".into()),
                    dns_servers: vec![],
                },
            ),
            RouteRule::new(
                "Block telemetry",
                RouteMatcher::Cidr {
                    cidr: "203.0.113.0/24".into(),
                },
                RouteAction::Block,
            ),
        ];

        let plan = RoutingPlan::build_for_interface(app_id, &scope, &wg0, true, None)
            .with_routes(rules, &[wg0.clone(), wg1.clone()]);
        let nft = plan.render_apply_nft_script();

        // Direct Docker bypass must appear BEFORE default VPN fwmark & strict drop
        let docker_pos = nft.find("ip daddr 172.17.0.0/16 accept").unwrap();
        let default_mark_pos = nft.find("oifname != \"lo\" counter meta mark set 0x4d000007").unwrap();
        assert!(docker_pos < default_mark_pos);

        // Secondary VPN rule + masquerade + ip commands
        assert!(nft.contains("ip daddr 10.50.0.0/16 meta mark set 0x4d000009 accept"));
        assert!(nft.contains("oifname \"wg1\" masquerade"));
        assert!(nft.contains("ip daddr 203.0.113.0/24 drop"));

        let ip_cmds = plan.render_ip_commands();
        assert!(ip_cmds.iter().any(|c| c.contains(&"wg1".to_string()) && c.contains(&"1009".to_string())));
    }

    #[test]
    fn test_render_sealed_sky_cell_blocks_all_egress() {
        let app_id = Uuid::nil();
        let scope = CgroupScope::for_app(app_id);
        let wg0 = sample_vpn_iface("wg0", 7);

        let plan = RoutingPlan::build_for_interface(app_id, &scope, &wg0, true, None)
            .with_sealed(true);
        let nft = plan.render_apply_nft_script();

        assert!(nft.contains("oifname != \"lo\" drop"));
        assert!(!nft.contains("meta mark set 0x4d000007"));
    }

    #[test]
    fn test_render_proxy_transparent_redirect_rules() {
        let app_id = Uuid::nil();
        let scope = CgroupScope::for_app(app_id);
        let relay: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let plan = RoutingPlan::build_for_proxy(app_id, &scope, relay, true, None);

        let nft = plan.render_apply_nft_script();
        assert!(nft.contains("redirect to :41234"));
        assert!(nft.contains("udp dport != 53 drop"));
        assert!(nft.contains("meta nfproto ipv6 ip6 daddr != ::1 drop"));
        assert!(plan.render_ip_commands().is_empty());
    }

    #[test]
    fn test_unavailable_interface_drops_all_other_interfaces() {
        let app_id = Uuid::nil();
        let scope = CgroupScope::for_app(app_id);

        let iface = sample_vpn_iface("wg0", 7);
        let active_plan = RoutingPlan::build_for_interface(app_id, &scope, &iface, true, None);
        let active_nft = active_plan.render_apply_nft_script();
        assert!(active_nft.contains("filter_postrouting meta mark 0x4d000007 oifname != \"lo\" oifname != \"wg0\" counter drop"));

        let closed = RoutingPlan::build_closed_cage(app_id, &scope);
        let closed_nft = closed.render_apply_nft_script();
        assert!(closed_nft.contains("oifname != \"lo\" drop"));
    }

    #[test]
    fn test_parse_nft_json_counters_and_delete_handles() {
        let app_id = Uuid::nil();
        let sample = r#"{
            "nftables": [
                { "metainfo": { "version": "1.0.9" } },
                { "rule": {
                    "family": "inet", "table": "mord", "chain": "filter_output", "handle": 12,
                    "comment": "mord-tx-00000000000000000000000000000000",
                    "expr": [
                        { "counter": { "packets": 4, "bytes": 512 } },
                        { "accept": null }
                    ]
                }},
                { "rule": {
                    "family": "inet", "table": "mord", "chain": "filter_output", "handle": 14,
                    "comment": "mord-tx-00000000000000000000000000000000",
                    "expr": [
                        { "counter": { "packets": 10, "bytes": 2048 } }
                    ]
                }},
                { "rule": {
                    "family": "inet", "table": "mord", "chain": "filter_input", "handle": 19,
                    "comment": "mord-rx-00000000000000000000000000000000",
                    "expr": [
                        { "counter": { "packets": 8, "bytes": 4096 } }
                    ]
                }}
            ]
        }"#;
        let (rx, tx) = parse_app_traffic_counters_json(sample, app_id);
        assert_eq!(rx, 4096);
        assert_eq!(tx, 2560);

        let deletes = parse_delete_lines_json(sample, app_id);
        assert!(deletes.contains("delete rule inet mord filter_output handle 12"));
        assert!(deletes.contains("delete rule inet mord filter_output handle 14"));
        assert!(deletes.contains("delete rule inet mord filter_input handle 19"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_netlink_sock_diag_finds_own_tcp_socket() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).expect("connect loopback");
        let _server = listener.accept().expect("accept loopback");

        let pid = std::process::id();
        let inodes = collect_socket_inodes_for_pids(&[pid]);
        assert!(!inodes.is_empty(), "expected socket inodes for pid {pid}");

        let found = dump_tcp_sockets_netlink(&inodes, true);
        let local_port = client.local_addr().unwrap().port();
        assert!(
            found
                .iter()
                .any(|(_, sid)| sid.source_port == local_port && sid.destination_port == addr.port()),
            "expected NETLINK_SOCK_DIAG dump to find client port {local_port} -> {}, found={found:?}",
            addr.port()
        );
    }
}
