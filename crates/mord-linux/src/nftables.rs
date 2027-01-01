use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;

use anyhow::{Context, Result, bail};
use mord_core::{IpCidr, NetworkInterface, RouteAction, RouteMatcher, RouteRule};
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

        for args in self.render_ip_commands() {
            // `ip rule` does not support `replace` in iproute2; make `add` idempotent by
            // deleting any identical existing rule first (ignoring ENOENT).
            if let Some(add_pos) = args.iter().position(|a| a == "add")
                && add_pos > 0
                && args[add_pos - 1] == "rule"
            {
                let mut del_args = args.clone();
                del_args[add_pos] = "del".into();
                let _ = Command::new("ip")
                    .args(&del_args)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }

            let status = Command::new("ip")
                .args(&args)
                .status()
                .with_context(|| format!("failed to execute `ip {}`", args.join(" ")))?;
            if !status.success() {
                bail!("`ip {}` exited with {status}", args.join(" "));
            }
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

fn collect_delete_lines_for_app(app_id: Uuid) -> Result<String> {
    let out = Command::new("nft")
        .args(["-a", "list", "table", "inet", NFT_TABLE])
        .output()
        .context("failed to run `nft -a list table inet mord`")?;
    if !out.status.success() {
        return Ok(String::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_delete_lines(&text, app_id))
}

fn parse_delete_lines(nft_listing: &str, app_id: Uuid) -> String {
    let simple = app_id.simple().to_string();
    let app_tag = format!("mord-app-{simple}");
    let tx_tag = format!("mord-tx-{simple}");
    let rx_tag = format!("mord-rx-{simple}");

    let mut current_chain: Option<String> = None;
    let mut delete_script = String::new();

    for line in nft_listing.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("chain ") {
            current_chain = rest.split_whitespace().next().map(ToString::to_string);
        } else if (trimmed.contains(&app_tag)
            || trimmed.contains(&tx_tag)
            || trimmed.contains(&rx_tag))
            && let Some(ref chain) = current_chain
            && let Some((_, handle_part)) = trimmed.rsplit_once("# handle ")
            && let Ok(handle) = handle_part.trim().parse::<u64>()
        {
            delete_script.push_str(&format!(
                "delete rule inet {NFT_TABLE} {chain} handle {handle}\n"
            ));
        }
    }
    delete_script
}

/// Read live cumulative `(bytes_rx, bytes_tx)` counters for a managed app from nftables.
pub fn read_app_traffic_counters(app_id: Uuid) -> Result<(u64, u64)> {
    let out = Command::new("nft")
        .args(["list", "table", "inet", NFT_TABLE])
        .output()
        .context("failed to run `nft list table inet mord`")?;
    if !out.status.success() {
        return Ok((0, 0));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_app_traffic_counters(&text, app_id))
}

/// Pure parser for nftables `counter packets P bytes B comment "mord-{rx,tx}-<uuid>"` lines.
pub fn parse_app_traffic_counters(nft_listing: &str, app_id: Uuid) -> (u64, u64) {
    let simple = app_id.simple().to_string();
    let rx_tag = format!("mord-rx-{simple}");
    let tx_tag = format!("mord-tx-{simple}");
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;

    for line in nft_listing.lines() {
        let is_rx = line.contains(&rx_tag);
        let is_tx = line.contains(&tx_tag);
        if !is_rx && !is_tx {
            continue;
        }
        if let Some(bytes) = extract_nft_counter_bytes(line) {
            if is_rx {
                rx_bytes = rx_bytes.saturating_add(bytes);
            }
            if is_tx {
                tx_bytes = tx_bytes.saturating_add(bytes);
            }
        }
    }
    (rx_bytes, tx_bytes)
}

fn extract_nft_counter_bytes(line: &str) -> Option<u64> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "bytes"
            && let Ok(val) = pair[1].parse::<u64>()
        {
            return Some(val);
        }
    }
    None
}

/// A parsed established non-loopback TCP socket tuple owned by a PID inside a cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketTuple {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

/// Sever all active non-loopback TCP sockets belonging to the given PIDs using Linux
/// `ss -K` (`SOCK_DESTROY` netlink). Returns the number of sockets killed.
pub fn sever_cgroup_sockets(pids: &[u32]) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let out = match Command::new("ss").args(["-Htpn"]).output() {
        Ok(o) if o.status.success() => o,
        _ => return 0,
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let tuples = parse_ss_tcp_sockets_for_pids(&text, pids);
    let mut killed = 0usize;
    for t in tuples {
        let local_fmt = format_ss_ip(t.local_ip);
        let remote_fmt = format_ss_ip(t.remote_ip);
        let status = Command::new("ss")
            .args([
                "-K",
                "src",
                &local_fmt,
                "sport",
                "=",
                &format!(":{}", t.local_port),
                "dst",
                &remote_fmt,
                "dport",
                "=",
                &format!(":{}", t.remote_port),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if matches!(status, Ok(s) if s.success()) {
            killed += 1;
        }
    }
    killed
}

fn format_ss_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// Parse `ss -Htpn` output and extract established non-loopback TCP tuples owned by `pids`.
pub fn parse_ss_tcp_sockets_for_pids(ss_output: &str, pids: &[u32]) -> Vec<SocketTuple> {
    let pid_set: HashSet<u32> = pids.iter().copied().collect();
    let mut tuples = Vec::new();

    for line in ss_output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        // Columns: State Recv-Q Send-Q Local-Addr:Port Peer-Addr:Port Process
        let state = cols[0];
        if state == "LISTEN" {
            continue;
        }
        let process_col = cols[5..].join(" ");
        let owned = extract_pids_from_ss_users(&process_col)
            .into_iter()
            .any(|p| pid_set.contains(&p));
        if !owned {
            continue;
        }
        let Some((local_ip, local_port)) = parse_ss_endpoint(cols[3]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_ss_endpoint(cols[4]) else {
            continue;
        };
        if remote_ip.is_loopback() || local_ip.is_loopback() {
            continue;
        }
        tuples.push(SocketTuple {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        });
    }
    tuples
}

fn extract_pids_from_ss_users(s: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let mut rest = s;
    while let Some(idx) = rest.find("pid=") {
        let after = &rest[idx + 4..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(pid) = digits.parse::<u32>() {
            pids.push(pid);
        }
        rest = after;
    }
    pids
}

fn parse_ss_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    let (host, port_s) = raw.rsplit_once(':')?;
    let port: u16 = port_s.parse().ok()?;
    let cleaned = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('%')
        .next()?;
    let ip: IpAddr = cleaned.parse().ok()?;
    Some((ip, port))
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
    fn test_parse_nft_counters_and_delete_handles() {
        let app_id = Uuid::nil();
        let sample = r#"table inet mord {
    chain filter_output {
        socket cgroupv2 level 2 "mord.slice/mord-000000000000.scope" ip daddr 172.17.0.0/16 counter packets 4 bytes 512 accept comment "mord-tx-00000000000000000000000000000000" # handle 12
        socket cgroupv2 level 2 "mord.slice/mord-000000000000.scope" oifname != "lo" counter packets 10 bytes 2048 comment "mord-tx-00000000000000000000000000000000" # handle 14
    }
    chain filter_input {
        socket cgroupv2 level 2 "mord.slice/mord-000000000000.scope" iifname != "lo" counter packets 8 bytes 4096 comment "mord-rx-00000000000000000000000000000000" # handle 19
    }
}"#;
        let (rx, tx) = parse_app_traffic_counters(sample, app_id);
        assert_eq!(rx, 4096);
        assert_eq!(tx, 2560);

        let deletes = parse_delete_lines(sample, app_id);
        assert!(deletes.contains("delete rule inet mord filter_output handle 12"));
        assert!(deletes.contains("delete rule inet mord filter_output handle 14"));
        assert!(deletes.contains("delete rule inet mord filter_input handle 19"));
    }

    #[test]
    fn test_parse_ss_tcp_sockets_for_pids() {
        let sample = "\
ESTAB 0 0 10.8.0.2:44312 1.1.1.1:443 users:((\"curl\",pid=1234,fd=5))
ESTAB 0 0 127.0.0.1:51234 127.0.0.1:8080 users:((\"curl\",pid=1234,fd=6))
LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:((\"node\",pid=1234,fd=7))
ESTAB 0 0 [2001:db8::2]:55111 [2001:db8::1]:443 users:((\"firefox\",pid=5678,fd=22))
ESTAB 0 0 10.8.0.2:55112 9.9.9.9:443 users:((\"other\",pid=9999,fd=9))
";
        let tuples = parse_ss_tcp_sockets_for_pids(sample, &[1234, 5678]);
        assert_eq!(tuples.len(), 2);
        assert_eq!(tuples[0].remote_ip, "1.1.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(tuples[0].remote_port, 443);
        assert_eq!(tuples[1].remote_ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(tuples[1].local_port, 55111);
    }
}
