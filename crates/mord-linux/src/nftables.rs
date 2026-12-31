use std::net::{IpAddr, SocketAddr};
use std::process::Command;

use anyhow::{Context, Result, bail};
use mord_core::NetworkInterface;
use uuid::Uuid;

use crate::cgroup::CgroupScope;

pub const NFT_TABLE: &str = "mord";
pub const FWMARK_BASE: u32 = 0x4d00_0000;
pub const ROUTE_TABLE_BASE: u32 = 1000;

/// Represents the routing & nftables binding state for a single managed app.
/// Supports both direct interface/VPN binding AND transparent HTTP/SOCKS5 proxy enforcement,
/// with anti-escape hardening (IPv6 leak guard, hardcoded DNS:53 interception, DoT:853 block).
#[derive(Debug, Clone)]
pub struct RoutingPlan {
    pub app_id: Uuid,
    pub cgroup_rel_path: String,
    pub interface_name: Option<String>,
    pub interface_index: u32,
    pub has_global_ipv6: bool,
    pub fwmark: u32,
    pub route_table: u32,
    pub gateway: Option<IpAddr>,
    pub is_point_to_point: bool,
    pub kill_switch: bool,
    pub dns_forwarder_addr: Option<SocketAddr>,
    /// When set, all non-loopback TCP from this cgroup is transparently redirected to this local proxy relay.
    pub proxy_relay_addr: Option<SocketAddr>,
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
            interface_index: idx,
            has_global_ipv6: iface.has_global_ipv6(),
            fwmark: FWMARK_BASE | (idx & 0x0000_ffff),
            route_table: ROUTE_TABLE_BASE + idx,
            gateway: iface.gateway,
            is_point_to_point: iface.is_point_to_point,
            kill_switch,
            dns_forwarder_addr,
            proxy_relay_addr: None,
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
            interface_index: 0,
            has_global_ipv6: false,
            fwmark: 0,
            route_table: 0,
            gateway: None,
            is_point_to_point: false,
            kill_switch,
            dns_forwarder_addr,
            proxy_relay_addr: Some(proxy_relay_addr),
        }
    }

    /// Strict fail-closed cage used when the requested interface is currently DOWN or missing:
    /// drops ALL non-loopback IPv4 & IPv6 egress so the app cannot fall back to any other NIC.
    pub fn build_closed_cage(app_id: Uuid, scope: &CgroupScope) -> Self {
        Self {
            app_id,
            cgroup_rel_path: scope.relative_path.clone(),
            interface_name: None,
            interface_index: 0,
            has_global_ipv6: false,
            fwmark: 0,
            route_table: 0,
            gateway: None,
            is_point_to_point: false,
            kill_switch: true,
            dns_forwarder_addr: None,
            proxy_relay_addr: None,
        }
    }

    pub fn rule_comment(&self) -> String {
        format!("mord-app-{}", self.app_id.simple())
    }

    /// Generate the base nftables table & chains (idempotent).
    pub fn render_base_nft_script() -> String {
        format!(
            r#"add table inet {NFT_TABLE}
add chain inet {NFT_TABLE} output {{ type route hook output priority mangle; policy accept; }}
add chain inet {NFT_TABLE} filter_output {{ type filter hook output priority 0; policy accept; }}
add chain inet {NFT_TABLE} nat_output {{ type nat hook output priority dstnat; policy accept; }}
add chain inet {NFT_TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}
"#
        )
    }

    /// Generate nftables rules that bind this app's cgroup v2 traffic + DNS to the interface or proxy.
    pub fn render_apply_nft_script(&self) -> String {
        let comment = self.rule_comment();
        let mut script = Self::render_base_nft_script();

        // Mode A: Transparent HTTP/SOCKS5 proxy enforcement (defeats `env -i` / proxy-ignoring apps)
        if let Some(relay_addr) = self.proxy_relay_addr {
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{}\" ip daddr != 127.0.0.0/8 tcp dport != 53 redirect to :{} comment \"{comment}\"\n",
                self.cgroup_rel_path,
                relay_addr.port()
            ));
            if self.kill_switch {
                // Prevent hostile apps from leaking via direct UDP (e.g. QUIC/443) or raw IPv6 around the TCP proxy.
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{}\" ip daddr != 127.0.0.0/8 udp dport != 53 drop comment \"{comment}\"\n",
                    self.cgroup_rel_path
                ));
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{}\" meta nfproto ipv6 ip6 daddr != ::1 drop comment \"{comment}\"\n",
                    self.cgroup_rel_path
                ));
            }
        }

        // Mode B: Direct Network Interface / VPN Tunnel enforcement
        if let Some(ref iface_name) = self.interface_name {
            let mark_hex = format!("0x{:08x}", self.fwmark);

            // Mark all non-loopback traffic from this cgroup v2 scope (defeats explicit bind(default_nic_ip)).
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} output socket cgroupv2 level 2 \"{}\" oifname != \"lo\" meta mark set {mark_hex} comment \"{comment}\"\n",
                self.cgroup_rel_path
            ));

            // Strict interface egress whitelist: unconditionally drop any packet attempting to
            // exit via ANY interface other than `lo` or `<iface_name>` (e.g., if VPN drops or app uses SO_BINDTODEVICE).
            if self.kill_switch {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{}\" oifname != \"lo\" oifname != \"{iface_name}\" drop comment \"{comment}\"\n",
                    self.cgroup_rel_path
                ));
            }

            // Rewrite source IP to match the bound VPN / physical interface.
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} postrouting meta mark {mark_hex} oifname \"{iface_name}\" masquerade comment \"{comment}\"\n"
            ));

            // IPv6 leak guard: if kill-switch is ON and the VPN interface has no global IPv6,
            // drop non-loopback IPv6 so hostile apps cannot escape via the host's IPv6 default route.
            if self.kill_switch && !self.has_global_ipv6 {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{}\" meta nfproto ipv6 ip6 daddr != ::1 drop comment \"{comment}\"\n",
                    self.cgroup_rel_path
                ));
            }
        } else if self.proxy_relay_addr.is_none() && self.kill_switch {
            // Mode C: Closed Cage (target interface is currently unavailable/DOWN) -> block ALL non-loopback egress!
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{}\" oifname != \"lo\" drop comment \"{comment}\"\n",
                self.cgroup_rel_path
            ));
        }

        // Hardcoded DNS leak defense: redirect ALL UDP/TCP port 53 (including 8.8.8.8:53 and 127.0.0.53:53)
        // from this cgroup into the interface-bound DNS forwarder, and drop bypass DoT (port 853).
        if let Some(dns_addr) = self.dns_forwarder_addr {
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{}\" udp dport 53 dnat ip to {} comment \"{comment}\"\n",
                self.cgroup_rel_path, dns_addr
            ));
            script.push_str(&format!(
                "add rule inet {NFT_TABLE} nat_output socket cgroupv2 level 2 \"{}\" tcp dport 53 dnat ip to {} comment \"{comment}\"\n",
                self.cgroup_rel_path, dns_addr
            ));
            if self.kill_switch {
                script.push_str(&format!(
                    "add rule inet {NFT_TABLE} filter_output socket cgroupv2 level 2 \"{}\" tcp dport 853 drop comment \"{comment}\"\n",
                    self.cgroup_rel_path
                ));
            }
        }

        script
    }

    /// Generate `ip route` & `ip rule` arguments to route marked packets out the target interface.
    pub fn render_ip_commands(&self) -> Vec<Vec<String>> {
        let Some(ref iface_name) = self.interface_name else {
            return Vec::new();
        };
        let mark_hex = format!("0x{:08x}", self.fwmark);
        let table = self.route_table.to_string();
        let mut cmds = Vec::new();

        // 1. Ensure default IPv4 route exists in the interface's dedicated routing table.
        let mut route_cmd = vec!["route".into(), "replace".into(), "default".into()];
        if !self.is_point_to_point
            && let Some(IpAddr::V4(gw)) = self.gateway
        {
            route_cmd.push("via".into());
            route_cmd.push(gw.to_string());
        }
        route_cmd.push("dev".into());
        route_cmd.push(iface_name.clone());
        route_cmd.push("table".into());
        route_cmd.push(table.clone());
        cmds.push(route_cmd);

        // 2. Policy rule sending marked IPv4 packets to the dedicated table.
        cmds.push(vec![
            "rule".into(),
            "replace".into(),
            "fwmark".into(),
            mark_hex.clone(),
            "lookup".into(),
            table.clone(),
            "priority".into(),
            "5000".into(),
        ]);

        // 3. Kill-switch: if the interface/VPN drops, blackhole marked packets instead of leaking to main.
        if self.kill_switch {
            cmds.push(vec![
                "rule".into(),
                "replace".into(),
                "fwmark".into(),
                mark_hex.clone(),
                "blackhole".into(),
                "priority".into(),
                "5010".into(),
            ]);
        }

        // 4. IPv6 policy routing when the interface has global IPv6.
        if self.has_global_ipv6 {
            cmds.push(vec![
                "-6".into(),
                "route".into(),
                "replace".into(),
                "default".into(),
                "dev".into(),
                iface_name.clone(),
                "table".into(),
                table.clone(),
            ]);
            cmds.push(vec![
                "-6".into(),
                "rule".into(),
                "replace".into(),
                "fwmark".into(),
                mark_hex.clone(),
                "lookup".into(),
                table,
                "priority".into(),
                "5000".into(),
            ]);
            if self.kill_switch {
                cmds.push(vec![
                    "-6".into(),
                    "rule".into(),
                    "replace".into(),
                    "fwmark".into(),
                    mark_hex,
                    "blackhole".into(),
                    "priority".into(),
                    "5010".into(),
                ]);
            }
        }

        cmds
    }

    /// Apply routing table, ip rules, and nftables rules on a Linux host (requires CAP_NET_ADMIN).
    pub fn apply(&self) -> Result<()> {
        for args in self.render_ip_commands() {
            let status = Command::new("ip")
                .args(&args)
                .status()
                .with_context(|| format!("failed to execute `ip {}`", args.join(" ")))?;
            if !status.success() {
                bail!("`ip {}` exited with {status}", args.join(" "));
            }
        }

        let script = self.render_apply_nft_script();
        run_nft_script(&script)?;
        Ok(())
    }

    /// Remove all nftables rules tagged with this app's comment.
    pub fn remove_nft_rules(&self) -> Result<()> {
        let comment = self.rule_comment();
        let out = Command::new("nft")
            .args(["-a", "list", "table", "inet", NFT_TABLE])
            .output()
            .context("failed to run `nft -a list table inet mord`")?;
        if !out.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut current_chain: Option<String> = None;
        let mut delete_script = String::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("chain ") {
                current_chain = rest.split_whitespace().next().map(ToString::to_string);
            } else if trimmed.contains(&comment)
                && let Some(ref chain) = current_chain
                && let Some((_, handle_part)) = trimmed.rsplit_once("# handle ")
                && let Ok(handle) = handle_part.trim().parse::<u64>()
            {
                delete_script.push_str(&format!(
                    "delete rule inet {NFT_TABLE} {chain} handle {handle}\n"
                ));
            }
        }

        if !delete_script.is_empty() {
            run_nft_script(&delete_script)?;
        }
        Ok(())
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
    use std::net::Ipv4Addr;

    fn sample_vpn_iface() -> NetworkInterface {
        NetworkInterface {
            name: "wg0".into(),
            index: 7,
            display_name: "wg0 (VPN Tunnel)".into(),
            kind: InterfaceKind::Vpn,
            ipv4: vec![Ipv4Addr::new(10, 8, 0, 2)],
            ipv6: vec![],
            peer_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))),
            gateway: None,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))],
            dns_domains: vec!["corp.internal".into()],
            is_up: true,
            is_running: true,
            is_point_to_point: true,
            mtu: Some(1420),
            vpn_provider: Some(mord_core::VpnProvider::WireGuard),
            vpn_service_name: Some("wg0".into()),
            route_scope: mord_core::RouteScope::ScopedDefault,
        }
    }

    #[test]
    fn test_render_nft_and_ip_rules_with_ipv6_and_dot_guards() {
        let app_id = Uuid::nil();
        let scope = CgroupScope::for_app(app_id);
        let iface = sample_vpn_iface();
        let dns_addr: SocketAddr = "127.0.0.1:53530".parse().unwrap();
        let plan = RoutingPlan::build_for_interface(app_id, &scope, &iface, true, Some(dns_addr));

        let nft = plan.render_apply_nft_script();
        assert!(nft.contains("socket cgroupv2 level 2 \"mord.slice/mord-000000000000.scope\""));
        assert!(nft.contains("meta mark set 0x4d000007"));
        assert!(nft.contains("oifname \"wg0\" masquerade"));
        assert!(nft.contains("udp dport 53 dnat ip to 127.0.0.1:53530"));
        assert!(nft.contains("meta nfproto ipv6 ip6 daddr != ::1 drop"));
        assert!(nft.contains("tcp dport 853 drop"));

        let ip_cmds = plan.render_ip_commands();
        assert_eq!(ip_cmds.len(), 3);
        assert_eq!(
            ip_cmds[0],
            vec!["route", "replace", "default", "dev", "wg0", "table", "1007"]
        );
        assert!(ip_cmds[2].contains(&"blackhole".to_string()));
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

        // Active VPN with kill-switch must whitelist ONLY wg0 (dropping any attempt to use eth0/wlan0)
        let iface = sample_vpn_iface();
        let active_plan = RoutingPlan::build_for_interface(app_id, &scope, &iface, true, None);
        let active_nft = active_plan.render_apply_nft_script();
        assert!(active_nft.contains("oifname != \"lo\" oifname != \"wg0\" drop"));

        // Closed cage (interface unavailable/down) must drop ALL non-loopback egress
        let closed = RoutingPlan::build_closed_cage(app_id, &scope);
        let closed_nft = closed.render_apply_nft_script();
        assert!(closed_nft.contains("oifname != \"lo\" drop"));
    }
}
