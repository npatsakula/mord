use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use anyhow::{Context, Result};

use crate::model::{InterfaceKind, NetworkInterface, RouteScope};
use crate::vpn::{discover_vpn_integrations, infer_interface_vpn_metadata};

/// Per-interface DNS metadata discovered from OS configuration.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InterfaceDnsInfo {
    pub servers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

/// Discover active network interfaces, IP addresses, gateways, VPN classification,
/// and per-interface DNS servers on macOS and Linux.
pub fn discover_interfaces() -> Result<Vec<NetworkInterface>> {
    let mut map = read_getifaddrs()?;
    let dns_map = discover_per_interface_dns();
    let (gw_map, scope_map) = discover_interface_routing();
    let vpn_integrations = discover_vpn_integrations();
    let managed_tunnels: Vec<crate::tunnel::ManagedTunnel> =
        crate::config::ConfigStore::open_default()
            .ok()
            .and_then(|s| s.load_all().ok())
            .unwrap_or_default();

    let primary_dns = dns_map.get("__primary__").cloned();

    for (name, iface) in &mut map {
        if let Some(dns) = dns_map.get(name) {
            iface.dns_servers = dns.servers.clone();
            iface.dns_domains = dns.domains.clone();
        }
        if let Some(gw) = gw_map.get(name) {
            iface.gateway = Some(*gw);
        }
        if let Some(scope) = scope_map.get(name) {
            iface.route_scope = *scope;
        }
        if let Some(mt) = managed_tunnels
            .iter()
            .find(|t| t.active_interface.as_deref() == Some(name.as_str()))
        {
            iface.vpn_provider = Some(mt.provider);
            iface.vpn_service_name = Some(format!("{} (Mord Scoped)", mt.name));
            let (eff_dns, eff_domains) = mt.effective_dns();
            if !eff_dns.is_empty() {
                iface.dns_servers = eff_dns;
            }
            if !eff_domains.is_empty() {
                iface.dns_domains = eff_domains;
            }
        } else {
            let (provider, service_name) = infer_interface_vpn_metadata(iface, &vpn_integrations);
            iface.vpn_provider = provider;
            iface.vpn_service_name = service_name;
        }

        // Userspace VPN clients like AmneziaVPN (`amneziawg-go`) often push their tunnel DNS
        // (e.g. `100.64.0.1`) into macOS global resolver #1 without a scoped `if_index` entry.
        // Associate that primary DNS when the tunnel interface has no scoped resolver yet and
        // shares the same private/CGNAT space (or is an active AmneziaVPN tunnel).
        if iface.kind == InterfaceKind::Vpn
            && iface.is_usable()
            && iface.has_routable_address()
            && iface.dns_servers.is_empty()
            && let Some(ref primary) = primary_dns
        {
            let matching_vpn_dns = primary.servers.iter().any(|srv| match srv {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
                    let iface_has_cgnat = iface.ipv4.iter().any(|ip| {
                        let io = ip.octets();
                        io[0] == 100 && (io[1] & 0b1100_0000) == 64
                    });
                    (is_cgnat && iface_has_cgnat)
                        || iface.vpn_provider == Some(crate::vpn::VpnProvider::Amnezia)
                }
                IpAddr::V6(_) => false,
            });
            if matching_vpn_dns {
                iface.dns_servers = primary.servers.clone();
            }
        }

        iface.display_name = build_display_name(iface);
    }

    let mut list: Vec<NetworkInterface> = map.into_values().collect();
    list.sort_by(|a, b| {
        // Put usable VPN tunnels first, then active physical interfaces, then the rest.
        let rank = |i: &NetworkInterface| -> u8 {
            match (i.is_usable(), i.has_routable_address(), i.kind) {
                (true, true, InterfaceKind::Vpn) => 0,
                (true, true, InterfaceKind::Wifi | InterfaceKind::Ethernet) => 1,
                (true, false, InterfaceKind::Vpn) => 2,
                (true, _, InterfaceKind::Bridge | InterfaceKind::Other) => 3,
                (false, _, InterfaceKind::Vpn) => 4,
                (_, _, InterfaceKind::Loopback) => 6,
                _ => 5,
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });

    Ok(list)
}

fn build_display_name(iface: &NetworkInterface) -> String {
    match iface.kind {
        InterfaceKind::Vpn => {
            if let Some(ref svc) = iface.vpn_service_name {
                format!("{} ({svc})", iface.name)
            } else if let Some(prov) = iface.vpn_provider {
                format!("{} ({})", iface.name, prov.display_name())
            } else if let Some(dom) = iface.dns_domains.first() {
                format!("{} (VPN • {dom})", iface.name)
            } else {
                format!("{} (VPN Tunnel)", iface.name)
            }
        }
        InterfaceKind::Wifi => format!("{} (Wi-Fi)", iface.name),
        InterfaceKind::Ethernet => format!("{} (Ethernet)", iface.name),
        InterfaceKind::Bridge => format!("{} (Bridge)", iface.name),
        InterfaceKind::Loopback => format!("{} (Loopback)", iface.name),
        InterfaceKind::Other => iface.name.clone(),
    }
}

pub fn classify_interface(name: &str, is_loopback: bool, is_p2p: bool) -> InterfaceKind {
    if is_loopback || name == "lo" || name == "lo0" {
        return InterfaceKind::Loopback;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.starts_with("tailscale")
        || lower.starts_with("zt")
        || lower.starts_with("nordlynx")
        || lower.starts_with("proton")
        || lower.starts_with("mullvad")
        || lower.starts_with("cscotun")
        || (is_p2p && !lower.starts_with("gif") && !lower.starts_with("stf"))
    {
        return InterfaceKind::Vpn;
    }
    if lower.starts_with("wl") || lower.starts_with("wifi") || name == "en0" {
        #[cfg(target_os = "macos")]
        if name == "en0" {
            return InterfaceKind::Wifi;
        }
        if lower.starts_with("wl") || lower.starts_with("wifi") {
            return InterfaceKind::Wifi;
        }
    }
    if lower.starts_with("en") || lower.starts_with("eth") || lower.starts_with("eno") || lower.starts_with("enp") {
        return InterfaceKind::Ethernet;
    }
    if lower.starts_with("bridge") || lower.starts_with("br") || lower.starts_with("docker") || lower.starts_with("virbr") {
        return InterfaceKind::Bridge;
    }
    InterfaceKind::Other
}

fn read_getifaddrs() -> Result<BTreeMap<String, NetworkInterface>> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("getifaddrs failed");
    }

    let mut interfaces: BTreeMap<String, NetworkInterface> = BTreeMap::new();

    unsafe {
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() {
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                let flags = ifa.ifa_flags as i32;
                let is_up = (flags & libc::IFF_UP) != 0;
                let is_running = (flags & libc::IFF_RUNNING) != 0;
                let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;
                let is_p2p = (flags & libc::IFF_POINTOPOINT) != 0;

                let entry = interfaces.entry(name.clone()).or_insert_with(|| {
                    let index = CString::new(name.as_str())
                        .ok()
                        .map(|c| libc::if_nametoindex(c.as_ptr()))
                        .unwrap_or(0);
                    NetworkInterface {
                        display_name: name.clone(),
                        kind: classify_interface(&name, is_loopback, is_p2p),
                        name: name.clone(),
                        index,
                        ipv4: Vec::new(),
                        ipv6: Vec::new(),
                        peer_ip: None,
                        gateway: None,
                        dns_servers: Vec::new(),
                        dns_domains: Vec::new(),
                        is_up,
                        is_running,
                        is_point_to_point: is_p2p,
                        mtu: None,
                        vpn_provider: None,
                        vpn_service_name: None,
                        route_scope: RouteScope::Unknown,
                    }
                });

                entry.is_up |= is_up;
                entry.is_running |= is_running;
                entry.is_point_to_point |= is_p2p;

                if !ifa.ifa_addr.is_null() {
                    let family = (*ifa.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !entry.ipv4.contains(&ip) {
                            entry.ipv4.push(ip);
                        }
                    } else if family == libc::AF_INET6 {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if !entry.ipv6.contains(&ip) {
                            entry.ipv6.push(ip);
                        }
                    }
                }

                // Point-to-point destination/peer IP (common on VPN tunnels)
                #[cfg(target_os = "macos")]
                let dst_ptr = ifa.ifa_dstaddr;
                #[cfg(target_os = "linux")]
                let dst_ptr = ifa.ifa_ifu;

                if is_p2p && !dst_ptr.is_null() {
                    let family = (*dst_ptr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sin = &*(dst_ptr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_unspecified() {
                            entry.peer_ip = Some(IpAddr::V4(ip));
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }

    Ok(interfaces)
}

fn discover_per_interface_dns() -> HashMap<String, InterfaceDnsInfo> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("scutil").arg("--dns").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_scutil_dns(&text);
        }
        HashMap::new()
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("resolvectl").arg("status").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_resolvectl_status(&text);
        }
        HashMap::new()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        HashMap::new()
    }
}

fn discover_interface_routing() -> (HashMap<String, IpAddr>, HashMap<String, RouteScope>) {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("netstat").args(["-rn", "-f", "inet"]).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return (
                parse_macos_netstat_gateways(&text),
                parse_macos_netstat_route_scopes(&text),
            );
        }
        (HashMap::new(), HashMap::new())
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ip")
            .args(["-4", "route", "show", "table", "all"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return (
                parse_linux_ip_route_gateways(&text),
                parse_linux_ip_route_scopes(&text),
            );
        }
        (HashMap::new(), HashMap::new())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        (HashMap::new(), HashMap::new())
    }
}

/// Parse macOS `scutil --dns` output into per-interface DNS servers and search domains.
pub fn parse_scutil_dns(output: &str) -> HashMap<String, InterfaceDnsInfo> {
    let mut result: HashMap<String, InterfaceDnsInfo> = HashMap::new();
    let mut cur_servers: Vec<IpAddr> = Vec::new();
    let mut cur_domains: Vec<String> = Vec::new();
    let mut cur_iface: Option<String> = None;

    let mut saw_scoped_section = false;
    let mut primary_captured = false;

    let flush = |iface: &mut Option<String>,
                 servers: &mut Vec<IpAddr>,
                 domains: &mut Vec<String>,
                 saw_scoped: bool,
                 primary_done: &mut bool,
                 result: &mut HashMap<String, InterfaceDnsInfo>| {
        if let Some(ifname) = iface.take() {
            let entry = result.entry(ifname).or_default();
            for s in servers.drain(..) {
                if !entry.servers.contains(&s) {
                    entry.servers.push(s);
                }
            }
            for d in domains.drain(..) {
                if !entry.domains.contains(&d) {
                    entry.domains.push(d);
                }
            }
        } else if !saw_scoped && !*primary_done && !servers.is_empty() {
            *primary_done = true;
            let entry = result.entry("__primary__".to_string()).or_default();
            entry.servers.append(servers);
            entry.domains.append(domains);
        } else {
            servers.clear();
            domains.clear();
        }
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.contains("for scoped queries") {
            flush(
                &mut cur_iface,
                &mut cur_servers,
                &mut cur_domains,
                saw_scoped_section,
                &mut primary_captured,
                &mut result,
            );
            saw_scoped_section = true;
        } else if line.starts_with("resolver #") {
            flush(
                &mut cur_iface,
                &mut cur_servers,
                &mut cur_domains,
                saw_scoped_section,
                &mut primary_captured,
                &mut result,
            );
        } else if let Some(rest) = line.strip_prefix("nameserver[") {
            if let Some((_, val)) = rest.split_once(':') {
                let ip_str = val.trim().split('%').next().unwrap_or("").trim();
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    cur_servers.push(ip);
                }
            }
        } else if let Some(rest) = line.strip_prefix("search domain[") {
            if let Some((_, val)) = rest.split_once(':') {
                let dom = val.trim().to_string();
                if !dom.is_empty() {
                    cur_domains.push(dom);
                }
            }
        } else if let Some(rest) = line.strip_prefix("domain") {
            if let Some((_, val)) = rest.split_once(':') {
                let dom = val.trim().to_string();
                if !dom.is_empty() {
                    cur_domains.push(dom);
                }
            }
        } else if let Some(rest) = line.strip_prefix("if_index") {
            // Format: `if_index : 14 (utun4)`
            if let Some(start) = rest.find('(')
                && let Some(end) = rest[start + 1..].find(')')
            {
                let ifname = rest[start + 1..start + 1 + end].trim().to_string();
                if !ifname.is_empty() {
                    cur_iface = Some(ifname);
                }
            }
        }
    }
    flush(
        &mut cur_iface,
        &mut cur_servers,
        &mut cur_domains,
        saw_scoped_section,
        &mut primary_captured,
        &mut result,
    );

    result
}

/// Parse Linux `resolvectl status` output into per-interface DNS servers and domains.
pub fn parse_resolvectl_status(output: &str) -> HashMap<String, InterfaceDnsInfo> {
    let mut result: HashMap<String, InterfaceDnsInfo> = HashMap::new();
    let mut current_iface: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Link ") {
            // Example: `Link 4 (wg0)`
            if let Some(start) = rest.find('(')
                && let Some(end) = rest[start + 1..].find(')')
            {
                current_iface = Some(rest[start + 1..start + 1 + end].trim().to_string());
            } else {
                current_iface = None;
            }
            continue;
        }
        if line == "Global" {
            current_iface = None;
            continue;
        }
        let Some(ref iface) = current_iface else {
            continue;
        };

        if let Some(rest) = line
            .strip_prefix("DNS Servers:")
            .or_else(|| line.strip_prefix("Current DNS Server:"))
        {
            let entry = result.entry(iface.clone()).or_default();
            for token in rest.split_whitespace() {
                let ip_part = token.split('#').next().unwrap_or(token);
                if let Ok(ip) = ip_part.parse::<IpAddr>()
                    && !entry.servers.contains(&ip)
                {
                    entry.servers.push(ip);
                }
            }
        } else if let Some(rest) = line.strip_prefix("DNS Domain:") {
            let entry = result.entry(iface.clone()).or_default();
            for token in rest.split_whitespace() {
                let dom = token.trim_start_matches('~').to_string();
                if !dom.is_empty() && !entry.domains.contains(&dom) {
                    entry.domains.push(dom);
                }
            }
        }
    }

    result
}

/// Parse macOS `netstat -rn -f inet` to extract per-interface gateways.
pub fn parse_macos_netstat_gateways(output: &str) -> HashMap<String, IpAddr> {
    let mut gateways = HashMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && parts[0] == "default" {
            let gw_str = parts[1];
            let iface = parts[3];
            if let Ok(ip) = gw_str.parse::<IpAddr>() {
                gateways.entry(iface.to_string()).or_insert(ip);
            }
        }
    }
    gateways
}

/// Parse macOS `netstat -rn -f inet` to classify each interface's routing scope:
/// - `FullTunnel`: unscoped `default` OR both `0/1` and `128.0/1`
/// - `ScopedDefault`: `default` with `I` (`RTF_IFSCOPE`) flag
/// - `SplitOnly`: only specific subnets/hosts routed through the interface
pub fn parse_macos_netstat_route_scopes(output: &str) -> HashMap<String, RouteScope> {
    let mut has_global_default: HashMap<String, bool> = HashMap::new();
    let mut has_scoped_default: HashMap<String, bool> = HashMap::new();
    let mut has_lower_half: HashMap<String, bool> = HashMap::new();
    let mut has_upper_half: HashMap<String, bool> = HashMap::new();
    let mut has_any_route: HashMap<String, bool> = HashMap::new();

    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let dest = parts[0];
        let flags = parts[2];
        let iface = parts[3];
        if dest == "Destination" || dest == "Internet:" || dest == "Routing" {
            continue;
        }
        let is_scoped = flags.contains('I');
        if dest == "default" {
            if is_scoped {
                has_scoped_default.insert(iface.to_string(), true);
            } else {
                has_global_default.insert(iface.to_string(), true);
            }
        } else if dest == "0/1" {
            has_lower_half.insert(iface.to_string(), true);
        } else if dest == "128.0/1" {
            has_upper_half.insert(iface.to_string(), true);
        } else if !dest.starts_with("224.")
            && !dest.starts_with("255.")
            && dest != "127"
            && dest != "127.0.0.1"
        {
            has_any_route.insert(iface.to_string(), true);
        }
    }

    let mut all_ifaces: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    all_ifaces.extend(has_global_default.keys().cloned());
    all_ifaces.extend(has_scoped_default.keys().cloned());
    all_ifaces.extend(has_lower_half.keys().cloned());
    all_ifaces.extend(has_upper_half.keys().cloned());
    all_ifaces.extend(has_any_route.keys().cloned());

    let mut scopes = HashMap::new();
    for iface in all_ifaces {
        let full = has_global_default.get(&iface).copied().unwrap_or(false)
            || (has_lower_half.get(&iface).copied().unwrap_or(false)
                && has_upper_half.get(&iface).copied().unwrap_or(false));
        let scoped = has_scoped_default.get(&iface).copied().unwrap_or(false);
        let scope = if full {
            RouteScope::FullTunnel
        } else if scoped {
            RouteScope::ScopedDefault
        } else if has_any_route.get(&iface).copied().unwrap_or(false) {
            RouteScope::SplitOnly
        } else {
            RouteScope::Unknown
        };
        scopes.insert(iface, scope);
    }
    scopes
}

/// Parse Linux `ip -4 route show table all` to classify each interface's routing scope.
pub fn parse_linux_ip_route_scopes(output: &str) -> HashMap<String, RouteScope> {
    let mut scopes: HashMap<String, RouteScope> = HashMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let mut dev: Option<&str> = None;
        let mut table: Option<&str> = None;
        let mut i = 0;
        while i + 1 < parts.len() {
            match parts[i] {
                "dev" => {
                    dev = Some(parts[i + 1]);
                    i += 2;
                }
                "table" => {
                    table = Some(parts[i + 1]);
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let Some(d) = dev else { continue };
        if parts[0] == "default" {
            let is_custom_table = table.is_some_and(|t| t != "main" && t != "local");
            let new_scope = if is_custom_table {
                RouteScope::ScopedDefault
            } else {
                RouteScope::FullTunnel
            };
            scopes
                .entry(d.to_string())
                .and_modify(|s| {
                    if *s != RouteScope::FullTunnel {
                        *s = new_scope;
                    }
                })
                .or_insert(new_scope);
        } else if table.is_none_or(|t| t == "main") {
            scopes.entry(d.to_string()).or_insert(RouteScope::SplitOnly);
        }
    }
    scopes
}

/// Parse Linux `ip -4 route show` to extract per-interface gateways.
pub fn parse_linux_ip_route_gateways(output: &str) -> HashMap<String, IpAddr> {
    let mut gateways = HashMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() != Some(&"default") {
            continue;
        }
        let mut via: Option<IpAddr> = None;
        let mut dev: Option<String> = None;
        let mut i = 1;
        while i + 1 < parts.len() {
            match parts[i] {
                "via" => {
                    via = parts[i + 1].parse().ok();
                    i += 2;
                }
                "dev" => {
                    dev = Some(parts[i + 1].to_string());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let (Some(d), Some(g)) = (dev, via) {
            gateways.entry(d).or_insert(g);
        }
    }
    gateways
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_scutil_dns() {
        let sample = r#"
DNS configuration

resolver #1
  search domain[0] : corp.example.internal
  nameserver[0] : 10.20.0.53
  nameserver[1] : 10.20.0.54
  if_index : 18 (utun4)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  if_index : 6 (en0)
  flags    : Request A records
"#;
        let parsed = parse_scutil_dns(sample);
        let vpn = parsed.get("utun4").expect("utun4 should be parsed");
        assert_eq!(
            vpn.servers,
            vec![
                "10.20.0.53".parse::<IpAddr>().unwrap(),
                "10.20.0.54".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(vpn.domains, vec!["corp.example.internal".to_string()]);

        let wifi = parsed.get("en0").expect("en0 should be parsed");
        assert_eq!(wifi.servers, vec!["192.168.1.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn test_parse_resolvectl_status() {
        let sample = r#"
Global
         Protocols: +LLMNR +mDNS -DNSOverTLS DNSSEC=no/unsupported

Link 2 (enp0s31f6)
    Current Scopes: DNS
         Protocols: +DefaultRoute
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1 1.1.1.1

Link 5 (wg0)
    Current Scopes: DNS
       DNS Servers: 10.100.0.1
        DNS Domain: ~corp.internal ~dev.local
"#;
        let parsed = parse_resolvectl_status(sample);
        let wg = parsed.get("wg0").expect("wg0 should be parsed");
        assert_eq!(wg.servers, vec!["10.100.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(wg.domains, vec!["corp.internal", "dev.local"]);
    }

    #[test]
    fn test_parse_gateways() {
        let mac = "default 192.168.1.1 UGScg en0\ndefault link#14 UCSIg utun4\n";
        let gws = parse_macos_netstat_gateways(mac);
        assert_eq!(
            gws.get("en0"),
            Some(&"192.168.1.1".parse::<IpAddr>().unwrap())
        );

        let linux = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n";
        let lgws = parse_linux_ip_route_gateways(linux);
        assert_eq!(
            lgws.get("eth0"),
            Some(&"192.168.1.1".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn test_classify_vpn() {
        assert_eq!(classify_interface("utun4", false, true), InterfaceKind::Vpn);
        assert_eq!(classify_interface("wg0", false, true), InterfaceKind::Vpn);
        assert_eq!(classify_interface("tailscale0", false, true), InterfaceKind::Vpn);
        assert_eq!(classify_interface("lo0", true, false), InterfaceKind::Loopback);
    }

    #[test]
    fn test_parse_route_scopes() {
        let mac = r#"
Destination        Gateway            Flags               Netif Expire
0/1                link#25            UScg                utun6
default            192.168.0.1        UGScg                 en0
default            link#24            UCSIg               utun5
10.17/16           link#24            UCS                 utun5
128.0/1            link#25            USc                 utun6
104.16.0.0/12      link#26            UCS                 utun7
"#;
        let scopes = parse_macos_netstat_route_scopes(mac);
        assert_eq!(scopes.get("utun6"), Some(&RouteScope::FullTunnel));
        assert_eq!(scopes.get("en0"), Some(&RouteScope::FullTunnel));
        assert_eq!(scopes.get("utun5"), Some(&RouteScope::ScopedDefault));
        assert_eq!(scopes.get("utun7"), Some(&RouteScope::SplitOnly));
    }
}
