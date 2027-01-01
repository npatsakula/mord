//! Native Mord-managed scoped AmneziaWG (v1.x–v3.1), WireGuard, OpenVPN, and pure-Rust SSH tunnels.

pub mod conf;
pub mod helpers;
pub mod openvpn;
pub mod runner;
pub mod ssh;

use std::net::IpAddr;

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::ProxyConfig;
use crate::proxy::interface_is_ready;
use crate::vpn::VpnProvider;

pub use conf::{WgTunnelConfig, b64_key_to_hex, build_uapi_config, parse_wg_conf};
pub use helpers::{
    TunnelHelperSource, TunnelHelperStatus, amneziawg_asset_name, apply_uapi_over_unix_socket,
    detect_mord_cli_helper, detect_wg_binary, detect_wg_binary_with_source, ensure_wg_binary,
    managed_helpers_dir, provision_amneziawg_go, run_uapi_tunnel_bringup,
};
pub use openvpn::{
    OpenVpnTunnelConfig, detect_openvpn_binary, detect_openvpn_binary_with_source, looks_like_ovpn,
    openvpn_install_hint, parse_ovpn_conf, parse_ovpn_ready_output, sanitize_ovpn_for_scoped_run,
};
pub use runner::{StartedTunnel, add_scoped_default_route, start_scoped_tunnel, stop_scoped_tunnel};
pub use ssh::{
    SshAuthMethod, SshConfigHost, SshTunnelConfig, SshTunnelProxy, current_os_username,
    discover_ssh_config_hosts, expand_tilde_str, parse_ssh_config,
};

/// Auto-detected tunnel configuration (WireGuard/AmneziaWG `.conf` OR OpenVPN `.ovpn`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTunnelConfig {
    WireGuard(WgTunnelConfig),
    OpenVpn(OpenVpnTunnelConfig),
}

impl ParsedTunnelConfig {
    pub fn provider(&self) -> VpnProvider {
        match self {
            Self::WireGuard(wg) => wg.provider(),
            Self::OpenVpn(_) => VpnProvider::OpenVpn,
        }
    }

    pub fn requires_credentials(&self) -> bool {
        match self {
            Self::WireGuard(_) => false,
            Self::OpenVpn(ovpn) => ovpn.auth_user_pass_required,
        }
    }
}

/// Auto-detect and parse either a WireGuard/AmneziaWG `.conf` or an OpenVPN `.ovpn` file.
pub fn parse_tunnel_conf(text: &str) -> Result<ParsedTunnelConfig> {
    if looks_like_ovpn(text) {
        Ok(ParsedTunnelConfig::OpenVpn(parse_ovpn_conf(text)?))
    } else {
        Ok(ParsedTunnelConfig::WireGuard(parse_wg_conf(text)?))
    }
}

/// A Mord-managed scoped VPN tunnel imported from a `.conf` (AmneziaWG/WireGuard) or `.ovpn` (OpenVPN) file.
///
/// Unlike full-tunnel VPN clients, Mord brings this tunnel up with **only** an
/// interface-scoped default route (`-ifscope <utun>` on macOS, or a dedicated table
/// on Linux) and **never** overrides the OS default gateway or system DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedTunnel {
    pub id: Uuid,
    pub name: String,
    pub provider: VpnProvider,
    /// WireGuard / AmneziaWG configuration (populated for WG/AWG tunnels; kept under `"config"`
    /// for 100% backwards compatibility with existing `tunnels.json` files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<WgTunnelConfig>,
    /// OpenVPN `.ovpn` configuration (populated for OpenVPN scoped tunnels).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn: Option<OpenVpnTunnelConfig>,
    /// Pure-Rust SSH dynamic tunnel configuration (`russh`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshTunnelConfig>,
    /// When true (default), configures peer `AllowedIPs = 0.0.0.0/0` (and `::/0` if IPv6)
    /// inside the WireGuard daemon so Mord-caged apps can reach any destination through it,
    /// while OS routing stays strictly `-ifscope`.
    #[serde(default = "default_true")]
    pub force_full_allowed_ips: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub active_interface: Option<String>,
    /// Live local SOCKS5/HTTP proxy address for in-process dynamic tunnels (e.g. SSH `russh`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_proxy: Option<ProxyConfig>,
    #[serde(default)]
    pub active_pid: Option<u32>,
    #[serde(default)]
    pub connected: bool,
    /// DNS servers pushed dynamically by the VPN server upon connect (e.g. OpenVPN `dhcp-option DNS`).
    #[serde(default)]
    pub pushed_dns: Vec<IpAddr>,
    /// DNS search domains pushed dynamically by the VPN server upon connect.
    #[serde(default)]
    pub pushed_domains: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl ManagedTunnel {
    pub fn from_conf(name: String, conf_text: &str) -> Result<Self> {
        Self::from_conf_with_auth(name, conf_text, None, None)
    }

    pub fn from_conf_with_auth(
        name: String,
        conf_text: &str,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<Self> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            bail!("Tunnel name cannot be empty");
        }
        match parse_tunnel_conf(conf_text)? {
            ParsedTunnelConfig::WireGuard(wg) => {
                let provider = wg.provider();
                Ok(Self {
                    id: Uuid::new_v4(),
                    name: trimmed_name.to_string(),
                    provider,
                    config: Some(wg),
                    openvpn: None,
                    ssh: None,
                    force_full_allowed_ips: true,
                    created_at: Utc::now(),
                    active_interface: None,
                    active_proxy: None,
                    active_pid: None,
                    connected: false,
                    pushed_dns: Vec::new(),
                    pushed_domains: Vec::new(),
                })
            }
            ParsedTunnelConfig::OpenVpn(mut ovpn) => {
                ovpn.username = username
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty());
                ovpn.password = password.filter(|p| !p.is_empty());
                Ok(Self {
                    id: Uuid::new_v4(),
                    name: trimmed_name.to_string(),
                    provider: VpnProvider::OpenVpn,
                    config: None,
                    openvpn: Some(ovpn),
                    ssh: None,
                    force_full_allowed_ips: true,
                    created_at: Utc::now(),
                    active_interface: None,
                    active_proxy: None,
                    active_pid: None,
                    connected: false,
                    pushed_dns: Vec::new(),
                    pushed_domains: Vec::new(),
                })
            }
        }
    }

    pub fn from_ssh(name: String, ssh: SshTunnelConfig) -> Result<Self> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            bail!("Tunnel name cannot be empty");
        }
        ssh.validate()?;
        Ok(Self {
            id: Uuid::new_v4(),
            name: trimmed_name.to_string(),
            provider: VpnProvider::Ssh,
            config: None,
            openvpn: None,
            ssh: Some(ssh),
            force_full_allowed_ips: false,
            created_at: Utc::now(),
            active_interface: None,
            active_proxy: None,
            active_pid: None,
            connected: false,
            pushed_dns: Vec::new(),
            pushed_domains: Vec::new(),
        })
    }

    pub fn is_openvpn(&self) -> bool {
        self.openvpn.is_some()
    }

    pub fn is_ssh(&self) -> bool {
        self.ssh.is_some()
    }

    pub fn endpoint_summary(&self) -> String {
        if let Some(ref wg) = self.config {
            wg.peer_endpoint.clone()
        } else if let Some(ref ovpn) = self.openvpn {
            ovpn.primary_endpoint()
        } else if let Some(ref ssh) = self.ssh {
            ssh.endpoint_summary()
        } else {
            "—".into()
        }
    }

    /// Return effective scoped `(dns_servers, search_domains)` for this tunnel, preferring
    /// server-pushed DNS when connected and falling back to static `.conf`/`.ovpn` DNS.
    pub fn effective_dns(&self) -> (Vec<IpAddr>, Vec<String>) {
        if !self.pushed_dns.is_empty() {
            return (self.pushed_dns.clone(), self.pushed_domains.clone());
        }
        if let Some(ref wg) = self.config {
            return (wg.dns.clone(), Vec::new());
        }
        if let Some(ref ovpn) = self.openvpn {
            return (ovpn.static_dns.clone(), ovpn.static_domains.clone());
        }
        (Vec::new(), Vec::new())
    }

    /// Reconcile live interface & PID / local SSH proxy state against the OS.
    pub fn refresh_live_state(&mut self) -> bool {
        let was_connected = self.connected;
        if self.is_ssh() {
            let still_up = self.active_proxy.as_ref().is_some_and(|p| {
                let addr = format!("{}:{}", p.host, p.port);
                std::net::TcpStream::connect_timeout(
                    &addr
                        .parse()
                        .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], p.port))),
                    std::time::Duration::from_millis(80),
                )
                .is_ok()
            });
            if still_up {
                self.connected = true;
            } else {
                self.connected = false;
                self.active_proxy = None;
                self.active_pid = None;
            }
            return self.connected != was_connected;
        }
        let still_up = self
            .active_interface
            .as_deref()
            .is_some_and(interface_is_ready);
        if still_up {
            self.connected = true;
        } else {
            self.connected = false;
            self.active_interface = None;
            self.active_pid = None;
        }
        self.connected != was_connected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_managed_tunnel_from_ovpn_and_pushed_dns_priority() {
        let ovpn = "\
client
dev tun
proto udp
remote corp.vpn.example 1194
auth-user-pass
redirect-gateway def1
dhcp-option DNS 10.10.0.1
<ca>
-----BEGIN CERTIFICATE-----
FAKE
-----END CERTIFICATE-----
</ca>
";
        let mut t = ManagedTunnel::from_conf_with_auth(
            "Corp OpenVPN".into(),
            ovpn,
            Some("alice".into()),
            Some("secret".into()),
        )
        .expect("import ovpn");
        assert!(t.is_openvpn());
        assert_eq!(t.provider, VpnProvider::OpenVpn);
        assert_eq!(t.endpoint_summary(), "corp.vpn.example:1194 (UDP)");
        assert_eq!(
            t.effective_dns().0,
            vec!["10.10.0.1".parse::<IpAddr>().unwrap()]
        );

        // Once connected with pushed DNS, pushed DNS takes priority over static DNS
        t.pushed_dns = vec!["10.99.0.53".parse().unwrap()];
        t.pushed_domains = vec!["corp.internal".into()];
        let (dns, doms) = t.effective_dns();
        assert_eq!(dns, vec!["10.99.0.53".parse::<IpAddr>().unwrap()]);
        assert_eq!(doms, vec!["corp.internal"]);

        // JSON round-trip preserves OpenVPN config cleanly
        let json = serde_json::to_string(&t).unwrap();
        let back: ManagedTunnel = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn test_managed_tunnel_deserializes_legacy_wireguard_json() {
        let legacy_json = r#"{
            "id": "00000000-0000-0000-0000-000000000000",
            "name": "Legacy WG",
            "provider": "wire_guard",
            "config": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "addresses": ["10.8.0.2/32"],
                "dns": ["1.1.1.1"],
                "mtu": 1420,
                "listen_port": null,
                "awg_params": {},
                "peer_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                "peer_preshared_key": null,
                "peer_endpoint": "198.51.100.1:51820",
                "peer_allowed_ips": ["0.0.0.0/0"],
                "persistent_keepalive": 25
            },
            "force_full_allowed_ips": true,
            "created_at": "2026-01-01T00:00:00Z",
            "active_interface": null,
            "active_pid": null,
            "connected": false
        }"#;
        let parsed: ManagedTunnel = serde_json::from_str(legacy_json).expect("legacy wg json");
        assert!(!parsed.is_openvpn());
        assert_eq!(parsed.endpoint_summary(), "198.51.100.1:51820");
    }
}
