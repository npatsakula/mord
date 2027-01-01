//! Native Mord-managed scoped AmneziaWG (v1.x–v3.1) and WireGuard tunnels.

pub mod conf;
pub mod helpers;
pub mod runner;

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::proxy::interface_is_ready;
use crate::vpn::VpnProvider;

pub use conf::{WgTunnelConfig, b64_key_to_hex, build_uapi_config, parse_wg_conf};
pub use helpers::{
    TunnelHelperSource, TunnelHelperStatus, amneziawg_asset_name, apply_uapi_over_unix_socket,
    detect_mord_cli_helper, detect_wg_binary, detect_wg_binary_with_source, ensure_wg_binary,
    managed_helpers_dir, provision_amneziawg_go, run_uapi_tunnel_bringup,
};
pub use runner::{add_scoped_default_route, start_scoped_tunnel, stop_scoped_tunnel};

/// A Mord-managed scoped AmneziaWG / WireGuard tunnel imported from a `.conf` file.
///
/// Unlike full-tunnel VPN clients, Mord brings this tunnel up with **only** an
/// interface-scoped default route (`-ifscope <utun>` on macOS, or a dedicated table
/// on Linux) and **never** overrides the OS default gateway or system DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedTunnel {
    pub id: Uuid,
    pub name: String,
    pub provider: VpnProvider,
    pub config: WgTunnelConfig,
    /// When true (default), configures peer `AllowedIPs = 0.0.0.0/0` (and `::/0` if IPv6)
    /// inside the tunnel daemon so Mord-caged apps can reach any destination through it,
    /// while OS routing stays strictly `-ifscope`.
    #[serde(default = "default_true")]
    pub force_full_allowed_ips: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub active_interface: Option<String>,
    #[serde(default)]
    pub active_pid: Option<u32>,
    #[serde(default)]
    pub connected: bool,
}

fn default_true() -> bool {
    true
}

impl ManagedTunnel {
    pub fn from_conf(name: String, conf_text: &str) -> Result<Self> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            bail!("Tunnel name cannot be empty");
        }
        let config = parse_wg_conf(conf_text)?;
        let provider = config.provider();
        Ok(Self {
            id: Uuid::new_v4(),
            name: trimmed_name.to_string(),
            provider,
            config,
            force_full_allowed_ips: true,
            created_at: Utc::now(),
            active_interface: None,
            active_pid: None,
            connected: false,
        })
    }

    /// Reconcile live interface & PID state against the OS.
    pub fn refresh_live_state(&mut self) -> bool {
        let was_connected = self.connected;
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
