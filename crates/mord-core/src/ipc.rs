use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{DnsConfig, EngineHealth, LaunchSpec, ManagedApp, NetworkInterface, ProxyConfig};

/// Default IPC socket path for communicating with the privileged `mordd` daemon
/// (Linux) or `MordNetworkExtension` control bridge (macOS).
pub fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("MORD_SOCKET") {
        return PathBuf::from(path);
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Mord/mordd.sock")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/run/mord/mordd.sock")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        PathBuf::from("/tmp/mordd.sock")
    }
}

/// Caller's Linux desktop session environment captured on the client side and forwarded
/// to `mordd` so GUI applications launched via the privileged daemon connect properly
/// to the user's Wayland/X11 compositor, D-Bus session, portals, and audio server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSessionContext {
    #[serde(default)]
    pub display: Option<String>,
    #[serde(default)]
    pub wayland_display: Option<String>,
    #[serde(default)]
    pub xdg_runtime_dir: Option<String>,
    #[serde(default)]
    pub dbus_session_bus_address: Option<String>,
    #[serde(default)]
    pub xdg_current_desktop: Option<String>,
    #[serde(default)]
    pub xdg_session_type: Option<String>,
    #[serde(default)]
    pub xauthority: Option<String>,
    #[serde(default)]
    pub home: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

impl DesktopSessionContext {
    /// Capture non-empty desktop session variables from the current process environment.
    pub fn capture_current() -> Self {
        let get = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            display: get("DISPLAY"),
            wayland_display: get("WAYLAND_DISPLAY"),
            xdg_runtime_dir: get("XDG_RUNTIME_DIR"),
            dbus_session_bus_address: get("DBUS_SESSION_BUS_ADDRESS"),
            xdg_current_desktop: get("XDG_CURRENT_DESKTOP"),
            xdg_session_type: get("XDG_SESSION_TYPE"),
            xauthority: get("XAUTHORITY"),
            home: get("HOME"),
            path: get("PATH"),
            lang: get("LANG"),
        }
    }

    /// Return `(KEY, VALUE)` pairs for all populated session variables.
    pub fn env_pairs(&self) -> Vec<(&'static str, &str)> {
        let mut pairs = Vec::new();
        if let Some(ref v) = self.display {
            pairs.push(("DISPLAY", v.as_str()));
        }
        if let Some(ref v) = self.wayland_display {
            pairs.push(("WAYLAND_DISPLAY", v.as_str()));
        }
        if let Some(ref v) = self.xdg_runtime_dir {
            pairs.push(("XDG_RUNTIME_DIR", v.as_str()));
        }
        if let Some(ref v) = self.dbus_session_bus_address {
            pairs.push(("DBUS_SESSION_BUS_ADDRESS", v.as_str()));
        }
        if let Some(ref v) = self.xdg_current_desktop {
            pairs.push(("XDG_CURRENT_DESKTOP", v.as_str()));
        }
        if let Some(ref v) = self.xdg_session_type {
            pairs.push(("XDG_SESSION_TYPE", v.as_str()));
        }
        if let Some(ref v) = self.xauthority {
            pairs.push(("XAUTHORITY", v.as_str()));
        }
        if let Some(ref v) = self.home {
            pairs.push(("HOME", v.as_str()));
        }
        if let Some(ref v) = self.path {
            pairs.push(("PATH", v.as_str()));
        }
        if let Some(ref v) = self.lang {
            pairs.push(("LANG", v.as_str()));
        }
        pairs
    }
}

/// Wire protocol requests sent over the local Unix domain socket (newline-delimited JSON).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Health,
    ListInterfaces,
    ListManagedApps,
    LaunchApp {
        spec: Box<LaunchSpec>,
        #[serde(default)]
        session: Option<Box<DesktopSessionContext>>,
    },
    /// Engage or release the interactive Sky Cell kill-switch seal on a running app.
    SealApp {
        id: Uuid,
        sealed: bool,
        #[serde(default = "default_true")]
        sever_active: bool,
    },
    /// Hot-swap a running application's egress interface/proxy, DNS, Moon Door kill-switch,
    /// and split-routing rules atomically without restarting the app.
    ReconfigureApp {
        id: Uuid,
        spec: Box<LaunchSpec>,
        #[serde(default = "default_true")]
        sever_active: bool,
        #[serde(default)]
        unseal: bool,
    },
    StopApp {
        id: Uuid,
        force: bool,
    },
    /// Register an active PID/PGID/bundle routing rule (used by macOS launcher -> System Extension).
    RegisterRule {
        id: Uuid,
        pid: u32,
        #[serde(default)]
        pgid: Option<u32>,
        bundle_id: Option<String>,
        executable_path: Option<String>,
        interface: Option<String>,
        #[serde(default)]
        proxy: Option<ProxyConfig>,
        dns: DnsConfig,
        resolved_dns: Vec<IpAddr>,
        kill_switch: bool,
    },
    UnregisterRule {
        id: Uuid,
    },
}

fn default_true() -> bool {
    true
}

/// Wire protocol responses returned by `mordd` or `MordNetworkExtension`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong { version: String },
    Health { health: EngineHealth },
    Interfaces { interfaces: Vec<NetworkInterface> },
    ManagedApps { apps: Vec<ManagedApp> },
    Launched { app: Box<ManagedApp> },
    AppUpdated { app: Box<ManagedApp> },
    Ok,
    Error { message: String },
}
