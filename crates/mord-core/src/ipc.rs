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

/// Wire protocol requests sent over the local Unix domain socket (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Health,
    ListInterfaces,
    ListManagedApps,
    LaunchApp {
        spec: LaunchSpec,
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

/// Wire protocol responses returned by `mordd` or `MordNetworkExtension`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong { version: String },
    Health { health: EngineHealth },
    Interfaces { interfaces: Vec<NetworkInterface> },
    ManagedApps { apps: Vec<ManagedApp> },
    Launched { app: Box<ManagedApp> },
    Ok,
    Error { message: String },
}
