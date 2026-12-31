use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use mord_core::{DnsConfig, EngineHealth, IpcRequest, IpcResponse, ProxyConfig, default_socket_path};
use uuid::Uuid;

pub const EXTENSION_BUNDLE_ID: &str = "io.mord.jailer.NetworkExtension";

/// Send a synchronous JSON-RPC message to the macOS Network Extension control socket.
pub fn send_ipc(req: &IpcRequest) -> Result<IpcResponse> {
    let path = default_socket_path();
    let mut stream = UnixStream::connect(&path)
        .with_context(|| format!("failed to connect to {}", path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

/// Register a launched app's routing + DNS + optional HTTP/SOCKS5 proxy rule with `MordNetworkExtension`.
#[allow(clippy::too_many_arguments)]
pub fn register_extension_rule(
    id: Uuid,
    pid: u32,
    pgid: Option<u32>,
    bundle_id: Option<String>,
    executable_path: Option<String>,
    interface: Option<String>,
    proxy: Option<ProxyConfig>,
    dns: DnsConfig,
    resolved_dns: Vec<IpAddr>,
    kill_switch: bool,
) -> Result<()> {
    let resp = send_ipc(&IpcRequest::RegisterRule {
        id,
        pid,
        pgid,
        bundle_id,
        executable_path,
        interface,
        proxy,
        dns,
        resolved_dns,
        kill_switch,
    })?;
    match resp {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => anyhow::bail!(message),
        _ => Ok(()),
    }
}

pub fn unregister_extension_rule(id: Uuid) -> Result<()> {
    let _ = send_ipc(&IpcRequest::UnregisterRule { id })?;
    Ok(())
}

/// Inspect whether the macOS `MordNetworkExtension` System Extension is installed and reachable.
pub fn check_extension_health() -> EngineHealth {
    if let Ok(IpcResponse::Pong { version }) = send_ipc(&IpcRequest::Ping) {
        return EngineHealth {
            platform: "macOS".into(),
            engine_name: "MordNetworkExtension (NETransparentProxy + NEDNSProxy)".into(),
            connected: true,
            privileged: true,
            dns_supported: true,
            detail: format!("Connected to System Extension v{version} (IP_BOUND_IF + VPN DNS active)"),
            setup_hint: None,
        };
    }

    let sysext_state = probe_systemextensionsctl();
    EngineHealth {
        platform: "macOS".into(),
        engine_name: "Interface Bridge (IP_BOUND_IF + Scoped DNS)".into(),
        connected: false,
        privileged: false,
        dns_supported: true,
        detail: sysext_state.unwrap_or_else(|| {
            "Interface Bridge active out of the box (no root or Xcode needed). Optional kernel System Extension not installed.".into()
        }),
        setup_hint: Some(
            "Optional Kernel Mode: move Mord.app to /Applications, build & sign macos/MordNetworkExtension with Xcode + an Apple Developer ID (Network Extension entitlement), then approve it in System Settings → Privacy & Security."
                .into(),
        ),
    }
}

fn probe_systemextensionsctl() -> Option<String> {
    let out = Command::new("systemextensionsctl").arg("list").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains(EXTENSION_BUNDLE_ID) {
            return Some(format!("System Extension detected: {}", line.trim()));
        }
    }
    None
}
