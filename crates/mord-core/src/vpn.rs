use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::apps::discover_installed_apps;
use crate::model::NetworkInterface;

/// Recognized VPN client / protocol providers for native icons & tunnel integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnProvider {
    Amnezia,
    WireGuard,
    Tailscale,
    OpenVpn,
    Ssh,
    Mullvad,
    CloudflareWarp,
    ProtonVpn,
    Cisco,
    ZeroTier,
    Ipsec,
    Generic,
}

impl VpnProvider {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Amnezia => "AmneziaVPN",
            Self::WireGuard => "WireGuard",
            Self::Tailscale => "Tailscale",
            Self::OpenVpn => "OpenVPN",
            Self::Ssh => "SSH Tunnel",
            Self::Mullvad => "Mullvad",
            Self::CloudflareWarp => "Cloudflare WARP",
            Self::ProtonVpn => "Proton VPN",
            Self::Cisco => "Cisco AnyConnect",
            Self::ZeroTier => "ZeroTier",
            Self::Ipsec => "IPSec / IKEv2",
            Self::Generic => "VPN Tunnel",
        }
    }

    pub fn short_tag(&self) -> &'static str {
        match self {
            Self::Amnezia => "AMNEZIA",
            Self::WireGuard => "WG",
            Self::Tailscale => "TAILSCALE",
            Self::OpenVpn => "OPENVPN",
            Self::Ssh => "SSH",
            Self::Mullvad => "MULLVAD",
            Self::CloudflareWarp => "WARP",
            Self::ProtonVpn => "PROTON",
            Self::Cisco => "CISCO",
            Self::ZeroTier => "ZEROTIER",
            Self::Ipsec => "IPSEC",
            Self::Generic => "VPN",
        }
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            Self::Amnezia => "badge-vpn-amnezia",
            Self::WireGuard => "badge-vpn-wireguard",
            Self::Tailscale => "badge-vpn-tailscale",
            Self::OpenVpn => "badge-vpn-openvpn",
            Self::Ssh => "badge-vpn-ssh",
            Self::CloudflareWarp => "badge-vpn-warp",
            Self::ProtonVpn => "badge-vpn-proton",
            Self::Mullvad => "badge-vpn-mullvad",
            _ => "badge-vpn",
        }
    }

    /// Infer a VPN provider from a bundle ID, service name, process name, or interface name.
    pub fn from_hint(hint: &str) -> Option<Self> {
        let h = hint.to_ascii_lowercase();
        if h.contains("amnezia") || h.starts_with("awg") || h.starts_with("amn") {
            Some(Self::Amnezia)
        } else if h.contains("wireguard") || h.starts_with("wg") {
            Some(Self::WireGuard)
        } else if h.contains("tailscale") || h.contains("ts.net") {
            Some(Self::Tailscale)
        } else if h.contains("openvpn") || h.contains("tunnelblick") {
            Some(Self::OpenVpn)
        } else if h.contains("mullvad") {
            Some(Self::Mullvad)
        } else if h.contains("cloudflare") || h.contains("warp") || h.contains("1dot1dot1dot1") {
            Some(Self::CloudflareWarp)
        } else if h.contains("proton") {
            Some(Self::ProtonVpn)
        } else if h.contains("cisco") || h.contains("anyconnect") || h.contains("openconnect") || h.starts_with("cscotun") {
            Some(Self::Cisco)
        } else if h.contains("zerotier") || h.starts_with("zt") {
            Some(Self::ZeroTier)
        } else if h.contains("ipsec") || h.contains("ikev2") || h.contains("l2tp") {
            Some(Self::Ipsec)
        } else {
            None
        }
    }
}

/// How Mord can interact with a discovered VPN service or installed VPN client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VpnControlKind {
    /// macOS NetworkExtension / System VPN managed via `scutil --nc start/stop "<name>"`.
    MacOsScutil { service_name: String },
    /// Linux NetworkManager VPN profile managed via `nmcli connection up/down "<name>"`.
    LinuxNmcli { connection_name: String },
    /// Installed VPN desktop client application (e.g. AmneziaVPN.app) that can be opened/focused.
    ClientApp { app_path: PathBuf },
}

/// A discovered VPN tunnel profile or installed VPN client on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnIntegration {
    pub id: String,
    pub name: String,
    pub provider: VpnProvider,
    pub connected: bool,
    pub status_text: String,
    pub interface: Option<String>,
    pub control: VpnControlKind,
}

/// Discover configured OS VPN services (`scutil --nc list` on macOS, `nmcli` on Linux)
/// and installed desktop VPN apps (AmneziaVPN, WireGuard, Tailscale, OpenVPN, etc.),
/// enriching each entry with live tunnel interface bindings (e.g. `/var/run/amneziawg/utun6.sock`
/// and macOS `State:/Network/Service/<UUID>/IPv4`).
pub fn discover_vpn_integrations() -> Vec<VpnIntegration> {
    let mut items = Vec::new();
    // Exclude interfaces owned by Mord's own scoped tunnels (`utun20+` in tunnels.json)
    // so the AmneziaVPN.app card always binds to AmneziaVPN Client's interface (e.g. `utun6`)
    // and never collides with a Mord-managed scoped tunnel running at the same time.
    let mord_managed_ifaces: Vec<String> = crate::config::ConfigStore::open_default()
        .ok()
        .and_then(|s| s.load_all::<crate::tunnel::ManagedTunnel>().ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| t.active_interface)
        .collect();
    let socket_ifaces: Vec<(String, VpnProvider)> = discover_wg_socket_interfaces()
        .into_iter()
        .filter(|(ifn, _)| !mord_managed_ifaces.contains(ifn))
        .collect();

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("scutil").args(["--nc", "list"]).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut parsed = parse_scutil_nc_list(&text);
            for item in &mut parsed {
                if let Some(live_iface) = resolve_macos_scutil_service_interface(&item.id) {
                    item.interface = Some(live_iface);
                    item.connected = true;
                    item.status_text = "Connected".to_string();
                }
            }
            items.extend(parsed);
        }
    }

    #[cfg(target_os = "linux")]
    {
        items.extend(discover_linux_nm_vpn_dbus());
    }

    // Also detect installed desktop VPN apps (like AmneziaVPN.app, WireGuard.app, Tailscale.app)
    // so users have one-click integration even for clients that manage raw utun/wg interfaces directly.
    let installed = discover_installed_apps();
    for app in installed {
        let combined = format!("{} {}", app.name, app.identifier);
        if let Some(provider) = VpnProvider::from_hint(&combined) {
            let already_has_app = items.iter().any(|i| {
                matches!(&i.control, VpnControlKind::ClientApp { app_path } if *app_path == app.bundle_or_desktop_path)
            });
            if !already_has_app {
                // Link live AmneziaWG / WireGuard userspace socket interface (e.g. `utun6`) if active.
                let sock_iface = socket_ifaces
                    .iter()
                    .find(|(_, p)| *p == provider)
                    .map(|(iface, _)| iface.clone());
                let running = sock_iface.is_some() || is_vpn_client_running(provider);
                let status_text = if sock_iface.is_some() {
                    "Connected".to_string()
                } else if running {
                    "Client Running".to_string()
                } else {
                    "Installed Client".to_string()
                };
                items.push(VpnIntegration {
                    id: format!("app:{}", app.identifier),
                    name: app.name.clone(),
                    provider,
                    connected: running,
                    status_text,
                    interface: sock_iface,
                    control: VpnControlKind::ClientApp {
                        app_path: app.bundle_or_desktop_path,
                    },
                });
            }
        }
    }

    // If a live userspace AmneziaWG or WireGuard socket exists without an already-linked entry,
    // surface it directly so the user can cage apps through it even if the GUI app lives elsewhere.
    for (iface, provider) in socket_ifaces {
        let already_linked = items
            .iter()
            .any(|i| i.interface.as_deref() == Some(iface.as_str()));
        if !already_linked {
            items.push(VpnIntegration {
                id: format!("sock:{iface}"),
                name: format!("{} ({iface})", provider.display_name()),
                provider,
                connected: true,
                status_text: "Connected".to_string(),
                interface: Some(iface),
                control: VpnControlKind::ClientApp {
                    app_path: PathBuf::new(),
                },
            });
        }
    }

    items
}

/// Inspect standard userspace WireGuard / AmneziaWG control socket directories
/// (`/var/run/amneziawg/*.sock` and `/var/run/wireguard/*.sock`) by filename only
/// to deterministically map live `utun*`/`wg*`/`awg*` interfaces to their provider.
pub fn discover_wg_socket_interfaces() -> Vec<(String, VpnProvider)> {
    let mut found = Vec::new();
    let dirs: &[(&str, VpnProvider)] = &[
        ("/var/run/amneziawg", VpnProvider::Amnezia),
        ("/run/amneziawg", VpnProvider::Amnezia),
        ("/var/run/wireguard", VpnProvider::WireGuard),
        ("/run/wireguard", VpnProvider::WireGuard),
    ];

    for (dir, provider) in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if let Some(iface) = name.strip_suffix(".sock")
                && !iface.is_empty()
                && !found.iter().any(|(existing, _)| existing == iface)
            {
                found.push((iface.to_string(), *provider));
            }
        }
    }
    found
}

/// Run a synchronous `zbus::blocking` D-Bus call safely even when invoked from inside
/// an active Tokio runtime (`current_thread` or `multi_thread`).
#[cfg(target_os = "linux")]
fn run_outside_tokio<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(f)
            .join()
            .expect("background Linux D-Bus thread panicked")
    } else {
        f()
    }
}

/// Discover Linux NetworkManager VPN & WireGuard profiles directly via `zbus` D-Bus
/// (`org.freedesktop.NetworkManager`), with zero `nmcli` subprocess spawning.
#[cfg(target_os = "linux")]
fn discover_linux_nm_vpn_dbus() -> Vec<VpnIntegration> {
    run_outside_tokio(discover_linux_nm_vpn_dbus_inner)
}

#[cfg(target_os = "linux")]
fn discover_linux_nm_vpn_dbus_inner() -> Vec<VpnIntegration> {
    use std::collections::HashMap;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue};

    let Ok(conn) = zbus::blocking::Connection::system() else {
        return Vec::new();
    };
    let Ok(nm) = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
    ) else {
        return Vec::new();
    };
    let Ok(settings) = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
    ) else {
        return Vec::new();
    };

    // Map active connection UUID -> (connected, device_interface)
    let mut active_by_uuid: HashMap<String, (bool, Option<String>)> = HashMap::new();
    if let Ok(active_paths) = nm.get_property::<Vec<OwnedObjectPath>>("ActiveConnections") {
        for ap in active_paths {
            let Ok(ac) = zbus::blocking::Proxy::new(
                &conn,
                "org.freedesktop.NetworkManager",
                ap.as_str(),
                "org.freedesktop.NetworkManager.Connection.Active",
            ) else {
                continue;
            };
            let Ok(uuid) = ac.get_property::<String>("Uuid") else {
                continue;
            };
            let state = ac.get_property::<u32>("State").unwrap_or(0);
            // NM_ACTIVE_CONNECTION_STATE_ACTIVATED = 2
            let activated = state == 2;
            let mut iface: Option<String> = None;
            if let Ok(devices) = ac.get_property::<Vec<OwnedObjectPath>>("Devices") {
                for dev_path in devices {
                    if let Ok(dev) = zbus::blocking::Proxy::new(
                        &conn,
                        "org.freedesktop.NetworkManager",
                        dev_path.as_str(),
                        "org.freedesktop.NetworkManager.Device",
                    ) && let Ok(ifn) = dev.get_property::<String>("Interface")
                        && !ifn.is_empty()
                    {
                        iface = Some(ifn);
                        break;
                    }
                }
            }
            active_by_uuid.insert(uuid, (activated, iface));
        }
    }

    let Ok(conn_paths) = settings.call::<_, _, Vec<OwnedObjectPath>>("ListConnections", &()) else {
        return Vec::new();
    };

    let mut result = Vec::new();
    for cp in conn_paths {
        let Ok(cproxy) = zbus::blocking::Proxy::new(
            &conn,
            "org.freedesktop.NetworkManager",
            cp.as_str(),
            "org.freedesktop.NetworkManager.Settings.Connection",
        ) else {
            continue;
        };
        let Ok(cfg) = cproxy
            .call::<_, _, HashMap<String, HashMap<String, OwnedValue>>>("GetSettings", &())
        else {
            continue;
        };
        let Some(conn_sec) = cfg.get("connection") else {
            continue;
        };
        let get_str = |key: &str| -> Option<String> {
            conn_sec
                .get(key)
                .and_then(|v| <&str>::try_from(v).ok())
                .map(ToString::to_string)
        };
        let Some(kind) = get_str("type") else {
            continue;
        };
        let is_vpn = matches!(kind.as_str(), "vpn" | "wireguard" | "tun");
        if !is_vpn {
            continue;
        }
        let Some(uuid) = get_str("uuid") else {
            continue;
        };
        let Some(name) = get_str("id") else {
            continue;
        };

        let (connected, interface) = active_by_uuid
            .get(&uuid)
            .cloned()
            .unwrap_or((false, None));

        let vpn_service_type = cfg
            .get("vpn")
            .and_then(|s| s.get("service-type"))
            .and_then(|v| <&str>::try_from(v).ok())
            .unwrap_or("");
        let provider = VpnProvider::from_hint(&format!("{name} {kind} {vpn_service_type}"))
            .unwrap_or(if kind == "wireguard" {
                VpnProvider::WireGuard
            } else {
                VpnProvider::Generic
            });

        result.push(VpnIntegration {
            id: uuid,
            name: name.clone(),
            provider,
            connected,
            status_text: if connected {
                "Connected".into()
            } else {
                "Disconnected".into()
            },
            interface,
            control: VpnControlKind::LinuxNmcli {
                connection_name: name,
            },
        });
    }

    result
}

/// Activate or deactivate a Linux NetworkManager VPN profile directly over `zbus` D-Bus.
#[cfg(target_os = "linux")]
fn toggle_linux_nm_vpn_dbus(connection_name: &str, connect: bool) -> Result<()> {
    let name = connection_name.to_string();
    run_outside_tokio(move || toggle_linux_nm_vpn_dbus_inner(&name, connect))
}

#[cfg(target_os = "linux")]
fn toggle_linux_nm_vpn_dbus_inner(connection_name: &str, connect: bool) -> Result<()> {
    use std::collections::HashMap;
    use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue};

    let conn = zbus::blocking::Connection::system()
        .context("failed to connect to Linux system D-Bus for NetworkManager")?;
    let nm = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
    )?;

    if connect {
        let settings = zbus::blocking::Proxy::new(
            &conn,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
        )?;
        let conn_paths: Vec<OwnedObjectPath> = settings.call("ListConnections", &())?;
        let mut target_path: Option<OwnedObjectPath> = None;
        for cp in conn_paths {
            let Ok(cproxy) = zbus::blocking::Proxy::new(
                &conn,
                "org.freedesktop.NetworkManager",
                cp.as_str(),
                "org.freedesktop.NetworkManager.Settings.Connection",
            ) else {
                continue;
            };
            if let Ok(cfg) = cproxy
                .call::<_, _, HashMap<String, HashMap<String, OwnedValue>>>("GetSettings", &())
                && let Some(sec) = cfg.get("connection")
            {
                let id_match = sec
                    .get("id")
                    .and_then(|v| <&str>::try_from(v).ok())
                    .is_some_and(|s| s == connection_name);
                let uuid_match = sec
                    .get("uuid")
                    .and_then(|v| <&str>::try_from(v).ok())
                    .is_some_and(|s| s == connection_name);
                if id_match || uuid_match {
                    target_path = Some(cp.clone());
                    break;
                }
            }
        }
        let target = target_path.with_context(|| {
            format!("NetworkManager connection `{connection_name}` not found on D-Bus")
        })?;
        let root = ObjectPath::try_from("/")?;
        let _: OwnedObjectPath =
            nm.call("ActivateConnection", &(target.as_ref(), &root, &root))?;
    } else {
        let active_paths: Vec<OwnedObjectPath> = nm.get_property("ActiveConnections")?;
        let mut target_active: Option<OwnedObjectPath> = None;
        for ap in active_paths {
            let Ok(ac) = zbus::blocking::Proxy::new(
                &conn,
                "org.freedesktop.NetworkManager",
                ap.as_str(),
                "org.freedesktop.NetworkManager.Connection.Active",
            ) else {
                continue;
            };
            let id_match = ac
                .get_property::<String>("Id")
                .is_ok_and(|s| s == connection_name);
            let uuid_match = ac
                .get_property::<String>("Uuid")
                .is_ok_and(|s| s == connection_name);
            if id_match || uuid_match {
                target_active = Some(ap.clone());
                break;
            }
        }
        if let Some(active) = target_active {
            let _: () = nm.call("DeactivateConnection", &(active.as_ref(),))?;
        }
    }
    Ok(())
}

/// Query macOS SystemConfiguration (`SCDynamicStore`) directly for
/// `State:/Network/Service/<UUID>/IPv4` -> `InterfaceName` (e.g. `utun5`) with zero `scutil` subprocess.
#[cfg(target_os = "macos")]
fn resolve_macos_scutil_service_interface(service_id: &str) -> Option<String> {
    use system_configuration::core_foundation::base::{CFType, TCFType};
    use system_configuration::core_foundation::dictionary::CFDictionary;
    use system_configuration::core_foundation::string::CFString;
    use system_configuration::dynamic_store::SCDynamicStoreBuilder;

    if service_id.is_empty() {
        return None;
    }
    let store = SCDynamicStoreBuilder::new("io.mord.vpn-discovery").build();
    let key = format!("State:/Network/Service/{service_id}/IPv4");
    let plist = store.get(key.as_str())?;
    let dict = plist.downcast::<CFDictionary>()?;
    let iface_key = CFString::new("InterfaceName");
    let val_ptr = dict.find(iface_key.as_CFTypeRef())?;
    let val = unsafe { CFType::wrap_under_get_rule(*val_ptr) };
    let iface = val.downcast::<CFString>()?.to_string();
    (!iface.is_empty()).then_some(iface)
}

/// Extract `InterfaceName : <iface>` from `scutil` dictionary output.
pub fn parse_scutil_interface_name(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("InterfaceName")
            && let Some((_, val)) = rest.split_once(':')
        {
            let iface = val.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

/// Start, stop, or open a discovered VPN integration.
pub fn toggle_vpn_integration(item: &VpnIntegration, connect: bool) -> Result<String> {
    match &item.control {
        VpnControlKind::MacOsScutil { service_name } => {
            #[cfg(target_os = "macos")]
            {
                let action = if connect { "start" } else { "stop" };
                let out = Command::new("scutil")
                    .args(["--nc", action, service_name])
                    .output()
                    .with_context(|| format!("failed to execute `scutil --nc {action}`"))?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    bail!("scutil --nc {action} \"{service_name}\" failed: {}", err.trim());
                }
                Ok(format!(
                    "{} {} ({})",
                    if connect { "Started" } else { "Stopped" },
                    item.name,
                    item.provider.display_name()
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (service_name, connect);
                bail!("macOS NetworkExtension control is only available on macOS")
            }
        }
        VpnControlKind::LinuxNmcli { connection_name } => {
            #[cfg(target_os = "linux")]
            {
                toggle_linux_nm_vpn_dbus(connection_name, connect)?;
                Ok(format!(
                    "{} {} ({})",
                    if connect { "Connected" } else { "Disconnected" },
                    item.name,
                    item.provider.display_name()
                ))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (connection_name, connect);
                bail!("NetworkManager VPN control is only supported on Linux")
            }
        }
        VpnControlKind::ClientApp { app_path } => {
            if !app_path.as_os_str().is_empty() {
                open::that_detached(app_path)
                    .with_context(|| format!("failed to open {}", app_path.display()))?;
            }
            Ok(format!("Opened {}", item.name))
        }
    }
}

/// Infer the `VpnProvider` and optional friendly tunnel name for a discovered `NetworkInterface`.
pub fn infer_interface_vpn_metadata(
    iface: &NetworkInterface,
    integrations: &[VpnIntegration],
) -> (Option<VpnProvider>, Option<String>) {
    if iface.kind != crate::model::InterfaceKind::Vpn {
        return (None, None);
    }

    // 1. Direct deterministic match against live integrations (`scutil` service IPv4 state,
    //    `nmcli` device, or `/var/run/amneziawg/<iface>.sock` / `/var/run/wireguard/<iface>.sock`).
    if let Some(svc) = integrations
        .iter()
        .find(|s| s.interface.as_deref() == Some(iface.name.as_str()))
    {
        return (Some(svc.provider), Some(svc.name.clone()));
    }

    // 2. Direct interface name hint (e.g. `wg0`, `awg0`, `tailscale0`, `mullvad0`, `zt...`)
    if let Some(p) = VpnProvider::from_hint(&iface.name) {
        return (Some(p), None);
    }

    // 3. Tailscale MagicDNS (`100.100.100.100` / `*.ts.net`) or CGNAT while `tailscaled` is running.
    //    Note: AmneziaWG and WireGuard also commonly assign `100.64.0.0/10` addresses, so we never
    //    treat bare CGNAT alone as Tailscale unless Tailscale MagicDNS or `tailscaled` is present.
    let is_cgnat = iface.ipv4.iter().any(|ip| is_tailscale_cgnat(*ip));
    let is_magic_dns = iface
        .dns_servers
        .contains(&IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)))
        || iface.dns_domains.iter().any(|d| d.ends_with("ts.net"));
    if is_magic_dns || (is_cgnat && is_vpn_client_running(VpnProvider::Tailscale)) {
        return (Some(VpnProvider::Tailscale), Some("Tailscale".into()));
    }

    // 4. DNS domain hints
    for dom in &iface.dns_domains {
        if let Some(p) = VpnProvider::from_hint(dom) {
            return (Some(p), None);
        }
    }

    // 5. Fallback for raw `utun*` interfaces with an IPv4 address when a single VPN client is active.
    if iface.has_routable_address() {
        let active_scutil: Vec<&VpnIntegration> = integrations
            .iter()
            .filter(|s| {
                s.connected
                    && s.interface.is_none()
                    && matches!(s.control, VpnControlKind::MacOsScutil { .. })
            })
            .collect();
        if active_scutil.len() == 1 {
            return (
                Some(active_scutil[0].provider),
                Some(active_scutil[0].name.clone()),
            );
        }

        // Check running processes for AmneziaVPN / WireGuard / OpenVPN
        if is_vpn_client_running(VpnProvider::Amnezia) {
            return (Some(VpnProvider::Amnezia), Some("AmneziaVPN".into()));
        }
        if is_vpn_client_running(VpnProvider::WireGuard) {
            return (Some(VpnProvider::WireGuard), Some("WireGuard".into()));
        }
        if is_vpn_client_running(VpnProvider::OpenVpn) {
            return (Some(VpnProvider::OpenVpn), Some("OpenVPN".into()));
        }
    }

    (Some(VpnProvider::Generic), None)
}

fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_vpn_client_running(provider: VpnProvider) -> bool {
    let needles: &[&str] = match provider {
        VpnProvider::Amnezia => &["amnezia", "amneziawg"],
        VpnProvider::WireGuard => &["wireguard"],
        VpnProvider::Tailscale => &["tailscaled", "tailscale"],
        VpnProvider::OpenVpn => &["openvpn"],
        VpnProvider::Mullvad => &["mullvad"],
        VpnProvider::CloudflareWarp => &["cloudflare", "warp-svc"],
        VpnProvider::ProtonVpn => &["protonvpn"],
        VpnProvider::Cisco => &["vpnagentd", "openconnect"],
        VpnProvider::ZeroTier => &["zerotier"],
        VpnProvider::Ssh | VpnProvider::Ipsec | VpnProvider::Generic => return false,
    };

    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    sys.processes().values().any(|proc_info| {
        let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
        needles.iter().any(|n| name.contains(n))
    })
}

/// Parse macOS `scutil --nc list` output into structured `VpnIntegration` entries.
pub fn parse_scutil_nc_list(output: &str) -> Vec<VpnIntegration> {
    let mut result = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if !line.starts_with('*') && !line.starts_with('(') {
            continue;
        }
        // Format:
        // * (Disconnected)   F99F1FFE-3BC4-4D4F-B933-04ED6B10594A VPN (com.wireguard.macos) "Cognito" [VPN:com.wireguard.macos]
        let Some(open_paren) = line.find('(') else {
            continue;
        };
        let Some(close_paren) = line[open_paren + 1..].find(')') else {
            continue;
        };
        let status_text = line[open_paren + 1..open_paren + 1 + close_paren].trim().to_string();
        let connected = status_text.eq_ignore_ascii_case("Connected");

        let rest = line[open_paren + 1 + close_paren + 1..].trim();
        let id = rest.split_whitespace().next().unwrap_or("").to_string();

        // Extract quoted friendly service name `"Cognito"`
        let name = if let Some(q1) = rest.find('"')
            && let Some(q2) = rest[q1 + 1..].find('"')
        {
            rest[q1 + 1..q1 + 1 + q2].to_string()
        } else {
            continue;
        };

        let provider = VpnProvider::from_hint(rest)
            .or_else(|| VpnProvider::from_hint(&name))
            .unwrap_or(VpnProvider::Generic);

        result.push(VpnIntegration {
            id,
            name: name.clone(),
            provider,
            connected,
            status_text,
            interface: None,
            control: VpnControlKind::MacOsScutil { service_name: name },
        });
    }
    result
}

/// Parse Linux `nmcli -t -f UUID,NAME,TYPE,DEVICE,STATE connection show` output.
pub fn parse_nmcli_vpn_connections(output: &str) -> Vec<VpnIntegration> {
    let mut result = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 5 {
            continue;
        }
        let (uuid, name, conn_type, device, state) =
            (parts[0], parts[1], parts[2], parts[3], parts[4]);
        let lower_type = conn_type.to_ascii_lowercase();
        if !lower_type.contains("wireguard")
            && !lower_type.contains("vpn")
            && !lower_type.contains("tun")
        {
            continue;
        }
        let provider = VpnProvider::from_hint(name)
            .or_else(|| VpnProvider::from_hint(conn_type))
            .or_else(|| VpnProvider::from_hint(device))
            .unwrap_or(VpnProvider::Generic);
        let connected = state.eq_ignore_ascii_case("activated");
        result.push(VpnIntegration {
            id: uuid.to_string(),
            name: name.to_string(),
            provider,
            connected,
            status_text: if connected {
                "Connected".to_string()
            } else {
                "Disconnected".to_string()
            },
            interface: if device.is_empty() || device == "--" {
                None
            } else {
                Some(device.to_string())
            },
            control: VpnControlKind::LinuxNmcli {
                connection_name: name.to_string(),
            },
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::InterfaceKind;

    #[test]
    fn test_parse_scutil_nc_list() {
        let sample = r#"
Available network connection services in the current set (*=enabled):
* (Disconnected)   F99F1FFE-3BC4-4D4F-B933-04ED6B10594A VPN (com.wireguard.macos) "Cognito"                        [VPN:com.wireguard.macos]
* (Connected)      A1B2C3D4-0000-0000-0000-111122223333 VPN (org.amnezia.AmneziaVPN) "Work Amnezia"               [VPN:org.amnezia.AmneziaVPN]
"#;
        let items = parse_scutil_nc_list(sample);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "Cognito");
        assert_eq!(items[0].provider, VpnProvider::WireGuard);
        assert!(!items[0].connected);

        assert_eq!(items[1].name, "Work Amnezia");
        assert_eq!(items[1].provider, VpnProvider::Amnezia);
        assert!(items[1].connected);
    }

    #[test]
    fn test_parse_nmcli_vpn_connections() {
        let sample = "uuid-1:work-wg:wireguard:wg0:activated\nuuid-2:amnezia-prod:vpn:awg0:--\nuuid-3:HomeWiFi:802-11-wireless:wlan0:activated\n";
        let items = parse_nmcli_vpn_connections(sample);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].provider, VpnProvider::WireGuard);
        assert!(items[0].connected);
        assert_eq!(items[0].interface.as_deref(), Some("wg0"));
        assert_eq!(items[1].provider, VpnProvider::Amnezia);
        assert!(!items[1].connected);
    }

    #[test]
    fn test_infer_tailscale_magic_dns_and_amnezia_cgnat() {
        let ts_iface = NetworkInterface {
            name: "utun9".into(),
            index: 12,
            display_name: "utun9".into(),
            kind: InterfaceKind::Vpn,
            ipv4: vec![Ipv4Addr::new(100, 103, 152, 95)],
            ipv6: vec![],
            peer_ip: None,
            gateway: None,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))],
            dns_domains: vec!["tail1234.ts.net".into()],
            is_up: true,
            is_running: true,
            is_point_to_point: true,
            mtu: None,
            vpn_provider: None,
            vpn_service_name: None,
            route_scope: crate::model::RouteScope::Unknown,
        };
        let (provider, _) = infer_interface_vpn_metadata(&ts_iface, &[]);
        assert_eq!(provider, Some(VpnProvider::Tailscale));

        // AmneziaVPN using CGNAT 100.64.0.0/10 linked via `/var/run/amneziawg/utun6.sock`
        let amn_iface = NetworkInterface {
            name: "utun6".into(),
            index: 25,
            display_name: "utun6".into(),
            kind: InterfaceKind::Vpn,
            ipv4: vec![Ipv4Addr::new(100, 103, 152, 95)],
            ipv6: vec![],
            peer_ip: None,
            gateway: None,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))],
            dns_domains: vec![],
            is_up: true,
            is_running: true,
            is_point_to_point: true,
            mtu: None,
            vpn_provider: None,
            vpn_service_name: None,
            route_scope: crate::model::RouteScope::FullTunnel,
        };
        let amn_integration = VpnIntegration {
            id: "app:com.yourcompany.AmneziaVPN".into(),
            name: "AmneziaVPN".into(),
            provider: VpnProvider::Amnezia,
            connected: true,
            status_text: "Connected".into(),
            interface: Some("utun6".into()),
            control: VpnControlKind::ClientApp {
                app_path: PathBuf::from("/Applications/AmneziaVPN.app"),
            },
        };
        let (provider, svc) = infer_interface_vpn_metadata(&amn_iface, &[amn_integration]);
        assert_eq!(provider, Some(VpnProvider::Amnezia));
        assert_eq!(svc.as_deref(), Some("AmneziaVPN"));
    }

    #[test]
    fn test_parse_scutil_interface_name() {
        let sample = "<dictionary> {\n  Addresses : <array> {\n    0 : 10.17.0.46\n  }\n  InterfaceName : utun5\n  Router : 10.17.0.46\n}\n";
        assert_eq!(parse_scutil_interface_name(sample).as_deref(), Some("utun5"));
        assert_eq!(parse_scutil_interface_name("  No such key\n"), None);
    }
}
