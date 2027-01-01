use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader, Write};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use mord_core::{
    AppStatus, AppTrafficStats, BindingEnforcement, ConfigStore, ConfiguredConnection,
    ConnectionCatalog, DnsConfig, EgressTarget, EngineHealth, InstalledApp, InterfaceBridgeProxy,
    LaunchProfile, LaunchSpec, LogEntry, ManagedApp, ManagedTunnel, NetworkInterface,
    VpnIntegration, VpnProvider, add_scoped_default_route, discover_installed_apps,
    discover_interfaces, discover_vpn_integrations, start_scoped_tunnel, stop_scoped_tunnel,
    toggle_vpn_integration,
};
#[cfg(target_os = "macos")]
use mord_core::AppTarget;
#[cfg(target_os = "linux")]
use mord_core::{IpcRequest, IpcResponse, default_socket_path};
use uuid::Uuid;

/// Unified cross-platform controller used by both `mord-gui` and `mord-cli`.
///
/// - On **Linux**, communicates with `mordd` (cgroup v2 + nftables + interface-bound DNS forwarder)
///   when available, or falls back to local launch + `InterfaceBridgeProxy` (`SO_BINDTODEVICE`).
/// - On **macOS**, launches and tracks process trees while registering per-app `IP_BOUND_IF` + DNS
///   rules with `MordNetworkExtension` when active, and automatically starting a zero-root
///   per-app `InterfaceBridgeProxy` (`IP_BOUND_IF` dual HTTP+SOCKS5 bridge) when targeting a live
///   VPN/network interface (such as AmneziaVPN `utun6` or WireGuard `utun5`) in userspace mode.
pub struct MordController {
    store: ConfigStore,
    apps: Vec<ManagedApp>,
    logs: Vec<LogEntry>,
    bridge_rt: Option<tokio::runtime::Runtime>,
    bridges: HashMap<Uuid, InterfaceBridgeProxy>,
    traffic_samples: HashMap<Uuid, (u64, u64, Instant)>,
}

impl Drop for MordController {
    fn drop(&mut self) {
        self.bridges.clear();
        if let Some(rt) = self.bridge_rt.take() {
            // Never block in Drop (avoids panicking when dropped inside Dioxus/Tokio async context).
            rt.shutdown_background();
        }
    }
}

impl MordController {
    pub fn open_default() -> Result<Self> {
        let store = ConfigStore::open_default()?;
        let mut apps: Vec<ManagedApp> = store.load_all().unwrap_or_default();
        // Reconcile persisted apps against live OS process table on startup.
        for app in &mut apps {
            refresh_single_app(app);
        }
        let _ = store.save_all(&apps);

        let bridge_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("mord-bridge")
            .build()
            .context("failed to initialize interface bridge runtime")?;

        let health = Self::probe_engine_health();
        let mut ctrl = Self {
            store,
            apps,
            logs: Vec::new(),
            bridge_rt: Some(bridge_rt),
            bridges: HashMap::new(),
            traffic_samples: HashMap::new(),
        };
        ctrl.log_info(
            "engine",
            format!("{} — {}", health.engine_name, health.detail),
        );
        if !health.connected {
            ctrl.log_info(
                "engine",
                "Userspace Interface Bridge (IP_BOUND_IF) ready: apps launched on configured connections will route via per-app HTTP+SOCKS5 tunnel bridge.",
            );
        }

        Ok(ctrl)
    }

    fn log_info(&mut self, source: &str, message: impl Into<String>) {
        let msg = message.into();
        tracing::info!(source = source, "{msg}");
        self.push_log(LogEntry::info(source, msg));
    }

    fn log_warn(&mut self, source: &str, message: impl Into<String>) {
        let msg = message.into();
        tracing::warn!(source = source, "{msg}");
        self.push_log(LogEntry::warn(source, msg));
    }

    fn push_log(&mut self, entry: LogEntry) {
        self.logs.push(entry);
        if self.logs.len() > 500 {
            let drain = self.logs.len() - 500;
            self.logs.drain(0..drain);
        }
    }

    pub fn probe_engine_health() -> EngineHealth {
        #[cfg(target_os = "macos")]
        {
            mord_macos::extension::check_extension_health()
        }

        #[cfg(target_os = "linux")]
        {
            probe_linux_daemon_health()
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            EngineHealth {
                platform: std::env::consts::OS.into(),
                engine_name: "Unsupported Platform".into(),
                connected: false,
                privileged: false,
                dns_supported: false,
                detail: "Only macOS and Linux (GNOME/KDE) are supported.".into(),
                setup_hint: None,
            }
        }
    }

    pub fn interfaces(&self) -> Result<Vec<NetworkInterface>> {
        discover_interfaces()
    }

    pub fn vpn_integrations(&self) -> Vec<VpnIntegration> {
        discover_vpn_integrations()
    }

    pub fn toggle_vpn(&mut self, item: &VpnIntegration, connect: bool) -> Result<String> {
        let msg = toggle_vpn_integration(item, connect)?;
        self.log_info("vpn", msg.clone());
        Ok(msg)
    }

    pub fn configured_connections(&self) -> Vec<ConfiguredConnection> {
        self.store.load_all().unwrap_or_default()
    }

    pub fn connection_catalog(&mut self) -> ConnectionCatalog {
        let configured = self.configured_connections();
        let tunnels = self.managed_tunnels();
        let live = self.interfaces().unwrap_or_default();
        ConnectionCatalog::build(&configured, &tunnels, &live)
    }

    pub fn save_connection(
        &mut self,
        existing_id: Option<Uuid>,
        name: String,
        interface: String,
        default_dns: DnsConfig,
        vpn_provider: Option<VpnProvider>,
    ) -> Result<ConfiguredConnection> {
        let clean_name = name.trim().to_string();
        let clean_iface = interface.trim().to_string();
        anyhow::ensure!(!clean_name.is_empty(), "connection name cannot be empty");
        anyhow::ensure!(!clean_iface.is_empty(), "interface name cannot be empty");

        let mut connections: Vec<ConfiguredConnection> = self.store.load_all().unwrap_or_default();
        let saved = if let Some(id) = existing_id
            && let Some(entry) = connections.iter_mut().find(|c| c.id == id)
        {
            entry.name = clean_name.clone();
            entry.interface = clean_iface.clone();
            entry.default_dns = default_dns;
            if vpn_provider.is_some() {
                entry.vpn_provider = vpn_provider;
            }
            entry.clone()
        } else if let Some(entry) = connections.iter_mut().find(|c| c.interface == clean_iface) {
            entry.name = clean_name.clone();
            entry.default_dns = default_dns;
            if vpn_provider.is_some() {
                entry.vpn_provider = vpn_provider;
            }
            entry.clone()
        } else {
            let conn =
                ConfiguredConnection::new(clean_name.clone(), clean_iface.clone(), default_dns, vpn_provider);
            connections.push(conn.clone());
            conn
        };

        self.store.save_all(&connections)?;
        self.log_info(
            "connections",
            format!("Configured connection `{}` on interface {clean_iface}", saved.name),
        );
        Ok(saved)
    }

    pub fn delete_connection(&mut self, id: Uuid) -> Result<()> {
        let removed = self
            .store
            .load_all::<ConfiguredConnection>()
            .unwrap_or_default()
            .into_iter()
            .find(|c| c.id == id);
        self.store.delete::<ConfiguredConnection>(id)?;
        if let Some(c) = removed {
            self.log_info(
                "connections",
                format!("Unconfigured connection `{}` ({})", c.name, c.interface),
            );
        }
        Ok(())
    }

    pub fn rename_tunnel(&mut self, id: Uuid, new_name: String) -> Result<ManagedTunnel> {
        let clean = new_name.trim().to_string();
        anyhow::ensure!(!clean.is_empty(), "tunnel name cannot be empty");
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        let tunnel = tunnels
            .iter_mut()
            .find(|t| t.id == id)
            .with_context(|| format!("managed tunnel {id} not found"))?;
        let old = tunnel.name.clone();
        tunnel.name = clean.clone();
        let updated = tunnel.clone();
        self.store.save_all(&tunnels)?;
        self.log_info("tunnels", format!("Renamed tunnel `{old}` to `{clean}`"));
        Ok(updated)
    }

    pub fn managed_tunnels(&mut self) -> Vec<ManagedTunnel> {
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        let mut changed = false;
        for t in &mut tunnels {
            if t.refresh_live_state() {
                changed = true;
            }
        }
        if changed {
            let _ = self.store.save_all(&tunnels);
        }
        tunnels
    }

    pub fn import_tunnel(&mut self, name: String, conf_text: &str) -> Result<ManagedTunnel> {
        let tunnel = ManagedTunnel::from_conf(name, conf_text)?;
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        tunnels.insert(0, tunnel.clone());
        self.store.save_all(&tunnels)?;
        self.log_info(
            "tunnels",
            format!(
                "Imported scoped {} tunnel `{}` (endpoint {})",
                tunnel.provider.display_name(),
                tunnel.name,
                tunnel.config.peer_endpoint
            ),
        );
        Ok(tunnel)
    }

    pub fn delete_tunnel(&mut self, id: Uuid) -> Result<()> {
        let tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        if let Some(t) = tunnels.iter().find(|t| t.id == id && t.connected) {
            let _ = stop_scoped_tunnel(t);
        }
        self.store.delete::<ManagedTunnel>(id)?;
        self.log_info("tunnels", format!("Removed managed tunnel {id}"));
        Ok(())
    }

    pub fn connect_tunnel(&mut self, id: Uuid) -> Result<ManagedTunnel> {
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        let tunnel = tunnels
            .iter_mut()
            .find(|t| t.id == id)
            .with_context(|| format!("managed tunnel {id} not found"))?;
        let (iface, pid) = start_scoped_tunnel(tunnel)?;
        tunnel.active_interface = Some(iface.clone());
        tunnel.active_pid = if pid > 0 { Some(pid) } else { None };
        tunnel.connected = true;
        let updated = tunnel.clone();
        self.store.save_all(&tunnels)?;
        self.log_info(
            "tunnels",
            format!(
                "Connected scoped {} tunnel `{}` on {iface} (system routing untouched)",
                updated.provider.display_name(),
                updated.name
            ),
        );
        Ok(updated)
    }

    pub fn disconnect_tunnel(&mut self, id: Uuid) -> Result<()> {
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        if let Some(tunnel) = tunnels.iter_mut().find(|t| t.id == id) {
            stop_scoped_tunnel(tunnel)?;
            let name = tunnel.name.clone();
            let iface = tunnel.active_interface.take();
            tunnel.active_pid = None;
            tunnel.connected = false;
            self.store.save_all(&tunnels)?;
            self.log_info(
                "tunnels",
                format!(
                    "Disconnected scoped tunnel `{name}` ({})",
                    iface.as_deref().unwrap_or("none")
                ),
            );
        }
        Ok(())
    }

    pub fn add_scoped_route(&mut self, interface: &str) -> Result<String> {
        let msg = add_scoped_default_route(interface)?;
        self.log_info("routing", msg.clone());
        Ok(msg)
    }

    pub fn installed_apps(&self) -> Vec<InstalledApp> {
        discover_installed_apps()
    }

    pub fn profiles(&self) -> Result<Vec<LaunchProfile>> {
        self.store.load_all()
    }

    pub fn save_profile(&mut self, name: String, spec: LaunchSpec) -> Result<LaunchProfile> {
        let profile = LaunchProfile {
            id: Uuid::new_v4(),
            name: name.clone(),
            spec,
            created_at: Utc::now(),
        };
        self.store.upsert(profile.clone())?;
        let label = self.connection_catalog().display_summary_for_spec(&profile.spec);
        self.log_info("profiles", format!("Saved profile `{name}` -> {label}"));
        Ok(profile)
    }

    pub fn delete_profile(&mut self, id: Uuid) -> Result<()> {
        self.store.delete::<LaunchProfile>(id)?;
        self.log_info("profiles", format!("Deleted profile {id}"));
        Ok(())
    }

    pub fn logs(&self) -> &[LogEntry] {
        &self.logs
    }

    pub fn managed_apps(&mut self) -> Vec<ManagedApp> {
        // If Linux mordd is connected, pull live daemon-tracked apps too.
        #[cfg(target_os = "linux")]
        if let Ok(IpcResponse::ManagedApps { apps }) = send_unix_ipc(&IpcRequest::ListManagedApps) {
            return apps;
        }

        let mut changed = false;
        let mut exited_ids = Vec::new();
        let now = Instant::now();
        for app in &mut self.apps {
            let prev = app.status.clone();
            let prev_kids = app.child_pids.clone();
            refresh_single_app(app);

            // Sample live byte & connection counters from the app's InterfaceBridgeProxy.
            if let Some(bridge) = self.bridges.get(&app.id) {
                let mut snap = bridge.traffic_snapshot();
                if let Some(&(prev_rx, prev_tx, prev_ts)) = self.traffic_samples.get(&app.id) {
                    let secs = now.duration_since(prev_ts).as_secs_f64();
                    if secs >= 0.2 {
                        snap.rx_bytes_per_sec =
                            (snap.bytes_rx.saturating_sub(prev_rx) as f64 / secs) as u64;
                        snap.tx_bytes_per_sec =
                            (snap.bytes_tx.saturating_sub(prev_tx) as f64 / secs) as u64;
                        self.traffic_samples
                            .insert(app.id, (snap.bytes_rx, snap.bytes_tx, now));
                    } else {
                        snap.rx_bytes_per_sec = app.traffic.rx_bytes_per_sec;
                        snap.tx_bytes_per_sec = app.traffic.tx_bytes_per_sec;
                    }
                } else {
                    self.traffic_samples
                        .insert(app.id, (snap.bytes_rx, snap.bytes_tx, now));
                }
                if !app.status.is_running() {
                    snap.rx_bytes_per_sec = 0;
                    snap.tx_bytes_per_sec = 0;
                    snap.active_connections = 0;
                }
                app.traffic = snap;
            } else if !app.status.is_running() {
                app.traffic.rx_bytes_per_sec = 0;
                app.traffic.tx_bytes_per_sec = 0;
                app.traffic.active_connections = 0;
            }

            if !app.status.is_running() {
                exited_ids.push(app.id);
            }
            if app.status != prev || app.child_pids != prev_kids {
                changed = true;
            }
        }
        for id in exited_ids {
            self.bridges.remove(&id);
            self.traffic_samples.remove(&id);
        }
        if changed {
            let _ = self.store.save_all(&self.apps);
        }
        self.apps.clone()
    }

    pub fn launch(&mut self, mut spec: LaunchSpec) -> Result<ManagedApp> {
        let interfaces = discover_interfaces().unwrap_or_default();
        let configured = self.configured_connections();
        let tunnels = self.managed_tunnels();
        let catalog = ConnectionCatalog::build(&configured, &tunnels, &interfaces);

        // Snapshot configured connection metadata onto LaunchSpec if matched
        if let EgressTarget::Interface { ref name } = spec.effective_egress() {
            let matched = spec
                .connection_id
                .and_then(|cid| catalog.find_by_id(cid))
                .or_else(|| catalog.find_by_interface(name));
            if let Some(entry) = matched {
                spec.connection_id = Some(entry.id);
                spec.connection_name = Some(entry.name.clone());
            }
        }
        let egress_display = catalog.display_summary_for_spec(&spec);

        let egress = spec.effective_egress();
        let target_iface = egress
            .interface_name()
            .and_then(|name| interfaces.iter().find(|i| i.name == name));
        let resolved_dns = resolve_effective_dns(&spec.dns, target_iface);

        // On Linux, delegate to privileged `mordd` if available.
        #[cfg(target_os = "linux")]
        if let Ok(IpcResponse::Launched { app }) = send_unix_ipc(&IpcRequest::LaunchApp {
            spec: spec.clone(),
        }) {
            let app = *app;
            self.log_info(
                "launch",
                format!(
                    "Launched `{}` (PID {}) via {egress_display} (mordd)",
                    app.spec.display_name,
                    app.pid,
                ),
            );
            return Ok(app);
        }

        // Launch locally (macOS primary launcher path, or Linux fallback when mordd isn't running).
        let id = Uuid::new_v4();
        let engine_connected = Self::probe_engine_health().connected;

        // When targeting a live interface (e.g. AmneziaVPN `utun6`, WireGuard `utun5`, `en0`)
        // without the privileged OS kernel extension/daemon active, automatically start a
        // zero-root local HTTP+SOCKS5 `InterfaceBridgeProxy` pinned directly to that interface
        // via `IP_BOUND_IF` / `SO_BINDTODEVICE` with Moon Door fail-closed protection.
        let mut active_bridge_addr = None;
        if !engine_connected
            && let EgressTarget::Interface { ref name } = egress
            && let Some(ref rt) = self.bridge_rt
        {
            // Spawn on the dedicated bridge runtime and receive via std mpsc so this works
            // safely even when called from inside Dioxus's or Tokio's async context.
            let (tx, rx) = std::sync::mpsc::channel();
            let iface_name = name.clone();
            let vpn_provider = target_iface.and_then(|i| i.vpn_provider);
            let dns_clone = resolved_dns.clone();
            let ks = spec.kill_switch;
            rt.spawn(async move {
                let res = InterfaceBridgeProxy::start_with_provider(
                    iface_name,
                    vpn_provider,
                    dns_clone,
                    ks,
                )
                .await;
                let _ = tx.send(res);
            });
            match rx.recv() {
                Ok(Ok(bridge)) => {
                    active_bridge_addr = Some(bridge.listen_addr);
                    self.bridges.insert(id, bridge);
                }
                Ok(Err(e)) => {
                    self.log_warn(
                        "bridge",
                        format!("Could not start Interface Bridge for `{egress_display}` ({name}): {e}"),
                    );
                }
                Err(_) => {}
            }
        }

        let pid = match mord_macos::process::launch_app_with_bridge(
            &spec,
            &resolved_dns,
            active_bridge_addr,
        ) {
            Ok(pid) => pid,
            Err(e) => {
                self.bridges.remove(&id);
                return Err(e).with_context(|| format!("failed to launch `{}`", spec.display_name));
            }
        };

        let (mut enforcement, mut rule_handle) =
            self.register_os_binding(id, pid, &spec, &resolved_dns);

        if let Some(addr) = active_bridge_addr
            && !matches!(enforcement, BindingEnforcement::Active { .. })
        {
            enforcement = BindingEnforcement::Active {
                engine: "Interface Bridge (IP_BOUND_IF)".into(),
                detail: format!("127.0.0.1:{} → {egress_display} (HTTP+SOCKS5)", addr.port()),
            };
            rule_handle = Some(format!("bridge:127.0.0.1:{}", addr.port()));
        }

        let managed = ManagedApp {
            id,
            spec: spec.clone(),
            pid,
            child_pids: mord_macos::process::list_descendant_pids(pid),
            resolved_dns: resolved_dns.clone(),
            started_at: Utc::now(),
            ended_at: None,
            status: AppStatus::Running,
            enforcement,
            rule_handle,
            traffic: AppTrafficStats::default(),
        };

        self.apps.insert(0, managed.clone());
        let _ = self.store.save_all(&self.apps);

        self.log_info(
            "launch",
            format!(
                "Launched `{}` (PID {}) on {egress_display} [DNS: {}, Moon Door: {}{}]",
                managed.spec.display_name,
                managed.pid,
                managed.spec.dns.summary(&managed.resolved_dns),
                if managed.spec.kill_switch { "ON" } else { "OFF" },
                active_bridge_addr
                    .map(|a| format!(", Bridge: 127.0.0.1:{}", a.port()))
                    .unwrap_or_default(),
            ),
        );

        Ok(managed)
    }

    pub fn stop_app(&mut self, id: Uuid, force: bool) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Ok(IpcResponse::Ok) = send_unix_ipc(&IpcRequest::StopApp { id, force }) {
            self.log_info("process", format!("Stopped app {id} via mordd"));
            return Ok(());
        }

        let final_snap = self.bridges.remove(&id).map(|b| b.traffic_snapshot());
        self.traffic_samples.remove(&id);

        if let Some(app) = self.apps.iter_mut().find(|a| a.id == id) {
            if let Some(mut snap) = final_snap {
                snap.rx_bytes_per_sec = 0;
                snap.tx_bytes_per_sec = 0;
                snap.active_connections = 0;
                app.traffic = snap;
            }
            let pid = app.pid;
            let name = app.spec.display_name.clone();
            let _ = mord_macos::process::terminate_process_tree(pid, force);

            #[cfg(target_os = "macos")]
            {
                let _ = mord_macos::extension::unregister_extension_rule(id);
            }

            app.status = AppStatus::Exited { code: None };
            app.ended_at = Some(Utc::now());
            app.child_pids.clear();
            let _ = self.store.save_all(&self.apps);
            self.log_info(
                "process",
                format!(
                    "Sent {} to `{name}` (PID {pid})",
                    if force { "SIGKILL" } else { "SIGTERM" }
                ),
            );
        }
        Ok(())
    }

    pub fn clear_exited(&mut self) -> Result<()> {
        self.apps.retain(|a| a.status.is_running());
        self.store.save_all(&self.apps)?;
        self.log_info("state", "Cleared exited applications from list");
        Ok(())
    }

    fn register_os_binding(
        &mut self,
        id: Uuid,
        pid: u32,
        spec: &LaunchSpec,
        resolved_dns: &[IpAddr],
    ) -> (BindingEnforcement, Option<String>) {
        #[cfg(target_os = "macos")]
        {
            let (bundle_id, executable_path) = match &spec.target {
                AppTarget::InstalledApp {
                    identifier,
                    executable,
                    ..
                } => (
                    Some(identifier.clone()),
                    Some(executable.to_string_lossy().into_owned()),
                ),
                AppTarget::CustomCommand { program, .. } => (None, Some(program.clone())),
            };

            let egress = spec.effective_egress();
            let iface_opt = egress.interface_name().map(ToString::to_string);
            let proxy_opt = egress.proxy_config().cloned();

            match mord_macos::extension::register_extension_rule(
                id,
                pid,
                Some(pid), // launched in its own process group (`pgid == pid`)
                bundle_id,
                executable_path,
                iface_opt,
                proxy_opt.clone(),
                spec.dns.clone(),
                resolved_dns.to_vec(),
                spec.kill_switch,
            ) {
                Ok(()) => (
                    BindingEnforcement::Active {
                        engine: "MordNetworkExtension".into(),
                        detail: match proxy_opt {
                            Some(p) => format!("Transparent Proxy ({}) active", p.redacted_url()),
                            None => format!(
                                "IP_BOUND_IF({}) + NEDNSProxy active",
                                spec.egress_summary()
                            ),
                        },
                    },
                    Some(format!("sysext-rule-{}", &id.simple().to_string()[..8])),
                ),
                Err(_) => (
                    BindingEnforcement::MonitoringOnly {
                        reason: match proxy_opt {
                            Some(p) => format!(
                                "Proxy env vars set ({}); MordNetworkExtension inactive for non-proxy-aware apps",
                                p.redacted_url()
                            ),
                            None => "MordNetworkExtension not active (unsigned/dev mode)".into(),
                        },
                    },
                    None,
                ),
            }
        }

        #[cfg(target_os = "linux")]
        {
            let _ = (id, pid, spec, resolved_dns);
            (
                BindingEnforcement::MonitoringOnly {
                    reason: "mordd systemd daemon not running (start `systemctl enable --now mordd`)".into(),
                },
                None,
            )
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (id, pid, spec, resolved_dns);
            (
                BindingEnforcement::MonitoringOnly {
                    reason: "Unsupported platform".into(),
                },
                None,
            )
        }
    }
}

pub fn resolve_effective_dns(
    dns: &DnsConfig,
    iface: Option<&NetworkInterface>,
) -> Vec<IpAddr> {
    match dns {
        DnsConfig::InterfaceDefault => iface
            .map(|i| i.dns_servers.clone())
            .unwrap_or_default(),
        DnsConfig::Custom { servers, .. } => servers.clone(),
        DnsConfig::SystemDefault => Vec::new(),
    }
}

fn refresh_single_app(app: &mut ManagedApp) {
    if !app.status.is_running() {
        return;
    }
    let st = mord_macos::process::inspect_pid_status(app.pid);
    if st.is_running() {
        app.child_pids = mord_macos::process::list_descendant_pids(app.pid);
    } else {
        app.status = st;
        app.ended_at = Some(Utc::now());
        app.child_pids.clear();
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_daemon_health() -> EngineHealth {
    if let Ok(IpcResponse::Health { health }) = send_unix_ipc(&IpcRequest::Health) {
        return health;
    }
    let cgroup_ok = mord_linux::cgroup::is_cgroup_v2_available();
    EngineHealth {
        platform: "Linux".into(),
        engine_name: "mordd (cgroup v2 + nftables + SO_BINDTODEVICE DNS)".into(),
        connected: false,
        privileged: false,
        dns_supported: true,
        detail: if cgroup_ok {
            "cgroup v2 detected, but mordd daemon is not running".into()
        } else {
            "mordd daemon is not running (cgroup v2 check failed)".into()
        },
        setup_hint: Some(
            "Install and start the privileged daemon: `sudo cp mordd /usr/local/bin/ && sudo cp mordd.service /etc/systemd/system/ && sudo systemctl enable --now mordd`"
                .into(),
        ),
    }
}

#[cfg(target_os = "linux")]
fn send_unix_ipc(req: &IpcRequest) -> Result<IpcResponse> {
    let path = default_socket_path();
    let mut stream = UnixStream::connect(&path)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}
