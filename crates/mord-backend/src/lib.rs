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
    AppLanguage, AppSettings, AppStatus, AppTrafficStats, BindingEnforcement, ConfigStore,
    ConfiguredConnection, ConnectionCatalog, DnsConfig, EgressTarget, EngineHealth, InstalledApp,
    InterfaceBridgeProxy, LaunchProfile, LaunchSpec, LiveBridgePolicy, LogEntry, ManagedApp,
    ManagedTunnel, NetworkInterface, RouteAction, RouteRule, SshConfigHost, SshTunnelConfig,
    SshTunnelProxy, TunnelHelperStatus, VpnIntegration, VpnProvider, add_scoped_default_route,
    detect_docker_subnets, detect_openvpn_binary_with_source, detect_wg_binary_with_source,
    discover_installed_apps, discover_interfaces, discover_ssh_config_hosts,
    discover_vpn_integrations, openvpn_install_hint, provision_amneziawg_go, start_scoped_tunnel,
    stop_scoped_tunnel, toggle_vpn_integration,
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
    ssh_tunnels: HashMap<Uuid, SshTunnelProxy>,
    traffic_samples: HashMap<Uuid, (u64, u64, Instant)>,
}

impl Drop for MordController {
    fn drop(&mut self) {
        self.bridges.clear();
        self.ssh_tunnels.clear();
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
            ssh_tunnels: HashMap::new(),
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
            if t.is_ssh()
                && let Some(handle) = self.ssh_tunnels.get(&t.id)
            {
                if handle.is_alive() {
                    let proxy_cfg = handle.proxy_config();
                    if !t.connected || t.active_proxy.as_ref() != Some(&proxy_cfg) {
                        t.connected = true;
                        t.active_proxy = Some(proxy_cfg);
                        changed = true;
                    }
                    continue;
                } else {
                    self.ssh_tunnels.remove(&t.id);
                    t.connected = false;
                    t.active_proxy = None;
                    t.active_pid = None;
                    changed = true;
                    continue;
                }
            }
            if t.refresh_live_state() {
                changed = true;
            }
        }
        if changed {
            let _ = self.store.save_all(&tunnels);
        }
        tunnels
    }

    pub fn ssh_config_hosts(&self) -> Vec<SshConfigHost> {
        discover_ssh_config_hosts()
    }

    pub fn import_ssh_tunnel(
        &mut self,
        name: String,
        ssh: SshTunnelConfig,
    ) -> Result<ManagedTunnel> {
        let tunnel = ManagedTunnel::from_ssh(name, ssh)?;
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        tunnels.insert(0, tunnel.clone());
        self.store.save_all(&tunnels)?;
        self.log_info(
            "tunnels",
            format!(
                "Added SSH tunnel `{}` ({})",
                tunnel.name,
                tunnel.endpoint_summary()
            ),
        );
        Ok(tunnel)
    }

    pub fn import_tunnel(&mut self, name: String, conf_text: &str) -> Result<ManagedTunnel> {
        self.import_tunnel_with_auth(name, conf_text, None, None)
    }

    pub fn import_tunnel_with_auth(
        &mut self,
        name: String,
        conf_text: &str,
        username: Option<String>,
        password: Option<String>,
    ) -> Result<ManagedTunnel> {
        let tunnel = ManagedTunnel::from_conf_with_auth(name, conf_text, username, password)?;
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        tunnels.insert(0, tunnel.clone());
        self.store.save_all(&tunnels)?;
        self.log_info(
            "tunnels",
            format!(
                "Imported scoped {} tunnel `{}` (endpoint {})",
                tunnel.provider.display_name(),
                tunnel.name,
                tunnel.endpoint_summary()
            ),
        );
        Ok(tunnel)
    }

    pub fn delete_tunnel(&mut self, id: Uuid) -> Result<()> {
        let tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        if let Some(t) = tunnels.iter().find(|t| t.id == id && t.connected) {
            if t.is_ssh() {
                self.stop_ssh_tunnel_runtime(t);
            } else {
                let _ = stop_scoped_tunnel(t);
            }
        }
        self.ssh_tunnels.remove(&id);
        self.store.delete::<ManagedTunnel>(id)?;
        self.log_info("tunnels", format!("Removed managed tunnel {id}"));
        Ok(())
    }

    fn stop_ssh_tunnel_runtime(&mut self, tunnel: &ManagedTunnel) {
        self.ssh_tunnels.remove(&tunnel.id);
        // If started by an external detached CLI process, signal it cleanly to exit.
        if let Some(pid) = tunnel.active_pid
            && pid > 0
            && pid != std::process::id()
        {
            #[cfg(unix)]
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
    }

    pub fn connect_tunnel(&mut self, id: Uuid) -> Result<ManagedTunnel> {
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        let tunnel = tunnels
            .iter_mut()
            .find(|t| t.id == id)
            .with_context(|| format!("managed tunnel {id} not found"))?;

        if let Some(ssh_cfg) = tunnel.ssh.clone() {
            self.ssh_tunnels.remove(&id);
            let rt = self
                .bridge_rt
                .as_ref()
                .context("internal Tokio runtime unavailable for SSH tunnel")?;
            let proxy = rt.block_on(SshTunnelProxy::start(ssh_cfg))?;
            let proxy_cfg = proxy.proxy_config();
            let port = proxy_cfg.port;
            self.ssh_tunnels.insert(id, proxy);

            tunnel.active_interface = None;
            tunnel.active_proxy = Some(proxy_cfg);
            tunnel.active_pid = Some(std::process::id());
            tunnel.pushed_dns.clear();
            tunnel.pushed_domains.clear();
            tunnel.connected = true;
            let updated = tunnel.clone();
            self.store.save_all(&tunnels)?;
            self.log_info(
                "tunnels",
                format!(
                    "Connected pure-Rust SSH tunnel `{}` ({}) -> socks5h://127.0.0.1:{port} (remote DNS, zero root)",
                    updated.name,
                    updated.endpoint_summary()
                ),
            );
            return Ok(updated);
        }

        let started = start_scoped_tunnel(tunnel)?;
        let iface = started.interface.clone();
        tunnel.active_interface = Some(started.interface);
        tunnel.active_proxy = None;
        tunnel.active_pid = if started.pid > 0 {
            Some(started.pid)
        } else {
            None
        };
        tunnel.pushed_dns = started.pushed_dns;
        tunnel.pushed_domains = started.pushed_domains;
        tunnel.connected = true;
        let updated = tunnel.clone();
        self.store.save_all(&tunnels)?;
        let dns_note = if updated.pushed_dns.is_empty() {
            String::new()
        } else {
            format!(
                ", pushed DNS: {}",
                updated
                    .pushed_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        self.log_info(
            "tunnels",
            format!(
                "Connected scoped {} tunnel `{}` on {iface} (system routing untouched{dns_note})",
                updated.provider.display_name(),
                updated.name
            ),
        );
        Ok(updated)
    }

    pub fn disconnect_tunnel(&mut self, id: Uuid) -> Result<()> {
        let mut tunnels: Vec<ManagedTunnel> = self.store.load_all().unwrap_or_default();
        if let Some(idx) = tunnels.iter().position(|t| t.id == id) {
            let is_ssh = tunnels[idx].is_ssh();
            if is_ssh {
                let snapshot = tunnels[idx].clone();
                self.stop_ssh_tunnel_runtime(&snapshot);
            } else {
                stop_scoped_tunnel(&tunnels[idx])?;
            }
            let tunnel = &mut tunnels[idx];
            let name = tunnel.name.clone();
            let endpoint_label = tunnel
                .active_interface
                .take()
                .or_else(|| {
                    tunnel
                        .active_proxy
                        .take()
                        .map(|p| format!("socks5:{}", p.port))
                });
            tunnel.active_pid = None;
            tunnel.pushed_dns.clear();
            tunnel.pushed_domains.clear();
            tunnel.connected = false;
            self.store.save_all(&tunnels)?;
            self.log_info(
                "tunnels",
                format!(
                    "Disconnected {} tunnel `{name}` ({})",
                    if is_ssh { "SSH" } else { "scoped" },
                    endpoint_label.as_deref().unwrap_or("none")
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

    pub fn settings(&self) -> AppSettings {
        self.store.load_settings()
    }

    pub fn set_language(&mut self, language: AppLanguage) -> Result<AppSettings> {
        let mut s = self.store.load_settings();
        s.language = language;
        self.store.save_settings(&s)?;
        self.log_info(
            "settings",
            format!("UI language switched to {} ({})", language.native_name(), language.code()),
        );
        Ok(s)
    }

    /// Inspect where `amneziawg-go` / `wireguard-go` is resolved from (Bundled, Managed Cache,
    /// System Installed, or Missing).
    pub fn tunnel_helper_status(&self) -> TunnelHelperStatus {
        detect_wg_binary_with_source(VpnProvider::Amnezia)
    }

    /// Inspect where the `openvpn` binary is resolved from for scoped `.ovpn` tunnels.
    pub fn openvpn_helper_status(&self) -> TunnelHelperStatus {
        detect_openvpn_binary_with_source()
    }

    pub fn openvpn_install_hint(&self) -> &'static str {
        openvpn_install_hint()
    }

    /// Lazily download (or build via Go) `amneziawg-go` into Mord's managed helper directory.
    pub fn provision_tunnel_helper(&mut self) -> Result<TunnelHelperStatus> {
        let path = provision_amneziawg_go()?;
        let status = detect_wg_binary_with_source(VpnProvider::Amnezia);
        self.log_info(
            "tunnels",
            format!(
                "Provisioned amneziawg-go helper into {} ({})",
                path.display(),
                status.source.label()
            ),
        );
        Ok(status)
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
                app.network_sealed = bridge.is_sealed();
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

        // Enrich split-routing rules with live interface & DNS metadata before IPC or bridge start.
        spec.routes = enrich_route_rules(&spec.routes, &catalog, &interfaces);

        // On Linux, delegate to privileged `mordd` if available.
        #[cfg(target_os = "linux")]
        if let Ok(IpcResponse::Launched { app }) = send_unix_ipc(&IpcRequest::LaunchApp {
            spec: Box::new(spec.clone()),
            session: Some(Box::new(mord_core::DesktopSessionContext::capture_current())),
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

        // When running without the privileged OS kernel extension/daemon active, automatically
        // start a zero-root local HTTP+SOCKS5 `InterfaceBridgeProxy` (handling both interface
        // binding AND upstream proxies, per-app split routes, live hot-swap, and Sky Cell seal).
        let mut active_bridge_addr = None;
        if !engine_connected
            && let Some(ref rt) = self.bridge_rt
        {
            let policy = build_live_bridge_policy(
                &spec,
                &resolved_dns,
                &catalog,
                &interfaces,
                spec.start_sealed,
            );
            // Spawn on the dedicated bridge runtime and receive via std mpsc so this works
            // safely even when called from inside Dioxus's or Tokio's async context.
            let (tx, rx) = std::sync::mpsc::channel();
            rt.spawn(async move {
                let res = InterfaceBridgeProxy::start_with_policy(policy).await;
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
                        format!("Could not start Interface Bridge for `{egress_display}`: {e}"),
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
                detail: format_bridge_enforcement_detail(
                    addr.port(),
                    &egress_display,
                    &spec.routes,
                    spec.start_sealed,
                ),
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
            network_sealed: spec.start_sealed,
        };

        self.apps.insert(0, managed.clone());
        let _ = self.store.save_all(&self.apps);

        let enabled_routes = spec.routes.iter().filter(|r| r.enabled).count();
        self.log_info(
            "launch",
            format!(
                "Launched `{}` (PID {}) on {egress_display} [DNS: {}, Moon Door: {}{}{}{}]",
                managed.spec.display_name,
                managed.pid,
                managed.spec.dns.summary(&managed.resolved_dns),
                if managed.spec.kill_switch { "ON" } else { "OFF" },
                if enabled_routes > 0 {
                    format!(", Split Rules: {enabled_routes}")
                } else {
                    String::new()
                },
                if managed.network_sealed {
                    ", SEALED"
                } else {
                    ""
                },
                active_bridge_addr
                    .map(|a| format!(", Bridge: 127.0.0.1:{}", a.port()))
                    .unwrap_or_default(),
            ),
        );

        Ok(managed)
    }

    /// Returns true if the given app supports live hot-swapping & Sky Cell sealing
    /// (via local `InterfaceBridgeProxy` OR privileged Linux `mordd`).
    pub fn has_live_bridge(&self, id: Uuid) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.bridges.contains_key(&id) || Self::probe_engine_health().connected
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.bridges.contains_key(&id)
        }
    }

    /// Auto-detect local Docker / container bridge subnets on the host.
    pub fn detect_docker_subnets(&self) -> Vec<String> {
        let interfaces = discover_interfaces().unwrap_or_default();
        detect_docker_subnets(&interfaces)
    }

    /// Engage or release the interactive kill-switch seal ("Seal the Sky Cell") on a running app.
    /// Sealing immediately severs active keep-alive TCP streams and blocks all new egress until
    /// unsealed (ideal while switching VPNs or tuning split routes without risking any leak).
    pub fn set_app_sealed(&mut self, id: Uuid, sealed: bool) -> Result<ManagedApp> {
        #[cfg(target_os = "linux")]
        if !self.bridges.contains_key(&id)
            && let Ok(IpcResponse::AppUpdated { app }) = send_unix_ipc(&IpcRequest::SealApp {
                id,
                sealed,
                sever_active: true,
            })
        {
            let app = *app;
            if sealed {
                self.log_warn(
                    "seal",
                    format!(
                        "Sealed Sky Cell for `{}` via mordd — nftables drop active & sockets severed",
                        app.spec.display_name
                    ),
                );
            } else {
                self.log_info(
                    "seal",
                    format!(
                        "Unsealed Sky Cell for `{}` via mordd — traffic resumed",
                        app.spec.display_name
                    ),
                );
            }
            return Ok(app);
        }

        let port = {
            let bridge = self
                .bridges
                .get(&id)
                .context("app does not have an active live bridge to seal/unseal")?;
            bridge.set_sealed(sealed, true);
            bridge.listen_addr.port()
        };

        let catalog = self.connection_catalog();
        let (updated, app_name, egress_display) = {
            let app = self
                .apps
                .iter_mut()
                .find(|a| a.id == id)
                .context("managed app not found")?;
            app.network_sealed = sealed;
            let egress_display = catalog.display_summary_for_spec(&app.spec);
            if matches!(app.enforcement, BindingEnforcement::Active { .. }) {
                app.enforcement = BindingEnforcement::Active {
                    engine: "Interface Bridge (IP_BOUND_IF)".into(),
                    detail: format_bridge_enforcement_detail(
                        port,
                        &egress_display,
                        &app.spec.routes,
                        sealed,
                    ),
                };
            }
            (app.clone(), app.spec.display_name.clone(), egress_display)
        };

        let _ = self.store.save_all(&self.apps);
        if sealed {
            self.log_warn(
                "seal",
                format!(
                    "Sealed Sky Cell for `{app_name}` — all traffic blocked & active sockets severed"
                ),
            );
        } else {
            self.log_info(
                "seal",
                format!("Unsealed Sky Cell for `{app_name}` — traffic resumed via {egress_display}"),
            );
        }
        Ok(updated)
    }

    /// Hot-swap a running application's egress target, DNS servers, Moon Door kill-switch,
    /// and split-routing rules ON THE FLY with zero restart.
    pub fn reconfigure_app(
        &mut self,
        id: Uuid,
        mut new_spec: LaunchSpec,
        sever_active: bool,
        unseal: bool,
    ) -> Result<ManagedApp> {
        for rule in &new_spec.routes {
            rule.matcher.validate()?;
        }

        let interfaces = discover_interfaces().unwrap_or_default();
        let configured = self.configured_connections();
        let tunnels = self.managed_tunnels();
        let catalog = ConnectionCatalog::build(&configured, &tunnels, &interfaces);

        if let EgressTarget::Interface { ref name } = new_spec.effective_egress() {
            let matched = new_spec
                .connection_id
                .and_then(|cid| catalog.find_by_id(cid))
                .or_else(|| catalog.find_by_interface(name));
            if let Some(entry) = matched {
                new_spec.connection_id = Some(entry.id);
                new_spec.connection_name = Some(entry.name.clone());
            }
        }
        let egress_display = catalog.display_summary_for_spec(&new_spec);
        let egress = new_spec.effective_egress();
        let target_iface = egress
            .interface_name()
            .and_then(|name| interfaces.iter().find(|i| i.name == name));
        let resolved_dns = resolve_effective_dns(&new_spec.dns, target_iface);
        new_spec.routes = enrich_route_rules(&new_spec.routes, &catalog, &interfaces);

        #[cfg(target_os = "linux")]
        if !self.bridges.contains_key(&id)
            && let Ok(IpcResponse::AppUpdated { app }) =
                send_unix_ipc(&IpcRequest::ReconfigureApp {
                    id,
                    spec: Box::new(new_spec.clone()),
                    sever_active,
                    unseal,
                })
        {
            let app = *app;
            self.log_info(
                "reconfig",
                format!(
                    "Hot-swapped `{}` live via mordd → {egress_display}",
                    app.spec.display_name
                ),
            );
            return Ok(app);
        }

        let current_sealed = self
            .apps
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.network_sealed)
            .context("managed app not found")?;
        let next_sealed = if unseal { false } else { current_sealed };

        let policy = build_live_bridge_policy(
            &new_spec,
            &resolved_dns,
            &catalog,
            &interfaces,
            next_sealed,
        );

        let bridge_port = if let Some(bridge) = self.bridges.get_mut(&id) {
            bridge.update_policy(policy, sever_active);
            Some(bridge.listen_addr.port())
        } else {
            anyhow::bail!(
                "app does not have an active live bridge (relaunch the app to enable on-the-fly routing)"
            );
        };

        let pid = self
            .apps
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.pid)
            .unwrap_or(0);
        if pid > 0 {
            let _ = self.register_os_binding(id, pid, &new_spec, &resolved_dns);
        }

        let updated = {
            let app = self
                .apps
                .iter_mut()
                .find(|a| a.id == id)
                .context("managed app not found")?;
            app.spec = new_spec.clone();
            app.resolved_dns = resolved_dns;
            app.network_sealed = next_sealed;
            if let Some(port) = bridge_port {
                app.enforcement = BindingEnforcement::Active {
                    engine: "Interface Bridge (IP_BOUND_IF)".into(),
                    detail: format_bridge_enforcement_detail(
                        port,
                        &egress_display,
                        &app.spec.routes,
                        next_sealed,
                    ),
                };
            }
            app.clone()
        };

        let _ = self.store.save_all(&self.apps);
        let enabled_routes = updated.spec.routes.iter().filter(|r| r.enabled).count();
        self.log_info(
            "reconfig",
            format!(
                "Hot-swapped `{}` live → {egress_display} [DNS: {}, Rules: {}, Moon Door: {}{}{}]",
                updated.spec.display_name,
                updated.spec.dns.summary(&updated.resolved_dns),
                enabled_routes,
                if updated.spec.kill_switch { "ON" } else { "OFF" },
                if sever_active { ", severed old sockets" } else { "" },
                if unseal && current_sealed { ", unsealed" } else { "" },
            ),
        );

        Ok(updated)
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

fn enrich_route_rules(
    routes: &[RouteRule],
    catalog: &ConnectionCatalog,
    interfaces: &[NetworkInterface],
) -> Vec<RouteRule> {
    routes
        .iter()
        .cloned()
        .map(|mut rule| {
            if let RouteAction::Interface {
                ref mut interface,
                connection_id,
                ref mut connection_name,
                ref mut dns_servers,
            } = rule.action
            {
                if let Some(cid) = connection_id
                    && let Some(entry) = catalog.find_by_id(cid)
                {
                    if let Some(ref live_if) = entry.interface {
                        *interface = live_if.clone();
                    }
                    *connection_name = Some(entry.display_label.clone());
                    if dns_servers.is_empty() {
                        *dns_servers = resolve_effective_dns(
                            &entry.default_dns,
                            entry.live_interface.as_ref(),
                        );
                    }
                }
                if dns_servers.is_empty()
                    && let Some(live) = interfaces.iter().find(|i| i.name == *interface)
                {
                    *dns_servers = live.dns_servers.clone();
                }
            }
            rule
        })
        .collect()
}

fn build_live_bridge_policy(
    spec: &LaunchSpec,
    resolved_dns: &[IpAddr],
    catalog: &ConnectionCatalog,
    interfaces: &[NetworkInterface],
    network_sealed: bool,
) -> LiveBridgePolicy {
    let default_egress = spec.effective_egress();
    let vpn_provider = default_egress
        .interface_name()
        .and_then(|name| interfaces.iter().find(|i| i.name == name))
        .and_then(|i| i.vpn_provider);
    let enriched_routes = enrich_route_rules(&spec.routes, catalog, interfaces);
    LiveBridgePolicy {
        default_egress,
        vpn_provider,
        dns_servers: resolved_dns.to_vec(),
        kill_switch: spec.kill_switch,
        routes: enriched_routes,
        network_sealed,
    }
}

fn format_bridge_enforcement_detail(
    port: u16,
    egress_display: &str,
    routes: &[RouteRule],
    sealed: bool,
) -> String {
    let active_rules = routes.iter().filter(|r| r.enabled).count();
    let rules_suffix = if active_rules > 0 {
        format!(" +{active_rules} split rule{}", if active_rules == 1 { "" } else { "s" })
    } else {
        String::new()
    };
    if sealed {
        format!("SEALED • 127.0.0.1:{port} (all egress paused)")
    } else {
        format!("127.0.0.1:{port} → {egress_display}{rules_suffix}")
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
