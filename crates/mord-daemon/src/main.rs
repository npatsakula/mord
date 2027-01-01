use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use chrono::Utc;
use mord_core::proxy::TransparentProxyRelay;
use mord_core::{
    AppStatus, AppTrafficStats, BindingEnforcement, DesktopSessionContext, DnsConfig, EgressTarget,
    EngineHealth, IpcRequest, IpcResponse, LaunchSpec, ManagedApp, RouteRule, default_socket_path,
    discover_interfaces,
};
use mord_linux::cgroup::{CgroupScope, is_cgroup_v2_available};
use mord_linux::dns::{InterfaceDnsForwarder, write_app_resolv_conf};
use mord_linux::launcher::{
    CallerIdentity, extract_peer_cred_raw, spawn_in_cgroup_with_session,
};
use mord_linux::nftables::{RoutingPlan, read_app_traffic_counters, sever_cgroup_sockets};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use uuid::Uuid;

struct ActiveAppEntry {
    managed: ManagedApp,
    scope: CgroupScope,
    plan: RoutingPlan,
    dns_forwarder: Option<InterfaceDnsForwarder>,
    proxy_relay: Option<TransparentProxyRelay>,
    resolv_path: Option<PathBuf>,
    last_sample: Option<(u64, u64, Instant)>,
}

struct DaemonState {
    apps: HashMap<Uuid, ActiveAppEntry>,
}

#[tokio::main]
async fn main() -> Result<()> {
    mord_core::init_logging("daemon", true);

    let (listener, socket_label) = acquire_ipc_listener()?;
    info!(socket = %socket_label, "mordd started");

    let state = Arc::new(Mutex::new(DaemonState {
        apps: HashMap::new(),
    }));

    // Periodic reaper task to clean up nftables rules, cgroups, proxy relays, and DNS forwarders after app exit.
    let reaper_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            interval.tick().await;
            let mut guard = reaper_state.lock().await;
            for entry in guard.apps.values_mut() {
                if !entry.managed.status.is_running() {
                    continue;
                }
                let pids = entry.scope.list_pids().unwrap_or_default();
                if pids.is_empty() {
                    info!(app = %entry.managed.spec.display_name, id = %entry.managed.id, "app scope empty; cleaning up rules");
                    if let Ok((rx, tx)) = read_app_traffic_counters(entry.managed.id) {
                        entry.managed.traffic.bytes_rx = rx;
                        entry.managed.traffic.bytes_tx = tx;
                    }
                    entry.managed.traffic.rx_bytes_per_sec = 0;
                    entry.managed.traffic.tx_bytes_per_sec = 0;
                    entry.managed.traffic.active_connections = 0;
                    entry.managed.status = AppStatus::Exited { code: None };
                    entry.managed.ended_at = Some(Utc::now());
                    entry.managed.child_pids.clear();
                    let _ = entry.plan.remove_nft_rules();
                    if let Some(mut fwd) = entry.dns_forwarder.take() {
                        fwd.stop();
                    }
                    if let Some(mut relay) = entry.proxy_relay.take() {
                        relay.stop();
                    }
                    if let Some(path) = entry.resolv_path.take() {
                        let _ = std::fs::remove_file(path);
                    }
                } else {
                    entry.managed.child_pids = pids
                        .into_iter()
                        .filter(|&p| p != entry.managed.pid)
                        .collect();
                }
            }
        }
    });

    loop {
        let (stream, _) = listener.accept().await?;
        let caller = extract_peer_cred_raw(stream.as_raw_fd()).ok();
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, caller, st).await {
                warn!(error = %err, "IPC client error");
            }
        });
    }
}

/// Adopt a systemd socket-activated Unix listener (`LISTEN_FDS=1`, fd 3) if present,
/// otherwise bind directly at `default_socket_path()`.
fn acquire_ipc_listener() -> Result<(UnixListener, String)> {
    #[cfg(target_os = "linux")]
    if let (Ok(fds_str), Ok(pid_str)) = (std::env::var("LISTEN_FDS"), std::env::var("LISTEN_PID"))
        && let (Ok(fds), Ok(listen_pid)) = (fds_str.parse::<u32>(), pid_str.parse::<u32>())
        && fds >= 1
        && listen_pid == std::process::id()
    {
        use std::os::fd::FromRawFd;
        // SD_LISTEN_FDS_START = 3
        let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) };
        std_listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(std_listener)?;
        return Ok((listener, "systemd-socket-activation(fd=3)".into()));
    }

    let socket_path = default_socket_path();
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create socket dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("failed to bind IPC socket at {}", socket_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666));
    }

    Ok((listener, socket_path.display().to_string()))
}

async fn handle_client(
    stream: UnixStream,
    caller: Option<CallerIdentity>,
    state: Arc<Mutex<DaemonState>>,
) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    while reader.read_line(&mut line).await? > 0 {
        let resp = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => dispatch_request(req, caller.as_ref(), &state).await,
            Err(err) => IpcResponse::Error {
                message: format!("invalid IPC request: {err}"),
            },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        write_half.write_all(out.as_bytes()).await?;
        write_half.flush().await?;
        line.clear();
    }
    Ok(())
}

async fn dispatch_request(
    req: IpcRequest,
    caller: Option<&CallerIdentity>,
    state: &Arc<Mutex<DaemonState>>,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            version: env!("CARGO_PKG_VERSION").into(),
        },
        IpcRequest::Health => IpcResponse::Health {
            health: EngineHealth {
                platform: std::env::consts::OS.into(),
                engine_name: "mordd (cgroup v2 + nftables + Split-Route + DNS Guard)".into(),
                connected: true,
                privileged: true,
                dns_supported: true,
                detail: format!(
                    "Connected to mordd v{} (cgroup v2: {})",
                    env!("CARGO_PKG_VERSION"),
                    if is_cgroup_v2_available() {
                        "ready"
                    } else {
                        "unavailable"
                    }
                ),
                setup_hint: None,
            },
        },
        IpcRequest::ListInterfaces => match discover_interfaces() {
            Ok(interfaces) => IpcResponse::Interfaces { interfaces },
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcRequest::ListManagedApps => {
            let mut guard = state.lock().await;
            let now = Instant::now();
            let mut apps: Vec<ManagedApp> = Vec::with_capacity(guard.apps.len());
            for entry in guard.apps.values_mut() {
                if entry.managed.status.is_running()
                    && let Ok((rx, tx)) = read_app_traffic_counters(entry.managed.id)
                {
                    let (rx_rate, tx_rate) =
                        if let Some((prev_rx, prev_tx, prev_ts)) = entry.last_sample {
                            let secs = now.duration_since(prev_ts).as_secs_f64();
                            if secs >= 0.2 {
                                entry.last_sample = Some((rx, tx, now));
                                (
                                    (rx.saturating_sub(prev_rx) as f64 / secs) as u64,
                                    (tx.saturating_sub(prev_tx) as f64 / secs) as u64,
                                )
                            } else {
                                (
                                    entry.managed.traffic.rx_bytes_per_sec,
                                    entry.managed.traffic.tx_bytes_per_sec,
                                )
                            }
                        } else {
                            entry.last_sample = Some((rx, tx, now));
                            (0, 0)
                        };
                    entry.managed.traffic.bytes_rx = rx;
                    entry.managed.traffic.bytes_tx = tx;
                    entry.managed.traffic.rx_bytes_per_sec = rx_rate;
                    entry.managed.traffic.tx_bytes_per_sec = tx_rate;
                }
                apps.push(entry.managed.clone());
            }
            apps.sort_by_key(|a| std::cmp::Reverse(a.started_at));
            IpcResponse::ManagedApps { apps }
        }
        IpcRequest::LaunchApp { spec, session } => {
            match launch_managed_app(*spec, caller, session.as_deref(), state).await {
                Ok(app) => IpcResponse::Launched { app: Box::new(app) },
                Err(err) => {
                    error!(error = %err, "failed to launch app via mordd");
                    IpcResponse::Error {
                        message: err.to_string(),
                    }
                }
            }
        }
        IpcRequest::SealApp {
            id,
            sealed,
            sever_active,
        } => match seal_managed_app(id, sealed, sever_active, state).await {
            Ok(app) => IpcResponse::AppUpdated { app: Box::new(app) },
            Err(err) => {
                error!(error = %err, %id, sealed, "failed to seal/unseal app via mordd");
                IpcResponse::Error {
                    message: err.to_string(),
                }
            }
        },
        IpcRequest::ReconfigureApp {
            id,
            spec,
            sever_active,
            unseal,
        } => match reconfigure_managed_app(id, *spec, sever_active, unseal, state).await {
            Ok(app) => IpcResponse::AppUpdated { app: Box::new(app) },
            Err(err) => {
                error!(error = %err, %id, "failed to reconfigure app via mordd");
                IpcResponse::Error {
                    message: err.to_string(),
                }
            }
        },
        IpcRequest::StopApp { id, force } => {
            let mut guard = state.lock().await;
            if let Some(entry) = guard.apps.get_mut(&id) {
                let _ = entry.scope.kill_and_remove(force);
                let _ = entry.plan.remove_nft_rules();
                if let Some(mut fwd) = entry.dns_forwarder.take() {
                    fwd.stop();
                }
                if let Some(mut relay) = entry.proxy_relay.take() {
                    relay.stop();
                }
                if let Some(path) = entry.resolv_path.take() {
                    let _ = std::fs::remove_file(path);
                }
                entry.managed.status = AppStatus::Exited { code: None };
                entry.managed.ended_at = Some(Utc::now());
            }
            IpcResponse::Ok
        }
        IpcRequest::RegisterRule { .. } | IpcRequest::UnregisterRule { .. } => IpcResponse::Ok,
    }
}

struct BuiltRuntimePlan {
    plan: RoutingPlan,
    dns_forwarder: Option<InterfaceDnsForwarder>,
    proxy_relay: Option<TransparentProxyRelay>,
    resolv_path: Option<PathBuf>,
    resolved_dns: Vec<IpAddr>,
    enforcement_detail: String,
}

async fn build_runtime_plan(
    id: Uuid,
    scope: &CgroupScope,
    spec: &LaunchSpec,
    sealed: bool,
) -> Result<BuiltRuntimePlan> {
    let interfaces = discover_interfaces()?;
    let active_rules = spec.routes.iter().filter(|r| r.enabled).count();
    let rules_suffix = format_rules_suffix(&spec.routes);

    match spec.effective_egress() {
        EgressTarget::Interface { name } => {
            let maybe_iface = interfaces.iter().find(|i| i.name == name).cloned();
            match maybe_iface {
                Some(iface) if iface.is_up && iface.is_running => {
                    let (resolved_dns, search_domains): (Vec<IpAddr>, Vec<String>) = match &spec.dns
                    {
                        DnsConfig::InterfaceDefault => {
                            (iface.dns_servers.clone(), iface.dns_domains.clone())
                        }
                        DnsConfig::Custom {
                            servers,
                            search_domains,
                        } => (servers.clone(), search_domains.clone()),
                        DnsConfig::SystemDefault => (Vec::new(), Vec::new()),
                    };

                    let (dns_fwd, resolv) = if !resolved_dns.is_empty() {
                        let fwd =
                            InterfaceDnsForwarder::start(iface.name.clone(), resolved_dns.clone())
                                .await?;
                        let r =
                            write_app_resolv_conf(id, &[fwd.listen_addr.ip()], &search_domains)?;
                        (Some(fwd), Some(r))
                    } else {
                        (None, None)
                    };

                    let plan = RoutingPlan::build_for_interface(
                        id,
                        scope,
                        &iface,
                        spec.kill_switch,
                        dns_fwd.as_ref().map(|f| f.listen_addr),
                    )
                    .with_routes(spec.routes.clone(), &interfaces)
                    .with_sealed(sealed);

                    let detail = if sealed {
                        "SEALED • nftables cgroup drop active (all egress paused)".into()
                    } else {
                        format!(
                            "fwmark 0x{:08x} -> table {} ({}){rules_suffix}",
                            plan.fwmark, plan.route_table, iface.name
                        )
                    };
                    Ok(BuiltRuntimePlan {
                        plan,
                        dns_forwarder: dns_fwd,
                        proxy_relay: None,
                        resolv_path: resolv,
                        resolved_dns,
                        enforcement_detail: detail,
                    })
                }
                _ if spec.kill_switch => {
                    let plan = RoutingPlan::build_closed_cage(id, scope)
                        .with_routes(spec.routes.clone(), &interfaces)
                        .with_sealed(sealed);
                    let detail = if sealed {
                        "SEALED • nftables cgroup drop active (all egress paused)".into()
                    } else {
                        format!(
                            "FAIL-CLOSED: interface `{name}` unavailable — all non-loopback egress blocked (rules: {active_rules})"
                        )
                    };
                    Ok(BuiltRuntimePlan {
                        plan,
                        dns_forwarder: None,
                        proxy_relay: None,
                        resolv_path: None,
                        resolved_dns: Vec::new(),
                        enforcement_detail: detail,
                    })
                }
                _ => {
                    anyhow::bail!(
                        "network interface `{name}` is unavailable or down (refusing to fall back to another interface)"
                    );
                }
            }
        }
        EgressTarget::Proxy(proxy_cfg) => {
            let relay = TransparentProxyRelay::start(proxy_cfg.clone()).await?;
            let (resolved_dns, search_domains): (Vec<IpAddr>, Vec<String>) = match &spec.dns {
                DnsConfig::Custom {
                    servers,
                    search_domains,
                } => (servers.clone(), search_domains.clone()),
                _ => (Vec::new(), Vec::new()),
            };
            let (dns_fwd, resolv) = if !resolved_dns.is_empty()
                && let Some(ref via) = proxy_cfg.via_interface
            {
                let fwd = InterfaceDnsForwarder::start(via.clone(), resolved_dns.clone()).await?;
                let r = write_app_resolv_conf(id, &[fwd.listen_addr.ip()], &search_domains)?;
                (Some(fwd), Some(r))
            } else {
                (None, None)
            };

            let plan = RoutingPlan::build_for_proxy(
                id,
                scope,
                relay.listen_addr,
                spec.kill_switch,
                dns_fwd.as_ref().map(|f| f.listen_addr),
            )
            .with_routes(spec.routes.clone(), &interfaces)
            .with_sealed(sealed);

            let detail = if sealed {
                "SEALED • nftables cgroup drop active (all egress paused)".into()
            } else {
                format!(
                    "transparent redirect :{} -> {}{rules_suffix}",
                    relay.listen_addr.port(),
                    proxy_cfg.redacted_url()
                )
            };
            Ok(BuiltRuntimePlan {
                plan,
                dns_forwarder: dns_fwd,
                proxy_relay: Some(relay),
                resolv_path: resolv,
                resolved_dns,
                enforcement_detail: detail,
            })
        }
    }
}

fn format_rules_suffix(routes: &[RouteRule]) -> String {
    let n = routes.iter().filter(|r| r.enabled).count();
    if n == 0 {
        String::new()
    } else {
        format!(" +{n} split rule{}", if n == 1 { "" } else { "s" })
    }
}

async fn launch_managed_app(
    spec: LaunchSpec,
    caller: Option<&CallerIdentity>,
    session: Option<&DesktopSessionContext>,
    state: &Arc<Mutex<DaemonState>>,
) -> Result<ManagedApp> {
    let id = Uuid::new_v4();
    let scope = CgroupScope::for_app(id);
    scope.create()?;

    let built = build_runtime_plan(id, &scope, &spec, spec.start_sealed).await?;
    built.plan.apply()?;

    let pid = spawn_in_cgroup_with_session(
        &spec,
        &scope,
        built.resolv_path.as_deref(),
        &built.resolved_dns,
        caller,
        session,
    )?;

    if let Some(c) = caller {
        info!(
            app = %spec.display_name,
            pid,
            caller_uid = c.uid,
            caller_user = c.username.as_deref().unwrap_or("unknown"),
            "spawned caged app inside cgroup v2 scope"
        );
    }

    let managed = ManagedApp {
        id,
        spec: spec.clone(),
        pid,
        child_pids: Vec::new(),
        resolved_dns: built.resolved_dns,
        started_at: Utc::now(),
        ended_at: None,
        status: AppStatus::Running,
        enforcement: BindingEnforcement::Active {
            engine: "mordd (cgroup v2 + nftables)".into(),
            detail: built.enforcement_detail,
        },
        rule_handle: Some(scope.relative_path.clone()),
        traffic: AppTrafficStats::default(),
        network_sealed: spec.start_sealed,
    };

    let mut guard = state.lock().await;
    guard.apps.insert(
        id,
        ActiveAppEntry {
            managed: managed.clone(),
            scope,
            plan: built.plan,
            dns_forwarder: built.dns_forwarder,
            proxy_relay: built.proxy_relay,
            resolv_path: built.resolv_path,
            last_sample: None,
        },
    );
    Ok(managed)
}

async fn seal_managed_app(
    id: Uuid,
    sealed: bool,
    sever_active: bool,
    state: &Arc<Mutex<DaemonState>>,
) -> Result<ManagedApp> {
    let mut guard = state.lock().await;
    let entry = guard
        .apps
        .get_mut(&id)
        .context("managed app not found in mordd")?;

    entry.plan.network_sealed = sealed;
    entry.plan.replace_nft_rules()?;

    if sever_active && sealed {
        let pids = entry.scope.list_pids().unwrap_or_default();
        let killed = sever_cgroup_sockets(&pids);
        info!(%id, killed, "severed active TCP sockets upon Sky Cell seal");
    }

    entry.managed.network_sealed = sealed;
    let detail = if sealed {
        "SEALED • nftables cgroup drop active (all egress paused)".into()
    } else if let Some(ref iface) = entry.plan.interface_name {
        format!(
            "fwmark 0x{:08x} -> table {} ({}){}",
            entry.plan.fwmark,
            entry.plan.route_table,
            iface,
            format_rules_suffix(&entry.managed.spec.routes)
        )
    } else if let Some(relay_addr) = entry.plan.proxy_relay_addr {
        format!(
            "transparent redirect :{}{}",
            relay_addr.port(),
            format_rules_suffix(&entry.managed.spec.routes)
        )
    } else {
        "FAIL-CLOSED: target interface unavailable".into()
    };
    entry.managed.enforcement = BindingEnforcement::Active {
        engine: "mordd (cgroup v2 + nftables)".into(),
        detail,
    };
    Ok(entry.managed.clone())
}

async fn reconfigure_managed_app(
    id: Uuid,
    new_spec: LaunchSpec,
    sever_active: bool,
    unseal: bool,
    state: &Arc<Mutex<DaemonState>>,
) -> Result<ManagedApp> {
    for rule in &new_spec.routes {
        rule.matcher.validate()?;
    }

    let (scope, next_sealed) = {
        let guard = state.lock().await;
        let entry = guard
            .apps
            .get(&id)
            .context("managed app not found in mordd")?;
        let sealed = if unseal {
            false
        } else {
            entry.managed.network_sealed
        };
        (entry.scope.clone(), sealed)
    };

    let built = build_runtime_plan(id, &scope, &new_spec, next_sealed).await?;
    built.plan.replace_nft_rules()?;

    let mut guard = state.lock().await;
    let entry = guard
        .apps
        .get_mut(&id)
        .context("managed app disappeared during reconfigure")?;

    if sever_active {
        let pids = entry.scope.list_pids().unwrap_or_default();
        let killed = sever_cgroup_sockets(&pids);
        info!(%id, killed, "severed active TCP sockets during live reconfigure");
    }

    // Stop previous forwarder/relay after the atomic nftables swap is live.
    if let Some(mut old_fwd) = entry.dns_forwarder.replace_opt(built.dns_forwarder) {
        old_fwd.stop();
    }
    if let Some(mut old_relay) = entry.proxy_relay.replace_opt(built.proxy_relay) {
        old_relay.stop();
    }
    if let Some(new_resolv) = built.resolv_path
        && let Some(old_path) = entry.resolv_path.replace(new_resolv)
        && Some(&old_path) != entry.resolv_path.as_ref()
    {
        let _ = std::fs::remove_file(old_path);
    }

    entry.plan = built.plan;
    entry.managed.spec = new_spec;
    entry.managed.resolved_dns = built.resolved_dns;
    entry.managed.network_sealed = next_sealed;
    entry.managed.enforcement = BindingEnforcement::Active {
        engine: "mordd (cgroup v2 + nftables)".into(),
        detail: built.enforcement_detail,
    };

    Ok(entry.managed.clone())
}

trait OptionReplaceExt<T> {
    fn replace_opt(&mut self, next: Option<T>) -> Option<T>;
}

impl<T> OptionReplaceExt<T> for Option<T> {
    fn replace_opt(&mut self, next: Option<T>) -> Option<T> {
        std::mem::replace(self, next)
    }
}
