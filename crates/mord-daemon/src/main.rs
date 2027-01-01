use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::Utc;
use mord_core::proxy::TransparentProxyRelay;
use mord_core::{
    AppStatus, AppTrafficStats, BindingEnforcement, DnsConfig, EgressTarget, EngineHealth,
    IpcRequest, IpcResponse, LaunchSpec, ManagedApp, default_socket_path, discover_interfaces,
};
use mord_linux::cgroup::{CgroupScope, is_cgroup_v2_available};
use mord_linux::dns::{InterfaceDnsForwarder, write_app_resolv_conf};
use mord_linux::launcher::spawn_in_cgroup;
use mord_linux::nftables::RoutingPlan;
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
}

struct DaemonState {
    apps: HashMap<Uuid, ActiveAppEntry>,
}

#[tokio::main]
async fn main() -> Result<()> {
    mord_core::init_logging("daemon", true);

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

    info!(socket = %socket_path.display(), "mordd started");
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
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, st).await {
                warn!(error = %err, "IPC client error");
            }
        });
    }
}

async fn handle_client(stream: UnixStream, state: Arc<Mutex<DaemonState>>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    while reader.read_line(&mut line).await? > 0 {
        let resp = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => dispatch_request(req, &state).await,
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

async fn dispatch_request(req: IpcRequest, state: &Arc<Mutex<DaemonState>>) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            version: env!("CARGO_PKG_VERSION").into(),
        },
        IpcRequest::Health => IpcResponse::Health {
            health: EngineHealth {
                platform: std::env::consts::OS.into(),
                engine_name: "mordd (cgroup v2 + nftables + Proxy/DNS Guard)".into(),
                connected: true,
                privileged: true,
                dns_supported: true,
                detail: format!(
                    "Connected to mordd v{} (cgroup v2: {})",
                    env!("CARGO_PKG_VERSION"),
                    if is_cgroup_v2_available() { "ready" } else { "unavailable" }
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
            let guard = state.lock().await;
            let mut apps: Vec<ManagedApp> =
                guard.apps.values().map(|e| e.managed.clone()).collect();
            apps.sort_by_key(|a| std::cmp::Reverse(a.started_at));
            IpcResponse::ManagedApps { apps }
        }
        IpcRequest::LaunchApp { spec } => match launch_managed_app(spec, state).await {
            Ok(app) => IpcResponse::Launched { app: Box::new(app) },
            Err(err) => {
                error!(error = %err, "failed to launch app via mordd");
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

async fn launch_managed_app(
    spec: LaunchSpec,
    state: &Arc<Mutex<DaemonState>>,
) -> Result<ManagedApp> {
    let interfaces = discover_interfaces()?;
    let id = Uuid::new_v4();
    let scope = CgroupScope::for_app(id);
    scope.create()?;

    let (plan, dns_forwarder, proxy_relay, resolv_path, resolved_dns, enforcement_detail) =
        match spec.effective_egress() {
            EgressTarget::Interface { name } => {
                let maybe_iface = interfaces.iter().find(|i| i.name == name).cloned();
                match maybe_iface {
                    Some(iface) if iface.is_up && iface.is_running => {
                        let (resolved_dns, search_domains): (Vec<IpAddr>, Vec<String>) =
                            match &spec.dns {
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
                            let fwd = InterfaceDnsForwarder::start(
                                iface.name.clone(),
                                resolved_dns.clone(),
                            )
                            .await?;
                            let r = write_app_resolv_conf(
                                id,
                                &[fwd.listen_addr.ip()],
                                &search_domains,
                            )?;
                            (Some(fwd), Some(r))
                        } else {
                            (None, None)
                        };

                        let plan = RoutingPlan::build_for_interface(
                            id,
                            &scope,
                            &iface,
                            spec.kill_switch,
                            dns_fwd.as_ref().map(|f| f.listen_addr),
                        );
                        plan.apply()?;
                        let detail = format!(
                            "fwmark 0x{:08x} -> table {} ({})",
                            plan.fwmark, plan.route_table, iface.name
                        );
                        (plan, dns_fwd, None, resolv, resolved_dns, detail)
                    }
                    _ if spec.kill_switch => {
                        // Interface is currently DOWN or missing: fail closed so the app NEVER
                        // falls back to another interface (e.g., Wi-Fi / Ethernet).
                        let plan = RoutingPlan::build_closed_cage(id, &scope);
                        plan.apply()?;
                        let detail = format!(
                            "FAIL-CLOSED: interface `{name}` unavailable — all non-loopback egress blocked"
                        );
                        (plan, None, None, None, Vec::new(), detail)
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
                    let fwd =
                        InterfaceDnsForwarder::start(via.clone(), resolved_dns.clone()).await?;
                    let r = write_app_resolv_conf(id, &[fwd.listen_addr.ip()], &search_domains)?;
                    (Some(fwd), Some(r))
                } else {
                    (None, None)
                };

                let plan = RoutingPlan::build_for_proxy(
                    id,
                    &scope,
                    relay.listen_addr,
                    spec.kill_switch,
                    dns_fwd.as_ref().map(|f| f.listen_addr),
                );
                plan.apply()?;
                let detail = format!(
                    "transparent redirect :{} -> {}",
                    relay.listen_addr.port(),
                    proxy_cfg.redacted_url()
                );
                (plan, dns_fwd, Some(relay), resolv, resolved_dns, detail)
            }
        };

    let pid = spawn_in_cgroup(&spec, &scope, resolv_path.as_deref(), &resolved_dns)?;

    let managed = ManagedApp {
        id,
        spec: spec.clone(),
        pid,
        child_pids: Vec::new(),
        resolved_dns,
        started_at: Utc::now(),
        ended_at: None,
        status: AppStatus::Running,
        enforcement: BindingEnforcement::Active {
            engine: "mordd (cgroup v2 + nftables)".into(),
            detail: enforcement_detail,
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
            plan,
            dns_forwarder,
            proxy_relay,
            resolv_path,
        },
    );
    Ok(managed)
}
