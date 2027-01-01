use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use mord_backend::MordController;
use mord_core::{
    AppTarget, AppTrafficStats, ConfigStore, DnsConfig, EgressTarget, InterfaceKind, LaunchSpec,
    ManagedTunnel, ProxyConfig, SshAuthMethod, SshTunnelConfig, SshTunnelProxy, VpnProvider,
    current_os_username, detect_wg_binary_with_source, docker_preset_rules, merge_unique_rules,
    parse_cli_route_rule, run_uapi_tunnel_bringup, system_log_info,
};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "mord",
    version,
    about = "Launch and manage applications bound to specific network interfaces, VPN tunnels, or HTTP/SOCKS5 proxies"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show OS networking engine status (mordd / MordNetworkExtension)
    Status,
    /// List network interfaces, VPN tunnels, IPs, and discovered per-interface DNS servers
    Interfaces {
        /// Show all interfaces including loopback and down/no-IP interfaces
        #[arg(short, long)]
        all: bool,
        /// Show only VPN tunnels
        #[arg(long)]
        vpn: bool,
        /// Search interfaces by name, IP, kind, DNS server, or domain
        #[arg(short, long)]
        search: Option<String>,
    },
    /// List discovered VPN services (WireGuard, AmneziaVPN, Tailscale, OpenVPN, etc.)
    Vpns,
    /// Manage configured & named network connections
    Connections {
        #[command(subcommand)]
        action: ConnectionAction,
    },
    /// Manage Mord-owned scoped AmneziaWG / WireGuard / OpenVPN tunnels (never touch OS default gateway)
    Tunnels {
        #[command(subcommand)]
        action: TunnelAction,
    },
    /// List discovered installed GUI applications (.app / .desktop)
    Apps {
        /// Filter applications by name
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// Launch an application or command bound to a network interface or HTTP/SOCKS5 proxy
    Launch {
        /// Target network interface name (e.g., utun5, wg0, en0). Can also be combined with --proxy.
        #[arg(short, long)]
        iface: Option<String>,
        /// Target upstream proxy URL (e.g., socks5://127.0.0.1:1080 or http://user:pass@proxy:8080)
        #[arg(short, long)]
        proxy: Option<String>,
        /// DNS mode: `auto` (interface DNS), `system`, or comma-separated DNS IPs (e.g. 10.8.0.1,1.1.1.1)
        #[arg(long, default_value = "auto")]
        dns: String,
        /// Disable kill-switch leak protection
        #[arg(long)]
        no_kill_switch: bool,
        /// Allow direct host access to local Docker bridges & *.docker.internal / *.orb.local
        #[arg(long)]
        allow_docker: bool,
        /// Add a split-routing rule (repeatable): e.g. `172.17.0.0/16=direct`, `*.corp.internal=iface:utun5`, `10.200.0.0/16=proxy:socks5://127.0.0.1:1080`, `ads.example.com=block`
        #[arg(long = "route")]
        routes: Vec<String>,
        /// Start the app with its Sky Cell sealed (all network traffic blocked until unsealed)
        #[arg(long)]
        sealed: bool,
        /// Working directory
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Program or installed app name followed by optional arguments
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// List launched / managed applications and their network configuration
    Ps,
    /// Stop a launched application by UUID (or prefix)
    Stop {
        /// App UUID or prefix
        id: String,
        /// Force kill (SIGKILL)
        #[arg(short, long)]
        force: bool,
    },
    /// Internal pure-Rust privileged UAPI tunnel bring-up helper (replaces python3 in up.sh)
    #[command(name = "internal-wg-up", hide = true)]
    InternalWgUp {
        #[arg(long)]
        wg_bin: PathBuf,
        #[arg(long)]
        iface: String,
        #[arg(long)]
        uapi: PathBuf,
        #[arg(long)]
        log: PathBuf,
    },
    /// Internal detached pure-Rust SSH dynamic tunnel server for `mord tunnels up`
    #[command(name = "internal-ssh-serve", hide = true)]
    InternalSshServe {
        #[arg(long)]
        id: Uuid,
        #[arg(long)]
        ready_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum ConnectionAction {
    /// List configured & named connections (including scoped tunnels)
    List,
    /// Configure and name a host network interface (e.g., `mord connections add "Home Wi-Fi" en0`)
    Add {
        /// Human-readable name (e.g. "Home Wi-Fi", "Work VPN")
        name: String,
        /// OS interface name (e.g. en0, utun6)
        iface: String,
    },
    /// Remove a configured interface name
    Rm {
        /// Connection name, OS interface name, or UUID prefix
        target: String,
    },
}

#[derive(Subcommand)]
enum TunnelAction {
    /// List imported scoped AmneziaWG / WireGuard / OpenVPN / SSH tunnels
    List,
    /// Import an AmneziaWG/WireGuard `.conf` or OpenVPN `.ovpn` file
    Import {
        /// Friendly name for this tunnel (e.g. "Work Amnezia", "Corp OpenVPN")
        name: String,
        /// Path to the `.conf` or `.ovpn` file
        conf: PathBuf,
        /// Optional username for OpenVPN profiles with `auth-user-pass`
        #[arg(short = 'u', long)]
        username: Option<String>,
        /// Optional password for OpenVPN profiles with `auth-user-pass`
        #[arg(short = 'p', long)]
        password: Option<String>,
    },
    /// Add a pure-Rust SSH dynamic tunnel (e.g. `mord tunnels ssh "Prod Bastion" deploy@203.0.113.10`)
    Ssh {
        /// Friendly name for this SSH tunnel
        name: String,
        /// Target SSH destination (`[user@]host[:port]` or host)
        target: String,
        /// SSH port (defaults to 22 unless specified in target)
        #[arg(short = 'P', long)]
        port: Option<u16>,
        /// SSH username (defaults to user@ in target or current OS user)
        #[arg(short = 'u', long)]
        user: Option<String>,
        /// Private key file path (uses SSH agent / ~/.ssh/id_* when omitted)
        #[arg(short = 'i', long)]
        key: Option<String>,
        /// Passphrase for encrypted private key
        #[arg(long)]
        passphrase: Option<String>,
        /// Password for password authentication
        #[arg(long)]
        password: Option<String>,
        /// Optional bastion / jump host(s) (`user@bastion:22`, comma-separated, or ~/.ssh/config alias)
        #[arg(short = 'J', long)]
        jump: Option<String>,
        /// Strictly require host key to already exist in ~/.ssh/known_hosts (disable TOFU)
        #[arg(long)]
        strict_host_key: bool,
    },
    /// List hosts discovered in `~/.ssh/config` for quick import
    SshHosts,
    /// Import a host alias from `~/.ssh/config` as a Mord SSH tunnel
    SshImport {
        /// Host alias from `~/.ssh/config`
        alias: String,
        /// Optional custom tunnel name (defaults to alias)
        #[arg(short, long)]
        name: Option<String>,
    },
    /// Bring a scoped tunnel UP (adds only `-ifscope` / table route; leaves OS traffic untouched)
    Up {
        /// Tunnel name or UUID prefix
        target: String,
    },
    /// Bring a scoped tunnel DOWN
    Down {
        /// Tunnel name or UUID prefix
        target: String,
    },
    /// Delete an imported tunnel
    Rm {
        /// Tunnel name or UUID prefix
        target: String,
    },
    /// Check or lazily download `amneziawg-go` and inspect OpenVPN helper availability
    Setup,
}

fn main() -> Result<()> {
    mord_core::init_logging("cli", false);
    let cli = Cli::parse();

    // Fast path for privileged internal UAPI bring-up (no ConfigStore/Tokio init needed).
    if let Commands::InternalWgUp {
        wg_bin,
        iface,
        uapi,
        log,
    } = cli.command
    {
        let pid = run_uapi_tunnel_bringup(&wg_bin, &iface, &uapi, &log)?;
        println!("{pid}");
        return Ok(());
    }

    if let Commands::InternalSshServe { id, ready_file } = cli.command {
        return run_detached_ssh_tunnel_server(id, &ready_file);
    }

    let mut ctrl = MordController::open_default()?;

    match cli.command {
        Commands::InternalWgUp { .. } | Commands::InternalSshServe { .. } => unreachable!(),
        Commands::Status => {
            let h = MordController::probe_engine_health();
            let log_info = system_log_info("gui");
            let wg = detect_wg_binary_with_source(VpnProvider::Amnezia);
            println!("Platform:   {}", h.platform);
            println!("Engine:     {}", h.engine_name);
            println!("Connected:  {}", if h.connected { "YES" } else { "NO" });
            println!("Privileged: {}", if h.privileged { "YES" } else { "NO" });
            println!("DNS Guard:  {}", if h.dns_supported { "Supported" } else { "No" });
            println!(
                "Tunnel Bin: {} ({})",
                wg.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| format!("missing — lazy dir: {}", wg.managed_dir.display())),
                wg.source.label()
            );
            println!("Logging:    {} ({})", log_info.backend, log_info.target);
            println!("Inspect:    {}", log_info.inspect_command);
            println!("Detail:     {}", h.detail);
            if let Some(hint) = h.setup_hint {
                println!("\nSetup Hint:\n  {hint}");
            }
        }
        Commands::Connections { action } => match action {
            ConnectionAction::List => {
                let catalog = ctrl.connection_catalog();
                if catalog.entries().is_empty() {
                    println!("No configured connections yet.");
                    println!("Configure an interface with: mord connections add \"Home Wi-Fi\" en0");
                    return Ok(());
                }
                println!(
                    "{:<10} {:<26} {:<16} {:<20} DETAIL",
                    "ID", "NAME", "STATUS", "DNS"
                );
                for c in catalog.entries() {
                    let dns_str = c.default_dns.summary(
                        c.live_interface
                            .as_ref()
                            .map(|i| i.dns_servers.as_slice())
                            .unwrap_or(&[]),
                    );
                    println!(
                        "{:<10} {:<26} {:<16} {:<20} {}",
                        &c.id.to_string()[..8],
                        truncate(&c.display_label, 25),
                        truncate(&c.status_text, 15),
                        truncate(&dns_str, 19),
                        c.subtitle
                    );
                }
            }
            ConnectionAction::Add { name, iface } => {
                let live = ctrl.interfaces().unwrap_or_default();
                let prov = live
                    .iter()
                    .find(|i| i.name == iface)
                    .and_then(|i| i.vpn_provider);
                let saved = ctrl.save_connection(
                    None,
                    name,
                    iface,
                    DnsConfig::InterfaceDefault,
                    prov,
                )?;
                println!(
                    "Configured connection `{}` on {} (id={})",
                    saved.name,
                    saved.interface,
                    &saved.id.to_string()[..8]
                );
            }
            ConnectionAction::Rm { target } => {
                let conns = ctrl.configured_connections();
                let found = conns
                    .iter()
                    .find(|c| {
                        c.name.eq_ignore_ascii_case(&target)
                            || c.interface.eq_ignore_ascii_case(&target)
                            || c.id.to_string().starts_with(&target)
                    })
                    .with_context(|| format!("no configured connection matching `{target}`"))?;
                let id = found.id;
                let name = found.name.clone();
                ctrl.delete_connection(id)?;
                println!("Unconfigured connection `{name}` ({id})");
            }
        },
        Commands::Vpns => {
            let vpns = ctrl.vpn_integrations();
            if vpns.is_empty() {
                println!("No VPN services or installed VPN clients detected.");
                return Ok(());
            }
            println!(
                "{:<14} {:<24} {:<18} INTERFACE",
                "PROVIDER", "NAME", "STATUS"
            );
            for v in vpns {
                println!(
                    "{:<14} {:<24} {:<18} {}",
                    v.provider.display_name(),
                    v.name,
                    v.status_text,
                    v.interface.as_deref().unwrap_or("-")
                );
            }
        }
        Commands::Tunnels { action } => match action {
            TunnelAction::List => {
                let tunnels = ctrl.managed_tunnels();
                if tunnels.is_empty() {
                    println!("No Mord-managed scoped tunnels imported yet.");
                    println!(
                        "Import one with: mord tunnels import \"Work VPN\" /path/to/tunnel.conf (or .ovpn)"
                    );
                    return Ok(());
                }
                println!(
                    "{:<10} {:<12} {:<20} {:<12} {:<14} ENDPOINT",
                    "ID", "PROVIDER", "NAME", "STATUS", "IFACE / PROXY"
                );
                for t in tunnels {
                    let binding = t
                        .active_interface
                        .clone()
                        .or_else(|| t.active_proxy.as_ref().map(|p| format!("socks5:{}", p.port)))
                        .unwrap_or_else(|| "-".into());
                    println!(
                        "{:<10} {:<12} {:<20} {:<12} {:<14} {}",
                        &t.id.to_string()[..8],
                        t.provider.display_name(),
                        truncate(&t.name, 19),
                        if t.connected { "Connected" } else { "Stopped" },
                        truncate(&binding, 13),
                        t.endpoint_summary()
                    );
                }
            }
            TunnelAction::Ssh {
                name,
                target,
                port,
                user,
                key,
                passphrase,
                password,
                jump,
                strict_host_key,
            } => {
                let (parsed_user, parsed_host, parsed_port) = parse_cli_ssh_target(&target)?;
                let username = user
                    .or(parsed_user)
                    .unwrap_or_else(current_os_username);
                let final_port = port.or(parsed_port).unwrap_or(22);
                let auth = if let Some(path) = key {
                    SshAuthMethod::KeyFile { path, passphrase }
                } else if let Some(password) = password {
                    SshAuthMethod::Password { password }
                } else {
                    SshAuthMethod::Agent
                };
                let ssh_cfg = SshTunnelConfig {
                    host: parsed_host,
                    port: final_port,
                    username,
                    auth,
                    proxy_jump: jump,
                    trust_on_first_use: !strict_host_key,
                    keepalive_secs: 15,
                };
                let t = ctrl.import_ssh_tunnel(name, ssh_cfg)?;
                println!(
                    "Added SSH tunnel `{}` (id={}, endpoint={})",
                    t.name,
                    &t.id.to_string()[..8],
                    t.endpoint_summary()
                );
            }
            TunnelAction::SshHosts => {
                let hosts = ctrl.ssh_config_hosts();
                if hosts.is_empty() {
                    println!("No concrete host entries found in ~/.ssh/config.");
                    return Ok(());
                }
                println!(
                    "{:<22} {:<26} {:<14} {:<18} KEY",
                    "ALIAS", "HOST:PORT", "USER", "PROXYJUMP"
                );
                for h in hosts {
                    println!(
                        "{:<22} {:<26} {:<14} {:<18} {}",
                        truncate(&h.alias, 21),
                        truncate(&format!("{}:{}", h.host_name, h.port), 25),
                        truncate(h.user.as_deref().unwrap_or("-"), 13),
                        truncate(h.proxy_jump.as_deref().unwrap_or("-"), 17),
                        h.identity_file.as_deref().unwrap_or("agent / default")
                    );
                }
            }
            TunnelAction::SshImport { alias, name } => {
                let hosts = ctrl.ssh_config_hosts();
                let found = hosts
                    .into_iter()
                    .find(|h| h.alias.eq_ignore_ascii_case(&alias))
                    .with_context(|| format!("host alias `{alias}` not found in ~/.ssh/config"))?;
                let tunnel_name = name.unwrap_or_else(|| found.alias.clone());
                let t = ctrl.import_ssh_tunnel(tunnel_name, found.into_tunnel_config())?;
                println!(
                    "Imported ~/.ssh/config host `{alias}` as SSH tunnel `{}` (id={}, endpoint={})",
                    t.name,
                    &t.id.to_string()[..8],
                    t.endpoint_summary()
                );
            }
            TunnelAction::Import {
                name,
                conf,
                username,
                password,
            } => {
                let raw = std::fs::read_to_string(&conf)
                    .with_context(|| format!("failed reading {}", conf.display()))?;
                let t = ctrl.import_tunnel_with_auth(name, &raw, username, password)?;
                let (dns, _) = t.effective_dns();
                println!(
                    "Imported {} scoped tunnel `{}` (id={}, endpoint={}, dns={:?})",
                    t.provider.display_name(),
                    t.name,
                    &t.id.to_string()[..8],
                    t.endpoint_summary(),
                    dns
                );
            }
            TunnelAction::Up { target } => {
                let id = resolve_tunnel_id(&mut ctrl, &target)?;
                let is_ssh = ctrl
                    .managed_tunnels()
                    .iter()
                    .find(|t| t.id == id)
                    .is_some_and(ManagedTunnel::is_ssh);
                if is_ssh {
                    let t = spawn_detached_ssh_tunnel(id)?;
                    let port = t.active_proxy.as_ref().map(|p| p.port).unwrap_or(0);
                    println!(
                        "Connected pure-Rust SSH tunnel `{}` ({}) -> socks5h://127.0.0.1:{port} (pid={})",
                        t.name,
                        t.endpoint_summary(),
                        t.active_pid.unwrap_or(0)
                    );
                } else {
                    let t = ctrl.connect_tunnel(id)?;
                    println!(
                        "Connected `{}` on {} (scoped default route; system gateway untouched)",
                        t.name,
                        t.active_interface.as_deref().unwrap_or("?")
                    );
                }
            }
            TunnelAction::Down { target } => {
                let id = resolve_tunnel_id(&mut ctrl, &target)?;
                ctrl.disconnect_tunnel(id)?;
                println!("Disconnected tunnel {id}");
            }
            TunnelAction::Rm { target } => {
                let id = resolve_tunnel_id(&mut ctrl, &target)?;
                ctrl.delete_tunnel(id)?;
                println!("Removed tunnel {id}");
            }
            TunnelAction::Setup => {
                let cur = ctrl.tunnel_helper_status();
                if let Some(p) = cur.path {
                    println!(
                        "Tunnel helper already ready: {} ({})",
                        p.display(),
                        cur.source.label()
                    );
                } else {
                    println!(
                        "Provisioning {} into {}...",
                        cur.asset_name,
                        cur.managed_dir.display()
                    );
                    let status = ctrl.provision_tunnel_helper()?;
                    println!(
                        "Installed {} ({})",
                        status
                            .path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default(),
                        status.source.label()
                    );
                }
                let ovpn = ctrl.openvpn_helper_status();
                if let Some(p) = ovpn.path {
                    println!(
                        "OpenVPN helper ready: {} ({})",
                        p.display(),
                        ovpn.source.label()
                    );
                } else {
                    println!(
                        "OpenVPN helper: not installed ({})",
                        ctrl.openvpn_install_hint()
                    );
                }
            }
        },
        Commands::Interfaces { all, vpn, search } => {
            let ifaces = ctrl.interfaces()?;
            println!(
                "{:<10} {:<12} {:<6} {:<13} {:<17} {:<22} DOMAINS",
                "IFACE", "TYPE/VPN", "STATE", "ROUTING", "ADDRESS", "DNS SERVERS"
            );
            let q = search.unwrap_or_default();
            for i in ifaces {
                if !i.matches_query(&q) {
                    continue;
                }
                if vpn && i.kind != InterfaceKind::Vpn {
                    continue;
                }
                if !all && q.trim().is_empty() && !vpn && !(i.is_usable() && i.has_routable_address())
                {
                    continue;
                }
                let state = if i.is_up && i.is_running { "UP" } else { "DOWN" };
                let kind_label = i
                    .vpn_provider
                    .map(|p| p.display_name())
                    .unwrap_or_else(|| i.kind.short_badge());
                let dns = if i.dns_servers.is_empty() {
                    "-".to_string()
                } else {
                    i.dns_servers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let domains = if i.dns_domains.is_empty() {
                    "-".to_string()
                } else {
                    i.dns_domains.join(",")
                };
                println!(
                    "{:<10} {:<12} {:<6} {:<13} {:<17} {:<22} {}",
                    i.name,
                    truncate(kind_label, 11),
                    state,
                    i.route_scope.label(),
                    i.primary_ip_display(),
                    truncate(&dns, 21),
                    domains
                );
            }
        }
        Commands::Apps { filter } => {
            let apps = ctrl.installed_apps();
            let q = filter.map(|s| s.to_ascii_lowercase());
            for app in apps {
                if let Some(ref q) = q
                    && !app.name.to_ascii_lowercase().contains(q)
                    && !app.identifier.to_ascii_lowercase().contains(q)
                {
                    continue;
                }
                println!(
                    "{:<28} {:<36} {}",
                    app.name,
                    app.identifier,
                    app.bundle_or_desktop_path.display()
                );
            }
        }
        Commands::Launch {
            iface,
            proxy,
            dns,
            no_kill_switch,
            allow_docker,
            routes: raw_routes,
            sealed,
            cwd,
            command,
        } => {
            let catalog = ctrl.connection_catalog();
            let resolved_conn = iface
                .as_deref()
                .and_then(|q| catalog.find_by_name_or_interface(q).cloned());

            let (interface_str, egress, connection_id, connection_name) =
                if let Some(ref c) = resolved_conn
                    && proxy.is_none()
                    && let Some(ref proxy_cfg) = c.proxy
                {
                    (
                        String::new(),
                        EgressTarget::Proxy(proxy_cfg.clone()),
                        Some(c.id),
                        Some(c.name.clone()),
                    )
                } else {
                    let resolved_iface_name = match (&iface, &resolved_conn) {
                        (_, Some(c)) => match &c.interface {
                            Some(ifn) => Some(ifn.clone()),
                            None => bail!(
                                "configured connection `{}` is currently disconnected (bring it up first)",
                                c.display_label
                            ),
                        },
                        (Some(raw), None) => Some(raw.clone()),
                        (None, None) => None,
                    };

                    match (resolved_iface_name, proxy) {
                        (via, Some(proxy_url)) => {
                            let mut cfg = ProxyConfig::parse_url(&proxy_url)?;
                            cfg.via_interface = via.clone();
                            (via.unwrap_or_default(), EgressTarget::Proxy(cfg), None, None)
                        }
                        (Some(name), None) => (
                            name.clone(),
                            EgressTarget::Interface { name },
                            resolved_conn.as_ref().map(|c| c.id),
                            resolved_conn.as_ref().map(|c| c.name.clone()),
                        ),
                        (None, None) => {
                            bail!("specify --iface <connection-or-interface> or --proxy <http://...|socks5://...>")
                        }
                    }
                };

            let dns_cfg = parse_dns_arg(&dns)?;
            let program = command[0].clone();
            let args = command[1..].to_vec();

            let installed = ctrl.installed_apps();
            let matched = installed.into_iter().find(|a| {
                a.name.eq_ignore_ascii_case(&program)
                    || a.identifier.eq_ignore_ascii_case(&program)
                    || a.bundle_or_desktop_path.to_string_lossy() == program
            });

            let (display_name, target, extra_args) = if let Some(app) = matched {
                (app.name.clone(), app.to_target(), args)
            } else {
                let target = AppTarget::CustomCommand {
                    program: program.clone(),
                    args,
                };
                (target.default_display_name(), target, Vec::new())
            };

            let mut parsed_routes = Vec::new();
            if allow_docker {
                let live_ifaces = ctrl.interfaces().unwrap_or_default();
                merge_unique_rules(&mut parsed_routes, docker_preset_rules(&live_ifaces));
            }
            for raw in &raw_routes {
                parsed_routes.push(parse_cli_route_rule(raw)?);
            }

            let spec = LaunchSpec {
                display_name,
                target,
                extra_args,
                working_dir: cwd,
                env: Default::default(),
                interface: interface_str,
                egress: Some(egress),
                connection_id,
                connection_name,
                dns: dns_cfg,
                kill_switch: !no_kill_switch,
                routes: parsed_routes,
                start_sealed: sealed,
                profile_id: None,
            };

            let managed = ctrl.launch(spec)?;
            let egress_label = catalog.display_summary_for_spec(&managed.spec);
            println!(
                "Launched {} (id={}, pid={}) via {} | DNS: {} | Kill-Switch: {} | Enforcement: {:?}",
                managed.spec.display_name,
                &managed.id.to_string()[..8],
                managed.pid,
                egress_label,
                managed.spec.dns.summary(&managed.resolved_dns),
                if managed.spec.kill_switch { "ON" } else { "OFF" },
                managed.enforcement
            );
        }
        Commands::Ps => {
            let apps = ctrl.managed_apps();
            let catalog = ctrl.connection_catalog();
            if apps.is_empty() {
                println!("No launched apps tracked yet.");
                return Ok(());
            }
            println!(
                "{:<10} {:<16} {:<8} {:<20} {:<18} {:<10} UPTIME",
                "ID", "APP", "PID", "CONNECTION", "TRAFFIC (↓/↑)", "STATUS"
            );
            for a in apps {
                let egress_label = catalog.display_label_for_spec(&a.spec);
                let traffic = format!(
                    "{}/{}",
                    AppTrafficStats::format_bytes(a.traffic.bytes_rx),
                    AppTrafficStats::format_bytes(a.traffic.bytes_tx)
                );
                let status_text = if a.network_sealed && a.status.is_running() {
                    "Sealed".to_string()
                } else {
                    a.status.label()
                };
                let rule_suffix = if !a.spec.routes.is_empty() {
                    format!(" (+{})", a.spec.routes.iter().filter(|r| r.enabled).count())
                } else {
                    String::new()
                };
                println!(
                    "{:<10} {:<16} {:<8} {:<20} {:<18} {:<10} {}",
                    &a.id.to_string()[..8],
                    truncate(&a.spec.display_name, 15),
                    a.pid,
                    truncate(&format!("{egress_label}{rule_suffix}"), 19),
                    truncate(&traffic, 17),
                    status_text,
                    a.uptime_display(),
                );
            }
        }
        Commands::Stop { id, force } => {
            let apps = ctrl.managed_apps();
            let target_id = if let Ok(full) = Uuid::parse_str(&id) {
                full
            } else {
                apps.iter()
                    .find(|a| a.id.to_string().starts_with(&id))
                    .map(|a| a.id)
                    .with_context(|| format!("no managed app matching id `{id}`"))?
            };
            ctrl.stop_app(target_id, force)?;
            println!("Stopped {target_id}");
        }
    }

    Ok(())
}

fn resolve_tunnel_id(ctrl: &mut MordController, target: &str) -> Result<Uuid> {
    let tunnels = ctrl.managed_tunnels();
    if let Ok(full) = Uuid::parse_str(target) {
        return Ok(full);
    }
    tunnels
        .iter()
        .find(|t| t.name.eq_ignore_ascii_case(target) || t.id.to_string().starts_with(target))
        .map(|t| t.id)
        .with_context(|| format!("no managed tunnel matching `{target}`"))
}

fn parse_dns_arg(raw: &str) -> Result<DnsConfig> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.is_empty() {
        return Ok(DnsConfig::InterfaceDefault);
    }
    if trimmed.eq_ignore_ascii_case("system") {
        return Ok(DnsConfig::SystemDefault);
    }
    let servers: Result<Vec<IpAddr>, _> = trimmed
        .split(',')
        .map(|s| s.trim().parse::<IpAddr>())
        .collect();
    let servers = servers.with_context(|| format!("invalid DNS IP list `{raw}`"))?;
    Ok(DnsConfig::Custom {
        servers,
        search_domains: Vec::new(),
    })
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Parse `[user@]host[:port]` or `[user@][ipv6]:port` for `mord tunnels ssh`.
fn parse_cli_ssh_target(raw: &str) -> Result<(Option<String>, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("SSH target cannot be empty");
    }
    let (user, host_port) = match trimmed.split_once('@') {
        Some((u, hp)) => (
            (!u.trim().is_empty()).then(|| u.trim().to_string()),
            hp.trim(),
        ),
        None => (None, trimmed),
    };
    if let Some(rest) = host_port.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .context("invalid IPv6 SSH host (missing `]`)")?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            Some(p_str.parse::<u16>().context("invalid SSH port")?)
        } else {
            None
        };
        return Ok((user, h.to_string(), port));
    }
    if let Some((h, p_str)) = host_port.rsplit_once(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        return Ok((user, h.to_string(), Some(p)));
    }
    Ok((user, host_port.to_string(), None))
}

/// Spawn a detached `mord internal-ssh-serve` background helper for `mord tunnels up` so the
/// pure-Rust SSH proxy stays alive after the CLI exits.
fn spawn_detached_ssh_tunnel(id: Uuid) -> Result<ManagedTunnel> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let exe = std::env::current_exe().context("failed to locate mord CLI binary")?;
    let ready_file = std::env::temp_dir().join(format!(
        "mord-ssh-ready-{}-{}.txt",
        id.simple(),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&ready_file);

    let mut cmd = Command::new(&exe);
    cmd.args([
        "internal-ssh-serve",
        "--id",
        &id.to_string(),
        "--ready-file",
    ])
    .arg(&ready_file)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .context("failed to spawn detached SSH tunnel helper")?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        if let Ok(text) = std::fs::read_to_string(&ready_file) {
            let trimmed = text.trim();
            if let Some(err) = trimmed.strip_prefix("ERR:") {
                let _ = std::fs::remove_file(&ready_file);
                bail!("{err}");
            }
            if trimmed.starts_with("OK:") {
                let _ = std::fs::remove_file(&ready_file);
                let store = ConfigStore::open_default()?;
                let tunnels: Vec<ManagedTunnel> = store.load_all().unwrap_or_default();
                if let Some(t) = tunnels.into_iter().find(|t| t.id == id) {
                    return Ok(t);
                }
                bail!("SSH tunnel started but could not reload persisted state");
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            let _ = std::fs::remove_file(&ready_file);
            bail!("detached SSH tunnel helper exited early ({status})");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = std::fs::remove_file(&ready_file);
    bail!("timed out waiting for detached SSH tunnel to connect")
}

/// Long-running resident process started by `mord tunnels up <ssh-tunnel>`.
fn run_detached_ssh_tunnel_server(id: Uuid, ready_file: &std::path::Path) -> Result<()> {
    let store = ConfigStore::open_default()?;
    let mut tunnels: Vec<ManagedTunnel> = store.load_all().unwrap_or_default();
    let ssh_cfg = match tunnels.iter().find(|t| t.id == id).and_then(|t| t.ssh.clone()) {
        Some(cfg) => cfg,
        None => {
            let _ = std::fs::write(ready_file, format!("ERR:SSH tunnel {id} not found"));
            bail!("SSH tunnel {id} not found");
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let proxy = match SshTunnelProxy::start(ssh_cfg).await {
            Ok(p) => p,
            Err(err) => {
                let _ = std::fs::write(ready_file, format!("ERR:{err:#}"));
                return Err(err);
            }
        };

        let proxy_cfg = proxy.proxy_config();
        let port = proxy_cfg.port;
        if let Some(t) = tunnels.iter_mut().find(|t| t.id == id) {
            t.active_interface = None;
            t.active_proxy = Some(proxy_cfg);
            t.active_pid = Some(std::process::id());
            t.connected = true;
            let _ = store.save_all(&tunnels);
        }
        let _ = std::fs::write(ready_file, format!("OK:{port}\n"));

        // Stay resident until SIGTERM/SIGINT or SSH session disconnect.
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            #[cfg(unix)]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = sigterm.recv() => break,
                _ = tick.tick() => {
                    if !proxy.is_alive() {
                        break;
                    }
                }
            }
            #[cfg(not(unix))]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = tick.tick() => {
                    if !proxy.is_alive() {
                        break;
                    }
                }
            }
        }

        drop(proxy);
        if let Ok(mut list) = store.load_all::<ManagedTunnel>()
            && let Some(t) = list.iter_mut().find(|t| t.id == id)
        {
            t.connected = false;
            t.active_proxy = None;
            t.active_pid = None;
            let _ = store.save_all(&list);
        }
        Ok(())
    })
}
