use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use mord_core::{AppStatus, AppTarget, EgressTarget, LaunchSpec};

type ExitStatusCache = Arc<Mutex<HashMap<u32, Option<i32>>>>;

static EXIT_STATUS_CACHE: OnceLock<ExitStatusCache> = OnceLock::new();

fn exit_cache() -> &'static ExitStatusCache {
    EXIT_STATUS_CACHE.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

/// Launch an application or custom command without an additional userspace bridge.
pub fn launch_app(spec: &LaunchSpec, resolved_dns: &[IpAddr]) -> Result<u32> {
    launch_app_with_bridge(spec, resolved_dns, None)
}

/// Launch an application or custom command, optionally wiring it to a local
/// `InterfaceBridgeProxy` (`127.0.0.1:<port>` pinned to the target interface via
/// `IP_BOUND_IF` / `SO_BINDTODEVICE`), and spawning a background reaper thread so
/// direct child processes never linger as zombies and their exit codes are captured.
pub fn launch_app_with_bridge(
    spec: &LaunchSpec,
    resolved_dns: &[IpAddr],
    bridge_addr: Option<SocketAddr>,
) -> Result<u32> {
    let mut effective_args = spec.extra_args.clone();

    // For Chromium / Electron browsers & desktop apps, inject `--proxy-server` and
    // `--host-resolver-rules` when an active InterfaceBridgeProxy (or Proxy target) is used
    // so both TCP and DNS route through the pinned VPN tunnel even without a System Extension.
    let proxy_flag_target = if let Some(addr) = bridge_addr {
        Some(format!("socks5://{addr}"))
    } else if let EgressTarget::Proxy(p) = spec.effective_egress() {
        Some(format!(
            "{}://{}:{}",
            match p.protocol {
                mord_core::ProxyProtocol::Http => "http",
                mord_core::ProxyProtocol::Socks5 => "socks5",
            },
            p.host,
            p.port
        ))
    } else {
        None
    };

    if let Some(proxy_server) = proxy_flag_target {
        if is_chromium_or_electron_app(&spec.target) {
            // 1. Give Chromium / Electron browsers an isolated per-egress `--user-data-dir`
            //    so launching Chrome/Brave/Edge while another instance is already running does NOT
            //    hit `SingletonLock`, forward to the uncaged window, and exit with code 21!
            if !effective_args
                .iter()
                .any(|a| a.starts_with("--user-data-dir"))
                && let Ok(profile_dir) = ensure_isolated_browser_profile(spec)
            {
                effective_args.push(format!("--user-data-dir={}", profile_dir.display()));
                effective_args.push("--no-first-run".to_string());
                effective_args.push("--no-default-browser-check".to_string());
            }
            // 2. Route both TCP and DNS through Mord's pinned InterfaceBridgeProxy / Proxy
            if !effective_args
                .iter()
                .any(|a| a.starts_with("--proxy-server"))
            {
                effective_args.push(format!("--proxy-server={proxy_server}"));
                effective_args.push(
                    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
                );
            }
        } else if is_firefox_app(&spec.target)
            && !effective_args.iter().any(|a| a == "-profile" || a == "--profile")
            && let Some(addr) = bridge_addr
            && let Ok(profile_dir) = ensure_isolated_firefox_profile(spec, addr)
        {
            effective_args.push("-no-remote".to_string());
            effective_args.push("-profile".to_string());
            effective_args.push(profile_dir.to_string_lossy().into_owned());
        }
    }

    let mut cmd = match &spec.target {
        AppTarget::InstalledApp {
            executable,
            bundle_or_desktop_path,
            ..
        } => {
            if executable.exists() {
                let mut c = Command::new(executable);
                c.args(&effective_args);
                c
            } else {
                // Fallback to macOS `open -n -a` if bundle executable path isn't directly runnable
                let mut c = Command::new("open");
                c.arg("-n").arg("-a").arg(bundle_or_desktop_path);
                if !effective_args.is_empty() {
                    c.arg("--args").args(&effective_args);
                }
                c
            }
        }
        AppTarget::CustomCommand { program, args } => {
            let mut c = Command::new(program);
            c.args(args);
            c.args(&effective_args);
            c
        }
    };

    if let Some(ref wd) = spec.working_dir {
        cmd.current_dir(wd);
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(addr) = bridge_addr {
        let http_url = format!("http://{addr}");
        let socks_url = format!("socks5h://{addr}");
        cmd.env("HTTP_PROXY", &http_url);
        cmd.env("HTTPS_PROXY", &http_url);
        cmd.env("ALL_PROXY", &socks_url);
        cmd.env("http_proxy", &http_url);
        cmd.env("https_proxy", &http_url);
        cmd.env("all_proxy", &socks_url);
        cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
        cmd.env("no_proxy", "localhost,127.0.0.1,::1");
        cmd.env("MORD_BRIDGE_ADDR", addr.to_string());
    }
    match spec.effective_egress() {
        EgressTarget::Interface { name } => {
            cmd.env("MORD_INTERFACE", &name);
        }
        EgressTarget::Proxy(proxy) => {
            if bridge_addr.is_none() {
                let url = proxy.env_url();
                cmd.env("HTTP_PROXY", &url);
                cmd.env("HTTPS_PROXY", &url);
                cmd.env("ALL_PROXY", &url);
                cmd.env("http_proxy", &url);
                cmd.env("https_proxy", &url);
                cmd.env("all_proxy", &url);
            }
            cmd.env("MORD_PROXY", proxy.redacted_url());
            if let Some(via) = proxy.via_interface {
                cmd.env("MORD_INTERFACE", via);
            }
        }
    }
    if !resolved_dns.is_empty() {
        let dns_csv = resolved_dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        cmd.env("MORD_DNS", dns_csv);
    }

    // Place the launched process in its own process group (`pgid == pid`) so even
    // reparented children can be tracked and matched by PGID in MordNetworkExtension.
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch `{}`", spec.display_name))?;
    let pid = child.id();

    let cache = Arc::clone(exit_cache());
    std::thread::spawn(move || {
        let code = child.wait().ok().and_then(|s| s.code());
        if let Ok(mut guard) = cache.lock() {
            guard.insert(pid, code);
        }
    });

    Ok(pid)
}

fn is_chromium_or_electron_app(target: &AppTarget) -> bool {
    let hint = match target {
        AppTarget::InstalledApp {
            identifier,
            executable,
            ..
        } => format!(
            "{} {}",
            identifier.to_ascii_lowercase(),
            executable
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default()
        ),
        AppTarget::CustomCommand { program, .. } => program.to_ascii_lowercase(),
    };

    const KNOWN_CHROMIUM_ELECTRON: &[&str] = &[
        "chrome",
        "chromium",
        "brave",
        "arc",
        "msedge",
        "microsoft edge",
        "vivaldi",
        "opera",
        "slack",
        "discord",
        "vscode",
        "visual studio code",
        "cursor",
        "obsidian",
        "postman",
        "notion",
        "spotify",
        "electron",
    ];
    KNOWN_CHROMIUM_ELECTRON.iter().any(|k| hint.contains(k))
}

fn is_firefox_app(target: &AppTarget) -> bool {
    let hint = match target {
        AppTarget::InstalledApp {
            identifier,
            executable,
            ..
        } => format!(
            "{} {}",
            identifier.to_ascii_lowercase(),
            executable
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default()
        ),
        AppTarget::CustomCommand { program, .. } => program.to_ascii_lowercase(),
    };
    hint.contains("firefox") || hint.contains("librewolf") || hint.contains("waterfox") || hint.contains("zen")
}

fn sanitize_slug(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn browser_profile_dir(spec: &LaunchSpec) -> Result<std::path::PathBuf> {
    let base = if let Ok(custom) = std::env::var("MORD_CONFIG_DIR") {
        std::path::PathBuf::from(custom)
    } else {
        let store = mord_core::ConfigStore::open_default()?;
        store.config_dir().to_path_buf()
    };
    let app_slug = sanitize_slug(&spec.display_name);
    let egress_slug = sanitize_slug(&spec.egress_badge());
    Ok(base.join("browser-profiles").join(format!("{app_slug}-{egress_slug}")))
}

fn ensure_isolated_browser_profile(spec: &LaunchSpec) -> Result<std::path::PathBuf> {
    let dir = browser_profile_dir(spec)?;
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create browser profile dir {}", dir.display()))?;
    Ok(dir)
}

fn ensure_isolated_firefox_profile(
    spec: &LaunchSpec,
    bridge_addr: SocketAddr,
) -> Result<std::path::PathBuf> {
    let dir = ensure_isolated_browser_profile(spec)?;
    let user_js = format!(
        "// Managed by Mord Interface Bridge\n\
         user_pref(\"network.proxy.type\", 1);\n\
         user_pref(\"network.proxy.socks\", \"{}\");\n\
         user_pref(\"network.proxy.socks_port\", {});\n\
         user_pref(\"network.proxy.socks_version\", 5);\n\
         user_pref(\"network.proxy.socks_remote_dns\", true);\n\
         user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1, ::1\");\n",
        bridge_addr.ip(),
        bridge_addr.port()
    );
    std::fs::write(dir.join("user.js"), user_js)?;
    Ok(dir)
}

/// Inspect current process status (running vs exited with optional exit code).
pub fn inspect_pid_status(pid: u32) -> AppStatus {
    if let Ok(guard) = exit_cache().lock()
        && let Some(code) = guard.get(&pid)
    {
        return AppStatus::Exited { code: *code };
    }

    if is_pid_alive(pid) {
        AppStatus::Running
    } else {
        AppStatus::Exited { code: None }
    }
}

/// Returns true if the process with `pid` currently exists and is not a zombie.
/// Uses native OS process queries via `sysinfo` (macOS `libproc` / Linux `/proc`) with zero `ps` subprocesses.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as i32, 0) };
    let exists = if rc == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    };
    if !exists {
        return false;
    }

    let mut sys = sysinfo::System::new();
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[spid]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    match sys.process(spid) {
        Some(proc_info) => !matches!(
            proc_info.status(),
            sysinfo::ProcessStatus::Zombie | sysinfo::ProcessStatus::Dead
        ),
        None => false,
    }
}

/// Discover all live descendant PIDs of `root_pid` (e.g. browser/Electron helper processes)
/// using native OS process enumeration via `sysinfo` (zero `ps` subprocess spawning).
pub fn list_descendant_pids(root_pid: u32) -> Vec<u32> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );

    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&pid, proc_info) in sys.processes() {
        if let Some(ppid) = proc_info.parent() {
            children_map
                .entry(ppid.as_u32())
                .or_default()
                .push(pid.as_u32());
        }
    }

    collect_descendants_from_map(&children_map, root_pid)
}

pub fn parse_descendant_pids(ps_output: &str, root_pid: u32) -> Vec<u32> {
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for line in ps_output.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(p), Some(pp)) = (parts.next(), parts.next())
            && let (Ok(pid), Ok(ppid)) = (p.parse::<u32>(), pp.parse::<u32>())
        {
            children_map.entry(ppid).or_default().push(pid);
        }
    }
    collect_descendants_from_map(&children_map, root_pid)
}

fn collect_descendants_from_map(children_map: &HashMap<u32, Vec<u32>>, root_pid: u32) -> Vec<u32> {
    let mut result = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_pid);
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_map.get(&cur) {
            for &kid in kids {
                if kid != root_pid && !result.contains(&kid) {
                    result.push(kid);
                    queue.push_back(kid);
                }
            }
        }
    }
    result
}

/// Gracefully or forcefully terminate a managed app and all of its descendants.
pub fn terminate_process_tree(root_pid: u32, force: bool) -> Result<()> {
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    let mut pids = list_descendant_pids(root_pid);
    pids.push(root_pid);

    for pid in pids {
        if pid > 1 {
            unsafe {
                libc::kill(pid as i32, sig);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_descendant_pids() {
        let ps = "  100    1\n  101  100\n  102  100\n  103  101\n  200    1\n";
        let kids = parse_descendant_pids(ps, 100);
        assert_eq!(kids, vec![101, 102, 103]);
    }

    #[test]
    fn test_browser_isolation_detection() {
        let chrome = AppTarget::InstalledApp {
            name: "Google Chrome".into(),
            identifier: "com.google.Chrome".into(),
            executable: std::path::PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            bundle_or_desktop_path: std::path::PathBuf::from("/Applications/Google Chrome.app"),
        };
        assert!(is_chromium_or_electron_app(&chrome));
        assert!(!is_firefox_app(&chrome));

        let firefox = AppTarget::InstalledApp {
            name: "Firefox".into(),
            identifier: "org.mozilla.firefox".into(),
            executable: std::path::PathBuf::from("/Applications/Firefox.app/Contents/MacOS/firefox"),
            bundle_or_desktop_path: std::path::PathBuf::from("/Applications/Firefox.app"),
        };
        assert!(is_firefox_app(&firefox));
        assert!(!is_chromium_or_electron_app(&firefox));
        assert_eq!(sanitize_slug("Google Chrome"), "google-chrome");
    }
}
