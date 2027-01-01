//! OS-specific bring-up, tear-down, and scoped route installation for Mord-managed tunnels
//! (AmneziaWG, WireGuard, and OpenVPN `--route-noexec`).

use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use uuid::Uuid;

use crate::tunnel::helpers::{detect_mord_cli_helper, ensure_wg_binary};
use crate::tunnel::openvpn::{
    OpenVpnTunnelConfig, detect_openvpn_binary, openvpn_install_hint, parse_ovpn_ready_output,
    sanitize_ovpn_for_scoped_run,
};

use super::ManagedTunnel;
use super::conf::{WgTunnelConfig, build_uapi_config};

/// Result returned when Mord brings up a scoped tunnel (WireGuard, AmneziaWG, or OpenVPN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedTunnel {
    pub interface: String,
    pub pid: u32,
    pub pushed_dns: Vec<IpAddr>,
    pub pushed_domains: Vec<String>,
}

fn resolve_endpoint_literal(endpoint: &str) -> Result<String> {
    if endpoint.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(endpoint.to_string());
    }
    let all: Vec<std::net::SocketAddr> = endpoint
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve VPN endpoint `{endpoint}`"))?
        .collect();
    let chosen = all
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| all.first())
        .with_context(|| format!("no IP addresses resolved for VPN endpoint `{endpoint}`"))?;
    Ok(chosen.to_string())
}

/// Bring up a Mord-managed scoped VPN tunnel (AmneziaWG, WireGuard, or OpenVPN) that
/// **never** hijacks the OS default route or system DNS.
pub fn start_scoped_tunnel(tunnel: &ManagedTunnel) -> Result<StartedTunnel> {
    if let Some(ref ovpn) = tunnel.openvpn {
        return start_scoped_openvpn_tunnel(tunnel, ovpn);
    }

    let wg = tunnel
        .config
        .as_ref()
        .context("managed tunnel is missing both WireGuard and OpenVPN configuration")?;

    let wg_bin = ensure_wg_binary(tunnel.provider)?;
    let resolved_ep = resolve_endpoint_literal(&wg.peer_endpoint)?;
    let uapi = build_uapi_config(wg, &resolved_ep, tunnel.force_full_allowed_ips)?;

    #[cfg(target_os = "macos")]
    let (interface, pid) = start_scoped_wg_macos(tunnel.id, wg, &wg_bin, &uapi)?;

    #[cfg(target_os = "linux")]
    let (interface, pid) = start_scoped_wg_linux(tunnel.id, wg, &wg_bin, &uapi)?;

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (interface, pid): (String, u32) = {
        let _ = (wg_bin, uapi);
        bail!("Scoped tunnels are only supported on macOS and Linux");
    };

    Ok(StartedTunnel {
        interface,
        pid,
        pushed_dns: Vec::new(),
        pushed_domains: Vec::new(),
    })
}

/// Bring up an OpenVPN `.ovpn` tunnel strictly interface-scoped using `--route-noexec`,
/// ignoring pushed `redirect-gateway` directives and capturing server-pushed DNS via `--up`.
fn start_scoped_openvpn_tunnel(
    tunnel: &ManagedTunnel,
    ovpn: &OpenVpnTunnelConfig,
) -> Result<StartedTunnel> {
    let ovpn_bin = detect_openvpn_binary()
        .with_context(|| format!("OpenVPN binary not found. {}", openvpn_install_hint()))?;

    if ovpn.auth_user_pass_required
        && (ovpn.username.as_deref().unwrap_or("").is_empty()
            || ovpn.password.as_deref().unwrap_or("").is_empty())
    {
        bail!(
            "OpenVPN tunnel `{}` requires `auth-user-pass` credentials (re-import with username & password)",
            tunnel.name
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::fs::PermissionsExt;

        let short_id = &tunnel.id.simple().to_string()[..8];
        let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short_id}"));
        let _ = std::fs::remove_dir_all(&run_dir);
        std::fs::create_dir_all(&run_dir)?;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

        let conf_path = run_dir.join("config.ovpn");
        let auth_path = run_dir.join("auth.txt");
        let scoped_up_path = run_dir.join("scoped-up.sh");
        let up_script_path = run_dir.join("up.sh");
        let ready_path = run_dir.join("ready.env");
        let pid_path = run_dir.join("daemon.pid");
        let log_path = run_dir.join("daemon.log");

        let sanitized = sanitize_ovpn_for_scoped_run(&ovpn.raw_config);
        std::fs::write(&conf_path, sanitized)?;
        std::fs::set_permissions(&conf_path, std::fs::Permissions::from_mode(0o600))?;

        let has_auth = if let (Some(u), Some(p)) = (&ovpn.username, &ovpn.password) {
            std::fs::write(&auth_path, format!("{u}\n{p}\n"))?;
            std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600))?;
            true
        } else {
            false
        };

        let table = 53000 + (tunnel.id.as_u128() % 900) as u32;
        let ready_s = ready_path.to_string_lossy();

        let route_setup_block = if cfg!(target_os = "macos") {
            r#"route -n add -net 0.0.0.0/0 -interface "$dev" -ifscope "$dev" >/dev/null 2>&1 || \
  route -n change -net 0.0.0.0/0 -interface "$dev" -ifscope "$dev" >/dev/null 2>&1 || true
if [ -n "${ifconfig_ipv6_local:-}" ]; then
  route -n add -inet6 ::/0 -interface "$dev" -ifscope "$dev" >/dev/null 2>&1 || true
fi"#
            .to_string()
        } else {
            format!(
                r#"echo 2 > "/proc/sys/net/ipv4/conf/${{dev}}/rp_filter" 2>/dev/null || true
ip route replace default dev "$dev" table {table} >/dev/null 2>&1 || true
if [ -n "${{ifconfig_ipv6_local:-}}" ]; then
  ip -6 route replace default dev "$dev" table {table} >/dev/null 2>&1 || true
fi"#
            )
        };

        let scoped_up_script = format!(
            r#"#!/bin/sh
set -u
{route_setup_block}

DNS_LIST=""
DOM_LIST=""
env | grep '^foreign_option_' | cut -d= -f2- | while IFS= read -r opt; do
  set -- $opt
  if [ "${{1:-}}" = "dhcp-option" ]; then
    case "${{2:-}}" in
      DNS|dns)
        if [ -n "${{3:-}}" ]; then echo "dns_item=$3"; fi
        ;;
      DOMAIN|domain|DOMAIN-SEARCH|domain-search)
        if [ -n "${{3:-}}" ]; then echo "dom_item=$3"; fi
        ;;
    esac
  fi
done > "{ready_s}.opts" 2>/dev/null || true

if [ -f "{ready_s}.opts" ]; then
  DNS_LIST=$(grep '^dns_item=' "{ready_s}.opts" | cut -d= -f2- | paste -sd, - 2>/dev/null || true)
  DOM_LIST=$(grep '^dom_item=' "{ready_s}.opts" | cut -d= -f2- | paste -sd, - 2>/dev/null || true)
  rm -f "{ready_s}.opts"
fi

{{
  echo "iface=$dev"
  echo "dns=$DNS_LIST"
  echo "domains=$DOM_LIST"
}} > "{ready_s}.tmp"
mv "{ready_s}.tmp" "{ready_s}"
exit 0
"#
        );

        std::fs::write(&scoped_up_path, scoped_up_script)?;
        std::fs::set_permissions(&scoped_up_path, std::fs::Permissions::from_mode(0o700))?;

        let ovpn_bin_s = ovpn_bin.to_string_lossy();
        let conf_s = conf_path.to_string_lossy();
        let scoped_up_s = scoped_up_path.to_string_lossy();
        let pid_s = pid_path.to_string_lossy();
        let log_s = log_path.to_string_lossy();
        let auth_s = auth_path.to_string_lossy();

        let dev_arg = if cfg!(target_os = "macos") {
            "utun".to_string()
        } else {
            format!("mordovpn{}", &short_id[..6])
        };
        let auth_flag = if has_auth {
            format!("--auth-user-pass \"{auth_s}\"")
        } else {
            String::new()
        };

        let up_script = format!(
            r#"#!/bin/sh
set -eu
rm -f "{ready_s}" "{pid_s}" "{log_s}"
"{ovpn_bin_s}" \
  --config "{conf_s}" \
  --dev-type tun \
  --dev "{dev_arg}" \
  --route-noexec \
  --pull-filter ignore "redirect-gateway" \
  --pull-filter ignore "redirect-private" \
  --script-security 2 \
  --up "{scoped_up_s}" \
  --up-delay \
  {auth_flag} \
  --writepid "{pid_s}" \
  --daemon "mord-ovpn-{short_id}" \
  --log "{log_s}"

DAEMON_PID=""
for _ in $(seq 1 125); do
  if [ -f "{pid_s}" ]; then
    DAEMON_PID=$(cat "{pid_s}" 2>/dev/null || true)
  fi
  if [ -f "{ready_s}" ]; then
    rm -f "{auth_s}"
    cat "{ready_s}"
    echo "pid=${{DAEMON_PID:-0}}"
    exit 0
  fi
  if [ -n "$DAEMON_PID" ] && ! kill -0 "$DAEMON_PID" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

rm -f "{auth_s}"
if [ -n "$DAEMON_PID" ]; then
  kill "$DAEMON_PID" >/dev/null 2>&1 || true
fi
echo "OpenVPN failed to connect within timeout: $(tail -n 10 "{log_s}" 2>/dev/null || true)" >&2
exit 1
"#
        );

        std::fs::write(&up_script_path, up_script)?;
        std::fs::set_permissions(&up_script_path, std::fs::Permissions::from_mode(0o700))?;

        #[cfg(target_os = "macos")]
        let out = run_macos_admin_shell(&format!("/bin/sh '{}'", up_script_path.to_string_lossy()));

        #[cfg(target_os = "linux")]
        let out = run_linux_admin_script(&up_script_path);

        // Always wipe ephemeral credentials file from disk even if admin prompt was cancelled.
        let _ = std::fs::remove_file(&auth_path);
        let stdout = out?;

        let (iface_opt, pid, pushed_dns, pushed_domains) = parse_ovpn_ready_output(&stdout);
        let interface = iface_opt.context("OpenVPN connected but did not report a tunnel interface")?;
        validate_iface_name(&interface)?;

        Ok(StartedTunnel {
            interface,
            pid,
            pushed_dns,
            pushed_domains,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (ovpn_bin, tunnel, ovpn);
        bail!("Scoped OpenVPN tunnels are only supported on macOS and Linux")
    }
}

/// Tear down a Mord-managed scoped VPN tunnel cleanly.
pub fn stop_scoped_tunnel(tunnel: &ManagedTunnel) -> Result<()> {
    let Some(ref iface) = tunnel.active_interface else {
        return Ok(());
    };
    validate_iface_name(iface)?;

    #[cfg(target_os = "macos")]
    {
        stop_scoped_tunnel_macos(iface, tunnel.active_pid, tunnel.id)
    }

    #[cfg(target_os = "linux")]
    {
        stop_scoped_tunnel_linux(iface, tunnel.active_pid, tunnel.id)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = iface;
        Ok(())
    }
}

/// Add an interface-scoped default route (`-ifscope <iface>` on macOS) to an existing
/// split-tunnel VPN interface without altering the OS global default gateway.
pub fn add_scoped_default_route(iface: &str) -> Result<String> {
    validate_iface_name(iface)?;

    #[cfg(target_os = "macos")]
    {
        let cmd = format!(
            "route -n add -net 0.0.0.0/0 -interface {iface} -ifscope {iface} || route -n change -net 0.0.0.0/0 -interface {iface} -ifscope {iface}"
        );
        run_macos_admin_shell(&cmd)?;
        Ok(format!("Added scoped default route (`-ifscope {iface}`)"))
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;

        let table = 52000 + (iface.bytes().fold(0u32, |a, b| a.wrapping_add(b as u32)) % 900);
        let run_dir = PathBuf::from(format!("/tmp/mord-tun-route-{iface}"));
        std::fs::create_dir_all(&run_dir)?;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;
        let script_path = run_dir.join("up.sh");
        let script =
            format!("#!/bin/sh\nset -eu\nip route replace default dev {iface} table {table}\n");
        std::fs::write(&script_path, script)?;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))?;
        let res = run_linux_admin_script(&script_path);
        let _ = std::fs::remove_dir_all(&run_dir);
        res?;
        Ok(format!("Added Linux routing table {table} default via {iface}"))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        bail!("Scoped routes are only supported on macOS and Linux")
    }
}

fn validate_iface_name(iface: &str) -> Result<()> {
    if iface.is_empty()
        || iface.len() > 24
        || !iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("Invalid interface name `{iface}`");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn pick_free_utun_name() -> String {
    let existing: std::collections::HashSet<String> = crate::network::discover_interfaces()
        .unwrap_or_default()
        .into_iter()
        .map(|i| i.name)
        .collect();
    for idx in 20..90 {
        let cand = format!("utun{idx}");
        if !existing.contains(&cand)
            && !Path::new(&format!("/var/run/amneziawg/{cand}.sock")).exists()
            && !Path::new(&format!("/var/run/wireguard/{cand}.sock")).exists()
        {
            return cand;
        }
    }
    "utun29".to_string()
}

#[cfg(target_os = "macos")]
fn start_scoped_wg_macos(
    tunnel_id: Uuid,
    wg: &WgTunnelConfig,
    wg_bin: &Path,
    uapi: &str,
) -> Result<(String, u32)> {
    use std::os::unix::fs::PermissionsExt;

    let iface = pick_free_utun_name();
    let short_id = &tunnel_id.simple().to_string()[..8];
    let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short_id}"));
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

    let uapi_path = run_dir.join("uapi.txt");
    let script_path = run_dir.join("up.sh");
    let log_path = run_dir.join("daemon.log");
    let pid_path = run_dir.join("daemon.pid");
    let cloned_bin = run_dir.join(
        wg_bin
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("amneziawg-go"),
    );

    std::fs::write(&uapi_path, uapi)?;
    std::fs::set_permissions(&uapi_path, std::fs::Permissions::from_mode(0o600))?;

    let (ipv4, _plen4) = wg
        .primary_ipv4()
        .context("tunnel .conf must include an IPv4 Address")?;
    let mtu = wg.mtu.unwrap_or(1220);

    let ipv6_setup = if let Some((ipv6, plen6)) = wg.primary_ipv6() {
        format!(
            "ifconfig {iface} inet6 {ipv6} prefixlen {plen6} up >/dev/null 2>&1 || true\n\
             route -n add -inet6 ::/0 -interface {iface} -ifscope {iface} >/dev/null 2>&1 || true"
        )
    } else {
        String::new()
    };

    let wg_bin_s = wg_bin.to_string_lossy();
    let cloned_bin_s = cloned_bin.to_string_lossy();
    let uapi_s = uapi_path.to_string_lossy();
    let log_s = log_path.to_string_lossy();
    let pid_s = pid_path.to_string_lossy();

    let bringup_block = if let Some(mord_cli) = detect_mord_cli_helper() {
        let cli_s = mord_cli.to_string_lossy();
        format!(
            "DAEMON_PID=$(\"{cli_s}\" internal-wg-up --wg-bin \"{cloned_bin_s}\" --iface \"{iface}\" --uapi \"{uapi_s}\" --log \"{log_s}\")\necho \"$DAEMON_PID\" > \"{pid_s}\""
        )
    } else {
        format!(
            r#"LOG_LEVEL=verbose nohup "{cloned_bin_s}" -f "{iface}" </dev/null >"{log_s}" 2>&1 &
DAEMON_PID=$!
echo "$DAEMON_PID" > "{pid_s}"
SOCK=""
for _ in $(seq 1 60); do
  for d in /var/run/amneziawg /var/run/wireguard; do
    if [ -S "$d/{iface}.sock" ]; then SOCK="$d/{iface}.sock"; break 2; fi
  done
  if ! kill -0 "$DAEMON_PID" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
if [ -z "$SOCK" ]; then
  kill "$DAEMON_PID" >/dev/null 2>&1 || true
  rm -f "{uapi_s}"
  echo "Timed out waiting for WireGuard UAPI socket for {iface}: $(tail -n 5 "{log_s}" 2>/dev/null || true)" >&2
  exit 1
fi
RESP=$(/usr/bin/nc -U -w 5 "$SOCK" < "{uapi_s}")
rm -f "{uapi_s}"
echo "$RESP" | grep -q "errno=0" || {{ echo "UAPI config rejected: $RESP" >&2; kill "$DAEMON_PID" >/dev/null 2>&1 || true; exit 1; }}"#
        )
    };

    let script = format!(
        r#"#!/bin/sh
set -eu
mkdir -p /var/run/amneziawg /var/run/wireguard
rm -f "/var/run/amneziawg/{iface}.sock" "/var/run/wireguard/{iface}.sock"
cp -c "{wg_bin_s}" "{cloned_bin_s}" 2>/dev/null || cp "{wg_bin_s}" "{cloned_bin_s}"
chmod 700 "{cloned_bin_s}"
{bringup_block}

ifconfig {iface} inet {ipv4} {ipv4} netmask 255.255.255.255 mtu {mtu} up
route -n add -net 0.0.0.0/0 -interface {iface} -ifscope {iface} >/dev/null 2>&1 || route -n change -net 0.0.0.0/0 -interface {iface} -ifscope {iface} >/dev/null 2>&1
{ipv6_setup}
echo "$DAEMON_PID"
"#
    );

    std::fs::write(&script_path, script)?;
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))?;

    let cmd = format!("/bin/sh '{}'", script_path.to_string_lossy());
    let out = run_macos_admin_shell(&cmd);
    let _ = std::fs::remove_file(&uapi_path);
    let stdout = out?;
    let pid = stdout
        .lines()
        .last()
        .and_then(|l| l.trim().parse::<u32>().ok())
        .or_else(|| {
            std::fs::read_to_string(&pid_path)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        })
        .unwrap_or(0);

    Ok((iface, pid))
}

#[cfg(target_os = "macos")]
fn stop_scoped_tunnel_macos(iface: &str, pid: Option<u32>, id: Uuid) -> Result<()> {
    let short_id = &id.simple().to_string()[..8];
    let kill_part = pid
        .filter(|&p| p > 1)
        .map(|p| format!("kill {p} >/dev/null 2>&1 || true; "))
        .unwrap_or_default();
    let cmd = format!(
        "route -n delete -net 0.0.0.0/0 -ifscope {iface} >/dev/null 2>&1 || true; \
         route -n delete -inet6 ::/0 -ifscope {iface} >/dev/null 2>&1 || true; \
         {kill_part}\
         rm -f /var/run/amneziawg/{iface}.sock /var/run/wireguard/{iface}.sock; \
         rm -rf /tmp/mord-tun-{short_id}"
    );
    run_macos_admin_shell(&cmd)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_macos_admin_shell(shell_cmd: &str) -> Result<String> {
    let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let out = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .context("failed to invoke macOS administrator prompt (`osascript`)")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "{}",
            if err.is_empty() {
                "macOS administrator authorization cancelled or failed".to_string()
            } else {
                err
            }
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(target_os = "linux")]
fn start_scoped_wg_linux(
    tunnel_id: Uuid,
    wg: &WgTunnelConfig,
    wg_bin: &Path,
    uapi: &str,
) -> Result<(String, u32)> {
    use std::os::unix::fs::PermissionsExt;

    let short_id = &tunnel_id.simple().to_string()[..6];
    let iface = format!("mordwg{short_id}");
    let table = 52000 + (tunnel_id.as_u128() % 900) as u32;
    let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short_id}"));
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

    let uapi_path = run_dir.join("uapi.txt");
    let script_path = run_dir.join("up.sh");
    std::fs::write(&uapi_path, uapi)?;
    std::fs::set_permissions(&uapi_path, std::fs::Permissions::from_mode(0o600))?;

    let (ipv4, plen4) = wg
        .primary_ipv4()
        .context("tunnel .conf must include an IPv4 Address")?;
    let mtu = wg.mtu.unwrap_or(1220);
    let wg_bin_s = wg_bin.to_string_lossy();
    let uapi_s = uapi_path.to_string_lossy();
    let log_s = run_dir.join("daemon.log").to_string_lossy().into_owned();

    let bringup_block = if let Some(mord_cli) = detect_mord_cli_helper() {
        let cli_s = mord_cli.to_string_lossy();
        format!(
            "DAEMON_PID=$(\"{cli_s}\" internal-wg-up --wg-bin \"{wg_bin_s}\" --iface \"{iface}\" --uapi \"{uapi_s}\" --log \"{log_s}\")"
        )
    } else {
        format!(
            r#"LOG_LEVEL=verbose nohup "{wg_bin_s}" -f "{iface}" </dev/null >"{log_s}" 2>&1 &
DAEMON_PID=$!
SOCK=""
for _ in $(seq 1 40); do
  for d in /var/run/amneziawg /run/amneziawg /var/run/wireguard /run/wireguard; do
    if [ -S "$d/{iface}.sock" ]; then SOCK="$d/{iface}.sock"; break 2; fi
  done
  sleep 0.1
done
python3 - "$SOCK" "{uapi_s}" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(open(sys.argv[2], "rb").read())
resp = s.recv(4096).decode("utf-8", "replace")
s.close()
assert "errno=0" in resp, resp
PY
rm -f "{uapi_s}""#
        )
    };

    let script = format!(
        r#"#!/bin/sh
set -eu
mkdir -p /var/run/amneziawg /var/run/wireguard
{bringup_block}
ip addr add {ipv4}/{plen4} dev {iface}
ip link set dev {iface} mtu {mtu} up
echo 2 > "/proc/sys/net/ipv4/conf/{iface}/rp_filter" 2>/dev/null || true
ip route replace default dev {iface} table {table}
echo "$DAEMON_PID"
"#
    );
    std::fs::write(&script_path, script)?;
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))?;

    let out = run_linux_admin_script(&script_path)?;
    let pid = out
        .lines()
        .last()
        .and_then(|l| l.trim().parse::<u32>().ok())
        .unwrap_or(0);
    Ok((iface, pid))
}

#[cfg(target_os = "linux")]
fn stop_scoped_tunnel_linux(iface: &str, pid: Option<u32>, id: Uuid) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let short6 = &id.simple().to_string()[..6];
    let short8 = &id.simple().to_string()[..8];
    let wg_table = 52000 + (id.as_u128() % 900) as u32;
    let ovpn_table = 53000 + (id.as_u128() % 900) as u32;
    let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short8}"));
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

    let down_path = run_dir.join("down.sh");
    let kill_part = pid
        .filter(|&p| p > 1)
        .map(|p| format!("kill {p} 2>/dev/null || true\n"))
        .unwrap_or_default();
    let script = format!(
        "#!/bin/sh\nset -u\nip route flush table {wg_table} 2>/dev/null || true\nip route flush table {ovpn_table} 2>/dev/null || true\nip link delete dev {iface} 2>/dev/null || true\n{kill_part}rm -f /var/run/amneziawg/{iface}.sock /var/run/wireguard/{iface}.sock\nrm -rf /tmp/mord-tun-{short6} /tmp/mord-tun-{short8}\n"
    );
    std::fs::write(&down_path, script)?;
    std::fs::set_permissions(&down_path, std::fs::Permissions::from_mode(0o700))?;

    run_linux_admin_script(&down_path)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn detect_linux_polkit_helper() -> Option<PathBuf> {
    for candidate in [
        "/usr/lib/mord/mord-tunnel-exec",
        "/usr/local/lib/mord/mord-tunnel-exec",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn run_linux_admin_script(script_path: &Path) -> Result<String> {
    let script_s = script_path.to_string_lossy().into_owned();
    let out = if let Some(helper) = detect_linux_polkit_helper() {
        Command::new("pkexec")
            .arg(&helper)
            .arg(&script_s)
            .output()
            .context("failed to execute `pkexec` with Polkit helper")?
    } else {
        Command::new("pkexec")
            .args(["/bin/sh", &script_s])
            .output()
            .context("failed to execute `pkexec`")?
    };
    if !out.status.success() {
        bail!(
            "pkexec failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}
