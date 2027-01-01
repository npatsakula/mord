//! OS-specific bring-up, tear-down, and scoped route installation for Mord-managed tunnels.

use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use uuid::Uuid;

use crate::tunnel::helpers::{detect_mord_cli_helper, ensure_wg_binary};

use super::ManagedTunnel;
use super::conf::build_uapi_config;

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

/// Bring up a Mord-managed scoped AmneziaWG / WireGuard tunnel that **never** hijacks
/// the OS default route or system DNS. Returns `(interface_name, daemon_pid)`.
///
/// Automatically resolves bundled `amneziawg-go`, managed cache, system install, or lazily
/// provisions `amneziawg-go` into Mord's managed helper directory when missing.
pub fn start_scoped_tunnel(tunnel: &ManagedTunnel) -> Result<(String, u32)> {
    let wg_bin = ensure_wg_binary(tunnel.provider)?;

    let resolved_ep = resolve_endpoint_literal(&tunnel.config.peer_endpoint)?;
    let uapi = build_uapi_config(&tunnel.config, &resolved_ep, tunnel.force_full_allowed_ips)?;

    #[cfg(target_os = "macos")]
    {
        start_scoped_tunnel_macos(tunnel, &wg_bin, &uapi)
    }

    #[cfg(target_os = "linux")]
    {
        start_scoped_tunnel_linux(tunnel, &wg_bin, &uapi)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (wg_bin, uapi);
        bail!("Scoped tunnels are only supported on macOS and Linux")
    }
}

/// Tear down a Mord-managed scoped AmneziaWG / WireGuard tunnel cleanly.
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
        let script = format!("#!/bin/sh\nset -eu\nip route replace default dev {iface} table {table}\n");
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
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("invalid interface name `{iface}`");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn pick_free_macos_utun() -> Result<String> {
    // Prefer `utun20..utun30` first because AmneziaVPN's `amn.200.allowVPN.conf` whitelists `utun0..utun30`.
    for n in 20..60u32 {
        let name = format!("utun{n}");
        let c = std::ffi::CString::new(name.as_str())?;
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx == 0 {
            return Ok(name);
        }
    }
    bail!("no free utun20..utun59 interface slots available")
}

#[cfg(target_os = "macos")]
fn start_scoped_tunnel_macos(
    tunnel: &ManagedTunnel,
    wg_bin: &Path,
    uapi: &str,
) -> Result<(String, u32)> {
    use std::os::unix::fs::PermissionsExt;

    let iface = pick_free_macos_utun()?;
    let short_id = &tunnel.id.simple().to_string()[..8];
    let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short_id}"));
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

    let uapi_path = run_dir.join("uapi.txt");
    let pid_path = run_dir.join("pid");
    let script_path = run_dir.join("up.sh");

    std::fs::write(&uapi_path, uapi)?;
    std::fs::set_permissions(&uapi_path, std::fs::Permissions::from_mode(0o600))?;

    let (ipv4, _plen4) = tunnel
        .config
        .primary_ipv4()
        .context("tunnel .conf must include an IPv4 Address")?;
    let default_mtu = if tunnel.config.primary_ipv6().is_some() {
        1280
    } else {
        1220
    };
    let mtu = tunnel.config.mtu.unwrap_or(default_mtu);
    let ipv6_setup = if let Some((ipv6, plen6)) = tunnel.config.primary_ipv6() {
        format!(
            "ifconfig {iface} inet6 {ipv6} prefixlen {plen6} up\n\
             route -n add -inet6 ::/0 -interface {iface} -ifscope {iface} >/dev/null 2>&1 || true\n"
        )
    } else {
        String::new()
    };

    let wg_bin_s = wg_bin.to_string_lossy();
    let cloned_bin_s = run_dir.join("mord-wg-tun").to_string_lossy().into_owned();
    let uapi_s = uapi_path.to_string_lossy();
    let pid_s = pid_path.to_string_lossy();
    let log_s = run_dir.join("daemon.log").to_string_lossy().into_owned();

    // Prefer Mord's own bundled Rust `mord internal-wg-up` helper (zero Python dependency!).
    let bringup_block = if let Some(mord_cli) = detect_mord_cli_helper() {
        let cli_s = mord_cli.to_string_lossy();
        format!(
            "DAEMON_PID=$(\"{cli_s}\" internal-wg-up --wg-bin \"{cloned_bin_s}\" --iface \"{iface}\" --uapi \"{uapi_s}\" --log \"{log_s}\")\n\
             echo \"$DAEMON_PID\" > \"{pid_s}\""
        )
    } else {
        format!(
            r#"LOG_LEVEL=verbose nohup "{cloned_bin_s}" -f "{iface}" </dev/null >"{log_s}" 2>&1 &
DAEMON_PID=$!
echo "$DAEMON_PID" > "{pid_s}"
SOCK=""
for _ in $(seq 1 50); do
  if [ -S "/var/run/amneziawg/{iface}.sock" ]; then SOCK="/var/run/amneziawg/{iface}.sock"; break; fi
  if [ -S "/var/run/wireguard/{iface}.sock" ]; then SOCK="/var/run/wireguard/{iface}.sock"; break; fi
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
fn start_scoped_tunnel_linux(
    tunnel: &ManagedTunnel,
    wg_bin: &Path,
    uapi: &str,
) -> Result<(String, u32)> {
    use std::os::unix::fs::PermissionsExt;

    let short_id = &tunnel.id.simple().to_string()[..6];
    let iface = format!("mordwg{short_id}");
    let table = 52000 + (tunnel.id.as_u128() % 900) as u32;
    let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short_id}"));
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

    let uapi_path = run_dir.join("uapi.txt");
    let script_path = run_dir.join("up.sh");
    std::fs::write(&uapi_path, uapi)?;
    std::fs::set_permissions(&uapi_path, std::fs::Permissions::from_mode(0o600))?;

    let (ipv4, plen4) = tunnel
        .config
        .primary_ipv4()
        .context("tunnel .conf must include an IPv4 Address")?;
    let mtu = tunnel.config.mtu.unwrap_or(1220);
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

    let short_id = &id.simple().to_string()[..6];
    let run_dir = PathBuf::from(format!("/tmp/mord-tun-{short_id}"));
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;

    let down_path = run_dir.join("down.sh");
    let kill_part = pid
        .filter(|&p| p > 1)
        .map(|p| format!("kill {p} 2>/dev/null || true\n"))
        .unwrap_or_default();
    let script = format!(
        "#!/bin/sh\nset -u\nip link delete dev {iface} 2>/dev/null || true\n{kill_part}rm -f /var/run/amneziawg/{iface}.sock /var/run/wireguard/{iface}.sock\nrm -rf /tmp/mord-tun-{short_id}\n"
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
