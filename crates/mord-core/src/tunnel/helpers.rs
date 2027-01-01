//! Discovery, bundled lookup, lazy on-demand provisioning, and pure-Rust UAPI bring-up
//! for the `amneziawg-go` tunnel helper binary.
//!
//! Lookup priority:
//! 1. **App-bundled helper** (`Mord.app/Contents/Helpers/amneziawg-go` on macOS,
//!    `bin/amneziawg-go` or `/usr/local/lib/mord/amneziawg-go` on Linux) — works 100% offline.
//! 2. **Mord managed lazy-download cache** (`~/Library/Application Support/io.mord.Mord/bin/`
//!    on macOS, `~/.local/share/mord/bin/` on Linux, overridable via `MORD_HELPERS_DIR`).
//! 3. **System / third-party install** (`AmneziaVPN.app`, Homebrew, `/usr/local/bin`, `PATH`).
//! 4. **Lazy on-demand provisioning** via `ensure_wg_binary()` — downloads the matching
//!    `amneziawg-go-<os>-<arch>` asset + `.sha256` from Mord GitHub Releases (or builds via
//!    local `go` if installed) into the managed cache directory.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::vpn::VpnProvider;

const DEFAULT_RELEASE_BASE_URL: &str =
    "https://github.com/npatsakula/mord/releases/latest/download";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelHelperSource {
    /// Bundled directly inside Mord.app or the Linux release package.
    Bundled,
    /// Lazily downloaded/installed into Mord's managed helper cache directory.
    ManagedCache,
    /// Found in an existing system or third-party installation (e.g. AmneziaVPN.app / Homebrew).
    SystemInstalled,
    /// Not yet installed; will be downloaded lazily on first tunnel connect or via Setup.
    Missing,
}

impl TunnelHelperSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bundled => "Bundled",
            Self::ManagedCache => "Managed Cache",
            Self::SystemInstalled => "System Installed",
            Self::Missing => "Not Installed (Lazy Download)",
        }
    }
}

/// Diagnostic status of the `amneziawg-go` / `wireguard-go` tunnel engine helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHelperStatus {
    pub available: bool,
    pub source: TunnelHelperSource,
    pub binary_name: String,
    pub path: Option<PathBuf>,
    pub managed_dir: PathBuf,
    pub asset_name: String,
}

/// Deterministic managed directory where Mord lazily caches helper binaries (`amneziawg-go`).
///
/// Overridable via `MORD_HELPERS_DIR`.
pub fn managed_helpers_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("MORD_HELPERS_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom.trim());
    }
    if let Some(dirs) = ProjectDirs::from("io", "mord", "Mord") {
        return dirs.data_local_dir().join("bin");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/mord/bin");
    }
    PathBuf::from("/tmp/mord-helpers")
}

/// Canonical release asset filename for the current `(OS, ARCH)` pair.
pub fn amneziawg_asset_name() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    };
    format!("amneziawg-go-{os}-{arch}")
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn bundled_helper_candidates(names: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    // AppImage runtime (`$APPDIR/usr/lib/mord/<name>` and `$APPDIR/usr/bin/<name>`)
    if let Ok(appdir) = std::env::var("APPDIR")
        && !appdir.trim().is_empty()
    {
        let base = PathBuf::from(appdir.trim());
        for name in names {
            out.push(base.join("usr/lib/mord").join(name));
            out.push(base.join("usr/bin").join(name));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for name in names {
            // macOS Mord.app/Contents/MacOS/Mord -> ../Helpers/<name>
            out.push(exe_dir.join("../Helpers").join(name));
            // Sibling binary (e.g. Mord.app/Contents/Helpers/mord or Linux tarball bin/)
            out.push(exe_dir.join(name));
            // Linux FHS layout: /usr/local/bin/mord -> ../lib/mord/<name>
            out.push(exe_dir.join("../lib/mord").join(name));
        }
    }
    for name in names {
        out.push(PathBuf::from("/usr/local/lib/mord").join(name));
        out.push(PathBuf::from("/usr/lib/mord").join(name));
    }
    out
}

/// Locate Mord's companion `mord` CLI binary (used to execute privileged UAPI socket setup
/// without requiring `python3` to be installed on the user's machine).
pub fn detect_mord_cli_helper() -> Option<PathBuf> {
    if let Ok(appdir) = std::env::var("APPDIR")
        && !appdir.trim().is_empty()
    {
        let candidate = PathBuf::from(appdir.trim()).join("usr/bin/mord");
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if exe.file_name().and_then(|n| n.to_str()) == Some("mord") && is_executable_file(&exe) {
            return Some(exe);
        }
        if let Some(exe_dir) = exe.parent() {
            for rel in ["../Helpers/mord", "mord"] {
                let candidate = exe_dir.join(rel);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    for path in [
        "/Applications/Mord.app/Contents/Helpers/mord",
        "/usr/local/bin/mord",
        "/usr/bin/mord",
    ] {
        let p = PathBuf::from(path);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    None
}

/// Inspect where `amneziawg-go` (preferred — supports both AmneziaWG and WireGuard)
/// or `wireguard-go` is currently resolved from.
pub fn detect_wg_binary_with_source(provider: VpnProvider) -> TunnelHelperStatus {
    let managed_dir = managed_helpers_dir();
    let asset_name = amneziawg_asset_name();
    let names: &[&str] = if provider == VpnProvider::Amnezia {
        &["amneziawg-go"]
    } else {
        &["amneziawg-go", "wireguard-go"]
    };

    // 1. App-bundled helpers (highest priority — offline, version-matched)
    for path in bundled_helper_candidates(names) {
        if is_executable_file(&path) {
            let binary_name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "amneziawg-go".into());
            return TunnelHelperStatus {
                available: true,
                source: TunnelHelperSource::Bundled,
                binary_name,
                path: Some(path),
                managed_dir,
                asset_name,
            };
        }
    }

    // 2. Mord managed lazy-download cache directory
    for name in names {
        let path = managed_dir.join(name);
        if is_executable_file(&path) {
            return TunnelHelperStatus {
                available: true,
                source: TunnelHelperSource::ManagedCache,
                binary_name: (*name).to_string(),
                path: Some(path),
                managed_dir,
                asset_name,
            };
        }
    }

    // 3. Existing system / third-party installations
    let mut sys_candidates: Vec<PathBuf> = vec![
        PathBuf::from("/Applications/AmneziaVPN.app/Contents/MacOS/amneziawg-go"),
        PathBuf::from("/opt/zerobrew/bin/amneziawg-go"),
        PathBuf::from("/opt/homebrew/bin/amneziawg-go"),
        PathBuf::from("/usr/local/bin/amneziawg-go"),
        PathBuf::from("/usr/bin/amneziawg-go"),
    ];
    if provider != VpnProvider::Amnezia {
        sys_candidates.extend([
            PathBuf::from("/opt/zerobrew/bin/wireguard-go"),
            PathBuf::from("/opt/homebrew/bin/wireguard-go"),
            PathBuf::from("/usr/local/bin/wireguard-go"),
            PathBuf::from("/usr/bin/wireguard-go"),
        ]);
    }
    for path in sys_candidates {
        if is_executable_file(&path) {
            let binary_name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "amneziawg-go".into());
            return TunnelHelperStatus {
                available: true,
                source: TunnelHelperSource::SystemInstalled,
                binary_name,
                path: Some(path),
                managed_dir,
                asset_name,
            };
        }
    }

    for name in names {
        if let Ok(out) = Command::new("which").arg(name).output()
            && out.status.success()
        {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let path = PathBuf::from(&p);
            if !p.is_empty() && is_executable_file(&path) {
                return TunnelHelperStatus {
                    available: true,
                    source: TunnelHelperSource::SystemInstalled,
                    binary_name: (*name).to_string(),
                    path: Some(path),
                    managed_dir,
                    asset_name,
                };
            }
        }
    }

    TunnelHelperStatus {
        available: false,
        source: TunnelHelperSource::Missing,
        binary_name: "amneziawg-go".to_string(),
        path: None,
        managed_dir,
        asset_name,
    }
}

/// Discover an installed or bundled `amneziawg-go` (preferred — supports both AmneziaWG
/// and standard WireGuard) or `wireguard-go` binary.
pub fn detect_wg_binary(provider: VpnProvider) -> Option<PathBuf> {
    detect_wg_binary_with_source(provider).path
}

/// Return a usable `amneziawg-go` / `wireguard-go` binary, lazily downloading/installing
/// `amneziawg-go` into [`managed_helpers_dir()`] if not already bundled or installed.
pub fn ensure_wg_binary(provider: VpnProvider) -> Result<PathBuf> {
    if let Some(existing) = detect_wg_binary(provider) {
        return Ok(existing);
    }
    tracing::info!(
        provider = ?provider,
        dir = %managed_helpers_dir().display(),
        "amneziawg-go not found locally; lazily provisioning into managed helpers directory"
    );
    provision_amneziawg_go()
}

/// Lazily download (in pure Rust via `ureq` + `sha2`, zero `curl`/`shasum` dependency)
/// or locally build via `go` if installed, placing `amneziawg-go` into [`managed_helpers_dir()`].
pub fn provision_amneziawg_go() -> Result<PathBuf> {
    let dir = managed_helpers_dir();
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create managed helpers dir {}", dir.display()))?;

    let target_path = dir.join("amneziawg-go");
    let part_path = dir.join(format!("amneziawg-go.part-{}", std::process::id()));
    let asset = amneziawg_asset_name();

    let base_url = std::env::var("MORD_HELPER_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE_URL.to_string());
    let base_url = base_url.trim_end_matches('/');
    let bin_url = format!("{base_url}/{asset}");
    let sha_url = format!("{bin_url}.sha256");

    // Strategy A: Pure-Rust HTTPS download + streaming SHA-256 verification (zero `curl`!).
    match download_verified_helper(&bin_url, &sha_url, &part_path, &asset) {
        Ok(()) => {
            std::fs::set_permissions(&part_path, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(&part_path, &target_path)?;
            tracing::info!(path = %target_path.display(), "provisioned amneziawg-go from release");
            return Ok(target_path);
        }
        Err(dl_err) => {
            let _ = std::fs::remove_file(&part_path);
            tracing::warn!(url = %bin_url, error = %dl_err, "lazy release download unavailable; checking local Go fallback");
        }
    }

    // Strategy B: Fallback to building `amneziawg-go` locally if Go toolchain is installed.
    if let Ok(go_out) = Command::new("go")
        .args(["install", "github.com/amnezia-vpn/amneziawg-go@latest"])
        .env("GOBIN", &dir)
        .env("CGO_ENABLED", "0")
        .output()
        && go_out.status.success()
        && is_executable_file(&target_path)
    {
        tracing::info!(path = %target_path.display(), "built amneziawg-go locally via Go");
        return Ok(target_path);
    }

    bail!(
        "Could not locate or lazily provision `amneziawg-go` into `{}`.\n\
         Tried downloading `{bin_url}` and local `go install`.\n\
         Install a bundled Mord release DMG/tarball, place `amneziawg-go` in `{}`, or install Go and re-run `mord tunnels setup`.",
        dir.display(),
        dir.display()
    )
}

fn build_http_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(90)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .max_redirects(8)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .build(),
        )
        .build();
    ureq::Agent::new_with_config(config)
}

/// Pure-Rust streaming HTTPS download into `dest_path`, computing SHA-256 on the fly
/// and validating both the native executable header and optional `.sha256` sidecar.
fn download_verified_helper(
    bin_url: &str,
    sha_url: &str,
    dest_path: &Path,
    asset: &str,
) -> Result<()> {
    let agent = build_http_agent();
    let mut resp = agent
        .get(bin_url)
        .header("User-Agent", concat!("mord/", env!("CARGO_PKG_VERSION")))
        .call()
        .with_context(|| format!("HTTP GET `{bin_url}` failed"))?;

    let mut reader = resp.body_mut().as_reader();
    let mut out_file = std::fs::File::create(dest_path)
        .with_context(|| format!("failed to create {}", dest_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut total_bytes: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out_file.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total_bytes += n as u64;
    }
    out_file.flush()?;
    drop(out_file);

    if total_bytes < 4 || !is_valid_native_executable(dest_path) {
        bail!(
            "downloaded `{bin_url}` ({total_bytes} bytes) is not a valid native executable for {}",
            std::env::consts::OS
        );
    }

    let actual_hex = hex::encode(hasher.finalize());

    // Verify SHA-256 digest when accompanying `.sha256` file is published.
    if let Ok(mut sha_resp) = agent
        .get(sha_url)
        .header("User-Agent", concat!("mord/", env!("CARGO_PKG_VERSION")))
        .call()
        && let Ok(expected_raw) = sha_resp.body_mut().read_to_string()
        && let Some(expected_hex) = parse_sha256_hex(&expected_raw)
        && !actual_hex.eq_ignore_ascii_case(&expected_hex)
    {
        bail!(
            "SHA-256 verification failed for `{asset}` (expected {expected_hex}, got {actual_hex})"
        );
    }

    Ok(())
}

/// Check that a downloaded binary starts with valid Mach-O (macOS) or ELF (Linux) magic bytes.
pub fn is_valid_native_executable(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    is_valid_executable_magic(magic, std::env::consts::OS)
}

fn is_valid_executable_magic(magic: [u8; 4], os: &str) -> bool {
    match os {
        "macos" => matches!(
            magic,
            [0xCF, 0xFA, 0xED, 0xFE] // MH_MAGIC_64 (little-endian)
                | [0xFE, 0xED, 0xFA, 0xCF] // MH_CIGAM_64
                | [0xCA, 0xFE, 0xBA, 0xBE] // FAT_MAGIC (universal)
                | [0xBE, 0xBA, 0xFE, 0xCA] // FAT_CIGAM
        ),
        "linux" => magic == [0x7F, b'E', b'L', b'F'],
        _ => true,
    }
}

fn parse_sha256_hex(raw: &str) -> Option<String> {
    let first = raw.split_whitespace().next()?;
    if first.len() == 64 && first.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(first.to_ascii_lowercase())
    } else {
        None
    }
}

/// Pure-Rust replacement for the `python3` snippets in tunnel bring-up scripts:
/// 1. Spawns `wg_bin -f <iface>` detached in its own session (`setsid`) logging to `log_path`.
/// 2. Waits up to 5 seconds for the UAPI Unix domain socket to appear.
/// 3. Streams `uapi_path` over the Unix socket and verifies `errno=0`.
/// 4. Deletes `uapi_path` and returns the background daemon PID.
pub fn run_uapi_tunnel_bringup(
    wg_bin: &Path,
    iface: &str,
    uapi_path: &Path,
    log_path: &Path,
) -> Result<u32> {
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
        .with_context(|| format!("failed to open tunnel log {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(wg_bin);
    cmd.args(["-f", iface])
        .env("LOG_LEVEL", "verbose")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{}` -f {iface}", wg_bin.display()))?;
    let daemon_pid = child.id();

    let sock_candidates = [
        PathBuf::from(format!("/var/run/amneziawg/{iface}.sock")),
        PathBuf::from(format!("/run/amneziawg/{iface}.sock")),
        PathBuf::from(format!("/var/run/wireguard/{iface}.sock")),
        PathBuf::from(format!("/run/wireguard/{iface}.sock")),
    ];

    let mut found_sock = None;
    for _ in 0..50 {
        if let Some(p) = sock_candidates.iter().find(|p| p.exists()) {
            found_sock = Some(p.clone());
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            let tail = std::fs::read_to_string(log_path).unwrap_or_default();
            bail!(
                "tunnel daemon exited early ({status}) before creating UAPI socket for {iface}: {}",
                tail.trim()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let sock_path = match found_sock {
        Some(p) => p,
        None => {
            let _ = child.kill();
            let _ = std::fs::remove_file(uapi_path);
            let tail = std::fs::read_to_string(log_path).unwrap_or_default();
            bail!(
                "Timed out waiting for WireGuard UAPI socket for {iface}: {}",
                tail.trim()
            );
        }
    };

    if let Err(err) = apply_uapi_over_unix_socket(&sock_path, uapi_path) {
        let _ = child.kill();
        let _ = std::fs::remove_file(uapi_path);
        return Err(err);
    }

    let _ = std::fs::remove_file(uapi_path);
    Ok(daemon_pid)
}

/// Send a WireGuard / AmneziaWG UAPI `set=1` payload over a Unix domain socket and assert `errno=0`.
pub fn apply_uapi_over_unix_socket(sock_path: &Path, uapi_path: &Path) -> Result<()> {
    let payload = std::fs::read(uapi_path)
        .with_context(|| format!("failed to read UAPI config {}", uapi_path.display()))?;
    let mut stream = UnixStream::connect(sock_path)
        .with_context(|| format!("failed to connect to UAPI socket {}", sock_path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
        if resp.windows(2).any(|w| w == b"\n\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&resp).trim().to_string();
    if !text.contains("errno=0") {
        bail!("UAPI config rejected by tunnel daemon: {text}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn test_executable_magic_and_sha256_parsing() {
        assert!(is_valid_executable_magic([0xCF, 0xFA, 0xED, 0xFE], "macos"));
        assert!(is_valid_executable_magic([0xCA, 0xFE, 0xBA, 0xBE], "macos"));
        assert!(!is_valid_executable_magic(*b"<!DO", "macos"));
        assert!(is_valid_executable_magic([0x7F, b'E', b'L', b'F'], "linux"));
        assert!(!is_valid_executable_magic([0xCF, 0xFA, 0xED, 0xFE], "linux"));

        let sample = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  amneziawg-go-darwin-arm64\n";
        assert_eq!(
            parse_sha256_hex(sample).as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(parse_sha256_hex("not-a-hash"), None);
    }

    #[test]
    fn test_apply_uapi_over_unix_socket_roundtrip() {
        let dir = PathBuf::from(format!("/tmp/mord-uapi-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sock_path = dir.join("uapi.sock");
        let uapi_path = dir.join("cfg.uapi");
        std::fs::write(&uapi_path, "set=1\nprivate_key=00\n\n").unwrap();

        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 128];
            let n = conn.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("set=1"));
            conn.write_all(b"errno=0\n\n").unwrap();
        });

        apply_uapi_over_unix_socket(&sock_path, &uapi_path).unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pure_rust_download_and_sha256_verification() {
        use std::net::TcpListener;

        let mut payload: Vec<u8> = if cfg!(target_os = "macos") {
            vec![0xCF, 0xFA, 0xED, 0xFE]
        } else {
            vec![0x7F, b'E', b'L', b'F']
        };
        payload.extend_from_slice(b"mord-test-binary-body-1234567890");
        let good_sha = hex::encode(Sha256::digest(&payload));
        let bad_sha = "0".repeat(64);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload_srv = payload.clone();
        let good_sha_srv = good_sha.clone();
        let bad_sha_srv = bad_sha.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap();
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                let body: Vec<u8> = match path {
                    "/bin" => payload_srv.clone(),
                    "/good.sha256" => format!("{good_sha_srv}  bin\n").into_bytes(),
                    "/bad.sha256" => format!("{bad_sha_srv}  bin\n").into_bytes(),
                    _ => b"not found".to_vec(),
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });

        let dir = PathBuf::from(format!("/tmp/mord-dl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("amneziawg-go.part");

        // 1. Valid binary + matching SHA-256 succeeds
        download_verified_helper(
            &format!("http://127.0.0.1:{port}/bin"),
            &format!("http://127.0.0.1:{port}/good.sha256"),
            &dest,
            "amneziawg-go",
        )
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), payload);

        // 2. Mismatched SHA-256 must fail closed
        let err = download_verified_helper(
            &format!("http://127.0.0.1:{port}/bin"),
            &format!("http://127.0.0.1:{port}/bad.sha256"),
            &dest,
            "amneziawg-go",
        )
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256 verification failed"));

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
