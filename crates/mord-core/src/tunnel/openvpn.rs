//! OpenVPN (`.ovpn`) configuration parser, security sanitizer, and binary discovery
//! for Mord-managed strictly interface-scoped OpenVPN tunnels (`--route-noexec`).

use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::tunnel::helpers::{TunnelHelperSource, TunnelHelperStatus, managed_helpers_dir};

/// Parsed OpenVPN `.ovpn` configuration stored inside a `ManagedTunnel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVpnTunnelConfig {
    /// Raw `.ovpn` file contents (including inline `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, etc.).
    pub raw_config: String,
    /// Parsed `remote <host> [port] [proto]` endpoints (e.g. `vpn.corp.com:1194`).
    #[serde(default)]
    pub remotes: Vec<String>,
    /// Transport protocol (`udp`, `tcp`, `udp4`, `tcp4`, etc.).
    #[serde(default = "default_proto")]
    pub proto: String,
    /// Tunnel device type (`tun` or `tap`).
    #[serde(default = "default_dev_type")]
    pub dev_type: String,
    /// Cipher / `data-ciphers` summary if declared in the profile.
    #[serde(default)]
    pub cipher: Option<String>,
    /// True if the `.ovpn` profile specifies `auth-user-pass`.
    #[serde(default)]
    pub auth_user_pass_required: bool,
    /// Optional username for `auth-user-pass`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional password for `auth-user-pass`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Any static `dhcp-option DNS <ip>` declared directly in the `.ovpn`.
    #[serde(default)]
    pub static_dns: Vec<IpAddr>,
    /// Any static `dhcp-option DOMAIN <dom>` declared directly in the `.ovpn`.
    #[serde(default)]
    pub static_domains: Vec<String>,
    #[serde(default)]
    pub has_inline_ca: bool,
    #[serde(default)]
    pub has_inline_cert: bool,
    #[serde(default)]
    pub has_inline_key: bool,
    #[serde(default)]
    pub has_inline_tls_auth: bool,
    /// True if the `.ovpn` contains `redirect-gateway` (which Mord safely overrides via `--route-noexec`).
    #[serde(default)]
    pub redirect_gateway_present: bool,
}

fn default_proto() -> String {
    "udp".into()
}

fn default_dev_type() -> String {
    "tun".into()
}

impl OpenVpnTunnelConfig {
    pub fn primary_endpoint(&self) -> String {
        let base = self
            .remotes
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown-remote".into());
        format!("{base} ({})", self.proto.to_ascii_uppercase())
    }

    pub fn inline_certs_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.has_inline_ca {
            parts.push("CA");
        }
        if self.has_inline_cert {
            parts.push("Cert");
        }
        if self.has_inline_key {
            parts.push("Key");
        }
        if self.has_inline_tls_auth {
            parts.push("TLS-Auth/Crypt");
        }
        if parts.is_empty() {
            "External / Credential Auth".into()
        } else {
            format!("Inline ({})", parts.join(", "))
        }
    }
}

/// Returns true if the configuration text looks like an OpenVPN `.ovpn` profile
/// rather than a WireGuard / AmneziaWG INI `[Interface]` / `[Peer]` file.
pub fn looks_like_ovpn(text: &str) -> bool {
    let mut has_wg_section = false;
    let mut ovpn_signals = 0u32;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") || line.eq_ignore_ascii_case("[Peer]") {
            has_wg_section = true;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("remote ")
            || lower == "client"
            || lower.starts_with("dev tun")
            || lower.starts_with("dev tap")
            || lower.starts_with("dev-type ")
            || lower.starts_with("proto ")
            || lower.starts_with("<ca>")
            || lower.starts_with("<tls-auth>")
            || lower.starts_with("<tls-crypt>")
            || lower.starts_with("auth-user-pass")
            || lower.starts_with("remote-cert-tls")
        {
            ovpn_signals += 1;
        }
    }

    !has_wg_section && ovpn_signals >= 1
}

/// Parse and validate an OpenVPN `.ovpn` configuration file.
pub fn parse_ovpn_conf(text: &str) -> Result<OpenVpnTunnelConfig> {
    if text.trim().is_empty() {
        bail!("OpenVPN configuration is empty");
    }

    let mut remotes = Vec::new();
    let mut proto = String::new();
    let mut dev_type = String::new();
    let mut cipher: Option<String> = None;
    let mut auth_user_pass_required = false;
    let mut static_dns: Vec<IpAddr> = Vec::new();
    let mut static_domains: Vec<String> = Vec::new();
    let mut has_inline_ca = false;
    let mut has_inline_cert = false;
    let mut has_inline_key = false;
    let mut has_inline_tls_auth = false;
    let mut redirect_gateway_present = false;

    let mut in_inline_block: Option<String> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Track inline PEM/key blocks (`<ca>...</ca>`, `<cert>...</cert>`, etc.)
        if let Some(ref tag) = in_inline_block {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_inline_block = None;
            }
            continue;
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let tag = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            match tag.as_str() {
                "ca" => has_inline_ca = true,
                "cert" => has_inline_cert = true,
                "key" => has_inline_key = true,
                "tls-auth" | "tls-crypt" | "tls-crypt-v2" => has_inline_tls_auth = true,
                _ => {}
            }
            in_inline_block = Some(tag);
            continue;
        }

        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        let tokens = split_ovpn_tokens(trimmed);
        let Some(directive) = tokens.first().map(|s| s.to_ascii_lowercase()) else {
            continue;
        };

        match directive.as_str() {
            "remote" => {
                if let Some(host) = tokens.get(1) {
                    let port = tokens.get(2).map(String::as_str).unwrap_or("1194");
                    if let Some(p) = tokens.get(3)
                        && proto.is_empty()
                    {
                        proto = p.to_ascii_lowercase();
                    }
                    remotes.push(format!("{host}:{port}"));
                }
            }
            "proto" => {
                if let Some(p) = tokens.get(1) {
                    proto = p.to_ascii_lowercase();
                }
            }
            "dev" => {
                if let Some(d) = tokens.get(1) {
                    let dl = d.to_ascii_lowercase();
                    if dl.starts_with("tap") {
                        dev_type = "tap".into();
                    } else if dl.starts_with("tun") || dl.starts_with("utun") {
                        dev_type = "tun".into();
                    }
                }
            }
            "dev-type" => {
                if let Some(d) = tokens.get(1) {
                    dev_type = d.to_ascii_lowercase();
                }
            }
            "data-ciphers" => {
                if let Some(c) = tokens.get(1) {
                    cipher = Some(c.clone());
                }
            }
            "cipher" => {
                if cipher.is_none()
                    && let Some(c) = tokens.get(1)
                {
                    cipher = Some(c.clone());
                }
            }
            "auth-user-pass" => {
                auth_user_pass_required = true;
            }
            "redirect-gateway" | "redirect-private" => {
                redirect_gateway_present = true;
            }
            "dhcp-option" => {
                if let (Some(kind), Some(val)) = (tokens.get(1), tokens.get(2)) {
                    if kind.eq_ignore_ascii_case("dns")
                        && let Ok(ip) = val.parse::<IpAddr>()
                        && !static_dns.contains(&ip)
                    {
                        static_dns.push(ip);
                    } else if (kind.eq_ignore_ascii_case("domain")
                        || kind.eq_ignore_ascii_case("domain-search"))
                        && !static_domains.iter().any(|d| d.eq_ignore_ascii_case(val))
                    {
                        static_domains.push(val.clone());
                    }
                }
            }
            _ => {}
        }
    }

    if in_inline_block.is_some() {
        bail!("Unclosed inline `<...>` block in .ovpn file");
    }
    if remotes.is_empty() {
        bail!("Missing `remote <host> [port]` directive in OpenVPN .ovpn file");
    }
    if dev_type == "tap" {
        bail!("OpenVPN `dev tap` (Layer 2) is not supported for scoped routing; use a `dev tun` (Layer 3) profile");
    }

    if proto.is_empty() {
        proto = "udp".into();
    }
    if dev_type.is_empty() {
        dev_type = "tun".into();
    }

    Ok(OpenVpnTunnelConfig {
        raw_config: text.to_string(),
        remotes,
        proto,
        dev_type,
        cipher,
        auth_user_pass_required,
        username: None,
        password: None,
        static_dns,
        static_domains,
        has_inline_ca,
        has_inline_cert,
        has_inline_key,
        has_inline_tls_auth,
        redirect_gateway_present,
    })
}

/// Produce a hardened, interface-scoped `.ovpn` config ready for `openvpn --route-noexec`:
/// - Strips dangerous script hooks (`up`, `down`, `route-up`, `tls-verify`, `script-security`, etc.)
///   so an imported `.ovpn` can never execute arbitrary shell commands when Mord runs with `--script-security 2`.
/// - Strips `redirect-gateway`, `redirect-private`, `block-outside-dns`, `dev`, `daemon`, `writepid`,
///   `log`, `auth-user-pass` so Mord's own scoped CLI flags control routing and logging cleanly.
pub fn sanitize_ovpn_for_scoped_run(raw_config: &str) -> String {
    let mut out = String::with_capacity(raw_config.len() + 64);
    let mut in_inline_block: Option<String> = None;

    for raw_line in raw_config.lines() {
        let trimmed = raw_line.trim();
        if let Some(ref tag) = in_inline_block {
            out.push_str(raw_line);
            out.push('\n');
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_inline_block = None;
            }
            continue;
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let tag = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            in_inline_block = Some(tag);
            out.push_str(raw_line);
            out.push('\n');
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        let tokens = split_ovpn_tokens(trimmed);
        let Some(directive) = tokens.first().map(|s| s.to_ascii_lowercase()) else {
            continue;
        };

        let strip = matches!(
            directive.as_str(),
            "up" | "down"
                | "route-up"
                | "route-pre-down"
                | "ipchange"
                | "client-connect"
                | "client-disconnect"
                | "tls-verify"
                | "learn-address"
                | "auth-user-pass-verify"
                | "script-security"
                | "redirect-gateway"
                | "redirect-private"
                | "block-outside-dns"
                | "dev"
                | "dev-node"
                | "dev-type"
                | "daemon"
                | "writepid"
                | "log"
                | "log-append"
                | "auth-user-pass"
        ) || (directive == "setenv"
            && tokens
                .get(2)
                .is_some_and(|v| v.eq_ignore_ascii_case("block-outside-dns")));

        if !strip {
            out.push_str(raw_line);
            out.push('\n');
        }
    }

    out
}

fn split_ovpn_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match in_quote {
            Some(q) if c == q => in_quote = None,
            Some(_) if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => in_quote = Some(c),
            None if c == '#' || c == ';' => break,
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

/// Inspect where the `openvpn` client binary is installed (bundled, managed cache, Homebrew,
/// Tunnelblick on macOS, or system `/usr/sbin/openvpn` / `PATH`).
pub fn detect_openvpn_binary_with_source() -> TunnelHelperStatus {
    let managed_dir = managed_helpers_dir();
    let asset_name = "openvpn".to_string();

    // 1. Bundled inside AppImage / Mord.app / Linux package
    let mut bundled = Vec::new();
    if let Ok(appdir) = std::env::var("APPDIR")
        && !appdir.trim().is_empty()
    {
        let base = PathBuf::from(appdir.trim());
        bundled.push(base.join("usr/lib/mord/openvpn"));
        bundled.push(base.join("usr/bin/openvpn"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        bundled.push(dir.join("../Helpers/openvpn"));
        bundled.push(dir.join("openvpn"));
        bundled.push(dir.join("../lib/mord/openvpn"));
    }
    bundled.push(PathBuf::from("/usr/local/lib/mord/openvpn"));
    bundled.push(PathBuf::from("/usr/lib/mord/openvpn"));
    for cand in bundled {
        if is_executable_file(&cand) {
            return TunnelHelperStatus {
                available: true,
                source: TunnelHelperSource::Bundled,
                binary_name: "openvpn".into(),
                path: Some(cand),
                managed_dir,
                asset_name,
            };
        }
    }

    // 2. Managed helper cache
    let cached = managed_dir.join("openvpn");
    if is_executable_file(&cached) {
        return TunnelHelperStatus {
            available: true,
            source: TunnelHelperSource::ManagedCache,
            binary_name: "openvpn".into(),
            path: Some(cached),
            managed_dir,
            asset_name,
        };
    }

    // 3. System & third-party locations (Homebrew, Tunnelblick, Linux standard sbin/bin, PATH)
    let mut sys_candidates: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/sbin/openvpn"),
        PathBuf::from("/opt/homebrew/bin/openvpn"),
        PathBuf::from("/usr/local/sbin/openvpn"),
        PathBuf::from("/usr/local/bin/openvpn"),
        PathBuf::from("/opt/local/sbin/openvpn"),
        PathBuf::from("/usr/sbin/openvpn"),
        PathBuf::from("/usr/bin/openvpn"),
        PathBuf::from("/sbin/openvpn"),
    ];

    // Check Tunnelblick bundled openvpn binaries on macOS (pick newest version)
    let tb_root = Path::new("/Applications/Tunnelblick.app/Contents/Resources/openvpn");
    if let Ok(entries) = std::fs::read_dir(tb_root) {
        let mut tb_bins: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("openvpn"))
            .filter(|p| is_executable_file(p))
            .collect();
        tb_bins.sort();
        tb_bins.reverse();
        sys_candidates.extend(tb_bins);
    }

    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            sys_candidates.push(dir.join("openvpn"));
        }
    }

    for cand in sys_candidates {
        if is_executable_file(&cand) {
            return TunnelHelperStatus {
                available: true,
                source: TunnelHelperSource::SystemInstalled,
                binary_name: "openvpn".into(),
                path: Some(cand),
                managed_dir,
                asset_name,
            };
        }
    }

    TunnelHelperStatus {
        available: false,
        source: TunnelHelperSource::Missing,
        binary_name: "openvpn".into(),
        path: None,
        managed_dir,
        asset_name,
    }
}

pub fn detect_openvpn_binary() -> Option<PathBuf> {
    detect_openvpn_binary_with_source().path
}

/// Platform-appropriate install hint when `openvpn` is not yet present on the host.
pub fn openvpn_install_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "Install OpenVPN via Homebrew (`brew install openvpn`) or Tunnelblick."
    } else {
        "Install OpenVPN via your package manager (`sudo apt install openvpn` or `sudo pacman -S openvpn`)."
    }
}

/// Parse OpenVPN `--up` `ready.env` output (`iface=...\ndns=...\ndomains=...\npid=...`).
pub fn parse_ovpn_ready_output(output: &str) -> (Option<String>, u32, Vec<IpAddr>, Vec<String>) {
    let mut iface = None;
    let mut pid = 0u32;
    let mut dns = Vec::new();
    let mut domains = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("iface=")
            && !v.trim().is_empty()
        {
            iface = Some(v.trim().to_string());
        } else if let Some(v) = trimmed.strip_prefix("pid=")
            && let Ok(p) = v.trim().parse::<u32>()
        {
            pid = p;
        } else if let Some(v) = trimmed.strip_prefix("dns=") {
            for tok in v.split(',') {
                if let Ok(ip) = tok.trim().parse::<IpAddr>()
                    && !dns.contains(&ip)
                {
                    dns.push(ip);
                }
            }
        } else if let Some(v) = trimmed.strip_prefix("domains=") {
            for tok in v.split(',') {
                let d = tok.trim();
                if !d.is_empty() && !domains.iter().any(|x: &String| x.eq_ignore_ascii_case(d)) {
                    domains.push(d.to_string());
                }
            }
        }
    }

    (iface, pid, dns, domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OVPN: &str = r#"
client
dev tun
proto udp
remote vpn.corp.example 1194
remote backup.corp.example 443 tcp
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth-user-pass
redirect-gateway def1 bypass-dhcp
dhcp-option DNS 10.99.0.1
dhcp-option DOMAIN corp.internal
up /etc/openvpn/evil-hook.sh
script-security 2
<ca>
-----BEGIN CERTIFICATE-----
MIIBFAKECA
-----END CERTIFICATE-----
</ca>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
deadbeef
-----END OpenVPN Static key V1-----
</tls-crypt>
"#;

    #[test]
    fn test_looks_like_ovpn_distinguishes_wg_and_ovpn() {
        assert!(looks_like_ovpn(SAMPLE_OVPN));
        assert!(!looks_like_ovpn(
            "[Interface]\nPrivateKey = abc\n[Peer]\nPublicKey = def\nEndpoint = 1.2.3.4:51820\n"
        ));
    }

    #[test]
    fn test_parse_ovpn_extracts_all_metadata() {
        let cfg = parse_ovpn_conf(SAMPLE_OVPN).expect("parse sample ovpn");
        assert_eq!(cfg.remotes, vec!["vpn.corp.example:1194", "backup.corp.example:443"]);
        assert_eq!(cfg.proto, "udp");
        assert_eq!(cfg.dev_type, "tun");
        assert_eq!(
            cfg.cipher.as_deref(),
            Some("AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
        );
        assert!(cfg.auth_user_pass_required);
        assert!(cfg.redirect_gateway_present);
        assert!(cfg.has_inline_ca);
        assert!(cfg.has_inline_tls_auth);
        assert!(!cfg.has_inline_cert);
        assert_eq!(cfg.static_dns, vec!["10.99.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(cfg.static_domains, vec!["corp.internal"]);
    }

    #[test]
    fn test_sanitize_ovpn_strips_dangerous_hooks_and_redirect_gateway() {
        let sanitized = sanitize_ovpn_for_scoped_run(SAMPLE_OVPN);
        assert!(sanitized.contains("remote vpn.corp.example 1194"));
        assert!(sanitized.contains("<ca>"));
        assert!(sanitized.contains("MIIBFAKECA"));
        assert!(sanitized.contains("<tls-crypt>"));
        assert!(!sanitized.contains("evil-hook.sh"));
        assert!(!sanitized.contains("script-security"));
        assert!(!sanitized.contains("redirect-gateway"));
        assert!(!sanitized.contains("auth-user-pass"));
        assert!(!sanitized.contains("\ndev tun\n"));
    }

    #[test]
    fn test_rejects_tap_ovpn() {
        let tap = "client\ndev tap\nremote vpn.example 1194\n";
        assert!(parse_ovpn_conf(tap).is_err());
    }

    #[test]
    fn test_parse_ovpn_ready_output() {
        let out = "iface=utun21\ndns=10.99.0.1,1.1.1.1\ndomains=corp.internal,dev.local\npid=54321\n";
        let (iface, pid, dns, domains) = parse_ovpn_ready_output(out);
        assert_eq!(iface.as_deref(), Some("utun21"));
        assert_eq!(pid, 54321);
        assert_eq!(
            dns,
            vec![
                "10.99.0.1".parse::<IpAddr>().unwrap(),
                "1.1.1.1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(domains, vec!["corp.internal", "dev.local"]);
    }
}
