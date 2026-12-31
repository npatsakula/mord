//! WireGuard and AmneziaWG (1.x / 2.x / 3.0 / 3.1) `.conf` parser & UAPI payload builder.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::vpn::VpnProvider;

/// Parsed WireGuard / AmneziaWG `.conf` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgTunnelConfig {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u32>,
    pub listen_port: Option<u16>,
    /// AmneziaWG obfuscation parameters (`jc..h4`, `i1..i5`, `header_protection_key`, etc.).
    #[serde(default)]
    pub awg_params: BTreeMap<String, String>,
    pub peer_public_key: String,
    pub peer_preshared_key: Option<String>,
    pub peer_endpoint: String,
    pub peer_allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

impl WgTunnelConfig {
    pub fn provider(&self) -> VpnProvider {
        if self.awg_params.is_empty() {
            VpnProvider::WireGuard
        } else {
            VpnProvider::Amnezia
        }
    }

    pub fn primary_ipv4(&self) -> Option<(Ipv4Addr, u8)> {
        for addr in &self.addresses {
            let (ip_s, plen_s) = addr.split_once('/').unwrap_or((addr, "32"));
            if let Ok(ip) = ip_s.trim().parse::<Ipv4Addr>() {
                let plen = plen_s.trim().parse::<u8>().unwrap_or(32).min(32);
                return Some((ip, plen));
            }
        }
        None
    }

    pub fn primary_ipv6(&self) -> Option<(Ipv6Addr, u8)> {
        for addr in &self.addresses {
            let (ip_s, plen_s) = addr.split_once('/').unwrap_or((addr, "128"));
            if let Ok(ip) = ip_s.trim().parse::<Ipv6Addr>() {
                let plen = plen_s.trim().parse::<u8>().unwrap_or(128).min(128);
                return Some((ip, plen));
            }
        }
        None
    }

    pub fn obfuscation_summary(&self) -> Option<String> {
        if self.awg_params.is_empty() {
            return None;
        }
        let has_v3 = self.awg_params.contains_key("header_protection_key")
            || self.awg_params.contains_key("content_padding_addition")
            || self.awg_params.contains_key("random_trailers")
            || self.awg_params.contains_key("disable_cookies");
        let has_v2 = self.awg_params.contains_key("s3")
            || self.awg_params.contains_key("s4")
            || (1..=5).any(|i| self.awg_params.contains_key(&format!("i{i}")));

        if has_v3 {
            Some("AmneziaWG 3.x".to_string())
        } else if has_v2 {
            Some("AmneziaWG 2.x".to_string())
        } else {
            Some("AmneziaWG 1.x".to_string())
        }
    }

    pub fn obfuscation_detail(&self) -> Option<String> {
        if self.awg_params.is_empty() {
            return None;
        }
        let mut features = Vec::new();
        if self.awg_params.contains_key("header_protection_key") {
            features.push("Header Protection");
        }
        if self.awg_params.contains_key("random_trailers") {
            features.push("Random Trailers");
        }
        if self.awg_params.contains_key("disable_cookies") {
            features.push("No Cookies");
        }
        if self.awg_params.contains_key("content_padding_addition") {
            features.push("Content Padding");
        }
        let count = self.awg_params.len();
        if features.is_empty() {
            Some(format!("{count} obfuscation params"))
        } else {
            Some(format!("{count} params • {}", features.join(", ")))
        }
    }
}

/// Known AmneziaWG 1.x / 2.x / 3.0 / 3.1 UAPI obfuscation parameter names (canonical UAPI order).
const AWG_KEYS: &[&str] = &[
    "jc",
    "jmin",
    "jmax",
    "s1",
    "s2",
    "s3",
    "s4",
    "h1",
    "h2",
    "h3",
    "h4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "header_protection_key",
    "content_padding_addition",
    "random_trailers",
    "disable_cookies",
    "max_handshake_attempts",
];

fn canonical_awg_key(lower_key: &str) -> Option<&'static str> {
    match lower_key {
        "jc" => Some("jc"),
        "jmin" => Some("jmin"),
        "jmax" => Some("jmax"),
        "s1" => Some("s1"),
        "s2" => Some("s2"),
        "s3" => Some("s3"),
        "s4" => Some("s4"),
        "h1" => Some("h1"),
        "h2" => Some("h2"),
        "h3" => Some("h3"),
        "h4" => Some("h4"),
        "i1" => Some("i1"),
        "i2" => Some("i2"),
        "i3" => Some("i3"),
        "i4" => Some("i4"),
        "i5" => Some("i5"),
        "headerprotectionkey" | "header_protection_key" => Some("header_protection_key"),
        "contentpaddingaddition" | "content_padding_addition" => Some("content_padding_addition"),
        "randomtrailers" | "random_trailers" => Some("random_trailers"),
        "disablecookies" | "disable_cookies" => Some("disable_cookies"),
        "maxhandshakeattempts" | "max_handshake_attempts" => Some("max_handshake_attempts"),
        _ => None,
    }
}

/// Decode a standard 32-byte Base64 WireGuard key into 64 lowercase hex characters using `hex`.
pub fn b64_key_to_hex(key: &str) -> Result<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(key.trim())
        .context("failed to base64-decode WireGuard key")?;
    if bytes.len() != 32 {
        bail!("WireGuard key must be 32 bytes (got {})", bytes.len());
    }
    Ok(hex::encode(bytes))
}

fn key_to_hex_flexible(val: &str) -> Result<String> {
    let trimmed = val.trim();
    if trimmed.len() == 64 && hex::decode(trimmed).is_ok() {
        return Ok(trimmed.to_ascii_lowercase());
    }
    b64_key_to_hex(trimmed)
}

/// Parse a WireGuard or AmneziaWG `.conf` file.
pub fn parse_wg_conf(input: &str) -> Result<WgTunnelConfig> {
    #[derive(PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut private_key: Option<String> = None;
    let mut addresses: Vec<String> = Vec::new();
    let mut dns: Vec<IpAddr> = Vec::new();
    let mut mtu: Option<u32> = None;
    let mut listen_port: Option<u16> = None;
    let mut awg_params: BTreeMap<String, String> = BTreeMap::new();

    let mut peer_public_key: Option<String> = None;
    let mut peer_preshared_key: Option<String> = None;
    let mut peer_endpoint: Option<String> = None;
    let mut peer_allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match hdr.as_str() {
                "interface" => Section::Interface,
                "peer" => Section::Peer,
                _ => Section::None,
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => private_key = Some(val.to_string()),
                "address" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            addresses.push(p.to_string());
                        }
                    }
                }
                "dns" => {
                    for part in val.split(',') {
                        if let Ok(ip) = part.trim().parse::<IpAddr>()
                            && !dns.contains(&ip)
                        {
                            dns.push(ip);
                        }
                    }
                }
                "mtu" => mtu = val.parse::<u32>().ok(),
                "listenport" => listen_port = val.parse::<u16>().ok(),
                other => {
                    if let Some(canon) = canonical_awg_key(other) {
                        if canon == "header_protection_key" {
                            let _ = key_to_hex_flexible(val)
                                .context("invalid `[Interface] HeaderProtectionKey`")?;
                        }
                        awg_params.insert(canon.to_string(), val.to_string());
                    }
                }
            },
            Section::Peer => match key.as_str() {
                "publickey" => peer_public_key = Some(val.to_string()),
                "presharedkey" => peer_preshared_key = Some(val.to_string()),
                "endpoint" => peer_endpoint = Some(val.to_string()),
                "allowedips" => {
                    for part in val.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            peer_allowed_ips.push(p.to_string());
                        }
                    }
                }
                "persistentkeepalive" => persistent_keepalive = val.parse::<u16>().ok(),
                _ => {}
            },
            Section::None => {}
        }
    }

    let private_key = private_key.context("missing `[Interface] PrivateKey` in .conf")?;
    let _ = b64_key_to_hex(&private_key).context("invalid `[Interface] PrivateKey`")?;

    let peer_public_key = peer_public_key.context("missing `[Peer] PublicKey` in .conf")?;
    let _ = b64_key_to_hex(&peer_public_key).context("invalid `[Peer] PublicKey`")?;

    if let Some(ref psk) = peer_preshared_key {
        let _ = b64_key_to_hex(psk).context("invalid `[Peer] PresharedKey`")?;
    }

    let peer_endpoint = peer_endpoint.context("missing `[Peer] Endpoint` in .conf")?;
    if addresses.is_empty() {
        bail!("missing `[Interface] Address` in .conf");
    }

    Ok(WgTunnelConfig {
        private_key,
        addresses,
        dns,
        mtu,
        listen_port,
        awg_params,
        peer_public_key,
        peer_preshared_key,
        peer_endpoint,
        peer_allowed_ips,
        persistent_keepalive,
    })
}

/// Build the WireGuard / AmneziaWG UAPI `set=1` configuration payload.
pub fn build_uapi_config(
    cfg: &WgTunnelConfig,
    resolved_endpoint: &str,
    force_full_allowed_ips: bool,
) -> Result<String> {
    let mut lines = Vec::new();
    lines.push("set=1".to_string());
    lines.push(format!("private_key={}", b64_key_to_hex(&cfg.private_key)?));
    if let Some(port) = cfg.listen_port {
        lines.push(format!("listen_port={port}"));
    }
    for &key in AWG_KEYS {
        if let Some(v) = cfg.awg_params.get(key) {
            if key == "header_protection_key" {
                let hex = key_to_hex_flexible(v)
                    .context("invalid `[Interface] HeaderProtectionKey`")?;
                lines.push(format!("{key}={hex}"));
            } else if key == "random_trailers" || key == "disable_cookies" {
                let norm = match v.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => "true",
                    _ => "false",
                };
                lines.push(format!("{key}={norm}"));
            } else {
                lines.push(format!("{key}={v}"));
            }
        }
    }
    lines.push("replace_peers=true".to_string());
    lines.push(format!(
        "public_key={}",
        b64_key_to_hex(&cfg.peer_public_key)?
    ));
    if let Some(ref psk) = cfg.peer_preshared_key {
        lines.push(format!("preshared_key={}", b64_key_to_hex(psk)?));
    }
    lines.push(format!("endpoint={resolved_endpoint}"));
    lines.push("replace_allowed_ips=true".to_string());
    if force_full_allowed_ips || cfg.peer_allowed_ips.is_empty() {
        lines.push("allowed_ip=0.0.0.0/0".to_string());
        if cfg.primary_ipv6().is_some() {
            lines.push("allowed_ip=::/0".to_string());
        }
    } else {
        for cidr in &cfg.peer_allowed_ips {
            lines.push(format!("allowed_ip={cidr}"));
        }
    }
    let ka = cfg.persistent_keepalive.unwrap_or(25);
    if ka > 0 {
        lines.push(format!("persistent_keepalive_interval={ka}"));
    }
    let mut payload = lines.join("\n");
    payload.push_str("\n\n");
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_AWG_CONF: &str = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1, 100.64.0.1
MTU = 1376
Jc = 4
Jmin = 40
Jmax = 70
S1 = 35
S2 = 64
H1 = 123456789
H2 = 234567890
H3 = 345678901
H4 = 456789012

[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = 203.0.113.10:51820
AllowedIPs = 10.0.0.0/8
PersistentKeepalive = 25
"#;

    const SAMPLE_WG_CONF: &str = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.17.0.46/32
DNS = 10.17.0.1

[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = 198.51.100.5:51820
AllowedIPs = 0.0.0.0/0
"#;

    #[test]
    fn test_parse_amneziawg_conf_and_uapi() {
        let cfg = parse_wg_conf(SAMPLE_AWG_CONF).unwrap();
        assert_eq!(cfg.provider(), VpnProvider::Amnezia);
        assert_eq!(cfg.obfuscation_summary().as_deref(), Some("AmneziaWG 1.x"));
        assert_eq!(cfg.primary_ipv4(), Some((Ipv4Addr::new(10, 8, 1, 2), 32)));
        assert_eq!(cfg.dns.len(), 2);
        assert_eq!(cfg.mtu, Some(1376));

        let uapi = build_uapi_config(&cfg, "203.0.113.10:51820", true).unwrap();
        assert!(uapi.starts_with("set=1\nprivate_key="));
        assert!(uapi.contains("jc=4\n"));
        assert!(uapi.contains("h4=456789012\n"));
        assert!(uapi.contains("endpoint=203.0.113.10:51820\n"));
        assert!(uapi.contains("allowed_ip=0.0.0.0/0\n"));
        assert!(uapi.contains("allowed_ip=::/0\n"));
        assert!(uapi.ends_with("\n\n"));
    }

    #[test]
    fn test_parse_standard_wireguard_conf() {
        let cfg = parse_wg_conf(SAMPLE_WG_CONF).unwrap();
        assert_eq!(cfg.provider(), VpnProvider::WireGuard);
        assert!(cfg.awg_params.is_empty());
        assert_eq!(cfg.primary_ipv4(), Some((Ipv4Addr::new(10, 17, 0, 46), 32)));
    }

    #[test]
    fn test_parse_amneziawg_v3_header_protection_and_flags() {
        let conf = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.9/32
DNS = 172.29.172.254, 1.0.0.1
Jc = 5
Jmin = 10
Jmax = 50
S1 = 12
S2 = 12
S3 = 12
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
ContentPaddingAddition = 32-128
RandomTrailers = true
DisableCookies = true

[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = 153.76.207.162:34406
AllowedIPs = 0.0.0.0/0, ::/0
"#;
        let cfg = parse_wg_conf(conf).unwrap();
        assert_eq!(cfg.provider(), VpnProvider::Amnezia);
        assert_eq!(cfg.obfuscation_summary().as_deref(), Some("AmneziaWG 3.x"));
        let uapi = build_uapi_config(&cfg, "153.76.207.162:34406", true).unwrap();
        assert!(uapi.contains(
            "header_protection_key=0101010101010101010101010101010101010101010101010101010101010101\n"
        ));
        assert!(uapi.contains("content_padding_addition=32-128\n"));
        assert!(uapi.contains("random_trailers=true\n"));
        assert!(uapi.contains("disable_cookies=true\n"));
    }
}
