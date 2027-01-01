use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::routing::RouteRule;
use crate::vpn::VpnProvider;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppLanguage {
    #[default]
    En,
    Zh,
    Ar,
    Hi,
    Ru,
    Pt,
}

impl AppLanguage {
    pub const ALL: &'static [Self] = &[Self::En, Self::Zh, Self::Ar, Self::Hi, Self::Ru, Self::Pt];

    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh",
            Self::Ar => "ar",
            Self::Hi => "hi",
            Self::Ru => "ru",
            Self::Pt => "pt",
        }
    }

    pub fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Zh => "简体中文",
            Self::Ar => "العربية",
            Self::Hi => "हिन्दी",
            Self::Ru => "Русский",
            Self::Pt => "Português",
        }
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Zh => "中文",
            Self::Ar => "AR",
            Self::Hi => "हिं",
            Self::Ru => "RU",
            Self::Pt => "PT",
        }
    }

    pub fn is_rtl(self) -> bool {
        matches!(self, Self::Ar)
    }

    pub fn dir(self) -> &'static str {
        if self.is_rtl() { "rtl" } else { "ltr" }
    }

    pub fn from_code(s: &str) -> Self {
        let lower = s.trim().to_ascii_lowercase();
        let prefix = lower
            .split(['-', '_', '.'])
            .next()
            .unwrap_or("");
        match prefix {
            "zh" => Self::Zh,
            "ar" => Self::Ar,
            "hi" => Self::Hi,
            "ru" => Self::Ru,
            "pt" => Self::Pt,
            _ => Self::En,
        }
    }

    pub fn detect_system() -> Self {
        for var in ["MORD_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var)
                && !val.trim().is_empty()
                && val != "C"
                && val != "POSIX"
            {
                return Self::from_code(&val);
            }
        }
        Self::En
    }
}

/// Persisted user preferences for Mord GUI / CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default = "AppLanguage::detect_system")]
    pub language: AppLanguage,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: AppLanguage::detect_system(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Vpn,
    Wifi,
    Ethernet,
    Bridge,
    Loopback,
    Other,
}

impl InterfaceKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Vpn => "VPN Tunnel",
            Self::Wifi => "Wi-Fi",
            Self::Ethernet => "Ethernet",
            Self::Bridge => "Bridge",
            Self::Loopback => "Loopback",
            Self::Other => "Other",
        }
    }

    pub fn short_badge(&self) -> &'static str {
        match self {
            Self::Vpn => "VPN",
            Self::Wifi => "WI-FI",
            Self::Ethernet => "ETH",
            Self::Bridge => "BRIDGE",
            Self::Loopback => "LO",
            Self::Other => "NIC",
        }
    }
}

/// Describes how the OS routing table routes outbound traffic through an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteScope {
    /// Global default route (`default` or `0/1` + `128.0/1`) — all system traffic uses this interface.
    FullTunnel,
    /// Interface-scoped default route (`-ifscope <iface>` on macOS or dedicated table on Linux) —
    /// normal OS traffic stays untouched while Mord-caged apps route 100% through this tunnel.
    ScopedDefault,
    /// Only specific subnets/hosts routed through this interface (e.g. AmneziaVPN Split Tunneling).
    SplitOnly,
    #[default]
    Unknown,
}

impl RouteScope {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FullTunnel => "Full Tunnel",
            Self::ScopedDefault => "Scoped",
            Self::SplitOnly => "Split Tunnel",
            Self::Unknown => "—",
        }
    }

    pub fn supports_arbitrary_egress(&self) -> bool {
        matches!(self, Self::FullTunnel | Self::ScopedDefault)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub index: u32,
    pub display_name: String,
    pub kind: InterfaceKind,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
    pub peer_ip: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_domains: Vec<String>,
    pub is_up: bool,
    pub is_running: bool,
    pub is_point_to_point: bool,
    pub mtu: Option<u32>,
    #[serde(default)]
    pub vpn_provider: Option<VpnProvider>,
    #[serde(default)]
    pub vpn_service_name: Option<String>,
    #[serde(default)]
    pub route_scope: RouteScope,
}

impl NetworkInterface {
    pub fn primary_ip_display(&self) -> String {
        if let Some(ip) = self.ipv4.first() {
            ip.to_string()
        } else if let Some(ip) = self.ipv6.first() {
            ip.to_string()
        } else {
            "No IP".to_string()
        }
    }

    pub fn has_routable_address(&self) -> bool {
        !self.ipv4.is_empty()
            || self
                .ipv6
                .iter()
                .any(|ip| !ip.is_loopback() && (ip.segments()[0] & 0xffc0) != 0xfe80)
    }

    pub fn has_global_ipv6(&self) -> bool {
        self.ipv6
            .iter()
            .any(|ip| !ip.is_loopback() && (ip.segments()[0] & 0xffc0) != 0xfe80)
    }

    pub fn is_usable(&self) -> bool {
        self.is_up && self.is_running && self.kind != InterfaceKind::Loopback
    }

    /// Case-insensitive search match across interface name, kind, IPs, DNS servers, and domains.
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        self.name.to_ascii_lowercase().contains(&q)
            || self.display_name.to_ascii_lowercase().contains(&q)
            || self.kind.label().to_ascii_lowercase().contains(&q)
            || self.kind.short_badge().to_ascii_lowercase().contains(&q)
            || self.ipv4.iter().any(|ip| ip.to_string().contains(&q))
            || self
                .ipv6
                .iter()
                .any(|ip| ip.to_string().to_ascii_lowercase().contains(&q))
            || self.dns_servers.iter().any(|ip| ip.to_string().contains(&q))
            || self
                .dns_domains
                .iter()
                .any(|d| d.to_ascii_lowercase().contains(&q))
            || self
                .vpn_provider
                .is_some_and(|p| {
                    p.display_name().to_ascii_lowercase().contains(&q)
                        || p.short_tag().to_ascii_lowercase().contains(&q)
                })
            || self
                .vpn_service_name
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Http,
    Socks5,
}

impl ProxyProtocol {
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::Http => "HTTP PROXY",
            Self::Socks5 => "SOCKS5",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Optional network interface to bind the proxy connection itself onto (e.g., proxy reachable only inside a VPN).
    #[serde(default)]
    pub via_interface: Option<String>,
}

impl ProxyConfig {
    /// Parse a proxy URL like `socks5://127.0.0.1:1080`, `http://user:pass@proxy.corp:8080`, or `socks5h://host:1080`.
    pub fn parse_url(raw: &str) -> Result<Self> {
        let parsed = url::Url::parse(raw.trim())
            .context("proxy URL must be a valid http:// or socks5:// URL")?;

        let protocol = match parsed.scheme().to_ascii_lowercase().as_str() {
            "http" | "https" => ProxyProtocol::Http,
            "socks5" | "socks5h" | "socks" => ProxyProtocol::Socks5,
            other => bail!("unsupported proxy protocol `{other}` (use http:// or socks5://)"),
        };

        let host_raw = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .context("proxy host cannot be empty")?;
        // `url::Url::host_str()` keeps brackets around IPv6 addresses (`[::1]`); strip them for raw `host`.
        let host = host_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();

        let port = parsed
            .port()
            .context("proxy URL must include :port (e.g. socks5://127.0.0.1:1080)")?;

        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(parsed.username().to_string())
        };
        let password = parsed.password().map(ToString::to_string);

        Ok(Self {
            protocol,
            host,
            port,
            username,
            password,
            via_interface: None,
        })
    }

    /// URL with password masked for safe display in UI and logs.
    pub fn redacted_url(&self) -> String {
        let auth = match (&self.username, &self.password) {
            (Some(u), Some(_)) if !u.is_empty() => format!("{u}:****@"),
            (Some(u), None) if !u.is_empty() => format!("{u}@"),
            _ => String::new(),
        };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{auth}{host}:{}", self.protocol.scheme(), self.port)
    }

    /// Full proxy URL for environment variables (`ALL_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`).
    pub fn env_url(&self) -> String {
        let scheme = match self.protocol {
            ProxyProtocol::Http => "http",
            ProxyProtocol::Socks5 => "socks5h",
        };
        let auth = match (&self.username, &self.password) {
            (Some(u), Some(p)) if !u.is_empty() => format!("{u}:{p}@"),
            (Some(u), None) if !u.is_empty() => format!("{u}@"),
            _ => String::new(),
        };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{scheme}://{auth}{host}:{}", self.port)
    }

    pub fn short_label(&self) -> String {
        format!("{} {}:{}", self.protocol.scheme(), self.host, self.port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EgressTarget {
    Interface { name: String },
    Proxy(ProxyConfig),
}

impl EgressTarget {
    pub fn interface_name(&self) -> Option<&str> {
        match self {
            Self::Interface { name } => Some(name.as_str()),
            Self::Proxy(cfg) => cfg.via_interface.as_deref(),
        }
    }

    pub fn proxy_config(&self) -> Option<&ProxyConfig> {
        match self {
            Self::Proxy(cfg) => Some(cfg),
            Self::Interface { .. } => None,
        }
    }

    pub fn badge_text(&self) -> String {
        match self {
            Self::Interface { name } => name.clone(),
            Self::Proxy(cfg) => format!("{} {}:{}", cfg.protocol.badge(), cfg.host, cfg.port),
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Interface { name } => name.clone(),
            Self::Proxy(cfg) => {
                if let Some(ref via) = cfg.via_interface {
                    format!("{} (via {via})", cfg.redacted_url())
                } else {
                    cfg.redacted_url()
                }
            }
        }
    }

    pub fn is_proxy(&self) -> bool {
        matches!(self, Self::Proxy(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DnsConfig {
    /// Use DNS servers advertised by the bound interface (e.g., corporate VPN DNS).
    #[default]
    InterfaceDefault,
    /// Force explicit DNS servers routed through the bound interface.
    Custom {
        servers: Vec<IpAddr>,
        #[serde(default)]
        search_domains: Vec<String>,
    },
    /// Leave DNS resolution on the host default resolver.
    SystemDefault,
}

impl DnsConfig {
    pub fn summary(&self, resolved: &[IpAddr]) -> String {
        match self {
            Self::InterfaceDefault => {
                if resolved.is_empty() {
                    "Interface DNS (auto)".to_string()
                } else {
                    let list = resolved
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("Interface DNS ({list})")
                }
            }
            Self::Custom { servers, .. } => {
                let list = servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("Custom ({list})")
            }
            Self::SystemDefault => "System Default".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppTarget {
    InstalledApp {
        name: String,
        identifier: String,
        executable: PathBuf,
        bundle_or_desktop_path: PathBuf,
    },
    CustomCommand {
        program: String,
        #[serde(default)]
        args: Vec<String>,
    },
}

impl AppTarget {
    pub fn default_display_name(&self) -> String {
        match self {
            Self::InstalledApp { name, .. } => name.clone(),
            Self::CustomCommand { program, .. } => PathBuf::from(program)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| program.clone()),
        }
    }

    pub fn command_summary(&self) -> String {
        match self {
            Self::InstalledApp {
                bundle_or_desktop_path,
                ..
            } => bundle_or_desktop_path.display().to_string(),
            Self::CustomCommand { program, args } => {
                if args.is_empty() {
                    program.clone()
                } else {
                    format!("{program} {}", args.join(" "))
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub display_name: String,
    pub target: AppTarget,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Legacy interface string kept in sync when using `EgressTarget::Interface`.
    #[serde(default)]
    pub interface: String,
    /// Unified egress target: either a network interface/VPN tunnel OR an HTTP/SOCKS5 proxy.
    #[serde(default)]
    pub egress: Option<EgressTarget>,
    /// Optional ID of the configured connection (`ConfiguredConnection` or `ManagedTunnel`).
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    /// Snapshot of the human-readable configured connection name at launch time.
    #[serde(default)]
    pub connection_name: Option<String>,
    #[serde(default)]
    pub dns: DnsConfig,
    /// Block outbound traffic if the target interface/proxy drops (prevent VPN/proxy leak).
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    /// Ordered per-app split-routing & bypass rules (e.g. local Docker subnets -> Direct,
    /// corporate domains/CIDRs -> secondary VPN interface, or explicit Moon Door blocks).
    #[serde(default)]
    pub routes: Vec<RouteRule>,
    /// Start the application with its Sky Cell sealed (all network traffic blocked until
    /// the user finishes configuring routes and unseals).
    #[serde(default)]
    pub start_sealed: bool,
    #[serde(default)]
    pub profile_id: Option<Uuid>,
}

impl LaunchSpec {
    pub fn effective_egress(&self) -> EgressTarget {
        if let Some(ref e) = self.egress {
            e.clone()
        } else {
            EgressTarget::Interface {
                name: self.interface.clone(),
            }
        }
    }

    pub fn egress_summary(&self) -> String {
        self.effective_egress().summary()
    }

    pub fn egress_badge(&self) -> String {
        self.effective_egress().badge_text()
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AppStatus {
    Running,
    Exited { code: Option<i32> },
    Failed { error: String },
}

impl AppStatus {
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }

    pub fn label(&self) -> String {
        match self {
            Self::Running => "Running".to_string(),
            Self::Exited { code: Some(c) } => format!("Exited ({c})"),
            Self::Exited { code: None } => "Exited".to_string(),
            Self::Failed { error } => format!("Failed: {error}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BindingEnforcement {
    /// OS-level enforcement active (Linux cgroup/nftables or macOS Network Extension).
    Active { engine: String, detail: String },
    /// Process launched and tracked, awaiting privileged daemon/System Extension activation.
    MonitoringOnly { reason: String },
}

impl BindingEnforcement {
    pub fn is_enforced(&self) -> bool {
        matches!(self, Self::Active { .. })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTrafficStats {
    /// Total bytes downloaded (remote -> application).
    pub bytes_rx: u64,
    /// Total bytes uploaded (application -> remote).
    pub bytes_tx: u64,
    /// Recent download speed in bytes per second.
    #[serde(default)]
    pub rx_bytes_per_sec: u64,
    /// Recent upload speed in bytes per second.
    #[serde(default)]
    pub tx_bytes_per_sec: u64,
    /// Currently open proxied connections.
    #[serde(default)]
    pub active_connections: u32,
    /// Total connections opened since launch.
    #[serde(default)]
    pub total_connections: u64,
    /// Outbound attempts blocked (e.g. Moon Door fail-closed).
    #[serde(default)]
    pub blocked_connections: u64,
}

impl AppTrafficStats {
    pub fn format_bytes(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        const GB: f64 = MB * 1024.0;
        let b = bytes as f64;
        if b >= GB {
            format!("{:.2} GB", b / GB)
        } else if b >= MB {
            format!("{:.1} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    }

    pub fn format_rate(bytes_per_sec: u64) -> String {
        format!("{}/s", Self::format_bytes(bytes_per_sec))
    }

    pub fn has_activity(&self) -> bool {
        self.bytes_rx > 0 || self.bytes_tx > 0 || self.total_connections > 0 || self.blocked_connections > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedApp {
    pub id: Uuid,
    pub spec: LaunchSpec,
    pub pid: u32,
    #[serde(default)]
    pub child_pids: Vec<u32>,
    #[serde(default)]
    pub resolved_dns: Vec<IpAddr>,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub ended_at: Option<DateTime<Utc>>,
    pub status: AppStatus,
    pub enforcement: BindingEnforcement,
    #[serde(default)]
    pub rule_handle: Option<String>,
    #[serde(default)]
    pub traffic: AppTrafficStats,
    /// When true, the Sky Cell kill-switch seal is engaged — all network traffic is blocked
    /// until the user unseals (e.g., while reconfiguring VPNs or split routes on the fly).
    #[serde(default)]
    pub network_sealed: bool,
}

impl ManagedApp {
    pub fn uptime_display(&self) -> String {
        let end = self.ended_at.unwrap_or_else(Utc::now);
        let secs = (end - self.started_at).num_seconds().max(0);
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        let rem = secs % 60;
        if hours > 0 {
            format!("{hours}h {mins:02}m")
        } else if mins > 0 {
            format!("{mins}m {rem:02}s")
        } else {
            format!("{rem}s")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchProfile {
    pub id: Uuid,
    pub name: String,
    pub spec: LaunchSpec,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub identifier: String,
    pub executable: PathBuf,
    pub bundle_or_desktop_path: PathBuf,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
}

impl InstalledApp {
    pub fn to_target(&self) -> AppTarget {
        AppTarget::InstalledApp {
            name: self.name.clone(),
            identifier: self.identifier.clone(),
            executable: self.executable.clone(),
            bundle_or_desktop_path: self.bundle_or_desktop_path.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineHealth {
    pub platform: String,
    pub engine_name: String,
    pub connected: bool,
    pub privileged: bool,
    pub dns_supported: bool,
    pub detail: String,
    pub setup_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub source: String,
    pub message: String,
}

impl LogEntry {
    pub fn info(source: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            level: "INFO".to_string(),
            source: source.into(),
            message: message.into(),
        }
    }

    pub fn warn(source: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            level: "WARN".to_string(),
            source: source.into(),
            message: message.into(),
        }
    }

    pub fn error(source: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            level: "ERROR".to_string(),
            source: source.into(),
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proxy_urls() {
        let s5 = ProxyConfig::parse_url("socks5://alice:secret@127.0.0.1:1080").unwrap();
        assert_eq!(s5.protocol, ProxyProtocol::Socks5);
        assert_eq!(s5.host, "127.0.0.1");
        assert_eq!(s5.port, 1080);
        assert_eq!(s5.username.as_deref(), Some("alice"));
        assert_eq!(s5.password.as_deref(), Some("secret"));
        assert_eq!(s5.redacted_url(), "socks5://alice:****@127.0.0.1:1080");

        let http = ProxyConfig::parse_url("http://proxy.corp.internal:8080").unwrap();
        assert_eq!(http.protocol, ProxyProtocol::Http);
        assert_eq!(http.port, 8080);
        assert_eq!(http.username, None);
    }
}
