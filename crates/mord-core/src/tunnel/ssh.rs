//! Pure-Rust SSH dynamic tunnel (`russh`) exposing a local dual SOCKS5 + HTTP CONNECT proxy.
//!
//! Unlike spawning `ssh -N -D`, this runs entirely in-process with zero external binaries,
//! zero root/admin privileges, remote DNS resolution (`direct-tcpip` with hostname),
//! `ssh-agent` + key-file + password authentication, `ProxyJump` multi-hop bastion chaining,
//! `known_hosts` MITM verification, and live RX/TX byte counters.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh::Disconnect;
use russh::client::{self, Config as SshClientConfig, Handle as SshHandle};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{
    HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, known_hosts,
    load_secret_key,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::model::{ProxyConfig, ProxyProtocol};

/// Authentication strategy for an SSH tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum SshAuthMethod {
    /// Use the running SSH agent (`$SSH_AUTH_SOCK`) and fall back to default `~/.ssh/id_*` keys.
    #[default]
    Agent,
    /// Authenticate with a specific private key file (OpenSSH / PEM / PKCS#8).
    KeyFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<String>,
    },
    /// Authenticate with a username + password.
    Password { password: String },
}

impl SshAuthMethod {
    pub fn summary(&self) -> String {
        match self {
            Self::Agent => "SSH Agent / Default Keys".to_string(),
            Self::KeyFile { path, .. } => {
                let name = Path::new(path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(path);
                format!("Key ({name})")
            }
            Self::Password { .. } => "Password".to_string(),
        }
    }
}

fn default_ssh_port() -> u16 {
    22
}

fn default_true() -> bool {
    true
}

fn default_keepalive_secs() -> u64 {
    15
}

/// Configuration for a Mord-managed pure-Rust SSH dynamic tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTunnelConfig {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub auth: SshAuthMethod,
    /// Optional bastion / jump host(s), e.g. `user@bastion.corp:22` or comma-separated hops
    /// or an alias defined in `~/.ssh/config`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    /// When `true` (default), verifies against `~/.ssh/known_hosts`, rejects mismatched keys
    /// (MITM protection), and learns previously unseen hosts on first connect.
    /// When `false`, strictly requires the host key to already exist in `~/.ssh/known_hosts`.
    #[serde(default = "default_true")]
    pub trust_on_first_use: bool,
    /// SSH keepalive interval in seconds (`0` disables keepalives).
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_secs: u64,
}

impl SshTunnelConfig {
    pub fn validate(&self) -> Result<()> {
        if self.host.trim().is_empty() {
            bail!("SSH host cannot be empty");
        }
        if self.port == 0 {
            bail!("SSH port must be between 1 and 65535");
        }
        if self.username.trim().is_empty() {
            bail!("SSH username cannot be empty");
        }
        if let SshAuthMethod::KeyFile { ref path, .. } = self.auth
            && path.trim().is_empty()
        {
            bail!("SSH private key path cannot be empty");
        }
        Ok(())
    }

    pub fn endpoint_summary(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 22 {
            format!("{}@{host}", self.username)
        } else {
            format!("{}@{host}:{}", self.username, self.port)
        }
    }

    pub fn auth_summary(&self) -> String {
        self.auth.summary()
    }
}

/// Host entry parsed from `~/.ssh/config` for quick one-click import in GUI & CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConfigHost {
    pub alias: String,
    pub host_name: String,
    pub port: u16,
    pub user: Option<String>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
}

impl SshConfigHost {
    pub fn into_tunnel_config(self) -> SshTunnelConfig {
        let username = self
            .user
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(current_os_username);
        let auth = match self.identity_file {
            Some(path) if !path.trim().is_empty() => SshAuthMethod::KeyFile {
                path,
                passphrase: None,
            },
            _ => SshAuthMethod::Agent,
        };
        SshTunnelConfig {
            host: self.host_name,
            port: self.port,
            username,
            auth,
            proxy_jump: self.proxy_jump,
            trust_on_first_use: true,
            keepalive_secs: default_keepalive_secs(),
        }
    }
}

/// Discover concrete (non-wildcard) SSH host entries from `~/.ssh/config`.
pub fn discover_ssh_config_hosts() -> Vec<SshConfigHost> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    let path = home.join(".ssh").join("config");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    parse_ssh_config(&text)
}

/// Parse OpenSSH `~/.ssh/config` text into concrete host entries (applying `Host *` defaults).
pub fn parse_ssh_config(text: &str) -> Vec<SshConfigHost> {
    #[derive(Default, Clone)]
    struct Block {
        patterns: Vec<String>,
        host_name: Option<String>,
        port: Option<u16>,
        user: Option<String>,
        identity_file: Option<String>,
        proxy_jump: Option<String>,
    }

    let mut blocks: Vec<Block> = Vec::new();
    let mut current: Option<Block> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // OpenSSH allows either `Key Value` or `Key=Value`
        let (key, val) = if let Some((k, v)) = split_ssh_config_kv(line) {
            (k.to_ascii_lowercase(), v.trim().trim_matches('"').to_string())
        } else {
            continue;
        };
        if val.is_empty() {
            continue;
        }

        if key == "host" {
            if let Some(b) = current.take() {
                blocks.push(b);
            }
            let patterns: Vec<String> = val
                .split_whitespace()
                .map(ToString::to_string)
                .collect();
            current = Some(Block {
                patterns,
                ..Default::default()
            });
            continue;
        }
        if key == "match" {
            // Stop attributing subsequent directives to the previous Host block.
            if let Some(b) = current.take() {
                blocks.push(b);
            }
            continue;
        }

        let Some(ref mut blk) = current else {
            continue;
        };
        match key.as_str() {
            "hostname" if blk.host_name.is_none() => blk.host_name = Some(val),
            "port" if blk.port.is_none() => {
                if let Ok(p) = val.parse::<u16>()
                    && p > 0
                {
                    blk.port = Some(p);
                }
            }
            "user" if blk.user.is_none() => blk.user = Some(val),
            "identityfile" if blk.identity_file.is_none() => {
                blk.identity_file = Some(expand_tilde_str(&val));
            }
            "proxyjump"
                if blk.proxy_jump.is_none() && !val.eq_ignore_ascii_case("none") =>
            {
                blk.proxy_jump = Some(val);
            }
            _ => {}
        }
    }
    if let Some(b) = current {
        blocks.push(b);
    }

    // Extract global `Host *` defaults.
    let mut default_port = 22u16;
    let mut default_user: Option<String> = None;
    let mut default_key: Option<String> = None;
    let mut default_jump: Option<String> = None;
    for b in &blocks {
        if b.patterns.iter().any(|p| p == "*") {
            if let Some(p) = b.port
                && default_port == 22
            {
                default_port = p;
            }
            if default_user.is_none() {
                default_user = b.user.clone();
            }
            if default_key.is_none() {
                default_key = b.identity_file.clone();
            }
            if default_jump.is_none() {
                default_jump = b.proxy_jump.clone();
            }
        }
    }

    let mut seen = HashMap::<String, usize>::new();
    let mut out: Vec<SshConfigHost> = Vec::new();
    for b in blocks {
        for pat in b.patterns {
            if pat.contains('*') || pat.contains('?') || pat.starts_with('!') {
                continue;
            }
            if let Some(&idx) = seen.get(&pat) {
                // OpenSSH first-match-wins: only fill missing fields from later blocks.
                let entry = &mut out[idx];
                if entry.host_name == entry.alias
                    && let Some(ref hn) = b.host_name
                {
                    entry.host_name = hn.clone();
                }
                if entry.port == 22
                    && let Some(p) = b.port
                {
                    entry.port = p;
                }
                if entry.user.is_none() {
                    entry.user = b.user.clone();
                }
                if entry.identity_file.is_none() {
                    entry.identity_file = b.identity_file.clone();
                }
                if entry.proxy_jump.is_none() {
                    entry.proxy_jump = b.proxy_jump.clone();
                }
            } else {
                seen.insert(pat.clone(), out.len());
                out.push(SshConfigHost {
                    host_name: b.host_name.clone().unwrap_or_else(|| pat.clone()),
                    alias: pat,
                    port: b.port.unwrap_or(default_port),
                    user: b.user.clone().or_else(|| default_user.clone()),
                    identity_file: b.identity_file.clone().or_else(|| default_key.clone()),
                    proxy_jump: b.proxy_jump.clone().or_else(|| default_jump.clone()),
                });
            }
        }
    }
    out
}

fn split_ssh_config_kv(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    // Find first whitespace or '='
    let idx = trimmed.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = &trimmed[..idx];
    let rest = trimmed[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    if key.is_empty() || rest.is_empty() {
        None
    } else {
        Some((key, rest))
    }
}

pub fn expand_tilde_str(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest).to_string_lossy().into_owned();
    }
    path.to_string()
}

pub fn current_os_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "root".to_string())
}

/// Parse a `ProxyJump` hop specification (`[user@]host[:port]` or `~/.ssh/config` alias).
fn resolve_jump_hop(
    raw_hop: &str,
    fallback_user: &str,
    fallback_auth: &SshAuthMethod,
    trust_on_first_use: bool,
    keepalive_secs: u64,
    config_hosts: &[SshConfigHost],
) -> Result<SshTunnelConfig> {
    let trimmed = raw_hop.trim();
    if trimmed.is_empty() {
        bail!("empty ProxyJump hop");
    }

    // Check if the hop matches an alias in ~/.ssh/config directly
    if !trimmed.contains('@')
        && !trimmed.contains(':')
        && let Some(found) = config_hosts
            .iter()
            .find(|h| h.alias.eq_ignore_ascii_case(trimmed))
    {
        let mut cfg = found.clone().into_tunnel_config();
        cfg.trust_on_first_use = trust_on_first_use;
        cfg.keepalive_secs = keepalive_secs;
        return Ok(cfg);
    }

    let (user_part, host_port) = match trimmed.split_once('@') {
        Some((u, hp)) => (Some(u.trim()), hp.trim()),
        None => (None, trimmed),
    };

    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .context("invalid IPv6 ProxyJump host (missing `]`)")?;
        let p = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().context("invalid ProxyJump port")?
        } else {
            22
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str.parse::<u16>().context("invalid ProxyJump port")?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), 22)
    };

    // If `host` is an alias from `~/.ssh/config`, inherit its HostName/IdentityFile/User/Port
    if let Some(found) = config_hosts
        .iter()
        .find(|h| h.alias.eq_ignore_ascii_case(&host))
    {
        let mut cfg = found.clone().into_tunnel_config();
        if let Some(u) = user_part
            && !u.is_empty()
        {
            cfg.username = u.to_string();
        }
        if host_port.contains(':') {
            cfg.port = port;
        }
        cfg.trust_on_first_use = trust_on_first_use;
        cfg.keepalive_secs = keepalive_secs;
        return Ok(cfg);
    }

    Ok(SshTunnelConfig {
        host,
        port,
        username: user_part
            .filter(|u| !u.is_empty())
            .unwrap_or(fallback_user)
            .to_string(),
        auth: fallback_auth.clone(),
        proxy_jump: None,
        trust_on_first_use,
        keepalive_secs,
    })
}

struct MordSshHandler {
    host: String,
    port: u16,
    trust_on_first_use: bool,
    known_hosts_path: Option<PathBuf>,
    alive: Arc<AtomicBool>,
}

impl client::Handler for MordSshHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey: PublicKey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => PublicKey::from(cert.public_key().clone()),
        };

        let check_res = if let Some(ref kh_path) = self.known_hosts_path {
            known_hosts::check_known_hosts_path(&self.host, self.port, &pubkey, kh_path)
        } else {
            known_hosts::check_known_hosts(&self.host, self.port, &pubkey)
        };

        match check_res {
            Ok(true) => Ok(true),
            Ok(false) => {
                if self.trust_on_first_use {
                    let learn_res = if let Some(ref kh_path) = self.known_hosts_path {
                        if let Some(parent) = kh_path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        known_hosts::learn_known_hosts_path(&self.host, self.port, &pubkey, kh_path)
                    } else {
                        if let Some(home) = std::env::var_os("HOME") {
                            let _ = std::fs::create_dir_all(PathBuf::from(home).join(".ssh"));
                        }
                        known_hosts::learn_known_hosts(&self.host, self.port, &pubkey)
                    };
                    if let Err(err) = learn_res {
                        tracing::debug!(
                            host = %self.host,
                            port = self.port,
                            %err,
                            "could not persist TOFU SSH host key to known_hosts"
                        );
                    }
                    Ok(true)
                } else {
                    tracing::warn!(
                        host = %self.host,
                        port = self.port,
                        "SSH host key not found in known_hosts (strict checking enabled)"
                    );
                    Ok(false)
                }
            }
            Err(russh::keys::Error::KeyChanged { line }) => {
                tracing::error!(
                    host = %self.host,
                    port = self.port,
                    line,
                    "SSH HOST KEY MISMATCH — refusing connection to prevent MITM"
                );
                Err(anyhow!(
                    "SSH host key for {}:{} changed (conflicts with known_hosts line {line}); refusing connection",
                    self.host,
                    self.port
                ))
            }
            Err(err) => {
                // Missing known_hosts file or unparseable entry: allow under TOFU, reject under strict
                if self.trust_on_first_use {
                    tracing::debug!(
                        host = %self.host,
                        port = self.port,
                        %err,
                        "known_hosts check inconclusive; accepting under TOFU"
                    );
                    Ok(true)
                } else {
                    Err(anyhow!("known_hosts verification failed: {err}"))
                }
            }
        }
    }

    async fn disconnected(
        &mut self,
        _reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        self.alive.store(false, Ordering::Relaxed);
        Ok(())
    }
}

/// Live in-process pure-Rust SSH dynamic tunnel (`russh`) exposing a local dual
/// SOCKS5 + HTTP CONNECT proxy on `127.0.0.1:<port>`.
pub struct SshTunnelProxy {
    local_addr: SocketAddr,
    endpoint_label: String,
    alive: Arc<AtomicBool>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for SshTunnelProxy {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

impl SshTunnelProxy {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn proxy_config(&self) -> ProxyConfig {
        ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: self.local_addr.ip().to_string(),
            port: self.local_addr.port(),
            username: None,
            password: None,
            via_interface: None,
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn traffic_bytes(&self) -> (u64, u64) {
        (
            self.rx_bytes.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
        )
    }

    pub fn endpoint_label(&self) -> &str {
        &self.endpoint_label
    }

    /// Connect to the SSH server (and any `ProxyJump` hops), authenticate, and bind a local
    /// dual SOCKS5 + HTTP CONNECT proxy listener forwarding all traffic via `direct-tcpip`.
    pub async fn start(config: SshTunnelConfig) -> Result<Self> {
        Self::start_with_options(config, None, None).await
    }

    /// Same as [`Self::start`] with optional overrides for `known_hosts` path and `~/.ssh/config`
    /// entries (primarily used by tests).
    pub async fn start_with_options(
        config: SshTunnelConfig,
        known_hosts_path: Option<PathBuf>,
        config_hosts_override: Option<Vec<SshConfigHost>>,
    ) -> Result<Self> {
        config.validate()?;
        let endpoint_label = config.endpoint_summary();

        let alive = Arc::new(AtomicBool::new(true));
        let (session, jump_handles) =
            establish_ssh_session(&config, known_hosts_path, config_hosts_override, alive.clone())
                .await?;

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("failed to bind local SSH tunnel SOCKS5/HTTP proxy listener")?;
        let local_addr = listener.local_addr()?;

        let rx_bytes = Arc::new(AtomicU64::new(0));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let session = Arc::new(session);
        let loop_alive = alive.clone();
        let loop_rx = rx_bytes.clone();
        let loop_tx = tx_bytes.clone();

        tokio::spawn(async move {
            // Keep jump handles alive for the lifetime of the main SSH session.
            let _jump_guard = jump_handles;
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        loop_alive.store(false, Ordering::Relaxed);
                        let _ = session
                            .disconnect(Disconnect::ByApplication, "Mord SSH tunnel closed", "en")
                            .await;
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else {
                            break;
                        };
                        if !loop_alive.load(Ordering::Relaxed) {
                            break;
                        }
                        let sess = session.clone();
                        let rx = loop_rx.clone();
                        let tx = loop_tx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_proxy_client(stream, peer, sess, rx, tx).await {
                                tracing::debug!(%peer, %err, "SSH proxy client connection ended");
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            endpoint_label,
            alive,
            rx_bytes,
            tx_bytes,
            shutdown: Some(shutdown_tx),
        })
    }
}

async fn establish_ssh_session(
    config: &SshTunnelConfig,
    known_hosts_path: Option<PathBuf>,
    config_hosts_override: Option<Vec<SshConfigHost>>,
    alive: Arc<AtomicBool>,
) -> Result<(SshHandle<MordSshHandler>, Vec<SshHandle<MordSshHandler>>)> {
    let mut jump_handles: Vec<SshHandle<MordSshHandler>> = Vec::new();

    if let Some(ref jump_spec) = config.proxy_jump
        && !jump_spec.trim().is_empty()
    {
        let ssh_hosts = config_hosts_override.unwrap_or_else(discover_ssh_config_hosts);
        let hops: Vec<&str> = jump_spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        for (i, hop_raw) in hops.iter().enumerate() {
            let hop_cfg = resolve_jump_hop(
                hop_raw,
                &config.username,
                &config.auth,
                config.trust_on_first_use,
                config.keepalive_secs,
                &ssh_hosts,
            )
            .with_context(|| format!("invalid ProxyJump hop #{}: `{hop_raw}`", i + 1))?;

            let hop_alive = alive.clone();
            let hop_handle = if let Some(prev) = jump_handles.last() {
                let chan = prev
                    .channel_open_direct_tcpip(&hop_cfg.host, hop_cfg.port as u32, "127.0.0.1", 0)
                    .await
                    .with_context(|| {
                        format!(
                            "ProxyJump failed opening direct-tcpip to {}:{}",
                            hop_cfg.host, hop_cfg.port
                        )
                    })?;
                connect_and_auth_stream(&hop_cfg, chan.into_stream(), known_hosts_path.clone(), hop_alive)
                    .await
                    .with_context(|| format!("ProxyJump hop `{}` failed", hop_cfg.endpoint_summary()))?
            } else {
                connect_and_auth_direct(&hop_cfg, known_hosts_path.clone(), hop_alive)
                    .await
                    .with_context(|| format!("ProxyJump hop `{}` failed", hop_cfg.endpoint_summary()))?
            };
            jump_handles.push(hop_handle);
        }
    }

    let final_handle = if let Some(last_jump) = jump_handles.last() {
        let chan = last_jump
            .channel_open_direct_tcpip(&config.host, config.port as u32, "127.0.0.1", 0)
            .await
            .with_context(|| {
                format!(
                    "ProxyJump failed forwarding to target {}:{}",
                    config.host, config.port
                )
            })?;
        connect_and_auth_stream(config, chan.into_stream(), known_hosts_path, alive).await?
    } else {
        connect_and_auth_direct(config, known_hosts_path, alive).await?
    };

    Ok((final_handle, jump_handles))
}

fn build_russh_client_config(keepalive_secs: u64) -> Arc<SshClientConfig> {
    let mut cfg = SshClientConfig::default();
    cfg.inactivity_timeout = None;
    if keepalive_secs > 0 {
        cfg.keepalive_interval = Some(Duration::from_secs(keepalive_secs));
        cfg.keepalive_max = 3;
    }
    Arc::new(cfg)
}

async fn connect_and_auth_direct(
    config: &SshTunnelConfig,
    known_hosts_path: Option<PathBuf>,
    alive: Arc<AtomicBool>,
) -> Result<SshHandle<MordSshHandler>> {
    let client_cfg = build_russh_client_config(config.keepalive_secs);
    let handler = MordSshHandler {
        host: config.host.clone(),
        port: config.port,
        trust_on_first_use: config.trust_on_first_use,
        known_hosts_path,
        alive,
    };
    let mut handle = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(client_cfg, (config.host.as_str(), config.port), handler),
    )
    .await
    .with_context(|| format!("timed out connecting to SSH server {}:{}", config.host, config.port))?
    .with_context(|| format!("SSH handshake failed with {}:{}", config.host, config.port))?;

    authenticate_session(&mut handle, config).await?;
    Ok(handle)
}

async fn connect_and_auth_stream<S>(
    config: &SshTunnelConfig,
    stream: S,
    known_hosts_path: Option<PathBuf>,
    alive: Arc<AtomicBool>,
) -> Result<SshHandle<MordSshHandler>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let client_cfg = build_russh_client_config(config.keepalive_secs);
    let handler = MordSshHandler {
        host: config.host.clone(),
        port: config.port,
        trust_on_first_use: config.trust_on_first_use,
        known_hosts_path,
        alive,
    };
    let mut handle = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect_stream(client_cfg, stream, handler),
    )
    .await
    .with_context(|| {
        format!(
            "timed out connecting through ProxyJump to {}:{}",
            config.host, config.port
        )
    })?
    .with_context(|| {
        format!(
            "SSH handshake via ProxyJump failed with {}:{}",
            config.host, config.port
        )
    })?;

    authenticate_session(&mut handle, config).await?;
    Ok(handle)
}

async fn authenticate_session(
    handle: &mut SshHandle<MordSshHandler>,
    config: &SshTunnelConfig,
) -> Result<()> {
    let best_rsa_hash: Option<HashAlg> = handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();

    match &config.auth {
        SshAuthMethod::KeyFile { path, passphrase } => {
            let expanded = expand_tilde_str(path.trim());
            let key = load_secret_key(&expanded, passphrase.as_deref())
                .with_context(|| format!("failed to load SSH private key `{expanded}`"))?;
            let hash_alg = if key.algorithm().is_rsa() {
                best_rsa_hash
            } else {
                None
            };
            let res = handle
                .authenticate_publickey(
                    &config.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .context("SSH publickey authentication error")?;
            if res.success() {
                return Ok(());
            }
            bail!(
                "SSH server rejected private key `{expanded}` for user `{}`",
                config.username
            );
        }
        SshAuthMethod::Password { password } => {
            let res = handle
                .authenticate_password(&config.username, password)
                .await
                .context("SSH password authentication error")?;
            if res.success() {
                return Ok(());
            }
            bail!(
                "SSH server rejected password for user `{}`",
                config.username
            );
        }
        SshAuthMethod::Agent => {
            // 1. Try active SSH agent (`$SSH_AUTH_SOCK`)
            if let Ok(mut agent) = AgentClient::connect_env().await
                && let Ok(identities) = agent.request_identities().await
            {
                for ident in identities {
                    if let AgentIdentity::PublicKey { key, .. } = ident {
                        let hash_alg = if key.algorithm().is_rsa() {
                            best_rsa_hash
                        } else {
                            None
                        };
                        if let Ok(res) = handle
                            .authenticate_publickey_with(
                                &config.username,
                                key,
                                hash_alg,
                                &mut agent,
                            )
                            .await
                            && res.success()
                        {
                            return Ok(());
                        }
                    }
                }
            }

            // 2. Fallback to standard unencrypted keys in `~/.ssh/`
            if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                    let key_path = home.join(".ssh").join(name);
                    if !key_path.exists() {
                        continue;
                    }
                    if let Ok(key) = load_secret_key(&key_path, None) {
                        let hash_alg = if key.algorithm().is_rsa() {
                            best_rsa_hash
                        } else {
                            None
                        };
                        if let Ok(res) = handle
                            .authenticate_publickey(
                                &config.username,
                                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                            )
                            .await
                            && res.success()
                        {
                            return Ok(());
                        }
                    }
                }
            }

            bail!(
                "SSH agent / default key authentication failed for `{}` (ensure `ssh-agent` has a loaded key or pick a key file / password)",
                config.endpoint_summary()
            );
        }
    }
}

/// Handle a local SOCKS5 or HTTP CONNECT client by forwarding over an SSH `direct-tcpip` channel.
async fn handle_proxy_client(
    mut client: TcpStream,
    peer: SocketAddr,
    session: Arc<SshHandle<MordSshHandler>>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
) -> Result<()> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5_over_ssh(client, peer, session, rx_bytes, tx_bytes).await
    } else {
        handle_http_connect_over_ssh(client, first[0], peer, session, rx_bytes, tx_bytes).await
    }
}

async fn handle_socks5_over_ssh(
    mut client: TcpStream,
    peer: SocketAddr,
    session: Arc<SshHandle<MordSshHandler>>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
) -> Result<()> {
    // Greeting: VER(0x05 already read), NMETHODS, METHODS[...]
    let mut nmethods = [0u8; 1];
    client.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    client.read_exact(&mut methods).await?;
    // Accept NO AUTH (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    // Request: VER, CMD, RSV, ATYP
    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("unsupported SOCKS5 command {}", req_hdr[1]);
    }

    let target_host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            IpAddr::V4(Ipv4Addr::from(ip)).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            client.read_exact(&mut dom).await?;
            String::from_utf8(dom).context("invalid UTF-8 domain in SOCKS5 request")?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            IpAddr::V6(Ipv6Addr::from(ip)).to_string()
        }
        other => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported SOCKS5 address type {other}");
        }
    };
    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    let channel = match session
        .channel_open_direct_tcpip(
            &target_host,
            target_port as u32,
            "127.0.0.1",
            peer.port() as u32,
        )
        .await
    {
        Ok(ch) => ch,
        Err(err) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(anyhow!(
                "SSH direct-tcpip to {target_host}:{target_port} refused: {err}"
            ));
        }
    };

    // Success reply
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;

    let mut ssh_stream = channel.into_stream();
    let (up, down) = tokio::io::copy_bidirectional(&mut client, &mut ssh_stream).await?;
    tx_bytes.fetch_add(up, Ordering::Relaxed);
    rx_bytes.fetch_add(down, Ordering::Relaxed);
    Ok(())
}

async fn handle_http_connect_over_ssh(
    mut client: TcpStream,
    first_byte: u8,
    peer: SocketAddr,
    session: Arc<SshHandle<MordSshHandler>>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut tmp = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            bail!("HTTP CONNECT header too large");
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            bail!("EOF while reading HTTP CONNECT request");
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let status = req.parse(&buf).context("invalid HTTP request")?;
    if !status.is_complete() {
        bail!("incomplete HTTP request");
    }
    let method = req.method.unwrap_or("");
    let raw_target = req.path.unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        bail!("only HTTP CONNECT is supported on SSH proxy (got {method})");
    }

    let (target_host, target_port) = parse_host_port(raw_target)?;
    let channel = match session
        .channel_open_direct_tcpip(
            &target_host,
            target_port as u32,
            "127.0.0.1",
            peer.port() as u32,
        )
        .await
    {
        Ok(ch) => ch,
        Err(err) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(anyhow!(
                "SSH direct-tcpip to {target_host}:{target_port} failed: {err}"
            ));
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let mut ssh_stream = channel.into_stream();
    let (up, down) = tokio::io::copy_bidirectional(&mut client, &mut ssh_stream).await?;
    tx_bytes.fetch_add(up, Ordering::Relaxed);
    rx_bytes.fetch_add(down, Ordering::Relaxed);
    Ok(())
}

fn parse_host_port(authority: &str) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .context("invalid IPv6 host in CONNECT authority")?;
        let port = after
            .strip_prefix(':')
            .context("missing :port in CONNECT authority")?
            .parse::<u16>()
            .context("invalid port in CONNECT authority")?;
        Ok((host.to_string(), port))
    } else {
        let (host, port_str) = trimmed
            .rsplit_once(':')
            .context("missing :port in CONNECT authority")?;
        let port = port_str
            .parse::<u16>()
            .context("invalid port in CONNECT authority")?;
        Ok((host.to_string(), port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::client::connect_via_proxy;
    use russh::Channel;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};

    fn random_ed25519_key() -> PrivateKey {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        PrivateKey::from(Ed25519Keypair::from_seed(&seed))
    }

    #[derive(Clone)]
    struct TestSshServer {
        expected_user: String,
        expected_pass: Option<String>,
        expected_pubkey: Option<PublicKey>,
    }

    impl server::Server for TestSshServer {
        type Handler = Self;
        fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for TestSshServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == self.expected_user
                && self.expected_pass.as_deref() == Some(password)
            {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            if user == self.expected_user
                && self
                    .expected_pubkey
                    .as_ref()
                    .is_some_and(|pk| pk.key_data() == key.public_key.key_data())
            {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            let target = format!("{host_to_connect}:{port_to_connect}");
            match TcpStream::connect(&target).await {
                Ok(mut upstream) => {
                    let _ = reply.accept().await;
                    tokio::spawn(async move {
                        let mut stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                    });
                }
                Err(_) => {
                    reply
                        .reject(russh::ChannelOpenFailure::ConnectFailed)
                        .await;
                }
            }
            Ok(())
        }
    }

    async fn spawn_test_ssh_server(
        expected_user: &str,
        expected_pass: Option<&str>,
        expected_pubkey: Option<PublicKey>,
    ) -> (SocketAddr, PublicKey, tokio::task::JoinHandle<()>) {
        let host_key = random_ed25519_key();
        let host_pub = host_key.public_key().clone();
        let mut cfg = server::Config::default();
        cfg.keys.push(host_key);
        let cfg = Arc::new(cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut srv = TestSshServer {
            expected_user: expected_user.to_string(),
            expected_pass: expected_pass.map(ToString::to_string),
            expected_pubkey,
        };
        let handle = tokio::spawn(async move {
            let _ = srv.run_on_socket(cfg, &listener).await;
        });
        (addr, host_pub, handle)
    }

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn test_parse_ssh_config_aliases_defaults_and_proxy_jump() {
        let sample = r#"
            # Corporate SSH config
            Host prod-bastion
                HostName 203.0.113.10
                User deploy
                Port 2222
                IdentityFile ~/.ssh/prod_ed25519

            Host prod-app staging-app
                HostName 10.40.0.5
                ProxyJump prod-bastion

            Host *.internal
                User internal-user

            Host *
                User fallback-user
                Port 2200
        "#;

        let hosts = parse_ssh_config(sample);
        assert_eq!(hosts.len(), 3);

        assert_eq!(hosts[0].alias, "prod-bastion");
        assert_eq!(hosts[0].host_name, "203.0.113.10");
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(hosts[0].user.as_deref(), Some("deploy"));
        assert!(hosts[0].identity_file.as_deref().unwrap().ends_with("prod_ed25519"));
        assert_eq!(hosts[0].proxy_jump, None);

        assert_eq!(hosts[1].alias, "prod-app");
        assert_eq!(hosts[1].host_name, "10.40.0.5");
        assert_eq!(hosts[1].port, 2200);
        assert_eq!(hosts[1].user.as_deref(), Some("fallback-user"));
        assert_eq!(hosts[1].proxy_jump.as_deref(), Some("prod-bastion"));

        assert_eq!(hosts[2].alias, "staging-app");
    }

    #[tokio::test]
    async fn test_ssh_tunnel_key_auth_socks5_and_http_connect_end_to_end() {
        let echo_addr = spawn_echo_server().await;
        let client_key = random_ed25519_key();
        let client_pub = client_key.public_key().clone();

        let dir = std::env::temp_dir().join(format!("mord-ssh-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("id_test_ed25519");
        let kh_path = dir.join("known_hosts");
        let pem = client_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&key_path, pem.as_bytes()).unwrap();

        let (ssh_addr, _host_pub, srv_task) =
            spawn_test_ssh_server("mord-user", None, Some(client_pub)).await;

        let cfg = SshTunnelConfig {
            host: "127.0.0.1".into(),
            port: ssh_addr.port(),
            username: "mord-user".into(),
            auth: SshAuthMethod::KeyFile {
                path: key_path.to_string_lossy().into_owned(),
                passphrase: None,
            },
            proxy_jump: None,
            trust_on_first_use: true,
            keepalive_secs: 15,
        };

        let proxy = SshTunnelProxy::start_with_options(cfg, Some(kh_path.clone()), Some(vec![]))
            .await
            .expect("start SSH tunnel with key auth");
        assert!(proxy.is_alive());

        // 1. Test SOCKS5 with domain name ("localhost" resolved on the remote SSH server!)
        let mut s = connect_via_proxy(&proxy.proxy_config(), "localhost", echo_addr.port())
            .await
            .expect("SOCKS5 connect through SSH direct-tcpip");
        s.write_all(b"hello-over-russh-socks5").await.unwrap();
        let mut reply = vec![0u8; 23];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello-over-russh-socks5");
        drop(s);

        // 2. Test HTTP CONNECT on the exact same local SSH tunnel listener
        let http_proxy = ProxyConfig {
            protocol: ProxyProtocol::Http,
            ..proxy.proxy_config()
        };
        let mut h = connect_via_proxy(&http_proxy, "127.0.0.1", echo_addr.port())
            .await
            .expect("HTTP CONNECT through SSH direct-tcpip");
        h.write_all(b"hello-over-russh-http").await.unwrap();
        let mut reply2 = vec![0u8; 21];
        h.read_exact(&mut reply2).await.unwrap();
        assert_eq!(&reply2, b"hello-over-russh-http");
        drop(h);

        // Allow copy_bidirectional tasks to flush counters
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (rx, tx) = proxy.traffic_bytes();
        assert!(rx >= 44 && tx >= 44, "expected rx/tx >= 44, got rx={rx} tx={tx}");

        // Host key should have been learned into known_hosts
        assert!(kh_path.exists());

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_ssh_tunnel_password_auth_and_proxy_jump_chaining_end_to_end() {
        let echo_addr = spawn_echo_server().await;
        let (bastion_addr, _b_pub, b_task) =
            spawn_test_ssh_server("jumpuser", Some("s3cret"), None).await;
        let (target_addr, _t_pub, t_task) =
            spawn_test_ssh_server("jumpuser", Some("s3cret"), None).await;

        let dir = std::env::temp_dir().join(format!("mord-ssh-jump-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");

        let cfg = SshTunnelConfig {
            host: "127.0.0.1".into(),
            port: target_addr.port(),
            username: "jumpuser".into(),
            auth: SshAuthMethod::Password {
                password: "s3cret".into(),
            },
            proxy_jump: Some(format!("jumpuser@127.0.0.1:{}", bastion_addr.port())),
            trust_on_first_use: true,
            keepalive_secs: 15,
        };

        let proxy = SshTunnelProxy::start_with_options(cfg, Some(kh_path), Some(vec![]))
            .await
            .expect("start multi-hop ProxyJump SSH tunnel");

        let mut s = connect_via_proxy(&proxy.proxy_config(), "127.0.0.1", echo_addr.port())
            .await
            .expect("connect through ProxyJump SSH tunnel");
        s.write_all(b"multi-hop-bastion-ok").await.unwrap();
        let mut reply = vec![0u8; 20];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"multi-hop-bastion-ok");

        b_task.abort();
        t_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_ssh_tunnel_rejects_changed_host_key_mitm() {
        let (ssh_addr, _real_pub, srv_task) =
            spawn_test_ssh_server("mord", Some("pw"), None).await;
        let fake_key = random_ed25519_key();

        let dir = std::env::temp_dir().join(format!("mord-ssh-mitm-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");
        // Seed known_hosts with a DIFFERENT Ed25519 key for the same [127.0.0.1]:port
        known_hosts::learn_known_hosts_path(
            "127.0.0.1",
            ssh_addr.port(),
            fake_key.public_key(),
            &kh_path,
        )
        .unwrap();

        let cfg = SshTunnelConfig {
            host: "127.0.0.1".into(),
            port: ssh_addr.port(),
            username: "mord".into(),
            auth: SshAuthMethod::Password {
                password: "pw".into(),
            },
            proxy_jump: None,
            trust_on_first_use: true, // Even under TOFU, changed keys MUST be rejected!
            keepalive_secs: 15,
        };

        let res = SshTunnelProxy::start_with_options(cfg, Some(kh_path), Some(vec![])).await;
        assert!(res.is_err(), "expected changed host key to be rejected");

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
