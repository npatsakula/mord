//! Dual-protocol local HTTP (`CONNECT` + forward) + SOCKS5 bridge pinned to a specific
//! host network interface using `IP_BOUND_IF` / `SO_BINDTODEVICE`, parsed with `httparse` + `url`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::model::AppTrafficStats;
use crate::vpn::{VpnProvider, discover_wg_socket_interfaces};

use super::dns::{resolve_host_via_interface_dns, resolve_host_via_interface_doh};
use super::{bind_socket_to_interface, interface_is_ready};

type DnsCache = Arc<Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>>;

/// Lock-free atomic traffic & connection counters shared across all tasks of a per-app bridge.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    pub bytes_rx: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub active_connections: AtomicU32,
    pub total_connections: AtomicU64,
    pub blocked_connections: AtomicU64,
}

impl TrafficCounters {
    pub fn snapshot(&self) -> AppTrafficStats {
        AppTrafficStats {
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            rx_bytes_per_sec: 0,
            tx_bytes_per_sec: 0,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            blocked_connections: self.blocked_connections.load(Ordering::Relaxed),
        }
    }
}

struct ActiveConnGuard {
    counters: Arc<TrafficCounters>,
}

impl ActiveConnGuard {
    fn enter(counters: &Arc<TrafficCounters>) -> Self {
        counters.total_connections.fetch_add(1, Ordering::Relaxed);
        counters.active_connections.fetch_add(1, Ordering::Relaxed);
        Self {
            counters: Arc::clone(counters),
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counters.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct BridgeContext {
    interface: String,
    vpn_provider: Option<VpnProvider>,
    dns_servers: Vec<IpAddr>,
    kill_switch: bool,
    dns_cache: DnsCache,
    udp53_blocked_until: Arc<Mutex<Option<Instant>>>,
    counters: Arc<TrafficCounters>,
}

/// Dual-protocol local **HTTP (`CONNECT` + forward) + SOCKS5** bridge pinned to a specific
/// host network interface (e.g. AmneziaWG `utun20`, AmneziaVPN `utun6`, WireGuard `utun5`, `en0`).
pub struct InterfaceBridgeProxy {
    pub listen_addr: SocketAddr,
    pub interface: String,
    counters: Arc<TrafficCounters>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl InterfaceBridgeProxy {
    pub async fn start(
        interface: String,
        dns_servers: Vec<IpAddr>,
        kill_switch: bool,
    ) -> Result<Self> {
        Self::start_with_provider(interface, None, dns_servers, kill_switch).await
    }

    pub async fn start_with_provider(
        interface: String,
        vpn_provider: Option<VpnProvider>,
        dns_servers: Vec<IpAddr>,
        kill_switch: bool,
    ) -> Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .context("failed to bind local interface bridge proxy")?;
        let listen_addr = listener.local_addr()?;
        let (tx, mut rx) = oneshot::channel::<()>();
        let counters = Arc::new(TrafficCounters::default());
        let ctx = BridgeContext {
            interface: interface.clone(),
            vpn_provider,
            dns_servers,
            kill_switch,
            dns_cache: Arc::new(Mutex::new(HashMap::new())),
            udp53_blocked_until: Arc::new(Mutex::new(None)),
            counters: Arc::clone(&counters),
        };

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        if let Ok((stream, _peer)) = res {
                            let c = ctx.clone();
                            tokio::spawn(async move {
                                let _ = handle_bridge_client(stream, c).await;
                            });
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            interface,
            counters,
            shutdown_tx: Some(tx),
        })
    }

    pub fn traffic_snapshot(&self) -> AppTrafficStats {
        self.counters.snapshot()
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Live-metered bidirectional TCP pump that updates atomic RX/TX byte counters on every chunk
/// so UI statistics update smoothly during long-lived downloads, uploads, and streams.
async fn metered_relay(
    client: &mut TcpStream,
    outbound: &mut TcpStream,
    counters: &Arc<TrafficCounters>,
) {
    let _guard = ActiveConnGuard::enter(counters);
    let (mut c_read, mut c_write) = client.split();
    let (mut o_read, mut o_write) = outbound.split();

    let tx_counters = Arc::clone(counters);
    let up = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match c_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if o_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    tx_counters.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = o_write.shutdown().await;
    };

    let rx_counters = Arc::clone(counters);
    let down = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match o_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if c_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    rx_counters.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = c_write.shutdown().await;
    };

    tokio::join!(up, down);
}

impl Drop for InterfaceBridgeProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_bridge_client(mut stream: TcpStream, ctx: BridgeContext) -> Result<()> {
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5_bridge(&mut stream, &ctx).await
    } else {
        handle_http_bridge(&mut stream, &ctx).await
    }
}

async fn handle_socks5_bridge(stream: &mut TcpStream, ctx: &BridgeContext) -> Result<()> {
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    if greet[0] != 0x05 {
        bail!("invalid SOCKS5 greeting");
    }
    let mut methods = vec![0u8; greet[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("invalid SOCKS5 request version");
    }
    if hdr[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("unsupported SOCKS5 command 0x{:02x}", hdr[1]);
    }

    let dst_host = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            String::from_utf8(domain).context("non-UTF8 SOCKS5 domain")?
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        other => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported SOCKS5 ATYP 0x{other:02x}");
        }
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let dst_port = u16::from_be_bytes(port_bytes);

    match connect_via_bridge_ctx(ctx, &dst_host, dst_port).await {
        Ok(mut outbound) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            metered_relay(stream, &mut outbound, &ctx.counters).await;
            Ok(())
        }
        Err(e) => {
            let _ = stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(e)
        }
    }
}

async fn handle_http_bridge(stream: &mut TcpStream, ctx: &BridgeContext) -> Result<()> {
    let mut raw_head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while raw_head.len() < 16 * 1024 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Ok(());
        }
        raw_head.push(byte[0]);
        if raw_head.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let status = req.parse(&raw_head).context("malformed HTTP proxy request")?;
    if !status.is_complete() {
        bail!("incomplete HTTP proxy request headers");
    }

    let method = req.method.unwrap_or("");
    let target = req.path.unwrap_or("");
    let version = if req.version == Some(0) {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target, 443)?;
        match connect_via_bridge_ctx(ctx, &host, port).await {
            Ok(mut outbound) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                metered_relay(stream, &mut outbound, &ctx.counters).await;
                Ok(())
            }
            Err(e) => {
                send_http_502(stream, &ctx.interface, &e).await;
                Err(e)
            }
        }
    } else {
        let host_hdr = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("host"))
            .and_then(|h| std::str::from_utf8(h.value).ok());
        let (host, port, path) = parse_http_proxy_target(target, host_hdr)?;
        match connect_via_bridge_ctx(ctx, &host, port).await {
            Ok(mut outbound) => {
                let mut forwarded = format!("{method} {path} {version}\r\n");
                for h in req.headers.iter() {
                    if h.name.eq_ignore_ascii_case("proxy-connection")
                        || h.name.eq_ignore_ascii_case("proxy-authorization")
                    {
                        continue;
                    }
                    if let Ok(val) = std::str::from_utf8(h.value) {
                        forwarded.push_str(&format!("{}: {val}\r\n", h.name));
                    }
                }
                forwarded.push_str("\r\n");
                let fwd_bytes = forwarded.as_bytes();
                outbound.write_all(fwd_bytes).await?;
                ctx.counters
                    .bytes_tx
                    .fetch_add(fwd_bytes.len() as u64, Ordering::Relaxed);
                metered_relay(stream, &mut outbound, &ctx.counters).await;
                Ok(())
            }
            Err(e) => {
                send_http_502(stream, &ctx.interface, &e).await;
                Err(e)
            }
        }
    }
}

async fn send_http_502(stream: &mut TcpStream, interface: &str, err: &anyhow::Error) {
    let body = format!("Mord Interface Bridge ({interface}) blocked/failed: {err}\n");
    let resp = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let parsed = url::Url::parse(&format!("http://{authority}"))
        .with_context(|| format!("invalid authority `{authority}`"))?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .context("empty CONNECT authority")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    Ok((host, parsed.port().unwrap_or(default_port)))
}

fn parse_http_proxy_target(target: &str, host_header: Option<&str>) -> Result<(String, u16, String)> {
    if let Ok(parsed) = url::Url::parse(target)
        && let Some(host_raw) = parsed.host_str()
    {
        let host = host_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut path = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        return Ok((host, port, path));
    }
    if let Some(h) = host_header {
        let (host, port) = parse_authority(h.trim(), 80)?;
        return Ok((host, port, target.to_string()));
    }
    bail!("could not determine destination host for `{target}`")
}

fn is_mord_managed_slot(iface: &str) -> bool {
    iface.starts_with("mordwg")
        || iface
            .strip_prefix("utun")
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n >= 20)
}

fn resolve_live_bridge_interface(pinned: &str, provider: Option<VpnProvider>) -> Option<String> {
    if interface_is_ready(pinned) {
        return Some(pinned.to_string());
    }
    if is_mord_managed_slot(pinned) {
        return None;
    }
    if let Some(prov) = provider {
        for (iface, p) in discover_wg_socket_interfaces() {
            if !is_mord_managed_slot(&iface) && p == prov && interface_is_ready(&iface) {
                return Some(iface);
            }
        }
    }
    None
}

async fn connect_via_bridge_ctx(
    ctx: &BridgeContext,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream> {
    let live_iface = match resolve_live_bridge_interface(&ctx.interface, ctx.vpn_provider) {
        Some(ifn) => ifn,
        None if ctx.kill_switch => {
            ctx.counters
                .blocked_connections
                .fetch_add(1, Ordering::Relaxed);
            bail!(
                "Moon Door: interface `{}` is unavailable; refusing fallback to other interfaces",
                ctx.interface
            );
        }
        None => ctx.interface.clone(),
    };

    let cached_ips = if dst_host.parse::<IpAddr>().is_err() && !ctx.dns_servers.is_empty() {
        let key = format!("{live_iface}:{}", dst_host.to_ascii_lowercase());
        ctx.dns_cache.lock().ok().and_then(|mut guard| {
            if let Some((ips, ts)) = guard.get(&key) {
                if ts.elapsed() < Duration::from_secs(60) {
                    return Some(ips.clone());
                }
                guard.remove(&key);
            }
            None
        })
    } else {
        None
    };

    let targets: Vec<SocketAddr> = if let Ok(ip) = dst_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, dst_port)]
    } else if let Some(ips) = cached_ips {
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, dst_port))
            .collect()
    } else if !ctx.dns_servers.is_empty() {
        let skip_udp53 = ctx
            .udp53_blocked_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until);

        let ips = if skip_udp53 {
            resolve_host_via_interface_doh(&live_iface, dst_host, &ctx.dns_servers).await?
        } else {
            match resolve_host_via_interface_dns(&live_iface, dst_host, &ctx.dns_servers).await {
                Ok(ips) => ips,
                Err(_) => {
                    let ips = resolve_host_via_interface_doh(
                        &live_iface,
                        dst_host,
                        &ctx.dns_servers,
                    )
                    .await?;
                    if let Ok(mut guard) = ctx.udp53_blocked_until.lock() {
                        *guard = Some(Instant::now() + Duration::from_secs(60));
                    }
                    ips
                }
            }
        };
        let key = format!("{live_iface}:{}", dst_host.to_ascii_lowercase());
        if let Ok(mut guard) = ctx.dns_cache.lock() {
            if guard.len() > 512 {
                guard.clear();
            }
            guard.insert(key, (ips.clone(), Instant::now()));
        }
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, dst_port))
            .collect()
    } else {
        tokio::net::lookup_host((dst_host, dst_port))
            .await
            .with_context(|| format!("failed to resolve `{dst_host}`"))?
            .collect()
    };

    dial_targets_on_interface(&live_iface, dst_host, dst_port, &targets).await
}

/// Dial `dst_host:dst_port` directly over `interface` using `IP_BOUND_IF` / `SO_BINDTODEVICE`,
/// enforcing the Moon Door fail-closed check and interface-bound UDP DNS resolution.
pub async fn connect_via_interface(
    interface: &str,
    dst_host: &str,
    dst_port: u16,
    dns_servers: &[IpAddr],
    kill_switch: bool,
) -> Result<TcpStream> {
    if kill_switch && !interface_is_ready(interface) {
        bail!("Moon Door: interface `{interface}` is unavailable; refusing fallback to other interfaces");
    }

    let targets: Vec<SocketAddr> = if let Ok(ip) = dst_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, dst_port)]
    } else if !dns_servers.is_empty() {
        let ips = resolve_host_via_interface_dns(interface, dst_host, dns_servers).await?;
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, dst_port))
            .collect()
    } else {
        tokio::net::lookup_host((dst_host, dst_port))
            .await
            .with_context(|| format!("failed to resolve `{dst_host}`"))?
            .collect()
    };

    dial_targets_on_interface(interface, dst_host, dst_port, &targets).await
}

async fn dial_targets_on_interface(
    interface: &str,
    dst_host: &str,
    dst_port: u16,
    targets: &[SocketAddr],
) -> Result<TcpStream> {
    if targets.is_empty() {
        bail!("no IP addresses resolved for `{dst_host}`");
    }

    let mut last_err = None;
    for &target in targets {
        let domain = match target {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        bind_socket_to_interface(&sock, interface, target.ip())?;
        sock.set_nonblocking(true)?;
        let std_sock: std::net::TcpStream = sock.into();
        let tokio_sock = tokio::net::TcpSocket::from_std_stream(std_sock);
        match tokio::time::timeout(Duration::from_secs(12), tokio_sock.connect(target)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
            Err(_) => {
                last_err = Some(anyhow::anyhow!(
                    "connect to {target} via `{interface}` timed out"
                ))
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("failed to connect to `{dst_host}:{dst_port}` via `{interface}`")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProxyConfig, ProxyProtocol};
    use crate::proxy::connect_via_proxy;

    #[tokio::test]
    async fn test_interface_bridge_socks5_and_http_connect() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut s, _)) = echo_listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = s.read(&mut buf).await {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    });
                }
            }
        });

        let lo_iface = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
        let mut bridge = InterfaceBridgeProxy::start(lo_iface.into(), vec![], true)
            .await
            .unwrap();

        let http_cfg = ProxyConfig {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".into(),
            port: bridge.listen_addr.port(),
            username: None,
            password: None,
            via_interface: None,
        };
        let mut http_tun = connect_via_proxy(&http_cfg, "127.0.0.1", echo_addr.port())
            .await
            .unwrap();
        http_tun.write_all(b"amnezia-http-ok!").await.unwrap();
        let mut r1 = [0u8; 16];
        http_tun.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"amnezia-http-ok!");

        let socks_cfg = ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: bridge.listen_addr.port(),
            username: None,
            password: None,
            via_interface: None,
        };
        let mut socks_tun = connect_via_proxy(&socks_cfg, "127.0.0.1", echo_addr.port())
            .await
            .unwrap();
        socks_tun.write_all(b"amnezia-sock-ok!").await.unwrap();
        let mut r2 = [0u8; 16];
        socks_tun.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"amnezia-sock-ok!");

        // Verify live byte & connection counters recorded both HTTP CONNECT + SOCKS5 tunnels
        let stats = bridge.traffic_snapshot();
        assert_eq!(stats.bytes_tx, 32);
        assert_eq!(stats.bytes_rx, 32);
        assert_eq!(stats.total_connections, 2);

        bridge.stop();
    }

    #[tokio::test]
    async fn test_interface_bridge_fail_closed_unavailable_interface() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();

        let mut bridge = InterfaceBridgeProxy::start("utun999".into(), vec![], true)
            .await
            .unwrap();

        let socks_cfg = ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: bridge.listen_addr.port(),
            username: None,
            password: None,
            via_interface: None,
        };
        let res = connect_via_proxy(&socks_cfg, "127.0.0.1", echo_addr.port()).await;
        assert!(
            res.is_err(),
            "Moon Door must reject traffic when target VPN interface is unavailable"
        );
        assert_eq!(bridge.traffic_snapshot().blocked_connections, 1);
        bridge.stop();
    }
}
