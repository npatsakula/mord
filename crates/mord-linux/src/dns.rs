use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tracing::{debug, warn};
use uuid::Uuid;

/// A lightweight per-app local DNS forwarder whose upstream sockets are explicitly
/// bound to the target network interface (`SO_BINDTODEVICE` on Linux, `IP_BOUND_IF` on macOS).
///
/// This prevents DNS leaks via `systemd-resolved` or the host default route when routing
/// an application over a VPN tunnel with split-horizon DNS.
pub struct InterfaceDnsForwarder {
    pub listen_addr: SocketAddr,
    pub interface: String,
    pub upstream_servers: Vec<IpAddr>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl InterfaceDnsForwarder {
    pub async fn start(interface: String, upstream_servers: Vec<IpAddr>) -> Result<Self> {
        // On Linux, bind `0.0.0.0:0` so nftables `nat_output` can DNAT external `:53` queries
        // to the target interface's local IPv4 address without requiring `route_localnet=1`
        // (nftables `filter_input` blocks non-loopback access to this port).
        // `listen_addr` still advertises `127.0.0.1:<port>` for per-app `/etc/resolv.conf`.
        let bind_ip = if cfg!(target_os = "linux") {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        let listener = UdpSocket::bind(SocketAddr::from((bind_ip, 0)))
            .await
            .context("failed to bind local DNS forwarder socket")?;
        let port = listener.local_addr()?.port();
        let listen_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = Arc::new(listener);

        let (tx, mut rx) = oneshot::channel::<()>();
        let iface_clone = interface.clone();
        let servers_clone = upstream_servers.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = &mut rx => {
                        debug!(interface = %iface_clone, "stopping interface DNS forwarder");
                        break;
                    }
                    res = listener.recv_from(&mut buf) => {
                        match res {
                            Ok((len, peer)) => {
                                let query = buf[..len].to_vec();
                                let sock = Arc::clone(&listener);
                                let iface = iface_clone.clone();
                                let servers = servers_clone.clone();
                                tokio::spawn(async move {
                                    if let Ok(resp) = forward_dns_query(&iface, &servers, &query).await {
                                        let _ = sock.send_to(&resp, peer).await;
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "DNS forwarder recv error");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            interface,
            upstream_servers,
            shutdown_tx: Some(tx),
        })
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for InterfaceDnsForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn forward_dns_query(
    interface: &str,
    upstreams: &[IpAddr],
    query: &[u8],
) -> Result<Vec<u8>> {
    let mut last_err = None;
    for &upstream_ip in upstreams {
        let domain = match upstream_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        bind_socket_to_interface(&sock, interface, upstream_ip)?;
        sock.set_nonblocking(true)?;

        let bind_addr: SocketAddr = match upstream_ip {
            IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            IpAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        sock.bind(&bind_addr.into())?;

        let std_sock: std::net::UdpSocket = sock.into();
        let tokio_sock = UdpSocket::from_std(std_sock)?;
        let target = SocketAddr::new(upstream_ip, 53);

        match tokio::time::timeout(Duration::from_secs(3), async {
            tokio_sock.send_to(query, target).await?;
            let mut resp = vec![0u8; 4096];
            let (n, _) = tokio_sock.recv_from(&mut resp).await?;
            resp.truncate(n);
            Ok::<Vec<u8>, anyhow::Error>(resp)
        })
        .await
        {
            Ok(Ok(resp)) => return Ok(resp),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => last_err = Some(anyhow::anyhow!("DNS query to {upstream_ip} timed out")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no upstream DNS servers configured")))
}

/// Bind a socket directly to an OS network interface by name.
pub fn bind_socket_to_interface(sock: &Socket, interface: &str, target: IpAddr) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = target;
        sock.bind_device(Some(interface.as_bytes()))
            .with_context(|| format!("SO_BINDTODEVICE({interface}) failed"))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        let c_iface = CString::new(interface)?;
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            anyhow::bail!("interface `{interface}` not found");
        }
        let (level, optname) = match target {
            IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
            IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                optname,
                (&ifindex as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("IP_BOUND_IF({interface}) failed"));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (sock, interface, target);
        Ok(())
    }
}

/// Render a private `resolv.conf` file for bind-mounting into an app's mount namespace.
pub fn render_resolv_conf(nameservers: &[IpAddr], search_domains: &[String]) -> String {
    let mut out = String::from("# Generated by Mord (interface-scoped DNS)\n");
    if !search_domains.is_empty() {
        out.push_str("search ");
        out.push_str(&search_domains.join(" "));
        out.push('\n');
    }
    for ns in nameservers {
        out.push_str(&format!("nameserver {ns}\n"));
    }
    out.push_str("options edns0 trust-ad\n");
    out
}

/// Write a per-app resolv.conf file under `/run/mord/dns/` (or fallback temp dir).
pub fn write_app_resolv_conf(
    app_id: Uuid,
    nameservers: &[IpAddr],
    search_domains: &[String],
) -> Result<PathBuf> {
    let base = PathBuf::from("/run/mord/dns");
    let dir = if std::fs::create_dir_all(&base).is_ok() {
        base
    } else {
        let fallback = std::env::temp_dir().join("mord-dns");
        std::fs::create_dir_all(&fallback)?;
        fallback
    };
    let path = dir.join(format!("{}.resolv.conf", app_id.simple()));
    std::fs::write(&path, render_resolv_conf(nameservers, search_domains))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_resolv_conf() {
        let content = render_resolv_conf(
            &[
                "10.8.0.1".parse().unwrap(),
                "10.8.0.2".parse().unwrap(),
            ],
            &["corp.internal".into()],
        );
        assert!(content.contains("search corp.internal"));
        assert!(content.contains("nameserver 10.8.0.1"));
        assert!(content.contains("nameserver 10.8.0.2"));
    }
}
