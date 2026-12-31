//! Upstream HTTP `CONNECT` + SOCKS5 proxy client and Linux `TransparentProxyRelay`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{Context, Result, bail};
use base64::Engine;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::model::{ProxyConfig, ProxyProtocol};

use super::bind_socket_to_interface;

/// Connect to `dst_host:dst_port` through an upstream HTTP (`CONNECT`) or SOCKS5 proxy.
/// If `proxy.via_interface` is set, the socket to the proxy itself is bound to that interface.
pub async fn connect_via_proxy(
    proxy: &ProxyConfig,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream> {
    let mut stream = connect_to_proxy_endpoint(proxy).await?;
    match proxy.protocol {
        ProxyProtocol::Http => {
            http_connect_handshake(&mut stream, proxy, dst_host, dst_port).await?
        }
        ProxyProtocol::Socks5 => {
            socks5_connect_handshake(&mut stream, proxy, dst_host, dst_port).await?
        }
    }
    Ok(stream)
}

async fn connect_to_proxy_endpoint(proxy: &ProxyConfig) -> Result<TcpStream> {
    let addr_str = format!("{}:{}", proxy.host, proxy.port);
    if let Some(ref iface) = proxy.via_interface {
        let mut addrs = tokio::net::lookup_host(&addr_str)
            .await
            .with_context(|| format!("failed to resolve proxy host `{addr_str}`"))?;
        let target = addrs
            .next()
            .with_context(|| format!("no addresses resolved for `{addr_str}`"))?;
        let domain = match target {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        bind_socket_to_interface(&sock, iface, target.ip())?;
        sock.set_nonblocking(true)?;
        let std_sock: std::net::TcpStream = sock.into();
        let tokio_sock = tokio::net::TcpSocket::from_std_stream(std_sock);
        let stream = tokio_sock
            .connect(target)
            .await
            .with_context(|| format!("failed to connect to proxy {target} via {iface}"))?;
        Ok(stream)
    } else {
        TcpStream::connect(&addr_str)
            .await
            .with_context(|| format!("failed to connect to proxy `{addr_str}`"))
    }
}

/// Perform an RFC 9110 HTTP `CONNECT` tunnel handshake with optional Basic authentication,
/// validating the response with `httparse`.
async fn http_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyConfig,
    dst_host: &str,
    dst_port: u16,
) -> Result<()> {
    let authority = if dst_host.contains(':') {
        format!("[{dst_host}]:{dst_port}")
    } else {
        format!("{dst_host}:{dst_port}")
    };

    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(ref user) = proxy.username
        && !user.is_empty()
    {
        let pass = proxy.password.as_deref().unwrap_or("");
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while head.len() < 8192 {
        let n = stream.read(&mut b).await?;
        if n == 0 {
            bail!("HTTP proxy closed connection during CONNECT handshake to {authority}");
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let status = resp
        .parse(&head)
        .context("malformed HTTP response from proxy")?;
    if !status.is_complete() || resp.code != Some(200) {
        bail!(
            "HTTP proxy rejected CONNECT to {authority}: HTTP {:?} {}",
            resp.code,
            resp.reason.unwrap_or("")
        );
    }
    Ok(())
}

/// Perform an RFC 1928 SOCKS5 `CONNECT` handshake (with optional RFC 1929 username/password auth).
async fn socks5_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyConfig,
    dst_host: &str,
    dst_port: u16,
) -> Result<()> {
    let has_auth = proxy.username.as_deref().is_some_and(|u| !u.is_empty());

    // 1. Greeting
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        bail!("invalid SOCKS5 version byte: {}", method_resp[0]);
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let user = proxy.username.as_deref().unwrap_or("").as_bytes();
            let pass = proxy.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                bail!("SOCKS5 credentials exceed 255 bytes");
            }
            let mut auth_buf = Vec::with_capacity(3 + user.len() + pass.len());
            auth_buf.push(0x01);
            auth_buf.push(user.len() as u8);
            auth_buf.extend_from_slice(user);
            auth_buf.push(pass.len() as u8);
            auth_buf.extend_from_slice(pass);
            stream.write_all(&auth_buf).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                bail!("SOCKS5 authentication rejected (code {})", auth_resp[1]);
            }
        }
        0xff => bail!("SOCKS5 proxy rejected all offered authentication methods"),
        other => bail!("unsupported SOCKS5 authentication method 0x{other:02x}"),
    }

    // 2. CONNECT request
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = dst_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = dst_host.as_bytes();
        if host_bytes.len() > 255 {
            bail!("destination hostname exceeds 255 bytes");
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&dst_port.to_be_bytes());
    stream.write_all(&req).await?;

    // 3. Read reply header
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        bail!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        other => bail!("invalid SOCKS5 reply ATYP 0x{other:02x}"),
    }

    Ok(())
}

/// Local transparent TCP proxy relay used by Linux `mordd` (with `nftables redirect` + `SO_ORIGINAL_DST`)
/// to force all TCP traffic from an app's cgroup v2 scope through an upstream HTTP or SOCKS5 proxy
/// even when the app ignores `HTTP_PROXY`/`ALL_PROXY` environment variables.
pub struct TransparentProxyRelay {
    pub listen_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl TransparentProxyRelay {
    pub async fn start(proxy: ProxyConfig) -> Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .context("failed to bind local transparent proxy relay")?;
        let listen_addr = listener.local_addr()?;
        let (tx, mut rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        if let Ok((mut inbound, _peer)) = res {
                            let cfg = proxy.clone();
                            tokio::spawn(async move {
                                if let Ok(orig_dst) = get_original_dst(&inbound)
                                    && let Ok(mut outbound) = connect_via_proxy(
                                        &cfg,
                                        &orig_dst.ip().to_string(),
                                        orig_dst.port(),
                                    ).await
                                {
                                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                }
                            });
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            shutdown_tx: Some(tx),
        })
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for TransparentProxyRelay {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "linux")]
fn get_original_dst(stream: &TcpStream) -> Result<SocketAddr> {
    use std::os::fd::AsRawFd;
    const SO_ORIGINAL_DST: libc::c_int = 80;
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("SO_ORIGINAL_DST failed");
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Ok(SocketAddr::from((ip, port)))
}

#[cfg(not(target_os = "linux"))]
fn get_original_dst(stream: &TcpStream) -> Result<SocketAddr> {
    Ok(stream.local_addr()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[tokio::test]
    async fn test_http_connect_proxy_tunnel() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut client, _)) = proxy_listener.accept().await {
                let mut reader = BufReader::new(&mut client);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let target = line.split_whitespace().nth(1).unwrap().to_string();
                let mut saw_auth = false;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).await.unwrap();
                    if h.to_ascii_lowercase().starts_with("proxy-authorization: basic ") {
                        saw_auth = true;
                    }
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                assert!(saw_auth, "expected Basic Proxy-Authorization header");
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let mut upstream = TcpStream::connect(target).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });

        let cfg = ProxyConfig {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".into(),
            port: proxy_addr.port(),
            username: Some("corp".into()),
            password: Some("s3cr3t".into()),
            via_interface: None,
        };
        let mut tun = connect_via_proxy(&cfg, "127.0.0.1", echo_addr.port())
            .await
            .unwrap();
        tun.write_all(b"hello-http-proxy").await.unwrap();
        let mut resp = [0u8; 16];
        tun.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-http-proxy");
    }

    #[tokio::test]
    async fn test_socks5_proxy_tunnel_with_auth() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut client, _)) = proxy_listener.accept().await {
                let mut greet = [0u8; 2];
                client.read_exact(&mut greet).await.unwrap();
                let mut methods = vec![0u8; greet[1] as usize];
                client.read_exact(&mut methods).await.unwrap();
                client.write_all(&[0x05, 0x02]).await.unwrap();

                let mut auth_hdr = [0u8; 2];
                client.read_exact(&mut auth_hdr).await.unwrap();
                let mut user = vec![0u8; auth_hdr[1] as usize];
                client.read_exact(&mut user).await.unwrap();
                let mut plen = [0u8; 1];
                client.read_exact(&mut plen).await.unwrap();
                let mut pass = vec![0u8; plen[0] as usize];
                client.read_exact(&mut pass).await.unwrap();
                assert_eq!(user, b"admin");
                assert_eq!(pass, b"pass123");
                client.write_all(&[0x01, 0x00]).await.unwrap();

                let mut req_hdr = [0u8; 4];
                client.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(req_hdr[1], 0x01);
                assert_eq!(req_hdr[3], 0x01);
                let mut addr = [0u8; 4];
                let mut port = [0u8; 2];
                client.read_exact(&mut addr).await.unwrap();
                client.read_exact(&mut port).await.unwrap();
                let dst = SocketAddr::from((Ipv4Addr::from(addr), u16::from_be_bytes(port)));

                let mut upstream = TcpStream::connect(dst).await.unwrap();
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });

        let cfg = ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: proxy_addr.port(),
            username: Some("admin".into()),
            password: Some("pass123".into()),
            via_interface: None,
        };
        let mut tun = connect_via_proxy(&cfg, "127.0.0.1", echo_addr.port())
            .await
            .unwrap();
        tun.write_all(b"hello-socks5-ok!").await.unwrap();
        let mut resp = [0u8; 16];
        tun.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-socks5-ok!");
    }
}
