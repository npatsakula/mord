//! Interface-bound DNS resolution (UDP:53 + encrypted RFC 8484 DoH over TCP:443)
//! using `simple-dns` for RFC 1035 wire encoding/decoding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use simple_dns::rdata::RData;
use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, TYPE};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use super::bind_socket_to_interface;

const DNS_TXID: u16 = 0x4d4f;

/// Build a standard recursive RFC 1035 `A` (IN) query packet using `simple-dns`.
pub fn build_dns_a_query(hostname: &str, txid: u16) -> Result<Vec<u8>> {
    let clean = hostname.trim_end_matches('.');
    let name = Name::new(clean).with_context(|| format!("invalid DNS name `{hostname}`"))?;
    let mut pkt = Packet::new_query(txid);
    pkt.set_flags(PacketFlag::RECURSION_DESIRED);
    pkt.questions.push(Question::new(
        name,
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    pkt.build_bytes_vec()
        .context("failed to serialize DNS query packet")
}

/// Extract IPv4 (`A`) and IPv6 (`AAAA`) answer records from a raw RFC 1035 DNS response
/// using `simple-dns`.
pub fn parse_dns_a_answers(pkt: &[u8], expected_txid: u16) -> Vec<IpAddr> {
    let Ok(parsed) = Packet::parse(pkt) else {
        return Vec::new();
    };
    if parsed.id() != expected_txid {
        return Vec::new();
    }
    parsed
        .answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(a) => Some(IpAddr::V4(Ipv4Addr::from(a.address))),
            RData::AAAA(aaaa) => Some(IpAddr::V6(Ipv6Addr::from(aaaa.address))),
            _ => None,
        })
        .collect()
}

/// Resolve `hostname` (`A` records) by sending an RFC 1035 UDP:53 query directly over
/// `interface` (`IP_BOUND_IF` / `SO_BINDTODEVICE`) to `dns_servers` (with 1 retry per server).
pub(crate) async fn resolve_host_via_interface_dns(
    interface: &str,
    hostname: &str,
    dns_servers: &[IpAddr],
) -> Result<Vec<IpAddr>> {
    let query = build_dns_a_query(hostname, DNS_TXID)?;
    let mut last_err = None;

    for &server in dns_servers {
        let domain = match server {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let bind_addr = match server {
            IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            IpAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };

        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        bind_socket_to_interface(&sock, interface, server)?;
        sock.bind(&bind_addr.into())?;
        sock.set_nonblocking(true)?;
        let std_udp: std::net::UdpSocket = sock.into();
        let udp = UdpSocket::from_std(std_udp)?;

        let dst = SocketAddr::new(server, 53);
        for _attempt in 0..2 {
            if let Err(e) = udp.send_to(&query, dst).await {
                last_err = Some(anyhow::Error::from(e));
                break;
            }
            let mut resp = [0u8; 1500];
            match tokio::time::timeout(Duration::from_secs(2), udp.recv(&mut resp)).await {
                Ok(Ok(n)) => {
                    let ips = parse_dns_a_answers(&resp[..n], DNS_TXID);
                    if !ips.is_empty() {
                        return Ok(ips);
                    }
                    break;
                }
                Ok(Err(e)) => {
                    last_err = Some(anyhow::Error::from(e));
                    break;
                }
                Err(_) => {
                    last_err = Some(anyhow::anyhow!(
                        "DNS query to {server} via `{interface}` timed out"
                    ));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("no A records resolved for `{hostname}` via `{interface}` DNS")
    }))
}

/// Resolve `hostname` (`A` records) using RFC 8484 DNS-over-HTTPS (TCP:443) strictly pinned
/// to `interface` via `IP_BOUND_IF` / `SO_BINDTODEVICE`.
///
/// Works even when another VPN client (such as AmneziaVPN Client in Split Tunneling or Full
/// Tunnel mode) installs a `pf` `blockDNS` rule blocking port 53 to third-party DNS servers,
/// while guaranteeing zero DNS leakage off `interface`.
pub async fn resolve_host_via_interface_doh(
    interface: &str,
    hostname: &str,
    preferred_dns: &[IpAddr],
) -> Result<Vec<IpAddr>> {
    let query = build_dns_a_query(hostname, DNS_TXID)?;

    let known_doh: &[(IpAddr, &str)] = &[
        (IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), "1.0.0.1"),
        (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "1.1.1.1"),
        (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), "8.8.8.8"),
        (IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), "8.8.4.4"),
        (IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), "9.9.9.9"),
    ];

    let mut endpoints: Vec<(IpAddr, &'static str)> = Vec::new();
    for &srv in preferred_dns {
        if let Some(&pair) = known_doh.iter().find(|(ip, _)| *ip == srv)
            && !endpoints.contains(&pair)
        {
            endpoints.push(pair);
        }
    }
    for &fallback in &known_doh[..3] {
        if !endpoints.contains(&fallback) {
            endpoints.push(fallback);
        }
    }

    let iface_owned = interface.to_string();
    let host_owned = hostname.to_string();

    tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};

        let connector = native_tls::TlsConnector::new()
            .context("failed to initialize native TLS connector for DoH")?;
        let mut last_err = None;

        for (ip, sni) in endpoints {
            let target = SocketAddr::new(ip, 443);
            let domain = match ip {
                IpAddr::V4(_) => Domain::IPV4,
                IpAddr::V6(_) => Domain::IPV6,
            };
            let sock = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(anyhow::Error::from(e));
                    continue;
                }
            };
            if let Err(e) = bind_socket_to_interface(&sock, &iface_owned, ip) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = sock.connect_timeout(&target.into(), Duration::from_secs(4)) {
                last_err = Some(anyhow::Error::from(e));
                continue;
            }
            let std_stream: std::net::TcpStream = sock.into();
            let _ = std_stream.set_read_timeout(Some(Duration::from_secs(4)));
            let _ = std_stream.set_write_timeout(Some(Duration::from_secs(4)));

            let mut tls = match connector.connect(sni, std_stream) {
                Ok(t) => t,
                Err(e) => {
                    last_err = Some(anyhow::anyhow!("DoH TLS handshake to {ip} failed: {e}"));
                    continue;
                }
            };

            let req_head = format!(
                "POST /dns-query HTTP/1.0\r\n\
                 Host: {sni}\r\n\
                 Content-Type: application/dns-message\r\n\
                 Accept: application/dns-message\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                query.len()
            );
            if let Err(e) = tls
                .write_all(req_head.as_bytes())
                .and_then(|_| tls.write_all(&query))
                .and_then(|_| tls.flush())
            {
                last_err = Some(anyhow::Error::from(e));
                continue;
            }

            let mut resp = Vec::with_capacity(1024);
            let _ = tls.read_to_end(&mut resp);
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut parsed = httparse::Response::new(&mut headers);
            if let Ok(httparse::Status::Complete(body_off)) = parsed.parse(&resp)
                && parsed.code == Some(200)
            {
                let ips = parse_dns_a_answers(&resp[body_off..], DNS_TXID);
                if !ips.is_empty() {
                    return Ok(ips);
                }
            }
            last_err = Some(anyhow::anyhow!(
                "DoH server {ip} returned no A records for `{host_owned}` via `{iface_owned}`"
            ));
        }

        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("DoH resolution failed for `{host_owned}` via `{iface_owned}`")
        }))
    })
    .await
    .context("DoH worker task panicked")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use simple_dns::rdata::A;
    use simple_dns::ResourceRecord;

    #[test]
    fn test_dns_packet_build_and_parse() {
        let query = build_dns_a_query("example.com", 0x1234).unwrap();
        let parsed_q = Packet::parse(&query).unwrap();
        assert_eq!(parsed_q.id(), 0x1234);
        assert_eq!(parsed_q.questions.len(), 1);

        let mut reply = Packet::new_reply(0x1234);
        reply.answers.push(ResourceRecord::new(
            Name::new("example.com").unwrap(),
            CLASS::IN,
            60,
            RData::A(A::from(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let wire = reply.build_bytes_vec().unwrap();
        let ips = parse_dns_a_answers(&wire, 0x1234);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }
}
