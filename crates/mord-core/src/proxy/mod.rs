//! Upstream proxy client (`HTTP CONNECT` + `SOCKS5`), Linux `TransparentProxyRelay`,
//! interface-bound DNS (UDP:53 + encrypted DoH TCP:443 via `simple-dns`), and the zero-root
//! dual-protocol `InterfaceBridgeProxy`.

pub mod bridge;
pub mod client;
pub mod dns;

use std::net::{IpAddr, Ipv6Addr};

use anyhow::Result;
use socket2::Socket;

pub use bridge::{InterfaceBridgeProxy, LiveBridgePolicy, connect_via_interface};
pub use client::{TransparentProxyRelay, connect_via_proxy};
pub use dns::{build_dns_a_query, parse_dns_a_answers, resolve_host_via_interface_doh};

/// Bind a TCP or UDP `socket2::Socket` strictly to `interface` using `IP_BOUND_IF` /
/// `IPV6_BOUND_IF` on macOS or `SO_BINDTODEVICE` on Linux.
pub(crate) fn bind_socket_to_interface(sock: &Socket, interface: &str, target: IpAddr) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use anyhow::Context;
        let _ = target;
        sock.bind_device(Some(interface.as_bytes()))
            .with_context(|| format!("SO_BINDTODEVICE({interface}) failed"))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        use anyhow::{Context, bail};
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        let c_iface = CString::new(interface)?;
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            bail!("interface `{interface}` not found");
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

/// Fast zero-subprocess check that `interface` exists, is `IFF_UP | IFF_RUNNING`,
/// and currently holds an IPv4 or non-link-local IPv6 address (or is loopback).
pub fn interface_is_ready(interface: &str) -> bool {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return false;
    }

    let mut ready = false;
    unsafe {
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                if name == interface {
                    let flags = ifa.ifa_flags as i32;
                    let up_and_running =
                        (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
                    if up_and_running && !ifa.ifa_addr.is_null() {
                        let family = (*ifa.ifa_addr).sa_family as i32;
                        if family == libc::AF_INET {
                            ready = true;
                            break;
                        } else if family == libc::AF_INET6 {
                            let sa6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                            let ip6 = Ipv6Addr::from(sa6.sin6_addr.s6_addr);
                            if (ip6.segments()[0] & 0xffc0) != 0xfe80 {
                                ready = true;
                                break;
                            }
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    ready
}
