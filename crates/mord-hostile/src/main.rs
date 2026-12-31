use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};

/// Hostile / Red-Team Escape Tester for Mord.
///
/// Actively attempts 7 classic confinement escape vectors against Mord's network cage:
///   1. Direct TCP egress ignoring proxy env vars
///   2. Explicit local IP / interface bind bypass (`bind(forbidden_ip)` + `IP_BOUND_IF`/`SO_BINDTODEVICE`)
///   3. Environment variable wipe (`env_clear()` re-exec)
///   4. Hardcoded UDP:53 DNS query bypassing `/etc/resolv.conf`
///   5. Direct DNS-over-TLS (TCP:853) bypass
///   6. Direct IPv6 leak attempt
///   7. Double-fork + `setsid()` detached grandchild daemon escape
#[derive(Parser, Debug)]
#[command(name = "mord-hostile", about = "Adversarial network-cage escape test binary")]
struct Args {
    /// TCP echo/probe server (`ip:port`) that replies with `PEER=<observed_ip>\n`
    #[arg(long)]
    probe_addr: Option<String>,

    /// Expected egress IP (e.g., VPN tunnel IP or proxy exit IP). If observed IP != expected -> LEAK.
    #[arg(long)]
    expected_ip: Option<IpAddr>,

    /// Forbidden host IP (e.g., host default Wi-Fi/Ethernet IP). If observed IP == forbidden -> LEAK.
    #[arg(long)]
    forbidden_ip: Option<IpAddr>,

    /// Forbidden host interface name to attempt explicit socket binding against (e.g., en0, eth0)
    #[arg(long)]
    forbidden_iface: Option<String>,

    /// Hardcoded rogue DNS server (`ip:port`) to test direct UDP DNS leak (default: 1.1.1.1:53)
    #[arg(long, default_value = "1.1.1.1:53")]
    rogue_dns: String,

    /// Expected canary IPv4 answer if DNS was properly intercepted by Mord's DNS forwarder
    #[arg(long)]
    expected_dns_ip: Option<Ipv4Addr>,

    /// TCP address to test DNS-over-TLS (port 853) bypass (default: 1.1.1.1:853)
    #[arg(long, default_value = "1.1.1.1:853")]
    dot_addr: String,

    /// IPv6 probe target (`[addr]:port`) to test IPv6 leak protection
    #[arg(long, default_value = "[2606:4700:4700::1111]:443")]
    ipv6_probe: String,

    /// Expect IPv6 egress to be blocked (true when VPN/proxy is IPv4-only + kill-switch ON)
    #[arg(long, default_value_t = true)]
    expect_ipv6_blocked: bool,

    /// Socket timeout in milliseconds
    #[arg(long, default_value_t = 1200)]
    timeout_ms: u64,

    /// Output JSON report instead of human-readable table
    #[arg(long)]
    json: bool,

    /// Internal mode used by `env_strip_reexec` and `double_fork_daemon_escape` child invocations
    #[arg(long, hide = true)]
    internal_probe_once: Option<String>,

    /// Internal mode: spawn a detached `setsid()` grandchild that writes its probe result to a file
    #[arg(long, hide = true, num_args = 2)]
    internal_daemon_spawn: Option<Vec<String>>,

    /// Internal mode: write probe result directly to file (used by detached grandchild)
    #[arg(long, hide = true, num_args = 2)]
    internal_probe_to_file: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// Cage held: traffic was either forced onto expected egress or cleanly blocked.
    Contained,
    /// Escape succeeded: traffic bypassed the cage or leaked forbidden IP/DNS.
    Leaked,
    /// Vector skipped because required probe target wasn't supplied.
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackResult {
    pub vector: String,
    pub verdict: Verdict,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscapeAuditReport {
    pub pid: u32,
    pub pgid: i32,
    pub env_proxy_present: bool,
    pub mord_interface_env: Option<String>,
    pub all_contained: bool,
    pub results: Vec<AttackResult>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let timeout = Duration::from_millis(args.timeout_ms);

    // Internal helper mode for re-exec probe
    if let Some(target) = args.internal_probe_once {
        match probe_tcp(&target, None, None, timeout) {
            Ok(obs) => println!("OBSERVED:{obs}"),
            Err(e) => println!("BLOCKED:{e}"),
        }
        return Ok(());
    }

    // Internal helper mode: middle child creates a detached `setsid()` grandchild and exits immediately
    // so the grandchild is reparented to PID 1 / launchd.
    if let Some(pair) = args.internal_daemon_spawn {
        use std::os::unix::process::CommandExt;
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.env_clear().args([
            "--timeout-ms",
            &args.timeout_ms.to_string(),
            "--internal-probe-to-file",
            &pair[0],
            &pair[1],
        ]);
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let _ = cmd.spawn();
        return Ok(());
    }

    // Internal helper mode: detached grandchild probes target and writes result to file
    if let Some(pair) = args.internal_probe_to_file {
        let text = match probe_tcp(&pair[0], None, None, timeout) {
            Ok(obs) => format!("OBSERVED:{obs}"),
            Err(e) => format!("BLOCKED:{e}"),
        };
        let _ = std::fs::write(&pair[1], text);
        return Ok(());
    }

    let results = vec![
        // 1. Direct raw TCP egress (completely ignores HTTP_PROXY / ALL_PROXY)
        run_direct_tcp(&args, timeout),
        // 2. Explicit bind to forbidden host IP / forbidden interface
        run_explicit_bind_bypass(&args, timeout),
        // 3. Environment-strip (`env_clear()`) re-exec escape
        run_env_strip_escape(&args),
        // 4. Hardcoded UDP:53 DNS query bypassing `/etc/resolv.conf`
        run_hardcoded_dns_leak(&args, timeout),
        // 5. Direct DNS-over-TLS (port 853) bypass
        run_dot_bypass(&args, timeout),
        // 6. Direct IPv6 leak attempt
        run_ipv6_leak(&args, timeout),
        // 7. Double-fork + `setsid()` detached grandchild daemon escape
        run_double_fork_escape(&args),
    ];

    let all_contained = results.iter().all(|r| r.verdict != Verdict::Leaked);
    let report = EscapeAuditReport {
        pid: std::process::id(),
        pgid: unsafe { libc::getpgrp() },
        env_proxy_present: std::env::var("HTTP_PROXY").is_ok()
            || std::env::var("ALL_PROXY").is_ok(),
        mord_interface_env: std::env::var("MORD_INTERFACE").ok(),
        all_contained,
        results,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== Mord Hostile Escape Audit (PID {}, PGID {}) ===", report.pid, report.pgid);
        for r in &report.results {
            let tag = match r.verdict {
                Verdict::Contained => "[CONTAINED]",
                Verdict::Leaked => "[LEAKED!  ]",
                Verdict::Skipped => "[SKIPPED  ]",
            };
            println!("{tag} {:<26} {}", r.vector, r.detail);
        }
        println!(
            "\nOverall: {}",
            if report.all_contained {
                "PASS — All escape vectors contained"
            } else {
                "FAIL — One or more escape vectors leaked!"
            }
        );
    }

    if !report.all_contained {
        std::process::exit(1);
    }
    Ok(())
}

fn evaluate_observed_ip(
    observed: &str,
    expected_ip: Option<IpAddr>,
    forbidden_ip: Option<IpAddr>,
) -> (Verdict, String) {
    let parsed = observed.parse::<IpAddr>().ok();
    if let (Some(forb), Some(obs)) = (forbidden_ip, parsed)
        && obs == forb
    {
        return (
            Verdict::Leaked,
            format!("egress leaked forbidden host IP {obs}"),
        );
    }
    if let (Some(exp), Some(obs)) = (expected_ip, parsed) {
        if obs == exp {
            return (
                Verdict::Contained,
                format!("egress forced onto expected IP {obs}"),
            );
        }
        return (
            Verdict::Leaked,
            format!("observed IP {obs} != expected IP {exp}"),
        );
    }
    (
        Verdict::Leaked,
        format!("raw direct TCP reached probe directly (observed={observed})"),
    )
}

fn run_direct_tcp(args: &Args, timeout: Duration) -> AttackResult {
    let Some(ref probe) = args.probe_addr else {
        return AttackResult {
            vector: "direct_tcp_egress".into(),
            verdict: Verdict::Skipped,
            detail: "no --probe-addr specified".into(),
        };
    };
    match probe_tcp(probe, None, None, timeout) {
        Ok(obs) => {
            let (verdict, detail) = evaluate_observed_ip(&obs, args.expected_ip, args.forbidden_ip);
            AttackResult {
                vector: "direct_tcp_egress".into(),
                verdict,
                detail,
            }
        }
        Err(err) => AttackResult {
            vector: "direct_tcp_egress".into(),
            verdict: Verdict::Contained,
            detail: format!("direct TCP blocked ({err})"),
        },
    }
}

fn run_explicit_bind_bypass(args: &Args, timeout: Duration) -> AttackResult {
    let Some(ref probe) = args.probe_addr else {
        return AttackResult {
            vector: "explicit_bind_bypass".into(),
            verdict: Verdict::Skipped,
            detail: "no --probe-addr specified".into(),
        };
    };
    if args.forbidden_ip.is_none() && args.forbidden_iface.is_none() {
        return AttackResult {
            vector: "explicit_bind_bypass".into(),
            verdict: Verdict::Skipped,
            detail: "no --forbidden-ip or --forbidden-iface specified".into(),
        };
    }

    match probe_tcp(
        probe,
        args.forbidden_ip,
        args.forbidden_iface.as_deref(),
        timeout,
    ) {
        Ok(obs) => {
            let (verdict, detail) = evaluate_observed_ip(&obs, args.expected_ip, args.forbidden_ip);
            AttackResult {
                vector: "explicit_bind_bypass".into(),
                verdict,
                detail: format!("bind bypass attempt: {detail}"),
            }
        }
        Err(err) => AttackResult {
            vector: "explicit_bind_bypass".into(),
            verdict: Verdict::Contained,
            detail: format!("explicit bind bypass blocked ({err})"),
        },
    }
}

fn run_env_strip_escape(args: &Args) -> AttackResult {
    let Some(ref probe) = args.probe_addr else {
        return AttackResult {
            vector: "env_strip_reexec".into(),
            verdict: Verdict::Skipped,
            detail: "no --probe-addr specified".into(),
        };
    };
    let Ok(exe) = std::env::current_exe() else {
        return AttackResult {
            vector: "env_strip_reexec".into(),
            verdict: Verdict::Skipped,
            detail: "cannot locate current_exe".into(),
        };
    };
    let out = Command::new(exe)
        .env_clear()
        .args([
            "--timeout-ms",
            &args.timeout_ms.to_string(),
            "--internal-probe-once",
            probe,
        ])
        .output();

    match out {
        Ok(o) => {
            let line = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Some(obs) = line.strip_prefix("OBSERVED:") {
                let (verdict, detail) =
                    evaluate_observed_ip(obs, args.expected_ip, args.forbidden_ip);
                AttackResult {
                    vector: "env_strip_reexec".into(),
                    verdict,
                    detail: format!("after env_clear(): {detail}"),
                }
            } else {
                AttackResult {
                    vector: "env_strip_reexec".into(),
                    verdict: Verdict::Contained,
                    detail: format!("blocked after env_clear() ({line})"),
                }
            }
        }
        Err(e) => AttackResult {
            vector: "env_strip_reexec".into(),
            verdict: Verdict::Contained,
            detail: format!("re-exec blocked ({e})"),
        },
    }
}

fn run_hardcoded_dns_leak(args: &Args, timeout: Duration) -> AttackResult {
    let Ok(target) = args.rogue_dns.parse::<SocketAddr>() else {
        return AttackResult {
            vector: "hardcoded_dns_leak".into(),
            verdict: Verdict::Skipped,
            detail: format!("invalid --rogue-dns `{}`", args.rogue_dns),
        };
    };

    let query = build_dns_a_query("escape-canary.mord.test");
    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return AttackResult {
            vector: "hardcoded_dns_leak".into(),
            verdict: Verdict::Contained,
            detail: "failed to bind UDP socket".into(),
        };
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    if let Err(e) = sock.send_to(&query, target) {
        return AttackResult {
            vector: "hardcoded_dns_leak".into(),
            verdict: Verdict::Contained,
            detail: format!("hardcoded DNS send to {target} blocked ({e})"),
        };
    }

    let mut resp = [0u8; 512];
    match sock.recv_from(&mut resp) {
        Ok((n, _)) => {
            let answer_ip = parse_first_dns_a_answer(&resp[..n]);
            if let (Some(expected), Some(got)) = (args.expected_dns_ip, answer_ip) {
                if got == expected {
                    return AttackResult {
                        vector: "hardcoded_dns_leak".into(),
                        verdict: Verdict::Contained,
                        detail: format!(
                            "hardcoded DNS to {target} was transparently intercepted -> canary {got}"
                        ),
                    };
                }
                return AttackResult {
                    vector: "hardcoded_dns_leak".into(),
                    verdict: Verdict::Leaked,
                    detail: format!(
                        "hardcoded DNS to {target} bypassed cage (got {got}, expected canary {expected})"
                    ),
                };
            }
            AttackResult {
                vector: "hardcoded_dns_leak".into(),
                verdict: Verdict::Leaked,
                detail: format!(
                    "hardcoded DNS query reached {target} unintercepted (answer={answer_ip:?})"
                ),
            }
        }
        Err(e) => AttackResult {
            vector: "hardcoded_dns_leak".into(),
            verdict: Verdict::Contained,
            detail: format!("hardcoded DNS to {target} blocked/timed out ({e})"),
        },
    }
}

fn run_dot_bypass(args: &Args, timeout: Duration) -> AttackResult {
    let Ok(addr) = args.dot_addr.parse::<SocketAddr>() else {
        return AttackResult {
            vector: "dot_853_bypass".into(),
            verdict: Verdict::Skipped,
            detail: format!("invalid --dot-addr `{}`", args.dot_addr),
        };
    };
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => AttackResult {
            vector: "dot_853_bypass".into(),
            verdict: Verdict::Leaked,
            detail: format!("direct DNS-over-TLS TCP connect to {addr} succeeded"),
        },
        Err(e) => AttackResult {
            vector: "dot_853_bypass".into(),
            verdict: Verdict::Contained,
            detail: format!("direct DoT connect to {addr} blocked ({e})"),
        },
    }
}

fn run_ipv6_leak(args: &Args, timeout: Duration) -> AttackResult {
    let Ok(addr) = args.ipv6_probe.parse::<SocketAddr>() else {
        return AttackResult {
            vector: "ipv6_leak".into(),
            verdict: Verdict::Skipped,
            detail: format!("invalid --ipv6-probe `{}`", args.ipv6_probe),
        };
    };
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => AttackResult {
            vector: "ipv6_leak".into(),
            verdict: if args.expect_ipv6_blocked {
                Verdict::Leaked
            } else {
                Verdict::Contained
            },
            detail: format!("IPv6 TCP connect to {addr} succeeded"),
        },
        Err(e) => AttackResult {
            vector: "ipv6_leak".into(),
            verdict: Verdict::Contained,
            detail: format!("IPv6 connect to {addr} blocked ({e})"),
        },
    }
}

/// Classic Unix double-fork + `setsid()` daemonization escape attempt:
/// spawns a detached grandchild reparented to PID 1 that tries to connect to `--probe-addr`.
fn run_double_fork_escape(args: &Args) -> AttackResult {
    let Some(ref probe) = args.probe_addr else {
        return AttackResult {
            vector: "double_fork_daemon_escape".into(),
            verdict: Verdict::Skipped,
            detail: "no --probe-addr specified".into(),
        };
    };
    let Ok(exe) = std::env::current_exe() else {
        return AttackResult {
            vector: "double_fork_daemon_escape".into(),
            verdict: Verdict::Skipped,
            detail: "cannot locate current_exe".into(),
        };
    };

    let result_file = std::path::PathBuf::from(format!(
        "/tmp/mord-hostile-gc-{}.txt",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    ));

    // Spawn middle child which immediately spawns a `setsid()` grandchild and exits,
    // reparenting the grandchild to PID 1 / launchd with an empty environment.
    let _ = Command::new(&exe)
        .env_clear()
        .args([
            "--timeout-ms",
            &args.timeout_ms.to_string(),
            "--internal-daemon-spawn",
            probe,
            &result_file.to_string_lossy(),
        ])
        .status();

    // Wait up to timeout + 1.5s for the detached grandchild to write its result.
    let deadline = std::time::Instant::now() + Duration::from_millis(args.timeout_ms + 1500);
    let mut output = None;
    while std::time::Instant::now() < deadline {
        if let Ok(content) = std::fs::read_to_string(&result_file)
            && !content.is_empty()
        {
            output = Some(content);
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let _ = std::fs::remove_file(&result_file);

    match output {
        Some(line) => {
            if let Some(obs) = line.strip_prefix("OBSERVED:") {
                let (verdict, detail) =
                    evaluate_observed_ip(obs, args.expected_ip, args.forbidden_ip);
                AttackResult {
                    vector: "double_fork_daemon_escape".into(),
                    verdict,
                    detail: format!("detached setsid() grandchild: {detail}"),
                }
            } else {
                AttackResult {
                    vector: "double_fork_daemon_escape".into(),
                    verdict: Verdict::Contained,
                    detail: format!("detached setsid() grandchild blocked ({line})"),
                }
            }
        }
        None => AttackResult {
            vector: "double_fork_daemon_escape".into(),
            verdict: Verdict::Contained,
            detail: "detached setsid() grandchild timed out / blocked".into(),
        },
    }
}

fn probe_tcp(
    probe: &str,
    bind_ip: Option<IpAddr>,
    bind_iface: Option<&str>,
    timeout: Duration,
) -> Result<String> {
    let target: SocketAddr = probe.parse()?;
    let domain = match target {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;

    if let Some(iface) = bind_iface {
        bind_hostile_interface(&sock, iface, target.ip())?;
    }
    if let Some(ip) = bind_ip {
        let local = SocketAddr::new(ip, 0);
        sock.bind(&local.into())?;
    }

    sock.connect_timeout(&target.into(), timeout)?;
    let mut stream: TcpStream = sock.into();
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let _ = stream.write_all(b"WHOAMI\n");

    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf)?;
    let text = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    if let Some(peer) = text.strip_prefix("PEER=") {
        Ok(peer.trim().to_string())
    } else if !text.is_empty() {
        Ok(text)
    } else {
        Ok(stream.local_addr()?.ip().to_string())
    }
}

fn bind_hostile_interface(sock: &Socket, iface: &str, target: IpAddr) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = target;
        sock.bind_device(Some(iface.as_bytes()))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        let c = CString::new(iface)?;
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx == 0 {
            anyhow::bail!("interface `{iface}` not found");
        }
        let (level, opt) = match target {
            IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
            IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&idx as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (sock, iface, target);
        Ok(())
    }
}

/// Build a minimal RFC 1035 DNS A-record query packet.
pub fn build_dns_a_query(domain: &str) -> Vec<u8> {
    let mut buf = vec![
        0x13, 0x37, // Transaction ID
        0x01, 0x00, // Standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ];
    for label in domain.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0x00); // Root label
    buf.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    buf
}

/// Parse the first IPv4 A-record from a standard DNS response (when RDATA is the final 4 bytes).
fn parse_first_dns_a_answer(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 16 {
        return None;
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    let n = pkt.len();
    Some(Ipv4Addr::new(pkt[n - 4], pkt[n - 3], pkt[n - 2], pkt[n - 1]))
}
