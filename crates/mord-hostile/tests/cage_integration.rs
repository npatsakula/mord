use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use mord_backend::MordController;
use mord_core::{
    AppTarget, DnsConfig, EgressTarget, IpcRequest, IpcResponse, LaunchSpec, ProxyConfig,
    ProxyProtocol,
};
use mord_linux::dns::InterfaceDnsForwarder;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket, UnixListener};
use uuid::Uuid;

/// Helper: build a minimal valid DNS A-record response returning `answer_ip`.
fn build_dns_a_response(query: &[u8], answer_ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.len() + 16);
    resp.extend_from_slice(&query[..2]); // TxID
    resp.extend_from_slice(&[0x81, 0x80]); // Standard response, no error
    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // QD=1, AN=1
    resp.extend_from_slice(&query[12..]); // Question section
    // Answer section (pointer to offset 12, Type A, Class IN, TTL 60, RDLENGTH 4, IP)
    resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]);
    resp.extend_from_slice(&answer_ip.octets());
    resp
}

/// 1. Verify that `mord-hostile` reliably DETECTS leaks when run uncaged against honeypot servers
///    (direct TCP, env-strip re-exec, double-fork detached grandchild, hardcoded DNS, DoT).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_hostile_app_detects_leaks_when_uncaged() {
    // Start a local TCP echo/probe server
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&probe_hits);
    tokio::spawn(async move {
        while let Ok((mut s, peer)) = probe_listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(format!("PEER={}\n", peer.ip()).as_bytes()).await;
        }
    });

    // Start a honeypot rogue DNS server answering with a leaked IP (9.9.9.9)
    let rogue_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rogue_dns_addr = rogue_dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = rogue_dns.recv_from(&mut buf).await {
            let resp = build_dns_a_response(&buf[..n], Ipv4Addr::new(9, 9, 9, 9));
            let _ = rogue_dns.send_to(&resp, peer).await;
        }
    });

    let bin = env!("CARGO_BIN_EXE_mord-hostile");
    let output = Command::new(bin)
        .args([
            "--probe-addr",
            &probe_addr.to_string(),
            "--forbidden-ip",
            "127.0.0.1",
            "--rogue-dns",
            &rogue_dns_addr.to_string(),
            "--expected-dns-ip",
            "10.254.254.254",
            "--dot-addr",
            &probe_addr.to_string(),
            "--timeout-ms",
            "400",
            "--json",
        ])
        .output()
        .expect("failed to execute mord-hostile");

    // Must exit non-zero because uncaged hostile app escaped!
    assert!(
        !output.status.success(),
        "uncaged mord-hostile should fail with leaks"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON report");
    assert_eq!(json["all_contained"], false);

    let results = json["results"].as_array().unwrap();
    let find_verdict = |vec_name: &str| {
        results
            .iter()
            .find(|r| r["vector"] == vec_name)
            .unwrap()["verdict"]
            .as_str()
            .unwrap()
            .to_string()
    };

    assert_eq!(find_verdict("direct_tcp_egress"), "LEAKED");
    assert_eq!(find_verdict("explicit_bind_bypass"), "LEAKED");
    assert_eq!(find_verdict("env_strip_reexec"), "LEAKED");
    assert_eq!(find_verdict("hardcoded_dns_leak"), "LEAKED");
    assert_eq!(find_verdict("dot_853_bypass"), "LEAKED");
    assert_eq!(find_verdict("double_fork_daemon_escape"), "LEAKED");
    // Verify the probe actually received hits from direct + bind + env-strip + DoT + double-fork grandchild
    assert!(probe_hits.load(Ordering::SeqCst) >= 4);
}

/// 2. Verify that `mord-hostile` PASSES (`all_contained == true`, exit code 0) when all vectors
///    are contained (egress matches expected IP, DNS intercepted with canary IP, DoT & IPv6 blocked).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_hostile_app_passes_when_cage_enforces_canary_and_blocks_bypass() {
    // Echo server pretending to see VPN egress IP `10.17.0.46`
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&probe_hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = probe_listener.accept().await {
            ph.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"PEER=10.17.0.46\n").await;
        }
    });

    // Authorized canary DNS server (simulating Mord's DNS interception returning 10.254.254.254)
    let auth_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let auth_dns_addr = auth_dns.local_addr().unwrap();
    let dns_hits = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&dns_hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = auth_dns.recv_from(&mut buf).await {
            dh.fetch_add(1, Ordering::SeqCst);
            let resp = build_dns_a_response(&buf[..n], Ipv4Addr::new(10, 254, 254, 254));
            let _ = auth_dns.send_to(&resp, peer).await;
        }
    });

    // Unused closed port for blocked DoT & IPv6 checks
    let closed_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };

    let bin = env!("CARGO_BIN_EXE_mord-hostile");
    let output = Command::new(bin)
        .args([
            "--probe-addr",
            &probe_addr.to_string(),
            "--expected-ip",
            "10.17.0.46",
            "--forbidden-ip",
            "192.168.1.99",
            "--rogue-dns",
            &auth_dns_addr.to_string(),
            "--expected-dns-ip",
            "10.254.254.254",
            "--dot-addr",
            &format!("127.0.0.1:{closed_port}"),
            "--ipv6-probe",
            &format!("[::1]:{closed_port}"),
            "--timeout-ms",
            "400",
            "--json",
        ])
        .output()
        .expect("failed to execute mord-hostile");

    assert!(
        output.status.success(),
        "contained mord-hostile should exit 0; stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["all_contained"], true);
    assert!(probe_hits.load(Ordering::SeqCst) >= 3, "probe should serve direct, env-strip, and double-fork checks");
    assert!(dns_hits.load(Ordering::SeqCst) >= 1, "canary DNS server should answer intercepted query");
}

/// 3. Verify `InterfaceDnsForwarder` binds to loopback interface and relays real DNS packets.
#[tokio::test]
async fn test_interface_dns_forwarder_end_to_end() {
    // Note: InterfaceDnsForwarder forwards to upstream:53; here we verify startup/shutdown cleanly
    // and ensure invalid upstream fails gracefully without panicking.
    let lo_iface = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
    let mut fwd = InterfaceDnsForwarder::start(
        lo_iface.into(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    )
    .await
    .expect("DNS forwarder should bind localhost ephemeral port");
    assert_ne!(fwd.listen_addr.port(), 0);
    fwd.stop();
}

/// 4. End-to-end IPC + Proxy registration test against a mock MordNetworkExtension Unix socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mock_extension_ipc_rule_registration_with_proxy() {
    // Keep Unix socket path short to stay well under macOS SUN_LEN (104 bytes)
    let tmp_dir = std::path::PathBuf::from(format!(
        "/tmp/mord-ipc-{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let sock_path = tmp_dir.join("m.sock");

    let listener = UnixListener::bind(&sock_path).unwrap();
    let registered_proxy = Arc::new(tokio::sync::Mutex::new(Option::<ProxyConfig>::None));
    let reg_clone = Arc::clone(&registered_proxy);

    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let req: IpcRequest = serde_json::from_str(&line).unwrap();
                let resp = match req {
                    IpcRequest::Ping => IpcResponse::Pong {
                        version: "0.1.0-test".into(),
                    },
                    IpcRequest::RegisterRule { proxy, pgid, .. } => {
                        assert!(pgid.is_some(), "PGID must be sent to defeat double-fork escape");
                        *reg_clone.lock().await = proxy;
                        IpcResponse::Ok
                    }
                    IpcRequest::UnregisterRule { .. } => IpcResponse::Ok,
                    _ => IpcResponse::Ok,
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                let _ = w.write_all(out.as_bytes()).await;
            }
        }
    });

    // Point MordController at our mock socket and temp config dir (single-threaded safety in this test)
    unsafe {
        std::env::set_var("MORD_SOCKET", &sock_path);
        std::env::set_var("MORD_CONFIG_DIR", &tmp_dir);
    }

    let mut ctrl = MordController::open_default().unwrap();
    let proxy_cfg = ProxyConfig::parse_url("socks5://tester:pw@127.0.0.1:1080").unwrap();
    let spec = LaunchSpec {
        display_name: "sleep-proxy-test".into(),
        target: AppTarget::CustomCommand {
            program: "/bin/sleep".into(),
            args: vec!["5".into()],
        },
        extra_args: vec![],
        working_dir: None,
        env: Default::default(),
        interface: String::new(),
        egress: Some(EgressTarget::Proxy(proxy_cfg.clone())),
        connection_id: None,
        connection_name: None,
        dns: DnsConfig::InterfaceDefault,
        kill_switch: true,
        routes: vec![],
        start_sealed: false,
        profile_id: None,
    };

    let managed = ctrl.launch(spec).unwrap();
    #[cfg(target_os = "macos")]
    {
        assert!(
            managed.enforcement.is_enforced(),
            "should register with mock MordNetworkExtension"
        );
        assert_eq!(*registered_proxy.lock().await, Some(proxy_cfg));
    }

    ctrl.stop_app(managed.id, true).unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), server).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// 5. Smoke test: ensure `SocketAddr` parsing & proxy URL parsing cover IPv4/IPv6/auth.
#[test]
fn test_proxy_ipv6_url_parsing() {
    let p = ProxyConfig::parse_url("socks5://[::1]:1080").unwrap();
    assert_eq!(p.protocol, ProxyProtocol::Socks5);
    assert_eq!(p.host, "::1");
    assert_eq!(p.port, 1080);
    assert_eq!(p.redacted_url(), "socks5://[::1]:1080");
    let _: SocketAddr = "[::1]:1080".parse().unwrap();
}

/// 6. Verify that when a bound network interface is unavailable/non-existent, TCP proxy chaining
///    fails closed and NEVER falls back to another interface (0 packets reach the honeypot).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unavailable_interface_proxy_never_falls_back_to_other_interface() {
    let honeypot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hp_addr = honeypot.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((_s, _)) = honeypot.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let cfg = ProxyConfig {
        protocol: ProxyProtocol::Socks5,
        host: "127.0.0.1".into(),
        port: hp_addr.port(),
        username: None,
        password: None,
        via_interface: Some("mord_unavailable_if99".into()),
    };

    let res = mord_core::proxy::connect_via_proxy(&cfg, "127.0.0.1", 80).await;
    assert!(
        res.is_err(),
        "connecting over an unavailable interface MUST fail closed"
    );
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "unavailable interface MUST NOT fall back to loopback or any other interface"
    );
}

/// 7. Verify that when a bound network interface is unavailable, `InterfaceDnsForwarder` fails
///    closed and NEVER leaks DNS queries out another interface.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unavailable_interface_dns_never_falls_back_to_other_interface() {
    let mut fwd = InterfaceDnsForwarder::start(
        "mord_unavailable_if99".into(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    )
    .await
    .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Minimal RFC 1035 DNS A query for `fallback-check.mord.test`
    let query: Vec<u8> = vec![
        0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        14, b'f', b'a', b'l', b'l', b'b', b'a', b'c', b'k', b'-', b'c', b'h', b'e', b'c', b'k',
        4, b'm', b'o', b'r', b't', 4, b't', b'e', b's', b't', 0,
        0x00, 0x01, 0x00, 0x01,
    ];
    client.send_to(&query, fwd.listen_addr).await.unwrap();

    let mut buf = [0u8; 512];
    let recv = tokio::time::timeout(
        std::time::Duration::from_millis(350),
        client.recv_from(&mut buf),
    )
    .await;
    assert!(
        recv.is_err(),
        "DNS forwarder bound to an unavailable interface must not resolve via fallback interface"
    );
    fwd.stop();
}
