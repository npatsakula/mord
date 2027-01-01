//! Real Linux kernel integration test suite for `mord-linux` and `mordd`.
//!
//! Exercises actual Linux kernel `cgroup v2`, `nftables`, `ip rule`/`ip route`,
//! `SO_BINDTODEVICE`, private mount-namespace `/etc/resolv.conf`, `ss -K` (`SOCK_DESTROY`),
//! and `mordd` Unix IPC using ephemeral isolated `veth` + `ip netns` topologies.
//!
//! Run as root on Linux:
//!   sudo cargo test -p mord-linux --test kernel_isolation -- --ignored --test-threads=1 --nocapture

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mord_core::{
    AppTarget, DesktopSessionContext, DnsConfig, EgressTarget, InterfaceKind, IpcRequest,
    IpcResponse, LaunchSpec, NetworkInterface, RouteAction, RouteMatcher, RouteRule,
};
use mord_linux::cgroup::{CgroupScope, is_cgroup_v2_available};
use mord_linux::dns::{InterfaceDnsForwarder, write_app_resolv_conf};
use mord_linux::launcher::spawn_in_cgroup_with_session;
use mord_linux::nftables::{RoutingPlan, read_app_traffic_counters, sever_cgroup_sockets};
use uuid::Uuid;

static TEST_LOCK: Mutex<()> = Mutex::new(());

const NS_VPN: &str = "mord_test_vpn";
const NS_LAN: &str = "mord_test_lan";
const VETH_VPN_HOST: &str = "mordveth0";
const VETH_VPN_PEER: &str = "mordveth1";
const VETH_LAN_HOST: &str = "mordveth2";
const VETH_LAN_PEER: &str = "mordveth3";

const VPN_HOST_IP: &str = "10.251.0.1";
const VPN_PEER_IP: &str = "10.251.0.2";
const VPN_REMOTE_TARGET: &str = "198.51.100.10";
const VPN_BLOCKED_TARGET: &str = "198.51.100.99";
const LAN_HOST_IP: &str = "10.252.0.1";
const LAN_PEER_IP: &str = "10.252.0.2";

/// Pure-Rust probe entrypoint invoked by the kernel tests inside cgroup scopes and peer netns.
/// Does nothing during normal test runs unless `MORD_PROBE_ACTION` is set.
#[test]
fn probe_entrypoint() {
    let Ok(action) = std::env::var("MORD_PROBE_ACTION") else {
        return;
    };
    let arg1 = std::env::var("MORD_PROBE_ARG1").unwrap_or_default();
    let arg2 = std::env::var("MORD_PROBE_ARG2").unwrap_or_default();

    match action.as_str() {
        "tcp_echo_peer" => {
            let listener = TcpListener::bind(&arg1).expect("bind echo peer listener");
            for conn in listener.incoming().flatten() {
                if let Ok(peer) = conn.peer_addr() {
                    let mut stream = conn;
                    let _ = writeln!(stream, "PEER={}", peer.ip());
                    let _ = stream.flush();
                }
            }
        }
        "tcp_hold_server" => {
            let listener = TcpListener::bind(&arg1).expect("bind hold server");
            for mut conn in listener.incoming().flatten() {
                let _ = writeln!(conn, "WELCOME");
                let _ = conn.flush();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = conn.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        }
        "udp_dns_server" => {
            let sock = UdpSocket::bind(&arg1).expect("bind udp dns server");
            let mut buf = [0u8; 1024];
            loop {
                if let Ok((_, peer)) = sock.recv_from(&mut buf) {
                    let _ = sock.send_to(b"MORD-VPN-DNS-OK", peer);
                }
            }
        }
        "tcp_connect" => {
            let addr: SocketAddr = arg1.parse().expect("valid target addr");
            let mut stream =
                TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("tcp connect");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut line = String::new();
            let mut reader = BufReader::new(&mut stream);
            reader.read_line(&mut line).expect("read peer line");
            print!("{line}");
            let _ = std::io::stdout().flush();
            if !arg2.is_empty() {
                std::fs::write(&arg2, &line).expect("write result file");
            }
        }
        "tcp_hold_client" => {
            let addr: SocketAddr = arg1.parse().expect("valid hold target");
            let mut stream =
                TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("hold connect");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut welcome = String::new();
            reader.read_line(&mut welcome).expect("read welcome");
            assert!(welcome.contains("WELCOME"));
            std::fs::write(&arg2, "CONNECTED\n").expect("write ready marker");
            let mut buf = [0u8; 64];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
            std::fs::write(format!("{arg2}.severed"), "SEVERED\n").ok();
        }
        "udp_dns_probe" => {
            let target: SocketAddr = arg1.parse().expect("valid udp target");
            let sock = UdpSocket::bind("0.0.0.0:0").expect("bind udp client");
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            sock.send_to(b"\x12\x34fake-dns-query", target)
                .expect("send udp dns");
            let mut buf = [0u8; 256];
            let (n, _) = sock.recv_from(&mut buf).expect("recv dns reply");
            let reply = String::from_utf8_lossy(&buf[..n]).into_owned();
            if !arg2.is_empty() {
                std::fs::write(&arg2, &reply).expect("write dns reply");
            }
        }
        "spawn_child_tcp" => {
            let exe = std::env::current_exe().expect("current_exe");
            let status = Command::new(exe)
                .args(["--exact", "probe_entrypoint", "--nocapture"])
                .env("MORD_PROBE_ACTION", "tcp_connect")
                .env("MORD_PROBE_ARG1", &arg1)
                .env("MORD_PROBE_ARG2", &arg2)
                .status()
                .expect("spawn child probe");
            assert!(status.success(), "child probe failed");
        }
        "cat_resolv" => {
            let content = std::fs::read_to_string("/etc/resolv.conf").expect("read resolv.conf");
            if !arg1.is_empty() {
                std::fs::write(&arg1, &content).expect("write resolv output");
            }
        }
        other => panic!("unknown MORD_PROBE_ACTION: {other}"),
    }
}

struct TestTopology {
    bg_children: Vec<Child>,
    created_tables: Vec<u32>,
    created_marks: Vec<u32>,
}

impl TestTopology {
    fn setup() -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "kernel_isolation tests must be run as root (sudo)"
        );
        assert!(
            is_cgroup_v2_available(),
            "cgroup v2 is required at /sys/fs/cgroup"
        );

        let mut topo = Self {
            bg_children: Vec::new(),
            created_tables: Vec::new(),
            created_marks: Vec::new(),
        };
        topo.cleanup_network();

        // Create VPN peer namespace & veth pair (host 10.251.0.1/24 <-> peer 10.251.0.2/24)
        // Plus external loopback IPs inside VPN peer (198.51.100.10 & 198.51.100.99) that have
        // NO route in host main table — reachable ONLY via policy-routed mordveth0!
        run_cmd("ip", &["netns", "add", NS_VPN]);
        run_cmd(
            "ip",
            &[
                "link",
                "add",
                VETH_VPN_HOST,
                "type",
                "veth",
                "peer",
                "name",
                VETH_VPN_PEER,
            ],
        );
        run_cmd("ip", &["link", "set", VETH_VPN_PEER, "netns", NS_VPN]);
        run_cmd(
            "ip",
            &["addr", "add", &format!("{VPN_HOST_IP}/24"), "dev", VETH_VPN_HOST],
        );
        run_cmd("ip", &["link", "set", VETH_VPN_HOST, "up"]);
        run_cmd("ip", &["netns", "exec", NS_VPN, "ip", "link", "set", "lo", "up"]);
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                NS_VPN,
                "ip",
                "addr",
                "add",
                &format!("{VPN_PEER_IP}/24"),
                "dev",
                VETH_VPN_PEER,
            ],
        );
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                NS_VPN,
                "ip",
                "addr",
                "add",
                &format!("{VPN_REMOTE_TARGET}/32"),
                "dev",
                "lo",
            ],
        );
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                NS_VPN,
                "ip",
                "addr",
                "add",
                &format!("{VPN_BLOCKED_TARGET}/32"),
                "dev",
                "lo",
            ],
        );
        run_cmd(
            "ip",
            &["netns", "exec", NS_VPN, "ip", "link", "set", VETH_VPN_PEER, "up"],
        );
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                NS_VPN,
                "ip",
                "route",
                "replace",
                "default",
                "via",
                VPN_HOST_IP,
            ],
        );

        // Create simulated Docker/LAN namespace & veth pair (10.252.0.1/24 <-> 10.252.0.2/24)
        run_cmd("ip", &["netns", "add", NS_LAN]);
        run_cmd(
            "ip",
            &[
                "link",
                "add",
                VETH_LAN_HOST,
                "type",
                "veth",
                "peer",
                "name",
                VETH_LAN_PEER,
            ],
        );
        run_cmd("ip", &["link", "set", VETH_LAN_PEER, "netns", NS_LAN]);
        run_cmd(
            "ip",
            &["addr", "add", &format!("{LAN_HOST_IP}/24"), "dev", VETH_LAN_HOST],
        );
        run_cmd("ip", &["link", "set", VETH_LAN_HOST, "up"]);
        run_cmd("ip", &["netns", "exec", NS_LAN, "ip", "link", "set", "lo", "up"]);
        run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                NS_LAN,
                "ip",
                "addr",
                "add",
                &format!("{LAN_PEER_IP}/24"),
                "dev",
                VETH_LAN_PEER,
            ],
        );
        run_cmd(
            "ip",
            &["netns", "exec", NS_LAN, "ip", "link", "set", VETH_LAN_PEER, "up"],
        );

        topo
    }

    fn vpn_interface(&self) -> NetworkInterface {
        let index = if_index(VETH_VPN_HOST);
        NetworkInterface {
            name: VETH_VPN_HOST.into(),
            index,
            display_name: "Test VPN veth".into(),
            kind: InterfaceKind::Vpn,
            ipv4: vec![VPN_HOST_IP.parse::<Ipv4Addr>().unwrap()],
            ipv6: vec![],
            peer_ip: Some(VPN_PEER_IP.parse().unwrap()),
            gateway: Some(VPN_PEER_IP.parse().unwrap()),
            dns_servers: vec![VPN_PEER_IP.parse().unwrap()],
            dns_domains: vec!["mord.test".into()],
            is_up: true,
            is_running: true,
            is_point_to_point: false,
            mtu: Some(1500),
            vpn_provider: Some(mord_core::VpnProvider::WireGuard),
            vpn_service_name: Some("test-vpn".into()),
            route_scope: mord_core::RouteScope::ScopedDefault,
        }
    }

    fn track_plan(&mut self, plan: &RoutingPlan) {
        if plan.route_table > 0 {
            self.created_tables.push(plan.route_table);
        }
        if plan.fwmark > 0 {
            self.created_marks.push(plan.fwmark);
        }
    }

    fn spawn_netns_probe(&mut self, ns: &str, action: &str, arg1: &str) {
        let exe = std::env::current_exe().expect("current_exe");
        let child = Command::new("ip")
            .args([
                "netns",
                "exec",
                ns,
                &exe.to_string_lossy(),
                "--exact",
                "probe_entrypoint",
                "--nocapture",
            ])
            .env("MORD_PROBE_ACTION", action)
            .env("MORD_PROBE_ARG1", arg1)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn netns server");
        self.bg_children.push(child);

        // Wait deterministically until the probe server is actually listening on `arg1`.
        let port_needle = arg1
            .rsplit_once(':')
            .map(|(_, p)| format!(":{p}"))
            .unwrap_or_else(|| arg1.to_string());
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(out) = Command::new("ip")
                .args(["netns", "exec", ns, "ss", "-tuln"])
                .output()
                && String::from_utf8_lossy(&out.stdout).contains(&port_needle)
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("netns probe `{action}` failed to bind `{arg1}` in `{ns}` within 5s");
    }

    fn cleanup_network(&mut self) {
        for mark in self.created_marks.drain(..) {
            let hex = format!("0x{mark:08x}");
            let _ = Command::new("ip")
                .args(["rule", "del", "fwmark", &hex])
                .status();
            let _ = Command::new("ip")
                .args(["rule", "del", "fwmark", &hex])
                .status();
        }
        for table in self.created_tables.drain(..) {
            let _ = Command::new("ip")
                .args(["route", "flush", "table", &table.to_string()])
                .status();
        }
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "mord"])
            .status();
        let _ = Command::new("ip")
            .args(["link", "del", VETH_VPN_HOST])
            .status();
        let _ = Command::new("ip")
            .args(["link", "del", VETH_LAN_HOST])
            .status();
        let _ = Command::new("ip").args(["netns", "del", NS_VPN]).status();
        let _ = Command::new("ip").args(["netns", "del", NS_LAN]).status();
    }
}

impl Drop for TestTopology {
    fn drop(&mut self) {
        for mut child in self.bg_children.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.cleanup_network();
    }
}

fn run_cmd(bin: &str, args: &[&str]) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run `{bin} {}`: {e}", args.join(" ")));
    assert!(
        out.status.success(),
        "`{bin} {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn if_index(name: &str) -> u32 {
    let c = std::ffi::CString::new(name).unwrap();
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    assert!(idx > 0, "interface `{name}` not found");
    idx
}

fn build_probe_spec(action: &str, arg1: &str, arg2: &str, iface: &str) -> LaunchSpec {
    let exe = std::env::current_exe().expect("current_exe");
    let mut env = std::collections::BTreeMap::new();
    env.insert("MORD_PROBE_ACTION".into(), action.into());
    env.insert("MORD_PROBE_ARG1".into(), arg1.into());
    env.insert("MORD_PROBE_ARG2".into(), arg2.into());
    LaunchSpec {
        display_name: format!("probe-{action}"),
        target: AppTarget::CustomCommand {
            program: exe.to_string_lossy().into_owned(),
            args: vec![
                "--exact".into(),
                "probe_entrypoint".into(),
                "--nocapture".into(),
            ],
        },
        extra_args: vec![],
        working_dir: None,
        env,
        interface: iface.into(),
        egress: Some(EgressTarget::Interface { name: iface.into() }),
        connection_id: None,
        connection_name: None,
        dns: DnsConfig::InterfaceDefault,
        kill_switch: true,
        routes: vec![],
        start_sealed: false,
        profile_id: None,
    }
}

fn dump_kernel_diag(table: u32) {
    eprintln!("=== KERNEL DIAGNOSTICS (table {table}) ===");
    for (bin, args) in [
        ("nft", vec!["list", "table", "inet", "mord"]),
        ("ip", vec!["rule", "show"]),
        ("ip", vec!["route", "show", "table", &table.to_string()]),
        ("ip", vec!["route", "show", "table", "main"]),
        ("ip", vec!["-s", "link", "show", VETH_VPN_HOST]),
        ("sysctl", vec!["net.ipv4.conf.all.rp_filter", "net.ipv4.conf.mordveth0.rp_filter"]),
        ("ip", vec!["netns", "exec", NS_VPN, "ip", "addr", "show"]),
        ("ip", vec!["netns", "exec", NS_VPN, "ss", "-tulnp"]),
    ] {
        if let Ok(out) = Command::new(bin).args(&args).output() {
            eprintln!("--- {bin} {} ---\n{}", args.join(" "), String::from_utf8_lossy(&out.stdout));
        }
    }
}

fn wait_for_pid_exit(scope: &CgroupScope, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if scope.list_pids().unwrap_or_default().is_empty() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
#[ignore = "requires root/CAP_NET_ADMIN on Linux"]
fn kernel_test_interface_binding_child_inheritance_and_traffic_counters() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut topo = TestTopology::setup();
    topo.spawn_netns_probe(NS_VPN, "tcp_echo_peer", &format!("{VPN_REMOTE_TARGET}:18080"));

    let vpn_iface = topo.vpn_interface();
    let app_id = Uuid::new_v4();
    let scope = CgroupScope::for_app(app_id);
    scope.create().expect("create cgroup scope");

    let plan = RoutingPlan::build_for_interface(app_id, &scope, &vpn_iface, true, None);
    topo.track_plan(&plan);
    plan.apply().expect("apply nftables + ip rules");

    // 1. Direct caged process connects to 198.51.100.10 (no route in host main table!)
    let out_file = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let spec = build_probe_spec(
        "tcp_connect",
        &format!("{VPN_REMOTE_TARGET}:18080"),
        &out_file,
        VETH_VPN_HOST,
    );
    let _pid = spawn_in_cgroup_with_session(&spec, &scope, None, &[], None, None)
        .expect("spawn caged probe");
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    let observed = match std::fs::read_to_string(&out_file) {
        Ok(s) => s,
        Err(e) => {
            dump_kernel_diag(plan.route_table);
            panic!("read probe output: {e}");
        }
    };
    let _ = std::fs::remove_file(&out_file);
    assert_eq!(observed.trim(), format!("PEER={VPN_HOST_IP}"));

    // 2. Child process spawned by caged process inherits cgroup v2 policy
    let child_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let child_spec = build_probe_spec(
        "spawn_child_tcp",
        &format!("{VPN_REMOTE_TARGET}:18080"),
        &child_out,
        VETH_VPN_HOST,
    );
    let _pid2 = spawn_in_cgroup_with_session(&child_spec, &scope, None, &[], None, None)
        .expect("spawn parent probe");
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    let child_observed = std::fs::read_to_string(&child_out).expect("read child output");
    let _ = std::fs::remove_file(&child_out);
    assert_eq!(child_observed.trim(), format!("PEER={VPN_HOST_IP}"));

    // 3. Per-app nftables RX/TX counters must record actual bytes transferred
    let (rx, tx) = read_app_traffic_counters(app_id).expect("read nftables counters");
    assert!(tx > 0, "expected tx bytes > 0, got {tx}");
    assert!(rx > 0, "expected rx bytes > 0, got {rx}");

    let _ = plan.remove_nft_rules();
    let _ = scope.kill_and_remove(true);
}

#[test]
#[ignore = "requires root/CAP_NET_ADMIN on Linux"]
fn kernel_test_split_routing_docker_direct_and_block() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut topo = TestTopology::setup();
    topo.spawn_netns_probe(NS_VPN, "tcp_echo_peer", &format!("{VPN_REMOTE_TARGET}:18080"));
    topo.spawn_netns_probe(NS_VPN, "tcp_echo_peer", &format!("{VPN_BLOCKED_TARGET}:18080"));
    topo.spawn_netns_probe(NS_LAN, "tcp_echo_peer", &format!("{LAN_PEER_IP}:18081"));

    let vpn_iface = topo.vpn_interface();
    let app_id = Uuid::new_v4();
    let scope = CgroupScope::for_app(app_id);
    scope.create().expect("create scope");

    // Step A: Without Direct rule, LAN/Docker (10.252.0.2) MUST be blocked by VPN kill-switch.
    let strict_plan = RoutingPlan::build_for_interface(app_id, &scope, &vpn_iface, true, None);
    topo.track_plan(&strict_plan);
    strict_plan.apply().expect("apply strict plan");

    let blocked_lan_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let lan_spec = build_probe_spec(
        "tcp_connect",
        &format!("{LAN_PEER_IP}:18081"),
        &blocked_lan_out,
        VETH_VPN_HOST,
    );
    let _ = spawn_in_cgroup_with_session(&lan_spec, &scope, None, &[], None, None).unwrap();
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    assert!(
        !PathBuf::from(&blocked_lan_out).exists(),
        "LAN/Docker must be blocked when no Direct split-route exists"
    );

    // Step B: Atomically hot-swap in Direct (10.252.0.0/24) + Block (198.51.100.99/32) rules!
    let split_rules = vec![
        RouteRule::new(
            "Local Docker/LAN",
            RouteMatcher::Cidr {
                cidr: "10.252.0.0/24".into(),
            },
            RouteAction::Direct,
        ),
        RouteRule::new(
            "Block hostile host",
            RouteMatcher::Cidr {
                cidr: format!("{VPN_BLOCKED_TARGET}/32"),
            },
            RouteAction::Block,
        ),
    ];
    let split_plan = RoutingPlan::build_for_interface(app_id, &scope, &vpn_iface, true, None)
        .with_routes(split_rules, &[vpn_iface]);
    split_plan
        .replace_nft_rules()
        .expect("atomic replace with split rules");

    // Direct LAN/Docker now succeeds via mordveth2!
    let lan_ok_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let lan_spec2 = build_probe_spec(
        "tcp_connect",
        &format!("{LAN_PEER_IP}:18081"),
        &lan_ok_out,
        VETH_VPN_HOST,
    );
    let _ = spawn_in_cgroup_with_session(&lan_spec2, &scope, None, &[], None, None).unwrap();
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    let lan_resp = std::fs::read_to_string(&lan_ok_out).expect("LAN direct output");
    let _ = std::fs::remove_file(&lan_ok_out);
    assert_eq!(lan_resp.trim(), format!("PEER={LAN_HOST_IP}"));

    // Default VPN destination still routes via mordveth0!
    let vpn_ok_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let vpn_spec = build_probe_spec(
        "tcp_connect",
        &format!("{VPN_REMOTE_TARGET}:18080"),
        &vpn_ok_out,
        VETH_VPN_HOST,
    );
    let _ = spawn_in_cgroup_with_session(&vpn_spec, &scope, None, &[], None, None).unwrap();
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    let vpn_resp = std::fs::read_to_string(&vpn_ok_out).expect("VPN output");
    let _ = std::fs::remove_file(&vpn_ok_out);
    assert_eq!(vpn_resp.trim(), format!("PEER={VPN_HOST_IP}"));

    // Explicitly blocked CIDR is dropped!
    let blk_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let blk_spec = build_probe_spec(
        "tcp_connect",
        &format!("{VPN_BLOCKED_TARGET}:18080"),
        &blk_out,
        VETH_VPN_HOST,
    );
    let _ = spawn_in_cgroup_with_session(&blk_spec, &scope, None, &[], None, None).unwrap();
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    assert!(
        !PathBuf::from(&blk_out).exists(),
        "Block rule CIDR should be dropped"
    );

    let _ = split_plan.remove_nft_rules();
    let _ = scope.kill_and_remove(true);
}

#[test]
#[ignore = "requires root/CAP_NET_ADMIN on Linux"]
fn kernel_test_closed_cage_hardcoded_dns_and_private_resolv_conf() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut topo = TestTopology::setup();
    topo.spawn_netns_probe(NS_LAN, "tcp_echo_peer", &format!("{LAN_PEER_IP}:18081"));
    topo.spawn_netns_probe(NS_VPN, "udp_dns_server", &format!("{VPN_PEER_IP}:53"));

    // 1. Closed cage blocks all non-loopback egress even when destination is in host main table
    let closed_id = Uuid::new_v4();
    let closed_scope = CgroupScope::for_app(closed_id);
    closed_scope.create().unwrap();
    let closed_plan = RoutingPlan::build_closed_cage(closed_id, &closed_scope);
    closed_plan.apply().unwrap();

    let closed_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let closed_spec = build_probe_spec(
        "tcp_connect",
        &format!("{LAN_PEER_IP}:18081"),
        &closed_out,
        "wg_missing",
    );
    let _ = spawn_in_cgroup_with_session(&closed_spec, &closed_scope, None, &[], None, None)
        .unwrap();
    assert!(wait_for_pid_exit(&closed_scope, Duration::from_secs(6)));
    assert!(
        !PathBuf::from(&closed_out).exists(),
        "closed cage must block all egress"
    );
    let _ = closed_plan.remove_nft_rules();
    let _ = closed_scope.kill_and_remove(true);

    // 2. Hardcoded 8.8.8.8:53 DNS leak interception + private mount-ns /etc/resolv.conf
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dns_fwd = rt
        .block_on(InterfaceDnsForwarder::start(
            VETH_VPN_HOST.into(),
            vec![VPN_PEER_IP.parse().unwrap()],
        ))
        .expect("start DNS forwarder");

    let vpn_iface = topo.vpn_interface();
    let dns_id = Uuid::new_v4();
    let dns_scope = CgroupScope::for_app(dns_id);
    dns_scope.create().unwrap();
    let dns_plan = RoutingPlan::build_for_interface(
        dns_id,
        &dns_scope,
        &vpn_iface,
        true,
        Some(dns_fwd.listen_addr),
    );
    topo.track_plan(&dns_plan);
    dns_plan.apply().unwrap();

    let resolv_path = write_app_resolv_conf(
        dns_id,
        &[dns_fwd.listen_addr.ip()],
        &["mord.test".into()],
    )
    .expect("write private resolv.conf");

    // Hostile app tries to send UDP DNS directly to 8.8.8.8:53 -> intercepted to VPN DNS server!
    let dns_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let dns_spec = build_probe_spec("udp_dns_probe", "8.8.8.8:53", &dns_out, VETH_VPN_HOST);
    let _ = spawn_in_cgroup_with_session(
        &dns_spec,
        &dns_scope,
        Some(&resolv_path),
        &[VPN_PEER_IP.parse().unwrap()],
        None,
        None,
    )
    .unwrap();
    assert!(wait_for_pid_exit(&dns_scope, Duration::from_secs(6)));
    let dns_reply = match std::fs::read_to_string(&dns_out) {
        Ok(s) => s,
        Err(e) => {
            dump_kernel_diag(dns_plan.route_table);
            panic!("DNS interception output: {e}");
        }
    };
    let _ = std::fs::remove_file(&dns_out);
    assert_eq!(dns_reply, "MORD-VPN-DNS-OK");

    // Private /etc/resolv.conf is mounted ONLY inside the caged process's mount namespace!
    let resolv_out = format!("/tmp/mord-ktest-{}.resolv", Uuid::new_v4().simple());
    let cat_spec = build_probe_spec("cat_resolv", &resolv_out, "", VETH_VPN_HOST);
    let _ = spawn_in_cgroup_with_session(
        &cat_spec,
        &dns_scope,
        Some(&resolv_path),
        &[VPN_PEER_IP.parse().unwrap()],
        None,
        None,
    )
    .unwrap();
    assert!(wait_for_pid_exit(&dns_scope, Duration::from_secs(6)));
    let seen_resolv = std::fs::read_to_string(&resolv_out).expect("read cat_resolv");
    let _ = std::fs::remove_file(&resolv_out);
    assert!(seen_resolv.contains("Generated by Mord"));
    assert!(seen_resolv.contains("search mord.test"));

    let _ = std::fs::remove_file(&resolv_path);
    let _ = dns_plan.remove_nft_rules();
    let _ = dns_scope.kill_and_remove(true);
    drop(dns_fwd);
}

#[test]
#[ignore = "requires root/CAP_NET_ADMIN on Linux"]
fn kernel_test_live_seal_sever_sockets_and_unseal() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut topo = TestTopology::setup();
    topo.spawn_netns_probe(
        NS_VPN,
        "tcp_hold_server",
        &format!("{VPN_REMOTE_TARGET}:18090"),
    );
    topo.spawn_netns_probe(NS_VPN, "tcp_echo_peer", &format!("{VPN_REMOTE_TARGET}:18080"));

    let vpn_iface = topo.vpn_interface();
    let app_id = Uuid::new_v4();
    let scope = CgroupScope::for_app(app_id);
    scope.create().unwrap();

    let mut plan = RoutingPlan::build_for_interface(app_id, &scope, &vpn_iface, true, None);
    topo.track_plan(&plan);
    plan.apply().unwrap();

    // Establish a live persistent TCP connection inside the cage
    let marker = format!("/tmp/mord-ktest-hold-{}", Uuid::new_v4().simple());
    let hold_spec = build_probe_spec(
        "tcp_hold_client",
        &format!("{VPN_REMOTE_TARGET}:18090"),
        &marker,
        VETH_VPN_HOST,
    );
    let _pid = spawn_in_cgroup_with_session(&hold_spec, &scope, None, &[], None, None).unwrap();

    let start = Instant::now();
    while !PathBuf::from(&marker).exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        PathBuf::from(&marker).exists(),
        "live TCP connection failed to establish before seal"
    );

    // Engage Sky Cell Seal + sever active sockets!
    plan.network_sealed = true;
    plan.replace_nft_rules().expect("atomic seal swap");
    let pids = scope.list_pids().unwrap_or_default();
    let killed = sever_cgroup_sockets(&pids);
    assert!(
        killed >= 1,
        "expected NETLINK_SOCK_DIAG SOCK_DESTROY to sever at least 1 active socket, pids={pids:?}, killed={killed}"
    );
    assert!(
        wait_for_pid_exit(&scope, Duration::from_secs(5)),
        "tcp_hold_client should exit promptly once its socket is severed"
    );

    // New connections while sealed MUST fail
    let sealed_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let probe_sealed = build_probe_spec(
        "tcp_connect",
        &format!("{VPN_REMOTE_TARGET}:18080"),
        &sealed_out,
        VETH_VPN_HOST,
    );
    let _ = spawn_in_cgroup_with_session(&probe_sealed, &scope, None, &[], None, None).unwrap();
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    assert!(
        !PathBuf::from(&sealed_out).exists(),
        "egress must be blocked while Sky Cell is sealed"
    );

    // Unseal -> connectivity resumes cleanly!
    plan.network_sealed = false;
    plan.replace_nft_rules().expect("atomic unseal swap");
    let unsealed_out = format!("/tmp/mord-ktest-{}.out", Uuid::new_v4().simple());
    let probe_unsealed = build_probe_spec(
        "tcp_connect",
        &format!("{VPN_REMOTE_TARGET}:18080"),
        &unsealed_out,
        VETH_VPN_HOST,
    );
    let _ =
        spawn_in_cgroup_with_session(&probe_unsealed, &scope, None, &[], None, None).unwrap();
    assert!(wait_for_pid_exit(&scope, Duration::from_secs(6)));
    let resp = std::fs::read_to_string(&unsealed_out).expect("unsealed connection output");
    let _ = std::fs::remove_file(&unsealed_out);
    let _ = std::fs::remove_file(&marker);
    let _ = std::fs::remove_file(format!("{marker}.severed"));
    assert_eq!(resp.trim(), format!("PEER={VPN_HOST_IP}"));

    let _ = plan.remove_nft_rules();
    let _ = scope.kill_and_remove(true);
}

#[test]
#[ignore = "requires root/CAP_NET_ADMIN on Linux"]
fn kernel_test_mordd_ipc_end_to_end() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut topo = TestTopology::setup();
    topo.spawn_netns_probe(NS_VPN, "tcp_hold_server", &format!("{VPN_PEER_IP}:18090"));

    // Locate the compiled `mordd` binary in workspace target/debug or target/release
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let mordd_bin = std::env::var_os("MORDD_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let p = workspace_root.join("target/debug/mordd");
            p.is_file().then_some(p)
        })
        .or_else(|| {
            let p = workspace_root.join("target/release/mordd");
            p.is_file().then_some(p)
        })
        .unwrap_or_else(|| {
            panic!(
                "mordd binary not found under {}/target/{{debug,release}}/mordd; run `cargo build -p mord-daemon` first",
                workspace_root.display()
            )
        });

    let sock_path = PathBuf::from(format!("/tmp/mordd-ktest-{}.sock", Uuid::new_v4().simple()));
    let mut daemon = Command::new(&mordd_bin)
        .env("MORD_SOCKET", &sock_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mordd");

    // Wait for IPC socket to appear
    let start = Instant::now();
    while !sock_path.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(sock_path.exists(), "mordd IPC socket did not appear");

    let send = |req: &IpcRequest| -> IpcResponse {
        let mut s = UnixStream::connect(&sock_path).expect("connect mordd");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut line = serde_json::to_string(req).unwrap();
        line.push('\n');
        s.write_all(line.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp_line = String::new();
        BufReader::new(s).read_line(&mut resp_line).unwrap();
        serde_json::from_str(&resp_line).expect("decode IPC response")
    };

    assert!(matches!(send(&IpcRequest::Ping), IpcResponse::Pong { .. }));
    assert!(matches!(
        send(&IpcRequest::Health),
        IpcResponse::Health { health } if health.connected && health.privileged
    ));

    // Launch a caged app via mordd IPC
    let marker = format!("/tmp/mord-ipc-hold-{}", Uuid::new_v4().simple());
    let mut spec = build_probe_spec(
        "tcp_hold_client",
        &format!("{VPN_PEER_IP}:18090"),
        &marker,
        VETH_VPN_HOST,
    );
    spec.routes.push(RouteRule::new(
        "Allow local LAN",
        RouteMatcher::Cidr {
            cidr: "10.252.0.0/24".into(),
        },
        RouteAction::Direct,
    ));

    let launched = match send(&IpcRequest::LaunchApp {
        spec: Box::new(spec.clone()),
        session: Some(Box::new(DesktopSessionContext::capture_current())),
    }) {
        IpcResponse::Launched { app } => *app,
        other => panic!("unexpected LaunchApp response: {other:?}"),
    };
    assert!(!launched.network_sealed);

    // Seal via IPC
    let sealed = match send(&IpcRequest::SealApp {
        id: launched.id,
        sealed: true,
        sever_active: true,
    }) {
        IpcResponse::AppUpdated { app } => *app,
        other => panic!("unexpected SealApp response: {other:?}"),
    };
    assert!(sealed.network_sealed);

    // Live reconfigure + unseal via IPC
    spec.routes.push(RouteRule::new(
        "Block test host",
        RouteMatcher::Cidr {
            cidr: "203.0.113.0/24".into(),
        },
        RouteAction::Block,
    ));
    let reconfigured = match send(&IpcRequest::ReconfigureApp {
        id: launched.id,
        spec: Box::new(spec),
        sever_active: false,
        unseal: true,
    }) {
        IpcResponse::AppUpdated { app } => *app,
        other => panic!("unexpected ReconfigureApp response: {other:?}"),
    };
    assert!(!reconfigured.network_sealed);
    assert_eq!(reconfigured.spec.routes.len(), 2);

    // Stop & cleanup via IPC
    assert!(matches!(
        send(&IpcRequest::StopApp {
            id: launched.id,
            force: true
        }),
        IpcResponse::Ok
    ));

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_file(&marker);
    let _ = std::fs::remove_file(format!("{marker}.severed"));
}
