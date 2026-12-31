//! Headless Dioxus 0.7 SSR UI tests covering every Mord view, modal, drawer,
//! configured/unconfigured interface split, duplicate-name disambiguation, and brand icons.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use chrono::Utc;
use dioxus::prelude::*;
use mord_core::{
    AppStatus, AppTarget, AppTrafficStats, BindingEnforcement, ConfiguredConnection,
    ConnectionCatalog, DnsConfig, EgressTarget, EngineHealth, InstalledApp, InterfaceKind,
    LaunchProfile, LaunchSpec, LogEntry, ManagedApp, ManagedTunnel, NetworkInterface, RouteScope,
    VpnControlKind, VpnIntegration, VpnProvider,
};
use uuid::Uuid;

use crate::brand_icons::{
    IronKeyringIcon, MoonDoorIcon, MordCrestIcon, SkyCellEmblem, TruncheonIcon, VpnProviderIcon,
};
use crate::components::config_drawer::ConfigDrawer;
use crate::components::configure_connection_modal::{ConfigureConnectionModal, ConnectionDraft};
use crate::components::import_tunnel_modal::ImportTunnelModal;
use crate::components::launcher_modal::LauncherModal;
use crate::views::NavTab;
use crate::views::apps_view::AppsView;
use crate::views::engine_view::EngineView;
use crate::views::interfaces_view::InterfacesView;
use crate::views::profiles_view::ProfilesView;
use crate::views::sidebar::Sidebar;

fn render_app(app: fn() -> Element) -> String {
    let mut vdom = VirtualDom::new(app);
    vdom.rebuild_in_place();
    dioxus_ssr::render(&vdom)
}

fn sample_health(connected: bool) -> EngineHealth {
    EngineHealth {
        platform: "macOS".into(),
        engine_name: "MordNetworkExtension".into(),
        connected,
        privileged: connected,
        dns_supported: true,
        detail: "Interface Bridge active".into(),
        setup_hint: Some("Sign with Developer ID for full kernel mode".into()),
    }
}

fn sample_interface(
    name: &str,
    provider: Option<VpnProvider>,
    scope: RouteScope,
    ip: Ipv4Addr,
    dns: Vec<IpAddr>,
) -> NetworkInterface {
    NetworkInterface {
        name: name.into(),
        index: 20,
        display_name: name.into(),
        kind: if provider.is_some() {
            InterfaceKind::Vpn
        } else {
            InterfaceKind::Wifi
        },
        ipv4: vec![ip],
        ipv6: vec![],
        peer_ip: None,
        gateway: None,
        dns_servers: dns,
        dns_domains: vec![],
        is_up: true,
        is_running: true,
        is_point_to_point: provider.is_some(),
        mtu: Some(1220),
        vpn_provider: provider,
        vpn_service_name: provider.map(|p| p.display_name().into()),
        route_scope: scope,
    }
}

fn sample_managed_app() -> ManagedApp {
    ManagedApp {
        id: Uuid::nil(),
        spec: LaunchSpec {
            display_name: "Google Chrome".into(),
            target: AppTarget::InstalledApp {
                name: "Google Chrome".into(),
                identifier: "com.google.Chrome".into(),
                executable: PathBuf::from(
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                ),
                bundle_or_desktop_path: PathBuf::from("/Applications/Google Chrome.app"),
            },
            extra_args: vec![],
            working_dir: None,
            env: BTreeMap::new(),
            interface: "utun20".into(),
            egress: Some(EgressTarget::Interface {
                name: "utun20".into(),
            }),
            connection_id: None,
            connection_name: Some("Work Amnezia".into()),
            dns: DnsConfig::InterfaceDefault,
            kill_switch: true,
            profile_id: None,
        },
        pid: 4242,
        child_pids: vec![4243, 4244],
        resolved_dns: vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
        started_at: Utc::now(),
        ended_at: None,
        status: AppStatus::Running,
        enforcement: BindingEnforcement::Active {
            engine: "Interface Bridge (IP_BOUND_IF)".into(),
            detail: "127.0.0.1:50000 → Work Amnezia (HTTP+SOCKS5)".into(),
        },
        rule_handle: Some("bridge:127.0.0.1:50000".into()),
        traffic: AppTrafficStats {
            bytes_rx: 2_621_440,
            bytes_tx: 460_800,
            rx_bytes_per_sec: 131_072,
            tx_bytes_per_sec: 16_384,
            active_connections: 3,
            total_connections: 14,
            blocked_connections: 1,
        },
    }
}

fn sample_scoped_tunnel(name: &str, connected: bool, iface: &str) -> ManagedTunnel {
    let conf = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.9/32
DNS = 172.29.172.254, 1.0.0.1
Jc = 5
Jmin = 10
Jmax = 50
S1 = 12
S2 = 12
S3 = 12
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=

[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = 153.76.207.162:34406
AllowedIPs = 0.0.0.0/0
"#;
    let mut t = ManagedTunnel::from_conf(name.into(), conf).unwrap();
    if connected {
        t.connected = true;
        t.active_interface = Some(iface.into());
    }
    t
}

#[test]
fn test_sidebar_renders_eyrie_brand_and_counts() {
    fn app() -> Element {
        rsx! {
            Sidebar {
                active_tab: NavTab::Interfaces,
                win_focused: true,
                running_count: 3,
                profiles_count: 2,
                configured_count: 4,
                health: sample_health(false),
                on_select_tab: |_| {},
                on_drag_window: |_| {},
                on_toggle_maximize: |_| {},
                on_hide_to_tray: |_| {},
                on_minimize: |_| {},
            }
        }
    }
    let html = render_app(app);
    assert!(html.contains("Mord"));
    assert!(html.contains("Gaoler of the Sky Cells"));
    assert!(html.contains("Sky Cells"));
    assert!(html.contains("Cell Keys"));
    assert!(html.contains("Bridge Enforcing"));
    assert!(html.contains("win-dot-close"));
}

#[test]
fn test_apps_view_empty_sky_cells_state() {
    fn app() -> Element {
        rsx! {
            AppsView {
                apps: vec![],
                catalog: ConnectionCatalog::default(),
                interfaces: vec![],
                health: sample_health(false),
                running_count: 0,
                vpn_up_count: 0,
                dns_scoped_ifaces: 0,
                search_query: String::new(),
                inspected_app_id: None,
                on_search_change: |_| {},
                on_clear_exited: |_| {},
                on_open_launcher: |_| {},
                on_inspect_app: |_| {},
                on_stop_app: |_| {},
            }
        }
    }
    let html = render_app(app);
    assert!(html.contains("The Sky Cells are empty"));
    assert!(html.contains("Throw App in Cell"));
}

#[test]
fn test_apps_view_displays_configured_name_without_raw_interface_when_unique() {
    fn app() -> Element {
        let iface = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
        );
        let tun = sample_scoped_tunnel("Work Amnezia", true, "utun20");
        let catalog = ConnectionCatalog::build(&[], &[tun], std::slice::from_ref(&iface));
        rsx! {
            AppsView {
                apps: vec![sample_managed_app()],
                catalog,
                interfaces: vec![iface],
                health: sample_health(true),
                running_count: 1,
                vpn_up_count: 1,
                dns_scoped_ifaces: 1,
                search_query: String::new(),
                inspected_app_id: Some(Uuid::nil()),
                on_search_change: |_| {},
                on_clear_exited: |_| {},
                on_open_launcher: |_| {},
                on_inspect_app: |_| {},
                on_stop_app: |_| {},
            }
        }
    }
    let html = render_app(app);
    assert!(html.contains("Google Chrome"));
    assert!(html.contains("Work Amnezia"));
    assert!(!html.contains("Work Amnezia (utun20)"));
    assert!(html.contains("badge-vpn-amnezia"));
    assert!(html.contains("badge-moon-door"));
    assert!(html.contains("4242"));
    assert!(html.contains("(+2)"));
    assert!(html.contains("2.5 MB"));
    assert!(html.contains("450.0 KB"));
}

#[test]
fn test_interfaces_view_splits_configured_and_unconfigured_and_disambiguates_duplicates() {
    fn app() -> Element {
        let scoped_iface = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
        );
        let dup_iface = sample_interface(
            "utun6",
            Some(VpnProvider::WireGuard),
            RouteScope::SplitOnly,
            Ipv4Addr::new(10, 17, 0, 46),
            vec![],
        );
        let unconfigured_wifi = sample_interface(
            "en0",
            None,
            RouteScope::FullTunnel,
            Ipv4Addr::new(192, 168, 1, 25),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
        );
        let tun = sample_scoped_tunnel("Work VPN", true, "utun20");
        let dup_conn = ConfiguredConnection::new(
            "Work VPN".into(),
            "utun6".into(),
            DnsConfig::InterfaceDefault,
            Some(VpnProvider::WireGuard),
        );
        let live = vec![scoped_iface, dup_iface, unconfigured_wifi];
        let catalog = ConnectionCatalog::build(&[dup_conn], std::slice::from_ref(&tun), &live);
        let vpn = VpnIntegration {
            id: "wg-cognito".into(),
            name: "Cognito".into(),
            provider: VpnProvider::WireGuard,
            connected: false,
            status_text: "Disconnected".into(),
            interface: None,
            control: VpnControlKind::MacOsScutil {
                service_name: "Cognito".into(),
            },
        };
        rsx! {
            InterfacesView {
                catalog,
                tunnels: vec![tun],
                vpns: vec![vpn],
                interfaces: live,
                query: String::new(),
                filter: "active".to_string(),
                on_query_change: |_| {},
                on_filter_change: |_| {},
                on_open_import: |_| {},
                on_open_configure: |_| {},
                on_cage_connection: |_| {},
                on_toggle_tunnel: |_| {},
                on_delete_tunnel: |_| {},
                on_delete_connection: |_| {},
                on_toggle_vpn: |_| {},
                on_add_scoped_route: |_| {},
            }
        }
    }
    let html = render_app(app);
    assert!(html.contains("Configured Connections (2)"));
    assert!(html.contains("Unconfigured System Interfaces (1/1)"));
    // Duplicate names must disambiguate with interface names
    assert!(html.contains("Work VPN (utun20)"));
    assert!(html.contains("Work VPN (utun6)"));
    // Unconfigured interface appears in the lower table with Configure button
    assert!(html.contains("en0"));
    assert!(html.contains("Configure"));
    assert!(html.contains("Import .conf"));
    assert!(html.contains("Cage App"));
    assert!(html.contains("Scoped Route"));
}

#[test]
fn test_profiles_and_engine_views_render_cleanly() {
    fn profiles_app() -> Element {
        let iface = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![],
        );
        let tun = sample_scoped_tunnel("Work Amnezia", true, "utun20");
        let catalog = ConnectionCatalog::build(&[], &[tun], &[iface]);
        let app = sample_managed_app();
        let prof = LaunchProfile {
            id: Uuid::nil(),
            name: "Work Chrome via Amnezia".into(),
            spec: app.spec,
            created_at: Utc::now(),
        };
        rsx! {
            ProfilesView {
                profiles: vec![prof],
                catalog,
                on_open_launcher: |_| {},
                on_launch_profile: |_| {},
                on_delete_profile: |_| {},
            }
        }
    }
    let profiles_html = render_app(profiles_app);
    assert!(profiles_html.contains("Work Chrome via Amnezia"));
    assert!(profiles_html.contains("Work Amnezia"));
    assert!(profiles_html.contains("Moon Door"));

    fn engine_app() -> Element {
        rsx! {
            EngineView {
                health: sample_health(false),
                logs: vec![LogEntry::info("tunnels", "Connected scoped tunnel")],
                on_recheck: |_| {},
            }
        }
    }
    let engine_html = render_app(engine_app);
    assert!(engine_html.contains("MordNetworkExtension"));
    assert!(engine_html.contains("Bridge Mode (Active)"));
    assert!(engine_html.contains("Installation &amp; Enforcement Modes") || engine_html.contains("Interface Bridge Mode"));
    assert!(engine_html.contains("System Logging"));
    assert!(engine_html.contains("Connected scoped tunnel"));
}

#[tokio::test]
async fn test_modals_and_drawer_render_cleanly() {
    fn modal_app() -> Element {
        let iface = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
        );
        let tun = sample_scoped_tunnel("Work Amnezia", true, "utun20");
        let tun_id = tun.id;
        let catalog = ConnectionCatalog::build(&[], &[tun], &[iface]);
        let installed = InstalledApp {
            name: "Google Chrome".into(),
            identifier: "com.google.Chrome".into(),
            executable: PathBuf::from(
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            bundle_or_desktop_path: PathBuf::from("/Applications/Google Chrome.app"),
            categories: vec!["Network".into()],
            description: Some("Web Browser".into()),
        };
        let draft = Some(ConnectionDraft {
            existing_id: None,
            is_scoped_tunnel: false,
            interface: "en0".into(),
            initial_name: "Home Wi-Fi".into(),
            initial_dns: DnsConfig::InterfaceDefault,
            vpn_provider: None,
            detected_dns: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        });
        rsx! {
            LauncherModal {
                open: true,
                catalog: catalog.clone(),
                installed_apps: vec![installed],
                initial_connection_id: Some(tun_id),
                on_close: |_| {},
                on_go_to_connections: |_| {},
                on_launch: |_| {},
                on_save_profile: |_| {},
            }
            ConfigureConnectionModal {
                draft,
                on_close: |_| {},
                on_save: |_| {},
            }
            ImportTunnelModal {
                open: true,
                on_close: |_| {},
                on_import: |_| {},
            }
            ConfigDrawer {
                app: Some(sample_managed_app()),
                catalog,
                profiles: vec![LaunchProfile {
                    id: Uuid::nil(),
                    name: "Saved Chrome Warrant".into(),
                    spec: sample_managed_app().spec,
                    created_at: Utc::now(),
                }],
                on_close: |_| {},
                on_stop: |_| {},
                on_relaunch: |_| {},
                on_save_profile: |_| {},
            }
        }
    }

    let mut vdom = VirtualDom::new(modal_app);
    vdom.rebuild_in_place();
    for _ in 0..10 {
        tokio::task::yield_now().await;
        vdom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
    }
    let html = dioxus_ssr::render(&vdom);
    assert!(html.contains("Throw App into a Sky Cell"));
    assert!(html.contains("Configured (1)"));
    assert!(html.contains("Work Amnezia"));
    assert!(html.contains("Moon Door (Strict Kill-Switch)"));
    assert!(html.contains("Name Connection"));
    assert!(html.contains("OS Interface"));
    assert!(html.contains("Save Connection"));
    assert!(html.contains("Import Scoped AmneziaWG / WireGuard Tunnel"));
    assert!(html.contains("Google Chrome"));
    assert!(html.contains("Interface Bridge (IP_BOUND_IF)"));
    assert!(html.contains("Downloaded"));
    assert!(html.contains("Uploaded"));
    assert!(html.contains("Proxied Connections"));
    assert!(html.contains("2.5 MB"));
    assert!(html.contains("450.0 KB"));
    assert!(html.contains("pid-chip"));
    assert!(html.contains("1 made to fly"));
    assert!(html.contains("Warrant Saved"));
    assert!(html.contains("pill-btn-gold-saved"));
}

#[test]
fn test_all_brand_and_vpn_icons_render_svgs() {
    fn app() -> Element {
        let providers = [
            VpnProvider::Amnezia,
            VpnProvider::WireGuard,
            VpnProvider::Tailscale,
            VpnProvider::OpenVpn,
            VpnProvider::Mullvad,
            VpnProvider::CloudflareWarp,
            VpnProvider::ProtonVpn,
            VpnProvider::Cisco,
            VpnProvider::ZeroTier,
            VpnProvider::Ipsec,
            VpnProvider::Generic,
        ];
        rsx! {
            div {
                MordCrestIcon { size: 18 }
                IronKeyringIcon { size: 16 }
                TruncheonIcon { size: 14 }
                MoonDoorIcon { size: 14 }
                SkyCellEmblem { size: 48 }
                for p in providers {
                    VpnProviderIcon { provider: p, size: 16 }
                }
            }
        }
    }
    let html = render_app(app);
    assert!(html.matches("<svg").count() >= 16);
}
