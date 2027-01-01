//! Headless Dioxus 0.7 SSR UI tests covering every Mord view, modal, drawer,
//! configured/unconfigured interface split, duplicate-name disambiguation, and brand icons.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use chrono::Utc;
use dioxus::prelude::*;
use mord_core::{
    AppLanguage, AppStatus, AppTarget, AppTrafficStats, BindingEnforcement, ConfiguredConnection,
    ConnectionCatalog, DnsConfig, EgressTarget, EngineHealth, InstalledApp, InterfaceKind,
    LaunchProfile, LaunchSpec, LogEntry, ManagedApp, ManagedTunnel, NetworkInterface, RouteAction,
    RouteMatcher, RouteRule, RouteScope, VpnControlKind, VpnIntegration, VpnProvider,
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

fn render_app_lang(lang: AppLanguage, app: fn() -> Element) -> String {
    #[derive(Props, Clone)]
    struct RootProps {
        lang: AppLanguage,
        inner: fn() -> Element,
    }
    impl PartialEq for RootProps {
        fn eq(&self, other: &Self) -> bool {
            self.lang == other.lang && std::ptr::fn_addr_eq(self.inner, other.inner)
        }
    }
    fn root(props: RootProps) -> Element {
        let _i18n = crate::i18n::init_i18n(props.lang);
        (props.inner)()
    }
    let mut vdom = VirtualDom::new_with_props(root, RootProps { lang, inner: app });
    vdom.rebuild_in_place();
    dioxus_ssr::render(&vdom)
}

fn render_app(app: fn() -> Element) -> String {
    render_app_lang(AppLanguage::En, app)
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
            routes: vec![],
            start_sealed: false,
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
        network_sealed: false,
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
                on_toggle_seal: |_| {},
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
                on_toggle_seal: |_| {},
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
    assert!(html.contains("Add VPN / SSH Tunnel"));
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
        let _i18n = crate::i18n::init_i18n(AppLanguage::En);
        let iface = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
        );
        let tun = sample_scoped_tunnel("Work Amnezia", true, "utun20");
        let tun_id = tun.id;
        let catalog = ConnectionCatalog::build(&[], &[tun], std::slice::from_ref(&iface));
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
                interfaces: vec![iface.clone()],
                installed_apps: vec![installed],
                initial_connection_id: Some(tun_id),
                initial_show_advanced: true,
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
                ssh_hosts: vec![],
                on_close: |_| {},
                on_import: |_| {},
                on_import_ssh: |_| {},
            }
            ConfigDrawer {
                app: Some(sample_managed_app()),
                catalog,
                interfaces: vec![iface],
                profiles: vec![LaunchProfile {
                    id: Uuid::nil(),
                    name: "Saved Chrome Warrant".into(),
                    spec: sample_managed_app().spec,
                    created_at: Utc::now(),
                }],
                can_live_edit: true,
                on_close: |_| {},
                on_stop: |_| {},
                on_relaunch: |_| {},
                on_save_profile: |_| {},
                on_toggle_seal: |_| {},
                on_reconfigure: |_| {},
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
    assert!(html.contains("Import Scoped Tunnel"));
    assert!(html.contains("SSH Tunnel (russh)"));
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
    assert!(html.contains("+ Allow Local Docker"));
    assert!(html.contains("Start Sealed"));
    assert!(html.contains("Seal Network"));
    assert!(html.contains("Live Edit Routing"));
}

#[tokio::test]
async fn test_sealed_app_and_docker_split_routes_render_in_apps_and_drawer() {
    fn sealed_app() -> Element {
        let _i18n = crate::i18n::init_i18n(AppLanguage::En);
        let iface = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
        );
        let tun = sample_scoped_tunnel("Work Amnezia", true, "utun20");
        let catalog = ConnectionCatalog::build(&[], &[tun], std::slice::from_ref(&iface));
        let mut app = sample_managed_app();
        app.network_sealed = true;
        app.spec.routes = vec![
            RouteRule::new(
                "Docker Bridge",
                RouteMatcher::Cidr {
                    cidr: "172.17.0.0/16".into(),
                },
                RouteAction::Direct,
            ),
            RouteRule::new(
                "Corp VPN",
                RouteMatcher::Domain {
                    pattern: "*.corp.internal".into(),
                },
                RouteAction::Interface {
                    interface: "utun5".into(),
                    connection_id: None,
                    connection_name: Some("Corp WireGuard".into()),
                    dns_servers: vec![],
                },
            ),
        ];
        rsx! {
            AppsView {
                apps: vec![app.clone()],
                catalog: catalog.clone(),
                interfaces: vec![iface.clone()],
                health: sample_health(false),
                running_count: 1,
                vpn_up_count: 1,
                dns_scoped_ifaces: 1,
                search_query: String::new(),
                inspected_app_id: Some(app.id),
                on_search_change: |_| {},
                on_clear_exited: |_| {},
                on_open_launcher: |_| {},
                on_inspect_app: |_| {},
                on_stop_app: |_| {},
                on_toggle_seal: |_| {},
            }
            ConfigDrawer {
                app: Some(app),
                catalog,
                interfaces: vec![iface],
                profiles: vec![],
                can_live_edit: true,
                on_close: |_| {},
                on_stop: |_| {},
                on_relaunch: |_| {},
                on_save_profile: |_| {},
                on_toggle_seal: |_| {},
                on_reconfigure: |_| {},
            }
        }
    }

    let mut vdom = VirtualDom::new(sealed_app);
    vdom.rebuild_in_place();
    for _ in 0..5 {
        tokio::task::yield_now().await;
        vdom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
    }
    let html = dioxus_ssr::render(&vdom);
    let plain = html.replace(['\u{2068}', '\u{2069}'], "");
    assert!(plain.contains("Docker"));
    assert!(plain.contains("+2 rules"));
    assert!(plain.contains("Sealed"));
    assert!(plain.contains("Sky Cell Sealed"));
    assert!(plain.contains("Unseal"));
    assert!(plain.contains("172.17.0.0/16"));
    assert!(plain.contains("*.corp.internal"));
    assert!(plain.contains("Corp WireGuard"));
}

#[test]
fn test_i18n_renders_all_six_locales_and_arabic_rtl() {
    fn localized_sidebar() -> Element {
        let lang = crate::i18n::current_language();
        rsx! {
            div { class: "app-shell", dir: "{lang.dir()}",
                Sidebar {
                    active_tab: NavTab::Apps,
                    win_focused: true,
                    running_count: 2,
                    profiles_count: 1,
                    configured_count: 3,
                    health: sample_health(false),
                    language: lang,
                    on_select_tab: |_| {},
                    on_drag_window: |_| {},
                    on_toggle_maximize: |_| {},
                    on_hide_to_tray: |_| {},
                    on_minimize: |_| {},
                }
            }
        }
    }

    let zh = render_app_lang(AppLanguage::Zh, localized_sidebar);
    assert!(zh.contains("天牢应用") && zh.contains("dir=\"ltr\""));

    let ar = render_app_lang(AppLanguage::Ar, localized_sidebar);
    assert!(ar.contains("الزنازين النشطة") && ar.contains("dir=\"rtl\""));

    let hi = render_app_lang(AppLanguage::Hi, localized_sidebar);
    assert!(hi.contains("स्काई सेल्स"));

    let ru = render_app_lang(AppLanguage::Ru, localized_sidebar);
    assert!(ru.contains("Небесные камеры") && ru.contains("Ордера"));

    let pt = render_app_lang(AppLanguage::Pt, localized_sidebar);
    assert!(pt.contains("Celas do Céu") && pt.contains("Mandados"));
}

#[test]
fn test_all_brand_and_vpn_icons_render_svgs() {
    fn app() -> Element {
        let providers = [
            VpnProvider::Amnezia,
            VpnProvider::WireGuard,
            VpnProvider::Tailscale,
            VpnProvider::OpenVpn,
            VpnProvider::Ssh,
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
    assert!(html.matches("<svg").count() >= 17);
}

#[test]
fn test_ssh_tunnel_renders_in_connections_view_and_import_modal() {
    fn app() -> Element {
        let mut ssh_tunnel = mord_core::ManagedTunnel::from_ssh(
            "Prod Bastion".into(),
            mord_core::SshTunnelConfig {
                host: "203.0.113.10".into(),
                port: 2222,
                username: "deploy".into(),
                auth: mord_core::SshAuthMethod::Agent,
                proxy_jump: Some("jump.corp".into()),
                trust_on_first_use: true,
                keepalive_secs: 15,
            },
        )
        .unwrap();
        ssh_tunnel.connected = true;
        ssh_tunnel.active_proxy = Some(mord_core::ProxyConfig {
            protocol: mord_core::ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 49152,
            username: None,
            password: None,
            via_interface: None,
        });
        let catalog = ConnectionCatalog::build(&[], std::slice::from_ref(&ssh_tunnel), &[]);
        rsx! {
            InterfacesView {
                catalog,
                tunnels: vec![ssh_tunnel],
                vpns: vec![],
                interfaces: vec![],
                query: String::new(),
                filter: "active",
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
    assert!(html.contains("Prod Bastion"));
    assert!(html.contains("deploy@203.0.113.10:2222"));
    assert!(html.contains("Connected (SOCKS5 :49152)"));
    assert!(html.contains("badge-vpn-ssh"));
}

/// Generates full-fidelity HTML snapshots of every Mord screen (with all stylesheets)
/// into `MORD_UI_SNAPSHOT_DIR` for headless browser visual/UX review.
#[tokio::test]
#[ignore]
#[allow(clippy::type_complexity)]
async fn generate_ui_review_snapshots() {
    use crate::components::button::{Button, ButtonSize, ButtonVariant};
    use dioxus_icons::lucide::{Minimize2, Play, RefreshCw};

    let out_dir = std::env::var("MORD_UI_SNAPSHOT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/mord-ui-review"));
    std::fs::create_dir_all(&out_dir).unwrap();

    /// Resolve `#[css_module]` `.dx-<name>` selectors to the exact hashed class names
    /// emitted in `rendered_html` (e.g. `.dx-sheet` -> `.dx-sheet-93e8419b`) so there
    /// is zero substring collision between `.dx-sheet` and `.dx-sheet-header-*`.
    fn rewrite_css_module_selectors(css: &str, rendered_html: &str) -> String {
        let mut exact_map: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for tok in rendered_html.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
            if tok.starts_with("dx-")
                && let Some((base, hash)) = tok.rsplit_once('-')
                && hash.len() == 8
                && hash.chars().all(|c| c.is_ascii_hexdigit())
            {
                exact_map.entry(base.to_string()).or_insert_with(|| tok.to_string());
            }
        }

        let mut out = String::with_capacity(css.len() + 256);
        let bytes = css.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'.' && css[i..].starts_with(".dx-") {
                let start = i + 1;
                let mut end = start + 3;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'-'
                        || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &css[start..end];
                out.push('.');
                if let Some(hashed) = exact_map.get(name) {
                    out.push_str(hashed);
                } else {
                    out.push_str(name);
                }
                i = end;
            } else {
                let ch = css[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    let component_css_raw = [
        include_str!("components/badge/style.css"),
        include_str!("components/button/style.css"),
        include_str!("components/card/style.css"),
        include_str!("components/dialog/style.css"),
        include_str!("components/input/style.css"),
        include_str!("components/label/style.css"),
        include_str!("components/scroll_area/style.css"),
        include_str!("components/select/style.css"),
        include_str!("components/separator/style.css"),
        include_str!("components/sheet/style.css"),
        include_str!("components/switch/style.css"),
        include_str!("components/tabs/style.css"),
        include_str!("components/toast/style.css"),
    ]
    .join("\n");

    let app_css = [
        include_str!("../assets/styles/tokens.css"),
        include_str!("../assets/styles/layout.css"),
        include_str!("../assets/styles/components.css"),
        include_str!("../assets/styles/modals.css"),
    ]
    .join("\n");

    let wrap_html = |title: &str, body: &str| -> String {
        let resolved_component_css = rewrite_css_module_selectors(&component_css_raw, body);
        let dx_theme = include_str!("../assets/dx-components-theme.css");
        format!(
            r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Mord UI Review — {title}</title>
<style>
{dx_theme}
{resolved_component_css}
{app_css}
html, body {{ width: 100%; height: 100%; margin: 0; padding: 0; overflow: hidden; }}
</style>
</head>
<body>
{body}
</body>
</html>"#
        )
    };

    async fn render_async_lang(lang: AppLanguage, app: fn() -> Element) -> String {
        #[derive(Props, Clone)]
        struct WrapProps {
            lang: AppLanguage,
            inner: fn() -> Element,
        }
        impl PartialEq for WrapProps {
            fn eq(&self, other: &Self) -> bool {
                self.lang == other.lang && std::ptr::fn_addr_eq(self.inner, other.inner)
            }
        }
        fn wrap(props: WrapProps) -> Element {
            let _i18n = crate::i18n::init_i18n(props.lang);
            (props.inner)()
        }
        let mut vdom = VirtualDom::new_with_props(wrap, WrapProps { lang, inner: app });
        vdom.rebuild_in_place();
        for _ in 0..8 {
            tokio::task::yield_now().await;
            vdom.render_immediate(&mut dioxus::dioxus_core::NoOpMutations);
        }
        dioxus_ssr::render(&vdom)
    }

    fn review_fixture() -> (
        Vec<NetworkInterface>,
        Vec<ManagedTunnel>,
        ConnectionCatalog,
        Vec<ManagedApp>,
        Vec<LaunchProfile>,
        Vec<InstalledApp>,
        Vec<VpnIntegration>,
    ) {
        let if_amnezia = sample_interface(
            "utun20",
            Some(VpnProvider::Amnezia),
            RouteScope::ScopedDefault,
            Ipv4Addr::new(10, 8, 1, 9),
            vec![
                IpAddr::V4(Ipv4Addr::new(172, 29, 172, 254)),
                IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            ],
        );
        let if_corp = sample_interface(
            "utun5",
            Some(VpnProvider::WireGuard),
            RouteScope::SplitOnly,
            Ipv4Addr::new(10, 200, 12, 4),
            vec![IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2))],
        );
        let if_wifi = sample_interface(
            "en0",
            None,
            RouteScope::FullTunnel,
            Ipv4Addr::new(192, 168, 1, 25),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
        );
        let if_docker = NetworkInterface {
            name: "bridge100".into(),
            index: 12,
            display_name: "bridge100".into(),
            kind: InterfaceKind::Bridge,
            ipv4: vec![Ipv4Addr::new(172, 17, 0, 1)],
            ipv6: vec![],
            peer_ip: None,
            gateway: None,
            dns_servers: vec![],
            dns_domains: vec![],
            is_up: true,
            is_running: true,
            is_point_to_point: false,
            mtu: Some(1500),
            vpn_provider: None,
            vpn_service_name: None,
            route_scope: RouteScope::Unknown,
        };
        let tun = sample_scoped_tunnel("Work Amnezia", true, "utun20");
        let mut ssh_tun = mord_core::ManagedTunnel::from_ssh(
            "Prod Bastion".into(),
            mord_core::SshTunnelConfig {
                host: "203.0.113.10".into(),
                port: 2222,
                username: "deploy".into(),
                auth: mord_core::SshAuthMethod::Agent,
                proxy_jump: Some("eu-jump".into()),
                trust_on_first_use: true,
                keepalive_secs: 15,
            },
        )
        .unwrap();
        ssh_tun.connected = true;
        ssh_tun.active_proxy = Some(mord_core::ProxyConfig {
            protocol: mord_core::ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 51842,
            username: None,
            password: None,
            via_interface: None,
        });
        let ovpn_tun = mord_core::ManagedTunnel::from_conf_with_auth(
            "Corp OpenVPN".into(),
            "client\ndev tun\nproto udp\nremote vpn.corp.example 1194\n<ca>\nFAKE\n</ca>\n",
            None,
            None,
        )
        .unwrap();
        let all_tunnels = vec![tun.clone(), ssh_tun, ovpn_tun];
        let corp_conn = ConfiguredConnection::new(
            "Corp WireGuard".into(),
            "utun5".into(),
            DnsConfig::InterfaceDefault,
            Some(VpnProvider::WireGuard),
        );
        let live = vec![if_amnezia, if_corp, if_wifi, if_docker];
        let catalog = ConnectionCatalog::build(
            std::slice::from_ref(&corp_conn),
            &all_tunnels,
            &live,
        );

        let mut app1 = sample_managed_app();
        app1.spec.connection_id = Some(tun.id);
        app1.spec.routes = vec![
            RouteRule::new(
                "Docker Bridge (default)",
                RouteMatcher::Cidr {
                    cidr: "172.17.0.0/16".into(),
                },
                RouteAction::Direct,
            ),
            RouteRule::new(
                "Docker Internal DNS",
                RouteMatcher::Domain {
                    pattern: "*.docker.internal".into(),
                },
                RouteAction::Direct,
            ),
            RouteRule::new(
                "Corp GitLab & Jira",
                RouteMatcher::Domain {
                    pattern: "*.corp.internal".into(),
                },
                RouteAction::Interface {
                    interface: "utun5".into(),
                    connection_id: Some(corp_conn.id),
                    connection_name: Some("Corp WireGuard".into()),
                    dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2))],
                },
            ),
        ];

        let mut app2 = sample_managed_app();
        app2.id = Uuid::from_u128(2);
        app2.spec.display_name = "Visual Studio Code".into();
        app2.spec.target = AppTarget::InstalledApp {
            name: "Visual Studio Code".into(),
            identifier: "com.microsoft.VSCode".into(),
            executable: PathBuf::from("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
            bundle_or_desktop_path: PathBuf::from("/Applications/Visual Studio Code.app"),
        };
        app2.spec.connection_id = Some(corp_conn.id);
        app2.spec.connection_name = Some("Corp WireGuard".into());
        app2.spec.interface = "utun5".into();
        app2.spec.egress = Some(EgressTarget::Interface {
            name: "utun5".into(),
        });
        app2.network_sealed = true;
        app2.pid = 7811;
        app2.child_pids = vec![7812, 7815, 7819, 7824];
        app2.enforcement = BindingEnforcement::Active {
            engine: "Interface Bridge (IP_BOUND_IF)".into(),
            detail: "SEALED • 127.0.0.1:51422 (all egress paused)".into(),
        };
        app2.traffic.blocked_connections = 9;
        app2.spec.routes = vec![RouteRule::new(
            "Local Docker",
            RouteMatcher::Cidr {
                cidr: "172.17.0.0/16".into(),
            },
            RouteAction::Direct,
        )];

        let mut app3 = sample_managed_app();
        app3.id = Uuid::from_u128(3);
        app3.spec.display_name = "curl".into();
        app3.spec.target = AppTarget::CustomCommand {
            program: "curl".into(),
            args: vec!["https://2ip.io".into()],
        };
        app3.status = AppStatus::Exited { code: Some(0) };
        app3.pid = 6102;
        app3.child_pids = vec![];
        app3.traffic.rx_bytes_per_sec = 0;
        app3.traffic.tx_bytes_per_sec = 0;
        app3.traffic.active_connections = 0;

        let profiles = vec![
            LaunchProfile {
                id: Uuid::from_u128(10),
                name: "Work Chrome + Docker".into(),
                spec: app1.spec.clone(),
                created_at: Utc::now(),
            },
            LaunchProfile {
                id: Uuid::from_u128(11),
                name: "VS Code (Corp VPN)".into(),
                spec: app2.spec.clone(),
                created_at: Utc::now(),
            },
        ];

        let installed = vec![
            InstalledApp {
                name: "Google Chrome".into(),
                identifier: "com.google.Chrome".into(),
                executable: PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                bundle_or_desktop_path: PathBuf::from("/Applications/Google Chrome.app"),
                categories: vec!["Network".into()],
                description: None,
            },
            InstalledApp {
                name: "Visual Studio Code".into(),
                identifier: "com.microsoft.VSCode".into(),
                executable: PathBuf::from("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
                bundle_or_desktop_path: PathBuf::from("/Applications/Visual Studio Code.app"),
                categories: vec!["Developer".into()],
                description: None,
            },
            InstalledApp {
                name: "Firefox".into(),
                identifier: "org.mozilla.firefox".into(),
                executable: PathBuf::from("/Applications/Firefox.app/Contents/MacOS/firefox"),
                bundle_or_desktop_path: PathBuf::from("/Applications/Firefox.app"),
                categories: vec!["Network".into()],
                description: None,
            },
        ];

        let vpns = vec![VpnIntegration {
            id: "amnezia-app".into(),
            name: "AmneziaVPN".into(),
            provider: VpnProvider::Amnezia,
            connected: true,
            status_text: "Client Running".into(),
            interface: Some("utun6".into()),
            control: VpnControlKind::ClientApp {
                app_path: PathBuf::from("/Applications/AmneziaVPN.app"),
            },
        }];

        (live, all_tunnels, catalog, vec![app1, app2, app3], profiles, installed, vpns)
    }

    #[component]
    fn Shell(
        tab: NavTab,
        title: &'static str,
        subtitle: &'static str,
        children: Element,
    ) -> Element {
        use dioxus_i18n::t;
        let lang = crate::i18n::current_language();
        let localized_title = match tab {
            NavTab::Apps => t!("page-apps-title"),
            NavTab::Profiles => t!("page-profiles-title"),
            NavTab::Interfaces => t!("page-interfaces-title"),
            NavTab::Engine => t!("page-engine-title"),
        };
        let localized_sub = match tab {
            NavTab::Apps => t!("apps-subtitle", running: 2usize, configured: 4usize),
            NavTab::Profiles => t!("profiles-subtitle", count: 2usize),
            NavTab::Interfaces => t!("interfaces-subtitle", configured: 4usize, unconfigured: 2usize),
            NavTab::Engine => subtitle.to_string(),
        };
        let _ = title;
        rsx! {
            div { class: "app-shell", dir: "{lang.dir()}", "data-platform": "macos",
                Sidebar {
                    active_tab: tab,
                    win_focused: true,
                    running_count: 2,
                    profiles_count: 2,
                    configured_count: 4,
                    health: sample_health(false),
                    language: lang,
                    on_select_tab: |_| {},
                    on_drag_window: |_| {},
                    on_toggle_maximize: |_| {},
                    on_hide_to_tray: |_| {},
                    on_minimize: |_| {},
                }
                main { class: "main-pane",
                    header { class: "topbar",
                        div { class: "topbar-title-group",
                            div { class: "topbar-title", "{localized_title}" }
                            div { class: "topbar-subtitle", "{localized_sub}" }
                        }
                        div { class: "topbar-actions",
                            Button { class: "pill-btn", variant: ButtonVariant::Outline, size: ButtonSize::Sm,
                                Minimize2 { size: "13px" }
                                "{t!(\"btn-tray\")}"
                            }
                            Button { class: "pill-btn", variant: ButtonVariant::Outline, size: ButtonSize::Sm,
                                RefreshCw { size: "13px" }
                                "{t!(\"btn-refresh\")}"
                            }
                            Button { class: "pill-btn-primary", variant: ButtonVariant::Primary, size: ButtonSize::Sm,
                                Play { size: "12px" }
                                "{t!(\"btn-cage-app\")}"
                            }
                        }
                    }
                    div { class: "content", {children} }
                }
            }
        }
    }

    fn page_apps() -> Element {
        let (ifaces, _, catalog, apps, _, _, _) = review_fixture();
        rsx! {
            Shell { tab: NavTab::Apps, title: "Sky Cells", subtitle: "2 caged • 2 cell keys ready",
                AppsView {
                    apps,
                    catalog,
                    interfaces: ifaces,
                    health: sample_health(false),
                    running_count: 2,
                    vpn_up_count: 2,
                    dns_scoped_ifaces: 3,
                    search_query: String::new(),
                    inspected_app_id: None,
                    on_search_change: |_| {},
                    on_clear_exited: |_| {},
                    on_open_launcher: |_| {},
                    on_inspect_app: |_| {},
                    on_stop_app: |_| {},
                    on_toggle_seal: |_| {},
                }
            }
        }
    }

    fn page_drawer_inspect() -> Element {
        let (ifaces, _, catalog, apps, profiles, _, _) = review_fixture();
        let inspected = apps[0].clone();
        rsx! {
            Shell { tab: NavTab::Apps, title: "Sky Cells", subtitle: "2 caged • 2 cell keys ready",
                AppsView {
                    apps,
                    catalog: catalog.clone(),
                    interfaces: ifaces.clone(),
                    health: sample_health(false),
                    running_count: 2,
                    vpn_up_count: 2,
                    dns_scoped_ifaces: 3,
                    search_query: String::new(),
                    inspected_app_id: Some(inspected.id),
                    on_search_change: |_| {},
                    on_clear_exited: |_| {},
                    on_open_launcher: |_| {},
                    on_inspect_app: |_| {},
                    on_stop_app: |_| {},
                    on_toggle_seal: |_| {},
                }
            }
            ConfigDrawer {
                app: Some(inspected),
                catalog,
                interfaces: ifaces,
                profiles,
                can_live_edit: true,
                on_close: |_| {},
                on_stop: |_| {},
                on_relaunch: |_| {},
                on_save_profile: |_| {},
                on_toggle_seal: |_| {},
                on_reconfigure: |_| {},
            }
        }
    }

    fn page_drawer_sealed_live_edit() -> Element {
        let (ifaces, _, catalog, apps, profiles, _, _) = review_fixture();
        let inspected = apps[1].clone();
        rsx! {
            Shell { tab: NavTab::Apps, title: "Sky Cells", subtitle: "2 caged • 2 cell keys ready",
                AppsView {
                    apps,
                    catalog: catalog.clone(),
                    interfaces: ifaces.clone(),
                    health: sample_health(false),
                    running_count: 2,
                    vpn_up_count: 2,
                    dns_scoped_ifaces: 3,
                    search_query: String::new(),
                    inspected_app_id: Some(inspected.id),
                    on_search_change: |_| {},
                    on_clear_exited: |_| {},
                    on_open_launcher: |_| {},
                    on_inspect_app: |_| {},
                    on_stop_app: |_| {},
                    on_toggle_seal: |_| {},
                }
            }
            ConfigDrawer {
                app: Some(inspected),
                catalog,
                interfaces: ifaces,
                profiles,
                can_live_edit: true,
                initial_live_edit: true,
                on_close: |_| {},
                on_stop: |_| {},
                on_relaunch: |_| {},
                on_save_profile: |_| {},
                on_toggle_seal: |_| {},
                on_reconfigure: |_| {},
            }
        }
    }

    fn page_launcher() -> Element {
        let (ifaces, tunnels, catalog, apps, _, installed, _) = review_fixture();
        let tun_id = tunnels[0].id;
        rsx! {
            Shell { tab: NavTab::Apps, title: "Sky Cells", subtitle: "2 caged • 2 cell keys ready",
                AppsView {
                    apps,
                    catalog: catalog.clone(),
                    interfaces: ifaces.clone(),
                    health: sample_health(false),
                    running_count: 2,
                    vpn_up_count: 2,
                    dns_scoped_ifaces: 3,
                    search_query: String::new(),
                    inspected_app_id: None,
                    on_search_change: |_| {},
                    on_clear_exited: |_| {},
                    on_open_launcher: |_| {},
                    on_inspect_app: |_| {},
                    on_stop_app: |_| {},
                    on_toggle_seal: |_| {},
                }
            }
            LauncherModal {
                open: true,
                catalog,
                interfaces: ifaces,
                installed_apps: installed,
                initial_connection_id: Some(tun_id),
                on_close: |_| {},
                on_go_to_connections: |_| {},
                on_launch: |_| {},
                on_save_profile: |_| {},
            }
        }
    }

    fn page_profiles() -> Element {
        let (_, _, catalog, _, profiles, _, _) = review_fixture();
        rsx! {
            Shell { tab: NavTab::Profiles, title: "Saved Warrants", subtitle: "2 saved presets",
                ProfilesView {
                    profiles,
                    catalog,
                    on_open_launcher: |_| {},
                    on_launch_profile: |_| {},
                    on_delete_profile: |_| {},
                }
            }
        }
    }

    fn page_interfaces() -> Element {
        let (ifaces, tunnels, catalog, _, _, _, vpns) = review_fixture();
        rsx! {
            Shell { tab: NavTab::Interfaces, title: "Cell Keys & Interfaces", subtitle: "2 configured • 2 unconfigured",
                InterfacesView {
                    catalog,
                    tunnels,
                    vpns,
                    interfaces: ifaces,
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
    }

    fn page_engine() -> Element {
        rsx! {
            Shell { tab: NavTab::Engine, title: "Dungeon Log & Engine", subtitle: "macOS",
                EngineView {
                    health: sample_health(false),
                    logs: vec![
                        LogEntry::info("launch", "Launched `Google Chrome` (PID 4242) on Work Amnezia [DNS: Interface DNS (172.29.172.254, 1.0.0.1), Moon Door: ON, Split Rules: 3]"),
                        LogEntry::warn("seal", "Sealed Sky Cell for `Visual Studio Code` — all traffic blocked & active sockets severed"),
                        LogEntry::info("reconfig", "Hot-swapped `Google Chrome` live → Work Amnezia [Rules: 3, severed old sockets]"),
                    ],
                    on_recheck: |_| {},
                }
            }
        }
    }

    fn sample_ssh_hosts() -> Vec<mord_core::SshConfigHost> {
        vec![
            mord_core::SshConfigHost {
                alias: "prod-bastion".into(),
                host_name: "203.0.113.10".into(),
                port: 2222,
                user: Some("deploy".into()),
                identity_file: Some("~/.ssh/id_ed25519".into()),
                proxy_jump: None,
            },
            mord_core::SshConfigHost {
                alias: "hal2000".into(),
                host_name: "10.17.0.4".into(),
                port: 22,
                user: Some("mrpink".into()),
                identity_file: None,
                proxy_jump: None,
            },
            mord_core::SshConfigHost {
                alias: "gpu1".into(),
                host_name: "gpu1.corp.example".into(),
                port: 22,
                user: Some("ops".into()),
                identity_file: None,
                proxy_jump: Some("prod-bastion".into()),
            },
        ]
    }

    fn page_import_vpn_modal() -> Element {
        let (ifaces, tunnels, catalog, _, _, _, vpns) = review_fixture();
        rsx! {
            Shell { tab: NavTab::Interfaces, title: "Cell Keys & Interfaces", subtitle: "4 configured • 2 unconfigured",
                InterfacesView {
                    catalog,
                    tunnels,
                    vpns,
                    interfaces: ifaces,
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
            ImportTunnelModal {
                open: true,
                ssh_hosts: sample_ssh_hosts(),
                initial_mode: Some("vpn_file".to_string()),
                on_close: |_| {},
                on_import: |_| {},
                on_import_ssh: |_| {},
            }
        }
    }

    fn page_import_ssh_modal() -> Element {
        let (ifaces, tunnels, catalog, _, _, _, vpns) = review_fixture();
        rsx! {
            Shell { tab: NavTab::Interfaces, title: "Cell Keys & Interfaces", subtitle: "4 configured • 2 unconfigured",
                InterfacesView {
                    catalog,
                    tunnels,
                    vpns,
                    interfaces: ifaces,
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
            ImportTunnelModal {
                open: true,
                ssh_hosts: sample_ssh_hosts(),
                initial_mode: Some("ssh".to_string()),
                on_close: |_| {},
                on_import: |_| {},
                on_import_ssh: |_| {},
            }
        }
    }

    let pages: Vec<(&str, &str, AppLanguage, fn() -> Element)> = vec![
        ("01_apps.html", "Sky Cells (Apps)", AppLanguage::En, page_apps),
        ("02_drawer_inspect.html", "Config Drawer (Inspect + Split Routes)", AppLanguage::En, page_drawer_inspect),
        ("03_drawer_sealed_edit.html", "Config Drawer (Sealed + Live Hot-Swap Editor)", AppLanguage::En, page_drawer_sealed_live_edit),
        ("04_launcher.html", "Launcher Modal (Streamlined + Quick Docker)", AppLanguage::En, page_launcher),
        ("05_profiles.html", "Saved Warrants (Profiles)", AppLanguage::En, page_profiles),
        ("06_interfaces.html", "Cell Keys & Interfaces (with SSH & OpenVPN)", AppLanguage::En, page_interfaces),
        ("07_engine.html", "Dungeon Log & Engine", AppLanguage::En, page_engine),
        ("08_apps_arabic_rtl.html", "Sky Cells — العربية (RTL)", AppLanguage::Ar, page_apps),
        ("09_apps_chinese.html", "Sky Cells — 简体中文", AppLanguage::Zh, page_apps),
        ("10_import_vpn_modal.html", "Add Tunnel Modal — VPN File (.conf / .ovpn)", AppLanguage::En, page_import_vpn_modal),
        ("11_import_ssh_modal.html", "Add Tunnel Modal — SSH Tunnel (russh)", AppLanguage::En, page_import_ssh_modal),
    ];

    let mut index_links = String::new();
    for (file, title, lang, comp) in pages {
        let html = wrap_html(title, &render_async_lang(lang, comp).await);
        std::fs::write(out_dir.join(file), html).unwrap();
        index_links.push_str(&format!("<li><a href=\"{file}\">{title}</a></li>\n"));
    }
    std::fs::write(
        out_dir.join("index.html"),
        format!("<!doctype html><html><body><h1>Mord UI Review</h1><ul>{index_links}</ul></body></html>"),
    )
    .unwrap();
}
