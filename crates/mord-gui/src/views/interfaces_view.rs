use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{
    ExternalLink, Network, Pencil, Play, Plus, Power, Search, SlidersHorizontal, Trash2, Wifi,
};
use mord_core::{
    ConnectionCatalog, ConnectionSource, DnsConfig, InterfaceKind, ManagedTunnel,
    NetworkInterface, RouteScope, VpnControlKind, VpnIntegration, VpnProvider,
};
use uuid::Uuid;

use crate::brand_icons::VpnProviderIcon;
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::configure_connection_modal::ConnectionDraft;
use crate::components::input::Input;
use crate::components::tabs::{TabList, TabTrigger, Tabs};

#[component]
pub fn InterfacesView(
    catalog: ConnectionCatalog,
    tunnels: Vec<ManagedTunnel>,
    vpns: Vec<VpnIntegration>,
    interfaces: Vec<NetworkInterface>,
    query: String,
    filter: String,
    on_query_change: EventHandler<String>,
    on_filter_change: EventHandler<String>,
    on_open_import: EventHandler<()>,
    on_open_configure: EventHandler<ConnectionDraft>,
    on_cage_connection: EventHandler<Uuid>,
    on_toggle_tunnel: EventHandler<(Uuid, String, bool)>,
    on_delete_tunnel: EventHandler<Uuid>,
    on_delete_connection: EventHandler<Uuid>,
    on_toggle_vpn: EventHandler<(VpnIntegration, bool)>,
    on_add_scoped_route: EventHandler<String>,
) -> Element {
    let configured_entries = catalog.entries();
    let unconfigured_all = catalog.unconfigured_interfaces(&interfaces);

    // Filter unconfigured OS interfaces
    let filtered_unconfigured: Vec<NetworkInterface> = unconfigured_all
        .iter()
        .filter(|i| {
            if !i.matches_query(&query) {
                return false;
            }
            if !query.trim().is_empty() {
                return true;
            }
            match filter.as_str() {
                "active" => i.is_usable() && i.has_routable_address(),
                "vpn" => i.kind == InterfaceKind::Vpn,
                _ => true,
            }
        })
        .cloned()
        .collect();

    // Show detected host VPN integrations whose interface is not already in Configured Connections
    let unconfigured_vpns: Vec<VpnIntegration> = vpns
        .into_iter()
        .filter(|v| {
            v.interface
                .as_deref()
                .is_none_or(|ifn| !catalog.is_interface_configured(ifn))
        })
        .collect();

    rsx! {
        // ====================================================================
        // Section 1: Configured & Named Connections (Primary)
        // ====================================================================
        div { class: "vpn-section-head",
            div {
                div { class: "vpn-section-title", "{t!(\"sec-configured-conns\")} ({configured_entries.len()})" }
                div { class: "vpn-section-sub",
                    "{t!(\"sec-configured-sub\")}"
                }
            }
            Button {
                class: "pill-btn-primary",
                variant: ButtonVariant::Primary,
                size: ButtonSize::Sm,
                onclick: move |_| on_open_import.call(()),
                Plus { size: "13px" }
                "{t!(\"btn-import-conf\")}"
            }
        }

        if configured_entries.is_empty() {
            div { class: "panel", style: "margin-bottom: 18px;",
                div { class: "empty-state", style: "padding: 28px 20px;",
                    h3 { "No configured connections yet" }
                    p { "Import an AmneziaWG / WireGuard .conf, OpenVPN .ovpn, or SSH tunnel above, or configure & name any system interface below to start caging applications." }
                }
            }
        } else {
            div { class: "vpn-integrations-grid",
                for entry in configured_entries.iter().cloned() {
                    {
                        let entry_id = entry.id;
                        let is_tunnel = entry.source == ConnectionSource::ScopedTunnel;
                        let display_label = entry.display_label.clone();
                        let raw_name = entry.name.clone();
                        let is_online = entry.online;
                        let raw_iface = entry.interface.clone();
                        let raw_iface_for_route = entry.interface.clone();
                        let live_iface = entry.live_interface.clone();
                        let is_split_vpn = live_iface
                            .as_ref()
                            .is_some_and(|i| i.kind == InterfaceKind::Vpn && i.is_usable() && i.route_scope == RouteScope::SplitOnly);
                        let icon_cls = entry
                            .vpn_provider
                            .map(|p| p.css_class())
                            .unwrap_or("badge-nic");
                        let is_ssh_tunnel = entry.vpn_provider == Some(VpnProvider::Ssh);
                        let kind_badge_text = if is_ssh_tunnel {
                            "SSH"
                        } else if is_tunnel {
                            if is_online { "Scoped" } else { "Tunnel" }
                        } else if let Some(prov) = entry.vpn_provider {
                            prov.short_tag()
                        } else if let Some(ref li) = live_iface {
                            li.kind.label()
                        } else {
                            "Interface"
                        };
                        let hover_title = if let Some(ref p) = entry.proxy {
                            format!("Pure-Rust SSH tunnel (SOCKS5 127.0.0.1:{})", p.port)
                        } else if let Some(ifn) = raw_iface.as_deref() {
                            format!("Bound to OS interface {ifn}")
                        } else if is_ssh_tunnel {
                            "Disconnected SSH tunnel".to_string()
                        } else {
                            "Disconnected scoped tunnel".to_string()
                        };
                        let is_wifi = live_iface
                            .as_ref()
                            .is_some_and(|i| i.kind == InterfaceKind::Wifi);

                        let edit_draft = ConnectionDraft {
                            existing_id: Some(entry_id),
                            is_scoped_tunnel: is_tunnel,
                            interface: raw_iface.clone().unwrap_or_default(),
                            initial_name: raw_name.clone(),
                            initial_dns: entry.default_dns.clone(),
                            vpn_provider: entry.vpn_provider,
                            detected_dns: live_iface
                                .as_ref()
                                .map(|i| i.dns_servers.clone())
                                .unwrap_or_default(),
                        };

                        let tunnel_connected = is_tunnel
                            && tunnels
                                .iter()
                                .find(|t| t.id == entry_id)
                                .is_some_and(|t| t.connected);

                        rsx! {
                            div { key: "cfg-{entry_id}", class: "vpn-card", title: "{hover_title}",
                                div { class: "vpn-card-top",
                                    div { class: "vpn-card-left",
                                        div { class: "vpn-icon-chip {icon_cls}",
                                            if let Some(prov) = entry.vpn_provider {
                                                VpnProviderIcon { provider: prov, size: 18 }
                                            } else if is_wifi {
                                                Wifi { size: "17px" }
                                            } else {
                                                Network { size: "17px" }
                                            }
                                        }
                                        div { style: "min-width: 0; flex: 1;",
                                            div { class: "vpn-card-name", "{display_label}" }
                                            div { class: "vpn-card-provider", "{entry.subtitle}" }
                                        }
                                    }
                                    div { class: "vpn-card-top-right",
                                        Badge {
                                            class: if is_ssh_tunnel {
                                                "badge-vpn-ssh"
                                            } else if is_tunnel {
                                                "badge-moon-door"
                                            } else {
                                                "{icon_cls}"
                                            },
                                            variant: BadgeVariant::Outline,
                                            "{kind_badge_text}"
                                        }
                                        Button {
                                            class: "vpn-icon-action",
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::IconSm,
                                            title: if is_tunnel { "Rename Tunnel" } else { "Edit Connection" },
                                            aria_label: if is_tunnel { "Rename Tunnel" } else { "Edit Connection" },
                                            onclick: move |_| on_open_configure.call(edit_draft.clone()),
                                            Pencil { size: "12px" }
                                        }
                                        Button {
                                            class: "vpn-icon-action",
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::IconSm,
                                            title: if is_tunnel { "Delete Scoped Tunnel" } else { "Unconfigure Connection" },
                                            aria_label: if is_tunnel { "Delete Scoped Tunnel" } else { "Unconfigure Connection" },
                                            onclick: move |_| {
                                                if is_tunnel {
                                                    on_delete_tunnel.call(entry_id);
                                                } else {
                                                    on_delete_connection.call(entry_id);
                                                }
                                            },
                                            Trash2 { size: "12px" }
                                        }
                                    }
                                }
                                div { class: "vpn-card-footer",
                                    div { class: "vpn-card-meta",
                                        span { class: if is_online { "dot green" } else { "dot amber" } }
                                        span { "{entry.status_text}" }
                                    }
                                    div { class: "vpn-card-actions",
                                        if is_split_vpn
                                            && let Some(ifn_route) = raw_iface_for_route
                                        {
                                            Button {
                                                class: "pill-btn",
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Sm,
                                                title: "Install an interface-scoped default route (-ifscope) without affecting system traffic",
                                                onclick: move |_| on_add_scoped_route.call(ifn_route.clone()),
                                                Plus { size: "11px" }
                                                "Scoped Route"
                                            }
                                        }
                                        if is_tunnel {
                                            Button {
                                                class: "pill-btn",
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Sm,
                                                onclick: move |_| on_toggle_tunnel.call((entry_id, raw_name.clone(), tunnel_connected)),
                                                Power { size: "12px" }
                                                if tunnel_connected { "Stop" } else { "Connect" }
                                            }
                                        }
                                        if is_online {
                                            Button {
                                                class: "pill-btn-primary",
                                                variant: ButtonVariant::Primary,
                                                size: ButtonSize::Sm,
                                                onclick: move |_| on_cage_connection.call(entry_id),
                                                Play { size: "11px" }
                                                "Cage App"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // ====================================================================
        // Detected Host VPN Clients (not yet configured)
        // ====================================================================
        if !unconfigured_vpns.is_empty() {
            div { class: "vpn-section-head", style: "margin-top: 6px;",
                div {
                    div { class: "vpn-section-title", "{t!(\"sec-detected-vpns\")}" }
                    div { class: "vpn-section-sub",
                        "External VPN services detected on this machine. Configure a live VPN interface to use it in the launcher."
                    }
                }
            }
            div { class: "vpn-integrations-grid",
                for vpn in unconfigured_vpns {
                    {
                        let item = vpn.clone();
                        let is_client_app = matches!(vpn.control, VpnControlKind::ClientApp { .. });
                        let can_open_or_toggle = match &vpn.control {
                            VpnControlKind::ClientApp { app_path } => !app_path.as_os_str().is_empty(),
                            _ => true,
                        };
                        let next_connect = !vpn.connected;
                        let prov_cls = vpn.provider.css_class();
                        let show_provider_sub = !vpn.name.eq_ignore_ascii_case(vpn.provider.display_name());
                        let live_ifn = vpn.interface.clone();
                        let detected_dns = live_ifn
                            .as_deref()
                            .and_then(|n| interfaces.iter().find(|i| i.name == n))
                            .map(|i| i.dns_servers.clone())
                            .unwrap_or_default();
                        let config_draft = live_ifn.clone().map(|ifn| ConnectionDraft {
                            existing_id: None,
                            is_scoped_tunnel: false,
                            interface: ifn,
                            initial_name: vpn.name.clone(),
                            initial_dns: DnsConfig::InterfaceDefault,
                            vpn_provider: Some(vpn.provider),
                            detected_dns,
                        });
                        rsx! {
                            div { key: "{vpn.id}", class: "vpn-card",
                                div { class: "vpn-card-top",
                                    div { class: "vpn-card-left",
                                        div { class: "vpn-icon-chip {prov_cls}",
                                            VpnProviderIcon { provider: vpn.provider, size: 18 }
                                        }
                                        div { style: "min-width: 0; flex: 1;",
                                            div { class: "vpn-card-name", "{vpn.name}" }
                                            div { class: "vpn-card-provider",
                                                if show_provider_sub {
                                                    "{vpn.provider.display_name()}"
                                                } else if is_client_app {
                                                    "VPN Client"
                                                } else {
                                                    "System VPN"
                                                }
                                            }
                                        }
                                    }
                                    if let Some(ref ifn) = live_ifn {
                                        Badge {
                                            class: "{prov_cls}",
                                            variant: BadgeVariant::Outline,
                                            "{ifn}"
                                        }
                                    }
                                }
                                div { class: "vpn-card-footer",
                                    div { class: "vpn-card-meta",
                                        span { class: if vpn.connected { "dot green" } else { "dot amber" } }
                                        span { "{vpn.status_text}" }
                                    }
                                    div { class: "vpn-card-actions",
                                        if can_open_or_toggle {
                                            Button {
                                                class: "pill-btn",
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Sm,
                                                onclick: move |_| on_toggle_vpn.call((item.clone(), next_connect)),
                                                if is_client_app {
                                                    ExternalLink { size: "12px" }
                                                    "Open"
                                                } else if vpn.connected {
                                                    Power { size: "12px" }
                                                    "Stop"
                                                } else {
                                                    Power { size: "12px" }
                                                    "Connect"
                                                }
                                            }
                                        }
                                        if let Some(draft) = config_draft {
                                            Button {
                                                class: "pill-btn-primary",
                                                variant: ButtonVariant::Primary,
                                                size: ButtonSize::Sm,
                                                onclick: move |_| on_open_configure.call(draft.clone()),
                                                SlidersHorizontal { size: "11px" }
                                                "Configure"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // ====================================================================
        // Section 2: Unconfigured System Interfaces
        // ====================================================================
        div { class: "panel",
            div { class: "panel-header",
                div {
                    span { class: "panel-title", "{t!(\"sec-unconfigured-ifaces\")} ({filtered_unconfigured.len()}/{unconfigured_all.len()})" }
                    div { class: "muted", style: "font-size: 11.5px; margin-top: 2px;",
                        "Raw OS interfaces not yet named. Click Configure to give an interface a human-readable name for caging apps."
                    }
                }
                div { class: "toolbar",
                    div { class: "search-wrap",
                        span { class: "search-wrap-icon", Search { size: "14px" } }
                        Input {
                            class: "search-input",
                            r#type: "text",
                            placeholder: "{t!(\"search-ifaces-placeholder\")}",
                            value: "{query}",
                            oninput: move |e: FormEvent| on_query_change.call(e.value()),
                        }
                    }
                    Tabs {
                        value: Some(filter),
                        on_value_change: move |v| on_filter_change.call(v),
                        horizontal: true,
                        TabList {
                            TabTrigger { value: "active".to_string(), index: 0usize, "Active IP" }
                            TabTrigger { value: "vpn".to_string(), index: 1usize, "VPN Only" }
                            TabTrigger { value: "all".to_string(), index: 2usize, "All" }
                        }
                    }
                }
            }
            if filtered_unconfigured.is_empty() {
                div { class: "empty-state", style: "padding: 24px 16px;",
                    p { "No unconfigured interfaces match the current filter." }
                }
            } else {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Raw Interface" }
                                th { "Type" }
                                th { "Routing" }
                                th { "State" }
                                th { "Addresses" }
                                th { "DNS Servers & Domains" }
                                th { style: "text-align: right;", "Action" }
                            }
                        }
                        tbody {
                            for iface in filtered_unconfigured {
                                {
                                    let if_name_route = iface.name.clone();
                                    let is_vpn = iface.kind == InterfaceKind::Vpn;
                                    let is_up = iface.is_up && iface.is_running;
                                    let scope = iface.route_scope;
                                    let scope_cls = match scope {
                                        RouteScope::ScopedDefault => "badge-green",
                                        RouteScope::FullTunnel => "badge-nic",
                                        RouteScope::SplitOnly => "badge-amber",
                                        RouteScope::Unknown => "",
                                    };
                                    let is_split_vpn = is_vpn && is_up && scope == RouteScope::SplitOnly;
                                    let ips: Vec<String> = iface
                                        .ipv4
                                        .iter()
                                        .map(ToString::to_string)
                                        .chain(iface.ipv6.iter().take(1).map(ToString::to_string))
                                        .collect();
                                    let ip_display = if ips.is_empty() { "—".into() } else { ips.join(", ") };
                                    let dns_display = if iface.dns_servers.is_empty() {
                                        "—".to_string()
                                    } else {
                                        iface.dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                                    };
                                    let dom_display = iface.dns_domains.join(", ");
                                    let draft = ConnectionDraft {
                                        existing_id: None,
                                        is_scoped_tunnel: false,
                                        interface: iface.name.clone(),
                                        initial_name: ConnectionCatalog::suggested_name_for_interface(&iface),
                                        initial_dns: DnsConfig::InterfaceDefault,
                                        vpn_provider: iface.vpn_provider,
                                        detected_dns: iface.dns_servers.clone(),
                                    };
                                    rsx! {
                                        tr { key: "{iface.name}",
                                            td {
                                                div { class: "mono", style: "font-weight: 650;", "{iface.name}" }
                                                if let Some(peer) = iface.peer_ip {
                                                    div { class: "mono muted", style: "font-size: 11px;", "peer {peer}" }
                                                } else if let Some(gw) = iface.gateway {
                                                    div { class: "mono muted", style: "font-size: 11px;", "gw {gw}" }
                                                }
                                            }
                                            td {
                                                if let Some(prov) = iface.vpn_provider {
                                                    Badge {
                                                        class: "{prov.css_class()}",
                                                        variant: BadgeVariant::Outline,
                                                        VpnProviderIcon { provider: prov, size: 12 }
                                                        "{prov.display_name()}"
                                                    }
                                                } else {
                                                    Badge {
                                                        class: if is_vpn { "badge-vpn" } else { "badge-nic" },
                                                        variant: BadgeVariant::Outline,
                                                        "{iface.kind.label()}"
                                                    }
                                                }
                                            }
                                            td { class: "nowrap",
                                                Badge {
                                                    class: "{scope_cls}",
                                                    variant: BadgeVariant::Secondary,
                                                    title: if is_split_vpn {
                                                        "Split-tunnel VPN has no default route on this interface. Add a scoped route (-ifscope) or import the .conf directly into Mord."
                                                    } else {
                                                        ""
                                                    },
                                                    if !is_vpn && scope == RouteScope::FullTunnel {
                                                        "{t!(\"route-default-label\")}"
                                                    } else {
                                                        "{scope.label()}"
                                                    }
                                                }
                                            }
                                            td {
                                                Badge {
                                                    class: if is_up { "badge-green" } else { "" },
                                                    variant: BadgeVariant::Secondary,
                                                    if is_up { "UP" } else { "DOWN" }
                                                }
                                            }
                                            td { class: "mono", style: "font-size: 11.5px;", "{ip_display}" }
                                            td {
                                                div { class: "mono", style: "font-size: 11.5px;", "{dns_display}" }
                                                if !dom_display.is_empty() {
                                                    div { class: "muted", style: "font-size: 11px;", "{dom_display}" }
                                                }
                                            }
                                            td { class: "nowrap", style: "text-align: right;",
                                                div { style: "display: inline-flex; gap: 6px; align-items: center;",
                                                    if is_split_vpn {
                                                        Button {
                                                            class: "pill-btn",
                                                            variant: ButtonVariant::Outline,
                                                            size: ButtonSize::Sm,
                                                            title: "Install an interface-scoped default route (-ifscope) without affecting system traffic",
                                                            onclick: move |_| on_add_scoped_route.call(if_name_route.clone()),
                                                            Plus { size: "11px" }
                                                            "Scoped Route"
                                                        }
                                                    }
                                                    Button {
                                                        class: "pill-btn",
                                                        variant: ButtonVariant::Outline,
                                                        size: ButtonSize::Sm,
                                                        onclick: move |_| on_open_configure.call(draft.clone()),
                                                        SlidersHorizontal { size: "11px" }
                                                        "Configure"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
