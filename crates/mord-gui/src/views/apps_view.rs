use dioxus::prelude::*;
use dioxus_icons::lucide::{Play, Search};
use mord_core::{AppTrafficStats, ConnectionCatalog, EngineHealth, ManagedApp, NetworkInterface};
use uuid::Uuid;

use crate::brand_icons::{MoonDoorIcon, SkyCellEmblem, TruncheonIcon, VpnProviderIcon};
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::card::Card;
use crate::components::input::Input;

#[component]
pub fn AppsView(
    apps: Vec<ManagedApp>,
    catalog: ConnectionCatalog,
    interfaces: Vec<NetworkInterface>,
    health: EngineHealth,
    running_count: usize,
    vpn_up_count: usize,
    dns_scoped_ifaces: usize,
    search_query: String,
    inspected_app_id: Option<Uuid>,
    on_search_change: EventHandler<String>,
    on_clear_exited: EventHandler<()>,
    on_open_launcher: EventHandler<()>,
    on_inspect_app: EventHandler<Uuid>,
    on_stop_app: EventHandler<(Uuid, bool)>,
) -> Element {
    let q = search_query.trim().to_ascii_lowercase();
    let visible: Vec<ManagedApp> = apps
        .iter()
        .filter(|a| {
            q.is_empty()
                || a.spec.display_name.to_ascii_lowercase().contains(&q)
                || catalog
                    .display_label_for_spec(&a.spec)
                    .to_ascii_lowercase()
                    .contains(&q)
                || a.spec.egress_summary().to_ascii_lowercase().contains(&q)
        })
        .cloned()
        .collect();
    let has_exited = apps.iter().any(|a| !a.status.is_running());

    rsx! {
        div { class: "kpi-grid",
            Card { class: "kpi-card",
                div { class: "kpi-label", "Prisoners in Cells" }
                div { class: "kpi-value", "{running_count}" }
                div { class: "kpi-sub", "{apps.len()} total tracked" }
            }
            Card { class: "kpi-card",
                div { class: "kpi-label", "Cell Keys Ready" }
                div { class: "kpi-value", style: "color: var(--mord-gold-text);", "{catalog.entries().len()}" }
                div { class: "kpi-sub", "{vpn_up_count} VPN tunnels up" }
            }
            Card { class: "kpi-card",
                div { class: "kpi-label", "Scoped DNS Ready" }
                div { class: "kpi-value", style: "color: var(--sys-blue-text);", "{dns_scoped_ifaces}" }
                div { class: "kpi-sub", "Interfaces with DNS metadata" }
            }
            Card { class: "kpi-card",
                div { class: "kpi-label", "Enforcement Mode" }
                div {
                    class: "kpi-value",
                    style: "color: var(--sys-green-text); font-size: 16px; padding-top: 4px;",
                    if health.connected { "Kernel Mode" } else { "Bridge Mode" }
                }
                div { class: "kpi-sub",
                    if health.connected {
                        "{health.platform} • Full OS"
                    } else if cfg!(target_os = "macos") {
                        "{health.platform} • IP_BOUND_IF"
                    } else {
                        "{health.platform} • SO_BINDTODEVICE"
                    }
                }
            }
        }

        div { class: "panel",
            div { class: "panel-header",
                span { class: "panel-title", "Managed Applications & Active Configurations" }
                div { class: "toolbar",
                    div { class: "search-wrap",
                        span { class: "search-wrap-icon", Search { size: "14px" } }
                        Input {
                            class: "search-input",
                            r#type: "text",
                            placeholder: "Filter apps, connections, proxies...",
                            value: "{search_query}",
                            oninput: move |e: FormEvent| on_search_change.call(e.value()),
                        }
                    }
                    if has_exited {
                        Button {
                            class: "pill-btn",
                            variant: ButtonVariant::Ghost,
                            size: ButtonSize::Sm,
                            onclick: move |_| on_clear_exited.call(()),
                            "Clear Exited"
                        }
                    }
                }
            }

            if visible.is_empty() {
                div { class: "empty-state",
                    div { class: "empty-emblem", SkyCellEmblem { size: 52 } }
                    h3 { "The Sky Cells are empty" }
                    p { "No gold, no prisoners. Throw an application into a Sky Cell bound to a configured VPN tunnel, interface, or HTTP/SOCKS5 proxy." }
                    Button {
                        class: "pill-btn-primary",
                        variant: ButtonVariant::Primary,
                        size: ButtonSize::Sm,
                        onclick: move |_| on_open_launcher.call(()),
                        Play { size: "12px" }
                        "Throw App in Cell"
                    }
                }
            } else {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "Application" }
                                th { "Connection / Proxy" }
                                th { "Traffic" }
                                th { "DNS Configuration" }
                                th { "PID / Tree" }
                                th { "Status" }
                                th { "Uptime" }
                                th { style: "text-align: right;", "Actions" }
                            }
                        }
                        tbody {
                            for app in visible {
                                {
                                    let id = app.id;
                                    let is_sel = inspected_app_id == Some(id);
                                    let is_running = app.status.is_running();
                                    let dns_text = app.spec.dns.summary(&app.resolved_dns);
                                    let kid_count = app.child_pids.len();
                                    let is_proxy = app.spec.effective_egress().is_proxy();
                                    let egress_badge = catalog.display_label_for_spec(&app.spec);
                                    let matched_vpn =
                                        catalog.vpn_provider_for_spec(&app.spec, &interfaces);
                                    let egress_cls = if is_proxy {
                                        "badge-proxy"
                                    } else if let Some(prov) = matched_vpn {
                                        prov.css_class()
                                    } else {
                                        "badge-vpn"
                                    };
                                    let rx_str = AppTrafficStats::format_bytes(app.traffic.bytes_rx);
                                    let tx_str = AppTrafficStats::format_bytes(app.traffic.bytes_tx);
                                    let has_live_rate = is_running
                                        && (app.traffic.rx_bytes_per_sec > 0
                                            || app.traffic.tx_bytes_per_sec > 0);
                                    let rx_rate_str =
                                        AppTrafficStats::format_rate(app.traffic.rx_bytes_per_sec);
                                    let tx_rate_str =
                                        AppTrafficStats::format_rate(app.traffic.tx_bytes_per_sec);
                                    rsx! {
                                        tr {
                                            key: "{app.id}",
                                            class: if is_sel { "clickable selected" } else { "clickable" },
                                            onclick: move |_| on_inspect_app.call(id),
                                            td {
                                                div { class: "app-cell-name", "{app.spec.display_name}" }
                                                div { class: "app-cell-cmd", "{app.spec.target.command_summary()}" }
                                            }
                                            td { class: "nowrap",
                                                div { class: "egress-cell",
                                                    Badge {
                                                        class: "{egress_cls}",
                                                        variant: BadgeVariant::Outline,
                                                        if let Some(prov) = matched_vpn {
                                                            VpnProviderIcon { provider: prov, size: 12 }
                                                        }
                                                        "{egress_badge}"
                                                    }
                                                    if app.spec.kill_switch {
                                                        Badge {
                                                            class: "badge-moon-door",
                                                            variant: BadgeVariant::Secondary,
                                                            title: "Moon Door Kill-Switch active",
                                                            MoonDoorIcon { size: 11 }
                                                            "MD"
                                                        }
                                                    }
                                                }
                                            }
                                            td { class: "nowrap",
                                                div { class: "traffic-cell",
                                                    div {
                                                        span { class: "traffic-rx", "↓ {rx_str}" }
                                                        span { class: "muted", " · " }
                                                        span { class: "traffic-tx", "↑ {tx_str}" }
                                                    }
                                                    if has_live_rate {
                                                        div { class: "muted", style: "font-size: 10.5px;",
                                                            "↓ {rx_rate_str} · ↑ {tx_rate_str}"
                                                        }
                                                    }
                                                }
                                            }
                                            td { class: "mono dns-cell", style: "font-size: 11.5px; color: var(--text-secondary);", title: "{dns_text}", "{dns_text}" }
                                            td { class: "mono nowrap",
                                                "{app.pid}"
                                                if kid_count > 0 {
                                                    span { class: "muted", " (+{kid_count})" }
                                                }
                                            }
                                            td { class: "nowrap",
                                                Badge {
                                                    class: if is_running { "badge-green" } else { "" },
                                                    variant: BadgeVariant::Secondary,
                                                    "{app.status.label()}"
                                                }
                                            }
                                            td { class: "mono muted nowrap", "{app.uptime_display()}" }
                                            td {
                                                class: "nowrap",
                                                style: "text-align: right;",
                                                onclick: move |e| e.stop_propagation(),
                                                if is_running {
                                                    Button {
                                                        class: "pill-btn-destructive",
                                                        variant: ButtonVariant::Destructive,
                                                        size: ButtonSize::Sm,
                                                        title: "Whack prisoner with truncheon (SIGTERM)",
                                                        onclick: move |_| on_stop_app.call((id, false)),
                                                        TruncheonIcon { size: 12 }
                                                        "Stop"
                                                    }
                                                } else {
                                                    Button {
                                                        class: "pill-btn",
                                                        variant: ButtonVariant::Outline,
                                                        size: ButtonSize::Sm,
                                                        onclick: move |_| on_inspect_app.call(id),
                                                        "Inspect"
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
