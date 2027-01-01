use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{Box as BoxIcon, Lock, LockOpen, Play, Search};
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
    on_toggle_seal: EventHandler<(Uuid, bool)>,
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
    let kpi_total_txt = t!("kpi-total-tracked", count: apps.len());
    let kpi_vpn_txt = t!("kpi-vpn-up", count: vpn_up_count);

    rsx! {
        div { class: "kpi-grid",
            Card { class: "kpi-card",
                div { class: "kpi-label", "{t!(\"kpi-prisoners\")}" }
                div { class: "kpi-value", "{running_count}" }
                div { class: "kpi-sub", "{kpi_total_txt}" }
            }
            Card { class: "kpi-card",
                div { class: "kpi-label", "{t!(\"kpi-keys-ready\")}" }
                div { class: "kpi-value", style: "color: var(--mord-gold-text);", "{catalog.entries().len()}" }
                div { class: "kpi-sub", "{kpi_vpn_txt}" }
            }
            Card { class: "kpi-card",
                div { class: "kpi-label", "{t!(\"kpi-scoped-dns\")}" }
                div { class: "kpi-value", style: "color: var(--sys-blue-text);", "{dns_scoped_ifaces}" }
                div { class: "kpi-sub", "{t!(\"kpi-dns-sub\")}" }
            }
            Card { class: "kpi-card",
                div { class: "kpi-label", "{t!(\"kpi-enforcement\")}" }
                div {
                    class: "kpi-value",
                    style: "color: var(--sys-green-text); font-size: 16px; padding-top: 4px;",
                    if health.connected { "{t!(\"kpi-kernel-mode\")}" } else { "{t!(\"kpi-bridge-mode\")}" }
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
                span { class: "panel-title", "{t!(\"panel-managed-apps\")}" }
                div { class: "toolbar",
                    div { class: "search-wrap",
                        span { class: "search-wrap-icon", Search { size: "14px" } }
                        Input {
                            class: "search-input",
                            r#type: "text",
                            placeholder: "{t!(\"filter-apps-placeholder\")}",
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
                            "{t!(\"btn-clear-exited\")}"
                        }
                    }
                }
            }

            if visible.is_empty() {
                div { class: "empty-state",
                    div { class: "empty-emblem", SkyCellEmblem { size: 52 } }
                    h3 { "{t!(\"empty-cells-title\")}" }
                    p { "{t!(\"empty-cells-body\")}" }
                    Button {
                        class: "pill-btn-primary",
                        variant: ButtonVariant::Primary,
                        size: ButtonSize::Sm,
                        onclick: move |_| on_open_launcher.call(()),
                        Play { size: "12px" }
                        "{t!(\"btn-throw-in-cell\")}"
                    }
                }
            } else {
                div { class: "table-wrap",
                    table {
                        thead {
                            tr {
                                th { "{t!(\"col-app\")}" }
                                th { "{t!(\"col-connection\")}" }
                                th { "{t!(\"col-traffic\")}" }
                                th { "{t!(\"col-dns\")}" }
                                th { "{t!(\"col-pid\")}" }
                                th { "{t!(\"col-status\")}" }
                                th { "{t!(\"col-uptime\")}" }
                                th { style: "text-align: end;", "{t!(\"col-actions\")}" }
                            }
                        }
                        tbody {
                            for app in visible {
                                {
                                    let id = app.id;
                                    let is_sel = inspected_app_id == Some(id);
                                    let is_running = app.status.is_running();
                                    let is_sealed = app.network_sealed;
                                    let enabled_rules = app.spec.routes.iter().filter(|r| r.enabled).count();
                                    let has_docker_rule = app
                                        .spec
                                        .routes
                                        .iter()
                                        .any(|r| r.enabled && r.is_docker_related());
                                    let dns_text = app.spec.dns.summary(&app.resolved_dns);
                                    let dns_compact = match &app.spec.dns {
                                        mord_core::DnsConfig::InterfaceDefault
                                            if !app.resolved_dns.is_empty() =>
                                        {
                                            app.resolved_dns
                                                .iter()
                                                .map(ToString::to_string)
                                                .collect::<Vec<_>>()
                                                .join(", ")
                                        }
                                        mord_core::DnsConfig::Custom { servers, .. }
                                            if !servers.is_empty() =>
                                        {
                                            servers
                                                .iter()
                                                .map(ToString::to_string)
                                                .collect::<Vec<_>>()
                                                .join(", ")
                                        }
                                        _ => dns_text.clone(),
                                    };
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
                                    let localized_status = match &app.status {
                                        mord_core::AppStatus::Running => t!("status-running"),
                                        mord_core::AppStatus::Exited { code: Some(c) } => {
                                            format!("{} ({c})", t!("status-exited"))
                                        }
                                        mord_core::AppStatus::Exited { code: None } => {
                                            t!("status-exited")
                                        }
                                        mord_core::AppStatus::Failed { error } => {
                                            format!("Failed: {error}")
                                        }
                                    };
                                    let row_cls = match (is_sel, is_sealed && is_running) {
                                        (true, true) => "clickable selected row-sealed",
                                        (true, false) => "clickable selected",
                                        (false, true) => "clickable row-sealed",
                                        (false, false) => "clickable",
                                    };
                                    let rules_label = t!("rules-badge", count: enabled_rules);
                                    rsx! {
                                        tr {
                                            key: "{app.id}",
                                            class: "{row_cls}",
                                            onclick: move |_| on_inspect_app.call(id),
                                            td {
                                                div { class: "app-cell-name", "{app.spec.display_name}" }
                                                div { class: "app-cell-cmd", "{app.spec.target.command_summary()}" }
                                            }
                                            td {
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
                                                    if has_docker_rule {
                                                        Badge {
                                                            class: "badge-docker",
                                                            variant: BadgeVariant::Secondary,
                                                            title: "Local Docker subnet access enabled",
                                                            BoxIcon { size: "11px" }
                                                            "Docker"
                                                        }
                                                    }
                                                    if enabled_rules > 0 {
                                                        Badge {
                                                            variant: BadgeVariant::Secondary,
                                                            title: "Per-app split-routing rules active",
                                                            "{rules_label}"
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
                                            td { class: "mono dns-cell", style: "font-size: 11.5px; color: var(--text-secondary);", title: "{dns_text}", "{dns_compact}" }
                                            td { class: "mono nowrap",
                                                "{app.pid}"
                                                if kid_count > 0 {
                                                    span { class: "muted", " (+{kid_count})" }
                                                }
                                            }
                                            td { class: "nowrap",
                                                Badge {
                                                    class: if is_sealed && is_running {
                                                        "badge-red"
                                                    } else if is_running {
                                                        "badge-green"
                                                    } else {
                                                        ""
                                                    },
                                                    variant: BadgeVariant::Secondary,
                                                    if is_sealed && is_running {
                                                        Lock { size: "11px" }
                                                        "{t!(\"status-sealed\")}"
                                                    } else {
                                                        "{localized_status}"
                                                    }
                                                }
                                            }
                                            td { class: "mono muted nowrap", "{app.uptime_display()}" }
                                            td {
                                                class: "nowrap",
                                                style: "text-align: end;",
                                                onclick: move |e| e.stop_propagation(),
                                                if is_running {
                                                    div { style: "display: inline-flex; align-items: center; gap: 6px;",
                                                        Button {
                                                            class: if is_sealed { "pill-btn-primary" } else { "pill-btn" },
                                                            variant: if is_sealed { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                            size: ButtonSize::Sm,
                                                            title: if is_sealed {
                                                                "Unseal Sky Cell (resume network)"
                                                            } else {
                                                                "Seal Sky Cell (pause all network traffic)"
                                                            },
                                                            onclick: move |_| on_toggle_seal.call((id, !is_sealed)),
                                                            if is_sealed {
                                                                LockOpen { size: "12px" }
                                                            } else {
                                                                Lock { size: "12px" }
                                                            }
                                                        }
                                                        Button {
                                                            class: "pill-btn-destructive",
                                                            variant: ButtonVariant::Destructive,
                                                            size: ButtonSize::Sm,
                                                            title: "Whack prisoner with truncheon (SIGTERM)",
                                                            onclick: move |_| on_stop_app.call((id, false)),
                                                            TruncheonIcon { size: 12 }
                                                            "{t!(\"btn-stop\")}"
                                                        }
                                                    }
                                                } else {
                                                    Button {
                                                        class: "pill-btn",
                                                        variant: ButtonVariant::Outline,
                                                        size: ButtonSize::Sm,
                                                        onclick: move |_| on_inspect_app.call(id),
                                                        "{t!(\"btn-inspect\")}"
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
