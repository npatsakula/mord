use dioxus::prelude::*;
use dioxus_icons::lucide::{Bookmark, BookmarkCheck, Play};
use mord_core::{
    AppTrafficStats, BindingEnforcement, ConnectionCatalog, LaunchProfile, LaunchSpec, ManagedApp,
};
use uuid::Uuid;

use crate::brand_icons::{MoonDoorIcon, TruncheonIcon};
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::separator::Separator;
use crate::components::sheet::{
    Sheet, SheetContentClose, SheetDescription, SheetFooter, SheetHeader, SheetTitle,
};

/// Slide-over Configuration Inspector built on `DioxusLabs/components` `Sheet` + `Badge` + `Button`.
#[component]
pub fn ConfigDrawer(
    app: Option<ManagedApp>,
    catalog: ConnectionCatalog,
    profiles: Vec<LaunchProfile>,
    on_close: EventHandler<()>,
    on_stop: EventHandler<(Uuid, bool)>,
    on_relaunch: EventHandler<LaunchSpec>,
    on_save_profile: EventHandler<(String, LaunchSpec)>,
) -> Element {
    let is_open = app.is_some();

    rsx! {
        Sheet {
            class: "mord-sheet",
            open: is_open,
            on_open_change: move |open| {
                if !open {
                    on_close.call(());
                }
            },
            if let Some(app) = app {
                {
                    let app_id = app.id;
                    let is_running = app.status.is_running();
                    let spec_relaunch = app.spec.clone();
                    let spec_save = app.spec.clone();
                    let egress_label = catalog.display_label_for_spec(&app.spec);
                    let default_profile_name =
                        format!("{} via {egress_label}", app.spec.display_name);
                    let is_warrant_saved = profiles.iter().any(|p| {
                        p.spec.target == app.spec.target
                            && p.spec.effective_egress() == app.spec.effective_egress()
                            && p.spec.dns == app.spec.dns
                            && p.spec.kill_switch == app.spec.kill_switch
                    });
                    let egress = app.spec.effective_egress();
                    let egress_is_proxy = egress.is_proxy();
                    let egress_summary = catalog.display_summary_for_spec(&app.spec);

                    let (enf_badge_class, enf_title, enf_detail) = match &app.enforcement {
                        BindingEnforcement::Active { engine, detail } => {
                            ("badge-green", engine.clone(), detail.clone())
                        }
                        BindingEnforcement::MonitoringOnly { reason } => {
                            ("badge-amber", "Monitoring Mode".to_string(), reason.clone())
                        }
                    };

                    let started_display = app.started_at.format("%Y-%m-%d %H:%M:%S UTC").to_string();
                    let dns_summary = app.spec.dns.summary(&app.resolved_dns);
                    let rx_total = AppTrafficStats::format_bytes(app.traffic.bytes_rx);
                    let tx_total = AppTrafficStats::format_bytes(app.traffic.bytes_tx);
                    let rx_rate = if is_running && app.traffic.rx_bytes_per_sec > 0 {
                        AppTrafficStats::format_rate(app.traffic.rx_bytes_per_sec)
                    } else if is_running {
                        "Idle".to_string()
                    } else {
                        "Stopped".to_string()
                    };
                    let tx_rate = if is_running && app.traffic.tx_bytes_per_sec > 0 {
                        AppTrafficStats::format_rate(app.traffic.tx_bytes_per_sec)
                    } else if is_running {
                        "Idle".to_string()
                    } else {
                        "Stopped".to_string()
                    };

                    rsx! {
                        SheetHeader {
                            SheetContentClose {}
                            SheetTitle { "{app.spec.display_name}" }
                            SheetDescription {
                                span { class: "mono muted", "ID {app.id}" }
                            }
                        }

                        Separator { class: "mord-sep-flush" }

                        div {
                            style: "flex: 1; overflow-y: auto; padding: 14px 0; display: flex; flex-direction: column; gap: 12px;",

                            div { class: "kv-section",
                                div { class: "kv-section-title", "Process Runtime" }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Status" }
                                    Badge {
                                        class: if is_running { "badge-green" } else { "" },
                                        variant: BadgeVariant::Secondary,
                                        "{app.status.label()}"
                                    }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Root PID" }
                                    span { class: "kv-val mono", "{app.pid}" }
                                }
                                if app.child_pids.is_empty() {
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Child PIDs" }
                                        span { class: "kv-val muted", "None" }
                                    }
                                } else {
                                    div { class: "kv-row kv-row-stack",
                                        div { class: "kv-stack-head",
                                            span { class: "kv-key", "Child PIDs" }
                                            Badge {
                                                variant: BadgeVariant::Secondary,
                                                "{app.child_pids.len()}"
                                            }
                                        }
                                        div { class: "pid-chip-list",
                                            for cpid in app.child_pids.iter() {
                                                span { key: "pid-{cpid}", class: "pid-chip", "{cpid}" }
                                            }
                                        }
                                    }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Uptime" }
                                    span { class: "kv-val mono", "{app.uptime_display()}" }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Started" }
                                    span { class: "kv-val mono", "{started_display}" }
                                }
                            }

                            div { class: "kv-section",
                                div { class: "kv-section-title", "Traffic & Connections" }
                                div { class: "traffic-stat-grid",
                                    div { class: "traffic-stat-box",
                                        span { class: "traffic-stat-label", "↓ Downloaded" }
                                        span { class: "traffic-stat-val traffic-rx", "{rx_total}" }
                                        span { class: "traffic-stat-rate", "{rx_rate}" }
                                    }
                                    div { class: "traffic-stat-box",
                                        span { class: "traffic-stat-label", "↑ Uploaded" }
                                        span { class: "traffic-stat-val traffic-tx", "{tx_total}" }
                                        span { class: "traffic-stat-rate", "{tx_rate}" }
                                    }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Proxied Connections" }
                                    span { class: "kv-val mono",
                                        "{app.traffic.active_connections} active • {app.traffic.total_connections} total"
                                    }
                                }
                                if app.traffic.blocked_connections > 0 {
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Moon Door Blocked" }
                                        Badge {
                                            class: "badge-amber",
                                            variant: BadgeVariant::Secondary,
                                            "{app.traffic.blocked_connections} made to fly"
                                        }
                                    }
                                }
                            }

                            div { class: "kv-section",
                                div { class: "kv-section-title", "Egress & DNS Binding" }
                                div { class: "kv-row",
                                    span { class: "kv-key", if egress_is_proxy { "Upstream Proxy" } else { "Connection" } }
                                    Badge {
                                        class: if egress_is_proxy { "badge-proxy" } else { "badge-vpn" },
                                        variant: BadgeVariant::Outline,
                                        "{egress_summary}"
                                    }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "DNS Policy" }
                                    span { class: "kv-val mono", "{dns_summary}" }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Moon Door" }
                                    Badge {
                                        class: if app.spec.kill_switch { "badge-moon-door" } else { "" },
                                        variant: BadgeVariant::Secondary,
                                        if app.spec.kill_switch {
                                            MoonDoorIcon { size: 11 }
                                            "Active (Fail-Closed)"
                                        } else {
                                            "Open (Off)"
                                        }
                                    }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Enforcement" }
                                    Badge {
                                        class: "{enf_badge_class}",
                                        variant: BadgeVariant::Outline,
                                        "{enf_title}"
                                    }
                                }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Engine Detail" }
                                    span { class: "kv-val muted", "{enf_detail}" }
                                }
                                if let Some(ref handle) = app.rule_handle {
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Rule / cgroup" }
                                        span { class: "kv-val mono", "{handle}" }
                                    }
                                }
                            }

                            div { class: "kv-section",
                                div { class: "kv-section-title", "Launch Configuration" }
                                div { class: "kv-row",
                                    span { class: "kv-key", "Target" }
                                    span { class: "kv-val mono", "{app.spec.target.command_summary()}" }
                                }
                                if !app.spec.extra_args.is_empty() {
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Extra Args" }
                                        span { class: "kv-val mono", "{app.spec.extra_args.join(\" \")}" }
                                    }
                                }
                                if let Some(ref wd) = app.spec.working_dir {
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Working Dir" }
                                        span { class: "kv-val mono", "{wd.display()}" }
                                    }
                                }
                            }
                        }

                        Separator { class: "mord-sep-flush" }

                        SheetFooter {
                            style: "flex-direction: row; justify-content: flex-end; gap: 8px; padding: 12px 0 14px;",
                            Button {
                                class: if is_warrant_saved { "pill-btn-gold-saved" } else { "pill-btn" },
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Sm,
                                disabled: is_warrant_saved,
                                title: if is_warrant_saved {
                                    "Saved in Warrants"
                                } else {
                                    "Save this configuration as a reusable Warrant"
                                },
                                onclick: move |_| {
                                    if !is_warrant_saved {
                                        on_save_profile.call((default_profile_name.clone(), spec_save.clone()))
                                    }
                                },
                                if is_warrant_saved {
                                    BookmarkCheck { size: "14px" }
                                    "Warrant Saved"
                                } else {
                                    Bookmark { size: "14px" }
                                    "Save Warrant"
                                }
                            }
                            Button {
                                class: "pill-btn",
                                variant: ButtonVariant::Secondary,
                                size: ButtonSize::Sm,
                                onclick: move |_| on_relaunch.call(spec_relaunch.clone()),
                                Play { size: "13px" }
                                "Relaunch"
                            }
                            if is_running {
                                Button {
                                    class: "pill-btn-destructive",
                                    variant: ButtonVariant::Destructive,
                                    size: ButtonSize::Sm,
                                    title: "Whack prisoner with truncheon (SIGTERM)",
                                    onclick: move |_| on_stop.call((app_id, false)),
                                    TruncheonIcon { size: 12 }
                                    "Stop"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
