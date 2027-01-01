use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{Box as BoxIcon, Globe, Network, Play, Trash2};
use mord_core::{ConnectionCatalog, DnsConfig, LaunchProfile, LaunchSpec};
use uuid::Uuid;

use crate::brand_icons::{MoonDoorIcon, VpnProviderIcon};
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};

#[component]
pub fn ProfilesView(
    profiles: Vec<LaunchProfile>,
    catalog: ConnectionCatalog,
    on_open_launcher: EventHandler<()>,
    on_launch_profile: EventHandler<LaunchSpec>,
    on_delete_profile: EventHandler<Uuid>,
) -> Element {
    if profiles.is_empty() {
        return rsx! {
            div { class: "panel",
                div { class: "empty-state",
                    h3 { "{t!(\"empty-profiles-title\")}" }
                    p { "{t!(\"empty-profiles-body\")}" }
                    Button {
                        class: "pill-btn-primary",
                        variant: ButtonVariant::Primary,
                        size: ButtonSize::Sm,
                        onclick: move |_| on_open_launcher.call(()),
                        "{t!(\"btn-create-in-launcher\")}"
                    }
                }
            }
        };
    }

    rsx! {
        div { class: "card-grid",
            for prof in profiles {
                {
                    let spec = prof.spec.clone();
                    let prof_id = prof.id;
                    let is_proxy = prof.spec.effective_egress().is_proxy();
                    let egress_label = catalog.display_label_for_spec(&prof.spec);
                    let resolved_conn = prof
                        .spec
                        .connection_id
                        .and_then(|cid| catalog.find_by_id(cid))
                        .or_else(|| {
                            prof.spec
                                .effective_egress()
                                .interface_name()
                                .and_then(|ifn| catalog.find_by_interface(ifn))
                        });
                    let vpn_provider = resolved_conn.and_then(|c| c.vpn_provider);
                    let conn_online = resolved_conn.map(|c| c.online);

                    let icon_cls = if is_proxy {
                        "badge-proxy"
                    } else if let Some(prov) = vpn_provider {
                        prov.css_class()
                    } else {
                        "badge-nic"
                    };

                    let (dns_tag, dns_value) = match &prof.spec.dns {
                        DnsConfig::InterfaceDefault if is_proxy => {
                            ("Proxy", "Remote DNS via proxy".to_string())
                        }
                        DnsConfig::InterfaceDefault => {
                            let auto_ips = resolved_conn
                                .and_then(|c| c.live_interface.as_ref())
                                .map(|i| i.dns_servers.as_slice())
                                .unwrap_or(&[]);
                            if auto_ips.is_empty() {
                                ("Auto", "Connection DNS / DoH".to_string())
                            } else {
                                (
                                    "Auto",
                                    auto_ips
                                        .iter()
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>()
                                        .join(", "),
                                )
                            }
                        }
                        DnsConfig::Custom { servers, .. } => (
                            "Custom",
                            servers
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                        DnsConfig::SystemDefault => ("System", "Host resolver".to_string()),
                    };

                    let cmd_summary = prof.spec.target.command_summary();
                    rsx! {
                        div { key: "{prof.id}", class: "profile-card",
                            // Top row: icon + title/app + subtle top-right delete
                            div { class: "vpn-card-top",
                                div { class: "vpn-card-left",
                                    div { class: "vpn-icon-chip {icon_cls}",
                                        if let Some(prov) = vpn_provider {
                                            VpnProviderIcon { provider: prov, size: 18 }
                                        } else if is_proxy {
                                            Globe { size: "17px" }
                                        } else {
                                            Network { size: "17px" }
                                        }
                                    }
                                    div { style: "min-width: 0; flex: 1;",
                                        div { class: "vpn-card-name", title: "{prof.name}", "{prof.name}" }
                                        div { class: "vpn-card-provider mono", title: "{cmd_summary}", "{prof.spec.display_name}" }
                                    }
                                }
                                Button {
                                    class: "vpn-icon-action",
                                    variant: ButtonVariant::Ghost,
                                    size: ButtonSize::IconSm,
                                    title: "Delete Profile",
                                    aria_label: "Delete Profile",
                                    onclick: move |_| on_delete_profile.call(prof_id),
                                    Trash2 { size: "13px" }
                                }
                            }

                            // Clean structured spec rows (replaces loud pill stack)
                            div { class: "profile-spec-list",
                                div { class: "profile-spec-row",
                                    span { class: "profile-spec-key", if is_proxy { "Proxy" } else { "Connection" } }
                                    div { class: "profile-spec-val",
                                        if let Some(online) = conn_online {
                                            span { class: if online { "dot green" } else { "dot amber" } }
                                        }
                                        span { class: "profile-spec-conn", title: "{egress_label}", "{egress_label}" }
                                    }
                                }
                                div { class: "profile-spec-row",
                                    span { class: "profile-spec-key", "DNS ({dns_tag})" }
                                    span { class: "profile-spec-val mono muted", title: "{dns_value}", "{dns_value}" }
                                }
                                if !prof.spec.routes.is_empty() {
                                    {
                                        let active_rules =
                                            prof.spec.routes.iter().filter(|r| r.enabled).count();
                                        let rules_text =
                                            t!("active-rules-count", count: active_rules);
                                        let has_docker = prof
                                            .spec
                                            .routes
                                            .iter()
                                            .any(|r| r.enabled && r.is_docker_related());
                                        rsx! {
                                            div { class: "profile-spec-row",
                                                span { class: "profile-spec-key", "{t!(\"sec-split-rules\")}" }
                                                div { class: "profile-spec-val",
                                                    if has_docker {
                                                        Badge {
                                                            class: "badge-docker",
                                                            variant: BadgeVariant::Secondary,
                                                            BoxIcon { size: "11px" }
                                                            "{t!(\"badge-docker\")}"
                                                        }
                                                    }
                                                    span { class: "mono", "{rules_text}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Footer: Moon Door status on left, Launch CTA on right
                            div { class: "vpn-card-footer",
                                div { class: "vpn-card-meta",
                                    if prof.spec.kill_switch {
                                        Badge {
                                            class: "badge-moon-door",
                                            variant: BadgeVariant::Secondary,
                                            MoonDoorIcon { size: 11 }
                                            "Moon Door"
                                        }
                                    } else {
                                        span { class: "muted", "Kill-Switch Off" }
                                    }
                                }
                                div { class: "vpn-card-actions",
                                    Button {
                                        class: "pill-btn-primary",
                                        variant: ButtonVariant::Primary,
                                        size: ButtonSize::Sm,
                                        onclick: move |_| on_launch_profile.call(spec.clone()),
                                        Play { size: "12px" }
                                        "{t!(\"btn-launch\")}"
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
