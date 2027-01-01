use std::net::IpAddr;

use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{ArrowDown, ArrowUp, Box as BoxIcon, Plus, Trash2, Wifi};
use mord_core::{
    ConnectionCatalog, IpCidr, NetworkInterface, ProxyConfig, RouteAction, RouteMatcher, RouteRule,
    docker_preset_rules, lan_preset_rules, merge_unique_rules,
};
use uuid::Uuid;

use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::input::Input;
use crate::components::switch::Switch;

/// Parse a smart destination token into either `RouteMatcher::Cidr` or `RouteMatcher::Domain`.
fn parse_smart_matcher(raw: &str) -> Result<RouteMatcher, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("Enter a subnet (e.g. 172.17.0.0/16) or domain (e.g. *.corp.internal).".into());
    }
    if token.contains('/') || token.parse::<IpAddr>().is_ok() {
        let cidr = IpCidr::parse(token).map_err(|e| e.to_string())?;
        Ok(RouteMatcher::Cidr {
            cidr: cidr.to_string(),
        })
    } else {
        let m = RouteMatcher::Domain {
            pattern: token.to_string(),
        };
        m.validate().map_err(|e| e.to_string())?;
        Ok(m)
    }
}

/// Reusable, user-friendly split-routing & local Docker/VPN policy editor used in both
/// `LauncherModal` and `ConfigDrawer` (live hot-swap mode).
///
/// UX highlights:
/// - One-click Local Docker & Local LAN presets (with auto-detected container bridge subnets)
/// - Single smart destination input that auto-detects CIDR vs Domain and accepts comma-separated batches
/// - Quick-fill RFC1918 & corporate domain chips
/// - Up/Down priority reordering ("Top-to-bottom · First match wins")
#[component]
pub fn RouteRulesEditor(
    rules: Vec<RouteRule>,
    catalog: ConnectionCatalog,
    interfaces: Vec<NetworkInterface>,
    on_change: EventHandler<Vec<RouteRule>>,
) -> Element {
    let mut pattern_input = use_signal(String::new);
    let mut action_kind = use_signal(|| "direct".to_string());
    let mut selected_conn_id = use_signal(|| {
        catalog
            .entries()
            .iter()
            .find(|c| c.online)
            .or_else(|| catalog.entries().first())
            .map(|c| c.id.to_string())
            .unwrap_or_default()
    });
    let mut proxy_url_input = use_signal(String::new);
    let mut label_input = use_signal(String::new);
    let mut rule_error = use_signal(|| Option::<String>::None);

    let rules_for_docker = rules.clone();
    let ifaces_for_docker = interfaces.clone();
    let rules_for_lan = rules.clone();
    let rules_for_add = rules.clone();
    let catalog_for_add = catalog.clone();

    let all_conns = catalog.entries().to_vec();
    let raw_pat = pattern_input();
    let preview_tokens: Vec<&str> = raw_pat
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let detected_kind_hint: Option<&'static str> = match preview_tokens.as_slice() {
        [] => None,
        [single] => {
            if single.contains('/') || single.parse::<IpAddr>().is_ok() {
                Some("CIDR")
            } else {
                Some("DOMAIN")
            }
        }
        _ => Some("BATCH"),
    };

    let preset_docker_txt = t!("preset-allow-docker");
    let preset_lan_txt = t!("preset-local-lan");
    let priority_hint_txt = t!("route-priority-hint");
    let empty_hint_txt = t!("route-empty-hint");
    let smart_ph = t!("route-smart-placeholder");
    let label_ph = t!("route-label-placeholder");
    let act_direct = t!("route-action-direct");
    let act_conn = t!("route-action-conn");
    let act_proxy = t!("route-action-proxy");
    let act_block = t!("route-action-block");
    let direct_hint = t!("route-direct-hint");
    let block_hint = t!("route-block-hint");
    let add_txt = t!("btn-add-rule");

    let rules_len = rules.len();

    rsx! {
        div { class: "route-editor",
            // One-click preset strip
            div { class: "route-presets",
                Button {
                    class: "pill-btn route-preset-btn",
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Sm,
                    r#type: "button",
                    onclick: move |_| {
                        let mut next = rules_for_docker.clone();
                        let preset = docker_preset_rules(&ifaces_for_docker);
                        merge_unique_rules(&mut next, preset);
                        rule_error.set(None);
                        on_change.call(next);
                    },
                    BoxIcon { size: "12px" }
                    "{preset_docker_txt}"
                }
                Button {
                    class: "pill-btn route-preset-btn",
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Sm,
                    r#type: "button",
                    onclick: move |_| {
                        let mut next = rules_for_lan.clone();
                        merge_unique_rules(&mut next, lan_preset_rules());
                        rule_error.set(None);
                        on_change.call(next);
                    },
                    Wifi { size: "12px" }
                    "{preset_lan_txt}"
                }
                span { class: "muted", style: "font-size: 11px; margin-inline-start: auto;",
                    "{priority_hint_txt}"
                }
            }

            // Active rules table / list with priority reordering
            if rules.is_empty() {
                div { class: "route-empty muted", "{empty_hint_txt}" }
            } else {
                div { class: "route-list",
                    for (idx, rule) in rules.iter().enumerate() {
                        {
                            let rid = rule.id;
                            let enabled = rule.enabled;
                            let m_badge = rule.matcher.kind_badge();
                            let m_text = rule.matcher.display_text().to_string();
                            let a_cls = rule.action.css_class();
                            let a_text = rule.action.short_badge();
                            let lbl = rule.label.clone();
                            let rules_for_toggle = rules.clone();
                            let rules_for_up = rules.clone();
                            let rules_for_down = rules.clone();
                            let rules_for_del = rules.clone();
                            rsx! {
                                div {
                                    key: "rule-{rid}",
                                    class: if enabled { "route-row" } else { "route-row route-row-disabled" },
                                    Switch {
                                        checked: enabled,
                                        on_checked_change: move |v| {
                                            let mut next = rules_for_toggle.clone();
                                            if let Some(r) = next.iter_mut().find(|r| r.id == rid) {
                                                r.enabled = v;
                                            }
                                            on_change.call(next);
                                        },
                                        aria_label: "Toggle split route rule",
                                    }
                                    div { class: "route-row-main",
                                        div { class: "route-row-top",
                                            span { class: "route-kind-tag", "{m_badge}" }
                                            span { class: "mono route-pattern", "{m_text}" }
                                            span { class: "muted", "→" }
                                            Badge {
                                                class: "{a_cls}",
                                                variant: BadgeVariant::Outline,
                                                "{a_text}"
                                            }
                                        }
                                        if !lbl.is_empty() {
                                            div { class: "route-row-label muted", "{lbl}" }
                                        }
                                    }
                                    div { class: "route-row-controls",
                                        if rules_len > 1 {
                                            Button {
                                                class: "vpn-icon-action",
                                                variant: ButtonVariant::Ghost,
                                                size: ButtonSize::IconXs,
                                                r#type: "button",
                                                disabled: idx == 0,
                                                title: "Move up (higher priority)",
                                                aria_label: "Move rule up",
                                                onclick: move |_| {
                                                    if idx > 0 {
                                                        let mut next = rules_for_up.clone();
                                                        next.swap(idx - 1, idx);
                                                        on_change.call(next);
                                                    }
                                                },
                                                ArrowUp { size: "11px" }
                                            }
                                            Button {
                                                class: "vpn-icon-action",
                                                variant: ButtonVariant::Ghost,
                                                size: ButtonSize::IconXs,
                                                r#type: "button",
                                                disabled: idx + 1 >= rules_len,
                                                title: "Move down (lower priority)",
                                                aria_label: "Move rule down",
                                                onclick: move |_| {
                                                    if idx + 1 < rules_len {
                                                        let mut next = rules_for_down.clone();
                                                        next.swap(idx, idx + 1);
                                                        on_change.call(next);
                                                    }
                                                },
                                                ArrowDown { size: "11px" }
                                            }
                                        }
                                        Button {
                                            class: "vpn-icon-action",
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::IconSm,
                                            r#type: "button",
                                            title: "Remove rule",
                                            aria_label: "Remove rule",
                                            onclick: move |_| {
                                                let mut next = rules_for_del.clone();
                                                next.retain(|r| r.id != rid);
                                                on_change.call(next);
                                            },
                                            Trash2 { size: "12px" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Smart auto-detect rule builder
            div { class: "route-builder",
                div { class: "route-smart-input-wrap",
                    Input {
                        class: "mono",
                        r#type: "text",
                        placeholder: "{smart_ph}",
                        value: "{pattern_input}",
                        oninput: move |e: FormEvent| {
                            pattern_input.set(e.value());
                            rule_error.set(None);
                        },
                    }
                    if let Some(kind) = detected_kind_hint {
                        span { class: "route-kind-tag route-detected-pill", "{kind}" }
                    }
                }

                // Quick-fill subnet / domain suggestion chips
                div { class: "route-chips",
                    for chip in ["172.17.0.0/16", "10.0.0.0/8", "192.168.0.0/16", "*.corp.internal"] {
                        button {
                            key: "chip-{chip}",
                            class: "route-chip",
                            r#type: "button",
                            onclick: move |_| {
                                let cur = pattern_input().trim().to_string();
                                let next = if cur.is_empty() {
                                    chip.to_string()
                                } else if cur.split(',').any(|t| t.trim().eq_ignore_ascii_case(chip)) {
                                    cur
                                } else {
                                    format!("{cur}, {chip}")
                                };
                                pattern_input.set(next);
                                rule_error.set(None);
                            },
                            "{chip}"
                        }
                    }
                }

                div { class: "route-builder-row",
                    select {
                        class: "native-select route-select-sm",
                        value: "{action_kind}",
                        onchange: move |e: Event<FormData>| {
                            action_kind.set(e.value());
                            rule_error.set(None);
                        },
                        option { value: "direct", "{act_direct}" }
                        option { value: "connection", "{act_conn}" }
                        option { value: "proxy", "{act_proxy}" }
                        option { value: "block", "{act_block}" }
                    }

                    if action_kind() == "connection" {
                        select {
                            class: "native-select",
                            value: "{selected_conn_id}",
                            onchange: move |e: Event<FormData>| selected_conn_id.set(e.value()),
                            if all_conns.is_empty() {
                                option { value: "", "No configured connections" }
                            }
                            for conn in all_conns.iter() {
                                option {
                                    key: "route-conn-{conn.id}",
                                    value: "{conn.id}",
                                    "{conn.display_label} ({conn.status_text})"
                                }
                            }
                        }
                    } else if action_kind() == "proxy" {
                        Input {
                            class: "mono",
                            r#type: "text",
                            placeholder: "socks5://127.0.0.1:1080 or http://proxy:8080",
                            value: "{proxy_url_input}",
                            oninput: move |e: FormEvent| {
                                proxy_url_input.set(e.value());
                                rule_error.set(None);
                            },
                        }
                    } else {
                        span { class: "muted", style: "font-size: 11.5px; padding-inline-start: 2px;",
                            if action_kind() == "direct" {
                                "{direct_hint}"
                            } else {
                                "{block_hint}"
                            }
                        }
                    }
                }

                div { class: "route-builder-footer",
                    Input {
                        r#type: "text",
                        placeholder: "{label_ph}",
                        value: "{label_input}",
                        oninput: move |e: FormEvent| label_input.set(e.value()),
                    }

                    Button {
                        class: "pill-btn",
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Sm,
                        r#type: "button",
                        onclick: move |_| {
                            let raw = pattern_input();
                            let tokens: Vec<&str> = raw
                                .split([',', ';'])
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .collect();
                            if tokens.is_empty() {
                                rule_error.set(Some(
                                    "Enter at least one subnet CIDR or domain pattern.".to_string(),
                                ));
                                return;
                            }

                            let mut parsed_matchers = Vec::with_capacity(tokens.len());
                            for tok in tokens {
                                match parse_smart_matcher(tok) {
                                    Ok(m) => parsed_matchers.push(m),
                                    Err(err) => {
                                        rule_error.set(Some(err));
                                        return;
                                    }
                                }
                            }

                            let action = match action_kind().as_str() {
                                "direct" => RouteAction::Direct,
                                "block" => RouteAction::Block,
                                "proxy" => match ProxyConfig::parse_url(&proxy_url_input()) {
                                    Ok(cfg) => RouteAction::Proxy(cfg),
                                    Err(e) => {
                                        rule_error.set(Some(e.to_string()));
                                        return;
                                    }
                                },
                                _ => {
                                    let cid = Uuid::parse_str(&selected_conn_id()).ok();
                                    let conn = cid.and_then(|id| catalog_for_add.find_by_id(id));
                                    match conn {
                                        Some(c) => {
                                            let iface = match c.interface.clone() {
                                                Some(ifn) => ifn,
                                                None => {
                                                    rule_error.set(Some(format!(
                                                        "Connection \"{}\" is currently disconnected.",
                                                        c.display_label
                                                    )));
                                                    return;
                                                }
                                            };
                                            let dns_servers = c
                                                .live_interface
                                                .as_ref()
                                                .map(|i| i.dns_servers.clone())
                                                .unwrap_or_default();
                                            RouteAction::Interface {
                                                interface: iface,
                                                connection_id: Some(c.id),
                                                connection_name: Some(c.display_label.clone()),
                                                dns_servers,
                                            }
                                        }
                                        None => {
                                            rule_error.set(Some(
                                                "Select a configured connection for this rule."
                                                    .to_string(),
                                            ));
                                            return;
                                        }
                                    }
                                }
                            };

                            let lbl = label_input().trim().to_string();
                            let new_rules: Vec<RouteRule> = parsed_matchers
                                .into_iter()
                                .map(|matcher| RouteRule::new(lbl.clone(), matcher, action.clone()))
                                .collect();
                            let mut next = rules_for_add.clone();
                            merge_unique_rules(&mut next, new_rules);
                            pattern_input.set(String::new());
                            proxy_url_input.set(String::new());
                            label_input.set(String::new());
                            rule_error.set(None);
                            on_change.call(next);
                        },
                        Plus { size: "12px" }
                        "{add_txt}"
                    }
                }

                if let Some(err) = rule_error() {
                    div { class: "route-error", "{err}" }
                }
            }
        }
    }
}
