use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{
    Bookmark, BookmarkCheck, Box as BoxIcon, ChevronDown, ChevronRight, Lock, Network, Play,
    Search, SlidersHorizontal, Wifi, X,
};
use mord_core::{
    AppTarget, ConnectionCatalog, DnsConfig, EgressTarget, InstalledApp, InterfaceKind,
    LaunchSpec, NetworkInterface, ProxyConfig, ProxyProtocol, ResolvedConnection, RouteRule,
    docker_preset_rules, merge_unique_rules,
};
use uuid::Uuid;

use crate::brand_icons::{MoonDoorIcon, VpnProviderIcon};
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::dialog::{Dialog, DialogDescription, DialogTitle};
use crate::components::input::Input;
use crate::components::label::Label;
use crate::components::route_rules_editor::RouteRulesEditor;
use crate::components::separator::Separator;
use crate::components::switch::Switch;
use crate::components::tabs::{TabList, TabTrigger, Tabs};

/// Strongly-typed reactive form store for [`LauncherModal`].
#[derive(Store, Clone)]
struct LauncherForm {
    target_mode: String,
    app_query: String,
    selected_app_idx: Option<usize>,
    custom_program: String,
    custom_args: String,
    working_dir: String,
    egress_mode: String,
    conn_query: String,
    conn_filter: String,
    selected_conn_id: Option<Uuid>,
    proxy_protocol: String,
    proxy_host: String,
    proxy_port: String,
    proxy_user: String,
    proxy_pass: String,
    proxy_via_iface: String,
    proxy_quick_url: String,
    dns_mode: String,
    custom_dns_ips: String,
    custom_dns_domains: String,
    kill_switch: bool,
    routes: Vec<RouteRule>,
    start_sealed: bool,
    show_advanced: bool,
    profile_name: String,
    saved_warrant: bool,
    form_error: Option<String>,
}

impl LauncherForm {
    fn new(has_installed_apps: bool, default_conn_id: Option<Uuid>) -> Self {
        Self {
            target_mode: if has_installed_apps {
                "installed".to_string()
            } else {
                "custom".to_string()
            },
            app_query: String::new(),
            selected_app_idx: None,
            custom_program: String::new(),
            custom_args: String::new(),
            working_dir: String::new(),
            egress_mode: "configured".to_string(),
            conn_query: String::new(),
            conn_filter: "online".to_string(),
            selected_conn_id: default_conn_id,
            proxy_protocol: "socks5".to_string(),
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: "1080".to_string(),
            proxy_user: String::new(),
            proxy_pass: String::new(),
            proxy_via_iface: String::new(),
            proxy_quick_url: String::new(),
            dns_mode: "auto".to_string(),
            custom_dns_ips: String::new(),
            custom_dns_domains: String::new(),
            kill_switch: true,
            routes: Vec::new(),
            start_sealed: false,
            show_advanced: false,
            profile_name: String::new(),
            saved_warrant: false,
            form_error: None,
        }
    }
}

#[store]
impl<Lens> Store<LauncherForm, Lens> {
    fn apply_default_dns(&mut self, dns: &DnsConfig) {
        match dns {
            DnsConfig::InterfaceDefault => {
                self.dns_mode().set("auto".to_string());
                self.custom_dns_ips().set(String::new());
                self.custom_dns_domains().set(String::new());
            }
            DnsConfig::SystemDefault => {
                self.dns_mode().set("system".to_string());
                self.custom_dns_ips().set(String::new());
                self.custom_dns_domains().set(String::new());
            }
            DnsConfig::Custom {
                servers,
                search_domains,
            } => {
                self.dns_mode().set("custom".to_string());
                self.custom_dns_ips().set(
                    servers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                self.custom_dns_domains().set(search_domains.join(", "));
            }
        }
    }

    fn apply_proxy_quick_url(&mut self, raw: String) {
        self.proxy_quick_url().set(raw.clone());
        if let Ok(parsed) = ProxyConfig::parse_url(&raw) {
            self.proxy_protocol()
                .set(parsed.protocol.scheme().to_string());
            self.proxy_host().set(parsed.host);
            self.proxy_port().set(parsed.port.to_string());
            self.proxy_user().set(parsed.username.unwrap_or_default());
            self.proxy_pass().set(parsed.password.unwrap_or_default());
        }
    }

    fn build_spec(
        &self,
        installed: &[InstalledApp],
        catalog: &ConnectionCatalog,
    ) -> Result<(LaunchSpec, String), String> {
        let (display_name, target, extra_args) = if self.target_mode()() == "installed" {
            let idx = self
                .selected_app_idx()()
                .ok_or_else(|| "Select an installed application from the list.".to_string())?;
            let app = installed
                .get(idx)
                .ok_or_else(|| "Selected application is no longer available.".to_string())?;
            let extra: Vec<String> = self
                .custom_args()()
                .split_whitespace()
                .map(ToString::to_string)
                .collect();
            (app.name.clone(), app.to_target(), extra)
        } else {
            let prog = self.custom_program()().trim().to_string();
            if prog.is_empty() {
                return Err(
                    "Enter a binary or command path (e.g. curl, firefox, mord-hostile).".into(),
                );
            }
            let args: Vec<String> = self
                .custom_args()()
                .split_whitespace()
                .map(ToString::to_string)
                .collect();
            let target = AppTarget::CustomCommand {
                program: prog,
                args,
            };
            (target.default_display_name(), target, Vec::new())
        };

        let (interface, egress, connection_id, connection_name, egress_label) =
            if self.egress_mode()() == "configured" {
                let cid = self.selected_conn_id()().ok_or_else(|| {
                    "Select a configured connection (or configure one in Connections first)."
                        .to_string()
                })?;
                let conn = catalog.find_by_id(cid).ok_or_else(|| {
                    "Selected connection is no longer configured. Pick another connection."
                        .to_string()
                })?;
                if let Some(ref proxy_cfg) = conn.proxy {
                    (
                        String::new(),
                        EgressTarget::Proxy(proxy_cfg.clone()),
                        Some(conn.id),
                        Some(conn.name.clone()),
                        conn.display_label.clone(),
                    )
                } else {
                    let iface_name = conn.interface.clone().ok_or_else(|| {
                        format!(
                            "Connection \"{}\" is currently disconnected. Connect it in Connections first.",
                            conn.display_label
                        )
                    })?;
                    (
                        iface_name.clone(),
                        EgressTarget::Interface { name: iface_name },
                        Some(conn.id),
                        Some(conn.name.clone()),
                        conn.display_label.clone(),
                    )
                }
            } else {
                let host = self.proxy_host()().trim().to_string();
                if host.is_empty() {
                    return Err(
                        "Enter a proxy host (e.g. 127.0.0.1 or proxy.corp.internal).".into(),
                    );
                }
                let port: u16 = self
                    .proxy_port()()
                    .trim()
                    .parse()
                    .map_err(|_| "Enter a valid proxy port (1-65535).".to_string())?;
                let via = self.proxy_via_iface()().trim().to_string();
                let user = self.proxy_user()().trim().to_string();
                let pass = self.proxy_pass()();
                let protocol = if self.proxy_protocol()() == "http" {
                    ProxyProtocol::Http
                } else {
                    ProxyProtocol::Socks5
                };
                let cfg = ProxyConfig {
                    protocol,
                    host,
                    port,
                    username: if user.is_empty() { None } else { Some(user) },
                    password: if pass.is_empty() { None } else { Some(pass) },
                    via_interface: if via.is_empty() { None } else { Some(via.clone()) },
                };
                let label = format!("{} {}:{}", cfg.protocol.badge(), cfg.host, cfg.port);
                (via, EgressTarget::Proxy(cfg), None, None, label)
            };

        let dns = match self.dns_mode()().as_str() {
            "auto" => DnsConfig::InterfaceDefault,
            "system" => DnsConfig::SystemDefault,
            _ => {
                let servers: Result<Vec<IpAddr>, _> = self
                    .custom_dns_ips()()
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse::<IpAddr>())
                    .collect();
                let servers = servers.map_err(|_| {
                    "Enter valid comma-separated DNS IPs (e.g. 10.8.0.1, 1.1.1.1).".to_string()
                })?;
                if servers.is_empty() {
                    return Err("Enter at least one custom DNS IP address.".into());
                }
                let search_domains = self
                    .custom_dns_domains()()
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                DnsConfig::Custom {
                    servers,
                    search_domains,
                }
            }
        };

        let wd = self.working_dir()().trim().to_string();
        let spec = LaunchSpec {
            display_name,
            target,
            extra_args,
            working_dir: if wd.is_empty() {
                None
            } else {
                Some(PathBuf::from(wd))
            },
            env: BTreeMap::new(),
            interface,
            egress: Some(egress),
            connection_id,
            connection_name,
            dns,
            kill_switch: self.kill_switch()(),
            routes: self.routes()(),
            start_sealed: self.start_sealed()(),
            profile_id: None,
        };
        Ok((spec, egress_label))
    }
}

/// Application Launcher Modal built on `DioxusLabs/components` and `dioxus-stores`.
///
/// Selects exclusively from **configured & named connections** (or HTTP/SOCKS5 proxies).
#[component]
pub fn LauncherModal(
    open: ReadSignal<bool>,
    catalog: ConnectionCatalog,
    interfaces: Vec<NetworkInterface>,
    installed_apps: Vec<InstalledApp>,
    initial_connection_id: ReadSignal<Option<Uuid>>,
    #[props(default)] initial_show_advanced: bool,
    on_close: EventHandler<()>,
    on_go_to_connections: EventHandler<()>,
    on_launch: EventHandler<LaunchSpec>,
    on_save_profile: EventHandler<(String, LaunchSpec)>,
) -> Element {
    let all_configured = catalog.entries().to_vec();
    let default_conn_id = initial_connection_id().or_else(|| {
        all_configured
            .iter()
            .find(|c| c.online)
            .or_else(|| all_configured.first())
            .map(|c| c.id)
    });

    let mut form = use_store(|| {
        let mut f = LauncherForm::new(!installed_apps.is_empty(), default_conn_id);
        f.show_advanced = initial_show_advanced;
        f
    });

    let catalog_for_effect = catalog.clone();
    use_effect(move || {
        let is_open = open();
        let pre = initial_connection_id();
        if is_open {
            form.form_error().set(None);
            form.saved_warrant().set(false);
            if let Some(target_id) = pre {
                form.selected_conn_id().set(Some(target_id));
                form.egress_mode().set("configured".to_string());
                form.conn_filter().set("all".to_string());
                form.conn_query().set(String::new());
                if let Some(entry) = catalog_for_effect.find_by_id(target_id) {
                    form.apply_default_dns(&entry.default_dns);
                }
            } else if form.selected_conn_id()().is_none()
                || form
                    .selected_conn_id()()
                    .is_some_and(|id| catalog_for_effect.find_by_id(id).is_none())
            {
                let fallback = catalog_for_effect
                    .entries()
                    .iter()
                    .find(|c| c.online)
                    .or_else(|| catalog_for_effect.entries().first())
                    .map(|c| c.id);
                form.selected_conn_id().set(fallback);
            }
        }
    });

    let app_q = form.app_query()();
    let filtered_apps: Vec<(usize, &InstalledApp)> = installed_apps
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            let q = app_q.trim().to_ascii_lowercase();
            q.is_empty()
                || a.name.to_ascii_lowercase().contains(&q)
                || a.identifier.to_ascii_lowercase().contains(&q)
        })
        .collect();

    let conn_q = form.conn_query()();
    let conn_f = form.conn_filter()();
    let filtered_conns: Vec<&ResolvedConnection> = all_configured
        .iter()
        .filter(|c| {
            if !c.matches_query(&conn_q) {
                return false;
            }
            if !conn_q.trim().is_empty() {
                return true;
            }
            match conn_f.as_str() {
                "online" => c.online,
                "vpn" => c.is_vpn(),
                _ => true,
            }
        })
        .collect();

    let active_conn_obj = form
        .selected_conn_id()()
        .and_then(|id| all_configured.iter().find(|c| c.id == id))
        .cloned();

    let installed_for_launch = installed_apps.clone();
    let installed_for_save = installed_apps.clone();
    let catalog_for_launch = catalog.clone();
    let catalog_for_save = catalog.clone();
    let ifaces_for_docker_toggle = interfaces.clone();

    let docker_quick_enabled = form
        .routes()()
        .iter()
        .any(|r| r.enabled && r.is_docker_related());
    let enabled_route_count = form.routes()().iter().filter(|r| r.enabled).count();
    let rules_badge_txt = t!("rules-badge", count: enabled_route_count);

    let title_txt = t!("launcher-title");
    let desc_txt = t!("launcher-desc");
    let step_1_txt = t!("step-1-app");
    let step_2_txt = t!("step-2-egress");
    let tab_inst_txt = t!("tab-installed");
    let tab_cmd_txt = t!("tab-custom-cmd");
    let search_conns_ph = t!("search-conns-placeholder");
    let quick_docker_title = t!("quick-docker-title");
    let quick_docker_desc = t!("quick-docker-desc");
    let adv_title = t!("advanced-section-title");
    let dns_policy_txt = t!("label-dns-policy");
    let split_routes_txt = t!("label-split-routes");
    let md_title = t!("moon-door-title");
    let md_desc = t!("moon-door-desc");
    let sealed_title = t!("start-sealed-title");
    let sealed_desc = t!("start-sealed-desc");
    let opt_warrant_lbl = t!("optional-warrant-label");
    let opt_warrant_ph = t!("optional-warrant-placeholder");
    let save_warrant_txt = t!("btn-save-warrant");
    let saved_warrant_txt = t!("btn-warrant-saved");
    let cancel_txt = t!("btn-cancel");
    let lock_btn_txt = t!("btn-lock-in-cell");

    rsx! {
        Dialog {
            class: "mord-launcher-dialog",
            open: open(),
            on_open_change: move |next| {
                if !next {
                    on_close.call(());
                }
            },

            div { class: "mord-dialog-head",
                div {
                    DialogTitle { "{title_txt}" }
                    DialogDescription { "{desc_txt}" }
                }
                Button {
                    variant: ButtonVariant::Ghost,
                    size: ButtonSize::IconSm,
                    r#type: "button",
                    onclick: move |_| on_close.call(()),
                    X { size: "16px" }
                }
            }

            Separator { class: "mord-sep-flush" }

            form {
                style: "display: flex; flex-direction: column; flex: 1; min-height: 0;",
                onsubmit: move |e: Event<FormData>| {
                    e.prevent_default();
                    match form.build_spec(&installed_for_launch, &catalog_for_launch) {
                        Ok((spec, _)) => {
                            form.form_error().set(None);
                            on_launch.call(spec);
                        }
                        Err(msg) => form.form_error().set(Some(msg)),
                    }
                },

                div { class: "mord-dialog-body",
                    if let Some(err) = form.form_error()() {
                        div { class: "error-banner", "{err}" }
                    }

                    // 1. Target application
                    div { class: "field",
                        div { class: "field-head",
                            Label { html_for: "app-search", "{step_1_txt}" }
                            Tabs {
                                value: Some(form.target_mode()()),
                                on_value_change: move |v| form.target_mode().set(v),
                                horizontal: true,
                                TabList {
                                    TabTrigger { value: "installed".to_string(), index: 0usize, "{tab_inst_txt} ({installed_apps.len()})" }
                                    TabTrigger { value: "custom".to_string(), index: 1usize, "{tab_cmd_txt}" }
                                }
                            }
                        }

                        if form.target_mode()() == "installed" {
                            div { class: "search-wrap", style: "width: 100%;",
                                span { class: "search-wrap-icon", Search { size: "14px" } }
                                Input {
                                    id: "app-search",
                                    class: "search-input",
                                    style: "width: 100%;",
                                    r#type: "text",
                                    placeholder: "Search installed apps (Firefox, Slack, Terminal...)",
                                    value: "{form.app_query()}",
                                    oninput: move |e: FormEvent| form.app_query().set(e.value()),
                                }
                            }
                            div { class: "app-picker-list",
                                for (idx, app) in filtered_apps.iter().take(60) {
                                    {
                                        let i = *idx;
                                        let is_sel = form.selected_app_idx()() == Some(i);
                                        rsx! {
                                            button {
                                                key: "{app.identifier}-{i}",
                                                r#type: "button",
                                                class: if is_sel { "app-picker-item selected" } else { "app-picker-item" },
                                                onclick: move |_| {
                                                    form.selected_app_idx().set(Some(i));
                                                    form.saved_warrant().set(false);
                                                },
                                                span { style: "font-weight: 550;", "{app.name}" }
                                                span { class: "mono muted", "{app.identifier}" }
                                            }
                                        }
                                    }
                                }
                            }
                            Input {
                                r#type: "text",
                                placeholder: "Optional arguments (e.g. --new-instance)",
                                value: "{form.custom_args()}",
                                oninput: move |e: FormEvent| form.custom_args().set(e.value()),
                            }
                        } else {
                            div { style: "display: grid; grid-template-columns: 1fr 1fr; gap: 8px;",
                                Input {
                                    class: "mono",
                                    r#type: "text",
                                    placeholder: "Program (e.g. /usr/bin/curl or mord-hostile)",
                                    value: "{form.custom_program()}",
                                    oninput: move |e: FormEvent| form.custom_program().set(e.value()),
                                }
                                Input {
                                    class: "mono",
                                    r#type: "text",
                                    placeholder: "Arguments (e.g. https://ifconfig.me)",
                                    value: "{form.custom_args()}",
                                    oninput: move |e: FormEvent| form.custom_args().set(e.value()),
                                }
                            }
                            Input {
                                class: "mono",
                                r#type: "text",
                                placeholder: "Working directory (optional)",
                                value: "{form.working_dir()}",
                                oninput: move |e: FormEvent| form.working_dir().set(e.value()),
                            }
                        }
                    }

                    // 2. Egress Target (Configured Connections OR HTTP/SOCKS5 Proxy)
                    div { class: "field",
                        div { class: "field-head",
                            Label { html_for: "conn-search", "{step_2_txt}" }
                            Tabs {
                                value: Some(form.egress_mode()()),
                                on_value_change: move |v| form.egress_mode().set(v),
                                horizontal: true,
                                TabList {
                                    TabTrigger { value: "configured".to_string(), index: 0usize, "Configured ({all_configured.len()})" }
                                    TabTrigger { value: "proxy".to_string(), index: 1usize, "HTTP / SOCKS5 Proxy" }
                                }
                            }
                        }

                        if form.egress_mode()() == "configured" {
                            if all_configured.is_empty() {
                                div { class: "kv-section", style: "text-align: center; padding: 18px 14px; display: flex; flex-direction: column; align-items: center; gap: 10px;",
                                    div { style: "font-weight: 600; font-size: 13px;", "No configured connections yet" }
                                    div { class: "muted", style: "font-size: 12px; max-width: 420px;",
                                        "Name a network interface or import a VPN .conf in Connections so you can select it by name when caging apps."
                                    }
                                    Button {
                                        class: "pill-btn",
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Sm,
                                        r#type: "button",
                                        onclick: move |_| on_go_to_connections.call(()),
                                        SlidersHorizontal { size: "12px" }
                                        "Go to Connections"
                                    }
                                }
                            } else {
                                div { style: "display: flex; gap: 8px; align-items: center;",
                                    div { class: "search-wrap", style: "flex: 1;",
                                        span { class: "search-wrap-icon", Search { size: "14px" } }
                                        Input {
                                            id: "conn-search",
                                            class: "search-input",
                                            style: "width: 100%;",
                                            r#type: "text",
                                            placeholder: "{search_conns_ph}",
                                            value: "{form.conn_query()}",
                                            oninput: move |e: FormEvent| form.conn_query().set(e.value()),
                                        }
                                    }
                                    Tabs {
                                        value: Some(form.conn_filter()()),
                                        on_value_change: move |v| form.conn_filter().set(v),
                                        horizontal: true,
                                        TabList {
                                            TabTrigger { value: "online".to_string(), index: 0usize, "Online" }
                                            TabTrigger { value: "vpn".to_string(), index: 1usize, "VPN" }
                                            TabTrigger { value: "all".to_string(), index: 2usize, "All ({all_configured.len()})" }
                                        }
                                    }
                                }

                                if filtered_conns.is_empty() {
                                    div { class: "kv-section muted", style: "text-align: center; padding: 14px;",
                                        "No configured connections match. Try switching to All or clearing search."
                                    }
                                } else {
                                    div { class: "iface-grid",
                                        for conn in filtered_conns.iter() {
                                            {
                                                let cid = conn.id;
                                                let is_sel = form.selected_conn_id()() == Some(cid);
                                                let default_dns = conn.default_dns.clone();
                                                let is_wifi = conn
                                                    .live_interface
                                                    .as_ref()
                                                    .is_some_and(|i| i.kind == InterfaceKind::Wifi);
                                                let dns_str = match &conn.default_dns {
                                                    DnsConfig::Custom { servers, .. } if !servers.is_empty() => {
                                                        format!(
                                                            "DNS: {}",
                                                            servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                                                        )
                                                    }
                                                    _ => conn
                                                        .live_interface
                                                        .as_ref()
                                                        .filter(|i| !i.dns_servers.is_empty())
                                                        .map(|i| {
                                                            format!(
                                                                "DNS: {}",
                                                                i.dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                                                            )
                                                        })
                                                        .unwrap_or_else(|| conn.subtitle.clone()),
                                                };
                                                rsx! {
                                                    button {
                                                        key: "cfg-opt-{cid}",
                                                        r#type: "button",
                                                        class: if is_sel { "iface-option selected" } else { "iface-option" },
                                                        onclick: move |_| {
                                                            form.selected_conn_id().set(Some(cid));
                                                            form.apply_default_dns(&default_dns);
                                                            form.saved_warrant().set(false);
                                                        },
                                                        div { style: "display: flex; align-items: center; justify-content: space-between; gap: 6px;",
                                                            span { style: "font-weight: 650; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;", "{conn.display_label}" }
                                                            if let Some(prov) = conn.vpn_provider {
                                                                Badge {
                                                                    class: "{prov.css_class()}",
                                                                    variant: BadgeVariant::Outline,
                                                                    VpnProviderIcon { provider: prov, size: 12 }
                                                                    "{prov.short_tag()}"
                                                                }
                                                            } else {
                                                                Badge {
                                                                    class: "badge-nic",
                                                                    variant: BadgeVariant::Outline,
                                                                    if is_wifi {
                                                                        Wifi { size: "11px" }
                                                                    } else {
                                                                        Network { size: "11px" }
                                                                    }
                                                                    "{conn.live_interface.as_ref().map(|i| i.kind.short_badge()).unwrap_or(\"NIC\")}"
                                                                }
                                                            }
                                                        }
                                                        div { style: "display: flex; align-items: center; gap: 6px; font-size: 11px;",
                                                            span { class: if conn.online { "dot green" } else { "dot amber" } }
                                                            span { class: "muted", "{conn.status_text}" }
                                                        }
                                                        span { class: "muted", style: "font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;", "{dns_str}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "kv-section", style: "display: flex; flex-direction: column; gap: 10px;",
                                div { style: "display: flex; gap: 8px; align-items: center;",
                                    Tabs {
                                        value: Some(form.proxy_protocol()()),
                                        on_value_change: move |v| {
                                            if v == "http" && form.proxy_port()() == "1080" {
                                                form.proxy_port().set("8080".into());
                                            } else if v == "socks5" && form.proxy_port()() == "8080" {
                                                form.proxy_port().set("1080".into());
                                            }
                                            form.proxy_protocol().set(v);
                                        },
                                        horizontal: true,
                                        TabList {
                                            TabTrigger { value: "socks5".to_string(), index: 0usize, "SOCKS5" }
                                            TabTrigger { value: "http".to_string(), index: 1usize, "HTTP CONNECT" }
                                        }
                                    }
                                    Input {
                                        class: "mono",
                                        style: "flex: 1;",
                                        r#type: "text",
                                        placeholder: "Quick paste: socks5://user:pass@127.0.0.1:1080",
                                        value: "{form.proxy_quick_url()}",
                                        oninput: move |e: FormEvent| form.apply_proxy_quick_url(e.value()),
                                    }
                                }

                                div { style: "display: grid; grid-template-columns: 2fr 1fr; gap: 8px;",
                                    Input {
                                        class: "mono",
                                        r#type: "text",
                                        placeholder: "Proxy Host (e.g. 127.0.0.1)",
                                        value: "{form.proxy_host()}",
                                        oninput: move |e: FormEvent| form.proxy_host().set(e.value()),
                                    }
                                    Input {
                                        class: "mono",
                                        r#type: "text",
                                        placeholder: "Port (1080 / 8080)",
                                        value: "{form.proxy_port()}",
                                        oninput: move |e: FormEvent| form.proxy_port().set(e.value()),
                                    }
                                }

                                div { style: "display: grid; grid-template-columns: 1fr 1fr; gap: 8px;",
                                    Input {
                                        r#type: "text",
                                        placeholder: "Username (optional)",
                                        value: "{form.proxy_user()}",
                                        oninput: move |e: FormEvent| form.proxy_user().set(e.value()),
                                    }
                                    Input {
                                        r#type: "password",
                                        placeholder: "Password (optional)",
                                        value: "{form.proxy_pass()}",
                                        oninput: move |e: FormEvent| form.proxy_pass().set(e.value()),
                                    }
                                }

                                div { style: "display: flex; align-items: center; gap: 8px;",
                                    Label { html_for: "proxy-via", style: "white-space: nowrap;", "Chain via connection:" }
                                    select {
                                        id: "proxy-via",
                                        class: "native-select",
                                        value: "{form.proxy_via_iface()}",
                                        onchange: move |e: Event<FormData>| form.proxy_via_iface().set(e.value()),
                                        option { value: "", "Host default route" }
                                        for conn in all_configured.iter().filter(|c| c.online && c.interface.is_some()) {
                                            option {
                                                key: "via-{conn.id}",
                                                value: "{conn.interface.as_deref().unwrap_or_default()}",
                                                "{conn.display_label}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Quick 1-click Local Docker access toggle (80% developer use case)
                    div { class: "switch-row",
                        div {
                            Label {
                                html_for: "quick-docker-switch",
                                style: "display: inline-flex; align-items: center; gap: 6px;",
                                BoxIcon { size: "14px" }
                                "{quick_docker_title}"
                            }
                            div { class: "muted", style: "font-size: 11.5px; margin-top: 2px;",
                                "{quick_docker_desc}"
                            }
                        }
                        Switch {
                            checked: docker_quick_enabled,
                            on_checked_change: move |v| {
                                let mut next = form.routes()();
                                if v {
                                    merge_unique_rules(
                                        &mut next,
                                        docker_preset_rules(&ifaces_for_docker_toggle),
                                    );
                                } else {
                                    next.retain(|r| !r.is_docker_related());
                                }
                                form.routes().set(next);
                                form.saved_warrant().set(false);
                            },
                            aria_label: "Allow Local Docker Access",
                        }
                    }

                    // Collapsible Advanced Section (Split Routes, Custom DNS, Moon Door & Start Sealed)
                    div { class: "advanced-disclosure",
                        button {
                            class: "advanced-disclosure-btn",
                            r#type: "button",
                            onclick: move |_| {
                                let cur = form.show_advanced()();
                                form.show_advanced().set(!cur);
                            },
                            div { class: "advanced-disclosure-left",
                                if form.show_advanced()() {
                                    ChevronDown { size: "14px" }
                                } else {
                                    ChevronRight { size: "14px" }
                                }
                                span { "{adv_title}" }
                            }
                            div { class: "advanced-disclosure-badges",
                                if form.kill_switch()() {
                                    Badge { class: "badge-moon-door", variant: BadgeVariant::Secondary, "MD" }
                                }
                                if enabled_route_count > 0 {
                                    Badge {
                                        variant: BadgeVariant::Secondary,
                                        "{rules_badge_txt}"
                                    }
                                }
                                if form.start_sealed()() {
                                    Badge { class: "badge-red", variant: BadgeVariant::Secondary, "{t!(\"status-sealed\")}" }
                                }
                            }
                        }

                        if form.show_advanced()() {
                            div { class: "advanced-disclosure-body",
                                // DNS Resolution
                                div { class: "field",
                                    div { class: "field-head",
                                        Label { html_for: "custom-dns", "{dns_policy_txt}" }
                                        Tabs {
                                            value: Some(form.dns_mode()()),
                                            on_value_change: move |v| form.dns_mode().set(v),
                                            horizontal: true,
                                            TabList {
                                                TabTrigger { value: "auto".to_string(), index: 0usize, "{t!(\"tab-dns-auto\")}" }
                                                TabTrigger { value: "custom".to_string(), index: 1usize, "{t!(\"tab-dns-custom\")}" }
                                                TabTrigger { value: "system".to_string(), index: 2usize, "{t!(\"tab-dns-system\")}" }
                                            }
                                        }
                                    }

                                    if form.dns_mode()() == "auto" {
                                        if form.egress_mode()() == "proxy" {
                                            div { class: "kv-section muted", style: "padding: 8px 12px; font-size: 12px;",
                                                "Hostnames resolve remotely through the SOCKS5/HTTP proxy (prevents local DNS leaks)."
                                            }
                                        } else if let Some(ref conn) = active_conn_obj {
                                            {
                                                let dns_ips = conn
                                                    .live_interface
                                                    .as_ref()
                                                    .map(|i| i.dns_servers.clone())
                                                    .unwrap_or_default();
                                                rsx! {
                                                    div { class: "kv-section", style: "padding: 8px 12px; font-size: 12px;",
                                                        if dns_ips.is_empty() {
                                                            span { class: "muted",
                                                                "No scoped DNS advertised by {conn.display_label}. Encrypted DoH fallback will run over this connection, or set Custom DNS."
                                                            }
                                                        } else {
                                                            span { "DNS via {conn.display_label}: " }
                                                            span { class: "mono", style: "color: var(--sys-blue-text);",
                                                                "{dns_ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(\", \")}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else if form.dns_mode()() == "custom" {
                                        div { style: "display: grid; grid-template-columns: 1fr 1fr; gap: 8px;",
                                            Input {
                                                id: "custom-dns",
                                                class: "mono",
                                                r#type: "text",
                                                placeholder: "DNS IPs (e.g. 10.8.0.1, 1.1.1.1)",
                                                value: "{form.custom_dns_ips()}",
                                                oninput: move |e: FormEvent| form.custom_dns_ips().set(e.value()),
                                            }
                                            Input {
                                                class: "mono",
                                                r#type: "text",
                                                placeholder: "Search domains (e.g. corp.internal)",
                                                value: "{form.custom_dns_domains()}",
                                                oninput: move |e: FormEvent| form.custom_dns_domains().set(e.value()),
                                            }
                                        }
                                    }
                                }

                                // Split Routes & Corporate VPNs
                                div { class: "field",
                                    Label { html_for: "split-routes", "{split_routes_txt}" }
                                    RouteRulesEditor {
                                        rules: form.routes()(),
                                        catalog: catalog.clone(),
                                        interfaces: interfaces.clone(),
                                        on_change: move |next| {
                                            form.routes().set(next);
                                            form.saved_warrant().set(false);
                                        },
                                    }
                                }

                                // Moon Door (Kill-Switch) & Initial Seal
                                div { class: "switch-row",
                                    div {
                                        Label {
                                            html_for: "ks-switch",
                                            style: "display: inline-flex; align-items: center; gap: 6px;",
                                            MoonDoorIcon { size: 14 }
                                            "{md_title}"
                                        }
                                        div { class: "muted", style: "font-size: 11.5px; margin-top: 2px;",
                                            "{md_desc}"
                                        }
                                    }
                                    Switch {
                                        checked: form.kill_switch()(),
                                        on_checked_change: move |v| form.kill_switch().set(v),
                                        aria_label: "Moon Door Strict Kill-Switch",
                                    }
                                }

                                div { class: "switch-row",
                                    div {
                                        Label {
                                            html_for: "seal-start-switch",
                                            style: "display: inline-flex; align-items: center; gap: 6px;",
                                            Lock { size: "13px" }
                                            "{sealed_title}"
                                        }
                                        div { class: "muted", style: "font-size: 11.5px; margin-top: 2px;",
                                            "{sealed_desc}"
                                        }
                                    }
                                    Switch {
                                        checked: form.start_sealed()(),
                                        on_checked_change: move |v| form.start_sealed().set(v),
                                        aria_label: "Start Sealed",
                                    }
                                }
                            }
                        }
                    }

                    div { class: "field",
                        Label { html_for: "prof-name", "{opt_warrant_lbl}" }
                        Input {
                            id: "prof-name",
                            r#type: "text",
                            placeholder: "{opt_warrant_ph}",
                            value: "{form.profile_name()}",
                            oninput: move |e: FormEvent| {
                                form.profile_name().set(e.value());
                                form.saved_warrant().set(false);
                            },
                        }
                    }
                }

                Separator { class: "mord-sep-flush" }

                div { class: "mord-dialog-foot",
                    Button {
                        class: if form.saved_warrant()() { "pill-btn-gold-saved" } else { "pill-btn" },
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Sm,
                        r#type: "button",
                        onclick: move |_| {
                            match form.build_spec(&installed_for_save, &catalog_for_save) {
                                Ok((spec, egress_label)) => {
                                    let p_name = form.profile_name()();
                                    let name = if p_name.trim().is_empty() {
                                        format!("{} via {egress_label}", spec.display_name)
                                    } else {
                                        p_name.trim().to_string()
                                    };
                                    form.form_error().set(None);
                                    form.saved_warrant().set(true);
                                    on_save_profile.call((name, spec));
                                }
                                Err(msg) => form.form_error().set(Some(msg)),
                            }
                        },
                        if form.saved_warrant()() {
                            BookmarkCheck { size: "14px" }
                            "{saved_warrant_txt}"
                        } else {
                            Bookmark { size: "14px" }
                            "{save_warrant_txt}"
                        }
                    }
                    div { style: "display: flex; gap: 8px;",
                        Button {
                            class: "pill-btn",
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Sm,
                            r#type: "button",
                            onclick: move |_| on_close.call(()),
                            "{cancel_txt}"
                        }
                        Button {
                            class: "pill-btn-primary",
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Sm,
                            r#type: "submit",
                            Play { size: "12px" }
                            "{lock_btn_txt}"
                        }
                    }
                }
            }
        }
    }
}
