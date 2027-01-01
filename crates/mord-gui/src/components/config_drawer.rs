use std::net::IpAddr;

use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{
    Bookmark, BookmarkCheck, Check, Lock, LockOpen, Play, ShieldAlert, SlidersHorizontal, X,
};
use mord_core::{
    AppTrafficStats, BindingEnforcement, ConnectionCatalog, DnsConfig, EgressTarget, LaunchProfile,
    LaunchSpec, ManagedApp, NetworkInterface, ProxyConfig, ProxyProtocol, RouteRule,
};
use uuid::Uuid;

use crate::brand_icons::{MoonDoorIcon, TruncheonIcon};
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::input::Input;
use crate::components::label::Label;
use crate::components::route_rules_editor::RouteRulesEditor;
use crate::components::separator::Separator;
use crate::components::sheet::{
    Sheet, SheetContentClose, SheetDescription, SheetFooter, SheetHeader, SheetTitle,
};
use crate::components::switch::Switch;
use crate::components::tabs::{TabList, TabTrigger, Tabs};

/// Local reactive draft state for live on-the-fly routing reconfiguration inside `ConfigDrawer`.
#[derive(Clone, Default)]
struct LiveEditDraft {
    app_id: Option<Uuid>,
    editing: bool,
    auto_seal_on_edit: bool,
    sealed_by_editor: bool,
    egress_mode: String,
    selected_conn_id: Option<Uuid>,
    proxy_protocol: String,
    proxy_host: String,
    proxy_port: String,
    proxy_user: String,
    proxy_pass: String,
    proxy_via_iface: String,
    dns_mode: String,
    custom_dns_ips: String,
    custom_dns_domains: String,
    kill_switch: bool,
    routes: Vec<RouteRule>,
    sever_active: bool,
    error: Option<String>,
}

impl LiveEditDraft {
    fn from_app(app: &ManagedApp, catalog: &ConnectionCatalog, auto_seal: bool) -> Self {
        let egress = app.spec.effective_egress();
        let (egress_mode, selected_conn_id, proxy_protocol, proxy_host, proxy_port, proxy_user, proxy_pass, proxy_via_iface) =
            match egress {
                EgressTarget::Interface { ref name } => {
                    let cid = app
                        .spec
                        .connection_id
                        .or_else(|| catalog.find_by_interface(name).map(|c| c.id));
                    (
                        "configured".to_string(),
                        cid,
                        "socks5".to_string(),
                        "127.0.0.1".to_string(),
                        "1080".to_string(),
                        String::new(),
                        String::new(),
                        String::new(),
                    )
                }
                EgressTarget::Proxy(ref p) => {
                    if let Some(cid) = app.spec.connection_id
                        && catalog.find_by_id(cid).is_some()
                    {
                        (
                            "configured".to_string(),
                            Some(cid),
                            p.protocol.scheme().to_string(),
                            p.host.clone(),
                            p.port.to_string(),
                            p.username.clone().unwrap_or_default(),
                            p.password.clone().unwrap_or_default(),
                            p.via_interface.clone().unwrap_or_default(),
                        )
                    } else {
                        (
                            "proxy".to_string(),
                            catalog.entries().first().map(|c| c.id),
                            p.protocol.scheme().to_string(),
                            p.host.clone(),
                            p.port.to_string(),
                            p.username.clone().unwrap_or_default(),
                            p.password.clone().unwrap_or_default(),
                            p.via_interface.clone().unwrap_or_default(),
                        )
                    }
                }
            };

        let (dns_mode, custom_dns_ips, custom_dns_domains) = match &app.spec.dns {
            DnsConfig::InterfaceDefault => ("auto".to_string(), String::new(), String::new()),
            DnsConfig::SystemDefault => ("system".to_string(), String::new(), String::new()),
            DnsConfig::Custom {
                servers,
                search_domains,
            } => (
                "custom".to_string(),
                servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                search_domains.join(", "),
            ),
        };

        Self {
            app_id: Some(app.id),
            editing: true,
            auto_seal_on_edit: auto_seal,
            sealed_by_editor: false,
            egress_mode,
            selected_conn_id,
            proxy_protocol,
            proxy_host,
            proxy_port,
            proxy_user,
            proxy_pass,
            proxy_via_iface,
            dns_mode,
            custom_dns_ips,
            custom_dns_domains,
            kill_switch: app.spec.kill_switch,
            routes: app.spec.routes.clone(),
            sever_active: true,
            error: None,
        }
    }

    fn build_updated_spec(
        &self,
        base: &LaunchSpec,
        catalog: &ConnectionCatalog,
    ) -> Result<LaunchSpec, String> {
        let mut next = base.clone();

        if self.egress_mode == "configured" {
            let cid = self.selected_conn_id.ok_or_else(|| {
                "Select a configured connection for default egress.".to_string()
            })?;
            let conn = catalog
                .find_by_id(cid)
                .ok_or_else(|| "Selected connection is no longer configured.".to_string())?;
            if let Some(ref proxy_cfg) = conn.proxy {
                next.interface.clear();
                next.egress = Some(EgressTarget::Proxy(proxy_cfg.clone()));
                next.connection_id = Some(conn.id);
                next.connection_name = Some(conn.name.clone());
            } else {
                let iface_name = conn.interface.clone().ok_or_else(|| {
                    format!(
                        "Connection \"{}\" is currently disconnected. Connect it first or choose another.",
                        conn.display_label
                    )
                })?;
                next.interface = iface_name.clone();
                next.egress = Some(EgressTarget::Interface { name: iface_name });
                next.connection_id = Some(conn.id);
                next.connection_name = Some(conn.name.clone());
            }
        } else {
            let host = self.proxy_host.trim().to_string();
            if host.is_empty() {
                return Err("Enter a proxy host (e.g. 127.0.0.1).".to_string());
            }
            let port: u16 = self
                .proxy_port
                .trim()
                .parse()
                .map_err(|_| "Enter a valid proxy port (1-65535).".to_string())?;
            let protocol = if self.proxy_protocol == "http" {
                ProxyProtocol::Http
            } else {
                ProxyProtocol::Socks5
            };
            let user = self.proxy_user.trim().to_string();
            let via = self.proxy_via_iface.trim().to_string();
            let cfg = ProxyConfig {
                protocol,
                host,
                port,
                username: if user.is_empty() { None } else { Some(user) },
                password: if self.proxy_pass.is_empty() {
                    None
                } else {
                    Some(self.proxy_pass.clone())
                },
                via_interface: if via.is_empty() {
                    None
                } else {
                    Some(via.clone())
                },
            };
            next.interface = via;
            next.egress = Some(EgressTarget::Proxy(cfg));
            next.connection_id = None;
            next.connection_name = None;
        }

        next.dns = match self.dns_mode.as_str() {
            "auto" => DnsConfig::InterfaceDefault,
            "system" => DnsConfig::SystemDefault,
            _ => {
                let servers: Result<Vec<IpAddr>, _> = self
                    .custom_dns_ips
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse::<IpAddr>())
                    .collect();
                let servers = servers.map_err(|_| {
                    "Enter valid comma-separated DNS IPs (e.g. 10.8.0.1, 1.1.1.1).".to_string()
                })?;
                if servers.is_empty() {
                    return Err("Enter at least one custom DNS IP address.".to_string());
                }
                let search_domains = self
                    .custom_dns_domains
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

        next.kill_switch = self.kill_switch;
        next.routes = self.routes.clone();
        Ok(next)
    }
}

/// Slide-over Configuration Inspector & Live Hot-Swap Controller built on `DioxusLabs/components`.
#[component]
pub fn ConfigDrawer(
    app: Option<ManagedApp>,
    catalog: ConnectionCatalog,
    interfaces: Vec<NetworkInterface>,
    profiles: Vec<LaunchProfile>,
    can_live_edit: bool,
    #[props(default)] initial_live_edit: bool,
    on_close: EventHandler<()>,
    on_stop: EventHandler<(Uuid, bool)>,
    on_relaunch: EventHandler<LaunchSpec>,
    on_save_profile: EventHandler<(String, LaunchSpec)>,
    on_toggle_seal: EventHandler<(Uuid, bool)>,
    on_reconfigure: EventHandler<(Uuid, LaunchSpec, bool, bool)>,
) -> Element {
    let is_open = app.is_some();
    let mut draft = use_signal(|| {
        if initial_live_edit
            && let Some(ref a) = app
        {
            LiveEditDraft::from_app(a, &catalog, true)
        } else {
            LiveEditDraft {
                app_id: app.as_ref().map(|a| a.id),
                auto_seal_on_edit: true,
                sever_active: true,
                ..Default::default()
            }
        }
    });

    // Reset live edit draft whenever user switches inspected app or closes the drawer.
    let current_app_id = app.as_ref().map(|a| a.id);
    use_effect(move || {
        if draft.peek().app_id != current_app_id {
            let keep_auto_seal = draft.peek().auto_seal_on_edit;
            draft.set(LiveEditDraft {
                app_id: current_app_id,
                editing: false,
                auto_seal_on_edit: keep_auto_seal,
                sever_active: true,
                ..Default::default()
            });
        }
    });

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
                    let is_sealed = app.network_sealed;
                    let live_editable = is_running && can_live_edit;
                    let is_editing = live_editable && draft().editing;
                    let spec_relaunch = app.spec.clone();
                    let spec_save = app.spec.clone();
                    let app_for_edit = app.clone();
                    let catalog_for_edit = catalog.clone();
                    let base_spec_for_apply = app.spec.clone();
                    let catalog_for_apply = catalog.clone();

                    let egress_label = catalog.display_label_for_spec(&app.spec);
                    let default_profile_name =
                        format!("{} via {egress_label}", app.spec.display_name);
                    let is_warrant_saved = profiles.iter().any(|p| {
                        p.spec.target == app.spec.target
                            && p.spec.effective_egress() == app.spec.effective_egress()
                            && p.spec.dns == app.spec.dns
                            && p.spec.kill_switch == app.spec.kill_switch
                            && p.spec.routes == app.spec.routes
                    });
                    let egress = app.spec.effective_egress();
                    let egress_is_proxy = egress.is_proxy();
                    let egress_summary = catalog.display_summary_for_spec(&app.spec);

                    let (enf_badge_class, enf_title, enf_detail) = match &app.enforcement {
                        BindingEnforcement::Active { engine, detail } => {
                            if is_sealed {
                                ("badge-red", "Sky Cell Sealed".to_string(), detail.clone())
                            } else {
                                ("badge-green", engine.clone(), detail.clone())
                            }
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
                        t!("stat-idle")
                    } else {
                        t!("stat-stopped")
                    };
                    let tx_rate = if is_running && app.traffic.tx_bytes_per_sec > 0 {
                        AppTrafficStats::format_rate(app.traffic.tx_bytes_per_sec)
                    } else if is_running {
                        t!("stat-idle")
                    } else {
                        t!("stat-stopped")
                    };
                    let all_conns = catalog.entries().to_vec();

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

                            // Live Kill-Switch Seal & On-The-Fly Reconfig Bar
                            if live_editable {
                                if is_sealed {
                                    div { class: "seal-banner seal-banner-locked",
                                        div { class: "seal-banner-copy",
                                            div { class: "seal-banner-title",
                                                ShieldAlert { size: "15px" }
                                                "{t!(\"seal-banner-title\")}"
                                            }
                                            div { class: "seal-banner-sub",
                                                "{t!(\"seal-banner-sub\")}"
                                            }
                                        }
                                        div { class: "seal-banner-actions",
                                            if !is_editing {
                                                Button {
                                                    class: "pill-btn",
                                                    variant: ButtonVariant::Outline,
                                                    size: ButtonSize::Sm,
                                                    onclick: move |_| {
                                                        let auto_seal = draft().auto_seal_on_edit;
                                                        let next = LiveEditDraft::from_app(
                                                            &app_for_edit,
                                                            &catalog_for_edit,
                                                            auto_seal,
                                                        );
                                                        draft.set(next);
                                                    },
                                                    SlidersHorizontal { size: "12px" }
                                                    "{t!(\"btn-edit-rules\")}"
                                                }
                                            }
                                            Button {
                                                class: "pill-btn-primary",
                                                variant: ButtonVariant::Primary,
                                                size: ButtonSize::Sm,
                                                onclick: move |_| on_toggle_seal.call((app_id, false)),
                                                LockOpen { size: "12px" }
                                                "{t!(\"btn-unseal\")}"
                                            }
                                        }
                                    }
                                } else {
                                    div { class: "seal-banner",
                                        div { class: "seal-banner-actions",
                                            Button {
                                                class: "pill-btn-destructive",
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Sm,
                                                onclick: move |_| on_toggle_seal.call((app_id, true)),
                                                Lock { size: "12px" }
                                                "{t!(\"btn-seal-network\")}"
                                            }
                                            if !is_editing {
                                                Button {
                                                    class: "pill-btn-primary",
                                                    variant: ButtonVariant::Primary,
                                                    size: ButtonSize::Sm,
                                                    onclick: move |_| {
                                                        let auto_seal = draft().auto_seal_on_edit;
                                                        let mut next = LiveEditDraft::from_app(
                                                            &app_for_edit,
                                                            &catalog_for_edit,
                                                            auto_seal,
                                                        );
                                                        if auto_seal && !is_sealed {
                                                            next.sealed_by_editor = true;
                                                            on_toggle_seal.call((app_id, true));
                                                        }
                                                        draft.set(next);
                                                    },
                                                    SlidersHorizontal { size: "12px" }
                                                    "{t!(\"btn-live-edit\")}"
                                                }
                                            }
                                        }
                                        if !is_editing {
                                            label { class: "auto-seal-toggle muted",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: draft().auto_seal_on_edit,
                                                    onchange: move |e: Event<FormData>| {
                                                        draft.write().auto_seal_on_edit = e.checked();
                                                    },
                                                }
                                                "{t!(\"auto-seal-label\")}"
                                            }
                                        }
                                    }
                                }
                            }

                            // Live Hot-Swap Editor Panel
                            if is_editing {
                                div { class: "kv-section live-edit-panel",
                                    div { class: "kv-stack-head",
                                        div { class: "kv-section-title", style: "margin-bottom: 0; color: var(--mord-gold-text);",
                                            "{t!(\"live-edit-title\")}"
                                        }
                                        Badge {
                                            class: "badge-moon-door",
                                            variant: BadgeVariant::Secondary,
                                            "{t!(\"badge-zero-restart\")}"
                                        }
                                    }

                                    if let Some(ref err) = draft().error {
                                        div { class: "route-error", "{err}" }
                                    }

                                    // Default Egress selector
                                    div { class: "field",
                                        div { class: "field-head",
                                            Label { html_for: "live-egress", "{t!(\"label-default-egress\")}" }
                                            Tabs {
                                                value: Some(draft().egress_mode.clone()),
                                                on_value_change: move |v| {
                                                    draft.write().egress_mode = v;
                                                    draft.write().error = None;
                                                },
                                                horizontal: true,
                                                TabList {
                                                    TabTrigger { value: "configured".to_string(), index: 0usize, "{t!(\"tab-conn-vpn\")}" }
                                                    TabTrigger { value: "proxy".to_string(), index: 1usize, "{t!(\"tab-proxy\")}" }
                                                }
                                            }
                                        }

                                        if draft().egress_mode == "configured" {
                                            select {
                                                id: "live-egress",
                                                class: "native-select",
                                                value: "{draft().selected_conn_id.map(|u| u.to_string()).unwrap_or_default()}",
                                                onchange: move |e: Event<FormData>| {
                                                    draft.write().selected_conn_id = Uuid::parse_str(&e.value()).ok();
                                                    draft.write().error = None;
                                                },
                                                for conn in all_conns.iter() {
                                                    option {
                                                        key: "live-conn-{conn.id}",
                                                        value: "{conn.id}",
                                                        "{conn.display_label} ({conn.status_text})"
                                                    }
                                                }
                                            }
                                        } else {
                                            div { style: "display: grid; grid-template-columns: 96px 1fr 78px; gap: 6px;",
                                                select {
                                                    class: "native-select",
                                                    value: "{draft().proxy_protocol}",
                                                    onchange: move |e: Event<FormData>| {
                                                        draft.write().proxy_protocol = e.value();
                                                    },
                                                    option { value: "socks5", "SOCKS5" }
                                                    option { value: "http", "HTTP" }
                                                }
                                                Input {
                                                    class: "mono",
                                                    r#type: "text",
                                                    placeholder: "127.0.0.1",
                                                    value: "{draft().proxy_host}",
                                                    oninput: move |e: FormEvent| draft.write().proxy_host = e.value(),
                                                }
                                                Input {
                                                    class: "mono",
                                                    r#type: "text",
                                                    placeholder: "1080",
                                                    value: "{draft().proxy_port}",
                                                    oninput: move |e: FormEvent| draft.write().proxy_port = e.value(),
                                                }
                                            }
                                        }
                                    }

                                    // DNS Policy
                                    div { class: "field",
                                        div { class: "field-head",
                                            Label { html_for: "live-dns", "{t!(\"label-dns-policy\")}" }
                                            Tabs {
                                                value: Some(draft().dns_mode.clone()),
                                                on_value_change: move |v| {
                                                    draft.write().dns_mode = v;
                                                    draft.write().error = None;
                                                },
                                                horizontal: true,
                                                TabList {
                                                    TabTrigger { value: "auto".to_string(), index: 0usize, "{t!(\"tab-dns-auto\")}" }
                                                    TabTrigger { value: "custom".to_string(), index: 1usize, "{t!(\"tab-dns-custom\")}" }
                                                    TabTrigger { value: "system".to_string(), index: 2usize, "{t!(\"tab-dns-system\")}" }
                                                }
                                            }
                                        }
                                        if draft().dns_mode == "custom" {
                                            div { style: "display: grid; grid-template-columns: 1fr 1fr; gap: 6px;",
                                                Input {
                                                    id: "live-dns",
                                                    class: "mono",
                                                    r#type: "text",
                                                    placeholder: "10.8.0.1, 1.1.1.1",
                                                    value: "{draft().custom_dns_ips}",
                                                    oninput: move |e: FormEvent| draft.write().custom_dns_ips = e.value(),
                                                }
                                                Input {
                                                    class: "mono",
                                                    r#type: "text",
                                                    placeholder: "corp.internal",
                                                    value: "{draft().custom_dns_domains}",
                                                    oninput: move |e: FormEvent| draft.write().custom_dns_domains = e.value(),
                                                }
                                            }
                                        }
                                    }

                                    // Split Routes & Local Docker Editor
                                    div { class: "field",
                                        Label { html_for: "live-routes", "{t!(\"label-split-routes\")}" }
                                        RouteRulesEditor {
                                            rules: draft().routes.clone(),
                                            catalog: catalog.clone(),
                                            interfaces: interfaces.clone(),
                                            on_change: move |next| {
                                                draft.write().routes = next;
                                                draft.write().error = None;
                                            },
                                        }
                                    }

                                    // Moon Door + Sever Active Sockets toggles
                                    div { class: "switch-row",
                                        div {
                                            span { style: "font-size: 12px; font-weight: 500;", "{t!(\"label-moon-door-short\")}" }
                                        }
                                        Switch {
                                            checked: draft().kill_switch,
                                            on_checked_change: move |v| draft.write().kill_switch = v,
                                            aria_label: "Moon Door Fail-Closed",
                                        }
                                    }
                                    div { class: "switch-row",
                                        div {
                                            span { style: "font-size: 12px; font-weight: 500;", "{t!(\"label-sever-sockets\")}" }
                                            div { class: "muted", style: "font-size: 11px;",
                                                "{t!(\"desc-sever-sockets\")}"
                                            }
                                        }
                                        Switch {
                                            checked: draft().sever_active,
                                            on_checked_change: move |v| draft.write().sever_active = v,
                                            aria_label: "Sever active sockets on apply",
                                        }
                                    }

                                    // Apply / Cancel buttons
                                    div { style: "display: flex; justify-content: flex-end; gap: 8px; padding-top: 6px;",
                                        Button {
                                            class: "pill-btn",
                                            variant: ButtonVariant::Outline,
                                            size: ButtonSize::Sm,
                                            onclick: move |_| {
                                                let was_auto_sealed = draft().sealed_by_editor;
                                                draft.write().editing = false;
                                                draft.write().sealed_by_editor = false;
                                                draft.write().error = None;
                                                if was_auto_sealed && is_sealed {
                                                    on_toggle_seal.call((app_id, false));
                                                }
                                            },
                                            X { size: "12px" }
                                            "{t!(\"btn-cancel\")}"
                                        }
                                        Button {
                                            class: "pill-btn-primary",
                                            variant: ButtonVariant::Primary,
                                            size: ButtonSize::Sm,
                                            onclick: move |_| {
                                                let snapshot = draft();
                                                match snapshot.build_updated_spec(
                                                    &base_spec_for_apply,
                                                    &catalog_for_apply,
                                                ) {
                                                    Ok(new_spec) => {
                                                        let sever = snapshot.sever_active;
                                                        let unseal = is_sealed;
                                                        draft.write().editing = false;
                                                        draft.write().sealed_by_editor = false;
                                                        draft.write().error = None;
                                                        on_reconfigure.call((app_id, new_spec, sever, unseal));
                                                    }
                                                    Err(err) => {
                                                        draft.write().error = Some(err);
                                                    }
                                                }
                                            },
                                            Check { size: "12px" }
                                            if is_sealed { "{t!(\"btn-apply-unseal\")}" } else { "{t!(\"btn-apply-live\")}" }
                                        }
                                    }
                                }
                            }

                            div { class: "kv-section",
                                div { class: "kv-section-title", "{t!(\"sec-process-runtime\")}" }
                                div { class: "kv-row",
                                    span { class: "kv-key", "{t!(\"col-status\")}" }
                                    Badge {
                                        class: if is_sealed {
                                            "badge-red"
                                        } else if is_running {
                                            "badge-green"
                                        } else {
                                            ""
                                        },
                                        variant: BadgeVariant::Secondary,
                                        if is_sealed && is_running {
                                            "{t!(\"status-running-sealed\")}"
                                        } else if is_running {
                                            "{t!(\"status-running\")}"
                                        } else {
                                            "{app.status.label()}"
                                        }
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
                                div { class: "kv-section-title", "{t!(\"sec-traffic\")}" }
                                div { class: "traffic-stat-grid",
                                    div { class: "traffic-stat-box",
                                        span { class: "traffic-stat-label", "{t!(\"stat-downloaded\")}" }
                                        span { class: "traffic-stat-val traffic-rx", "{rx_total}" }
                                        span { class: "traffic-stat-rate", "{rx_rate}" }
                                    }
                                    div { class: "traffic-stat-box",
                                        span { class: "traffic-stat-label", "{t!(\"stat-uploaded\")}" }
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

                            if !is_editing {
                                div { class: "kv-section",
                                    div { class: "kv-section-title", "{t!(\"sec-egress-dns\")}" }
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

                                // Read-only Split Routing Policy summary
                                if !app.spec.routes.is_empty() {
                                    div { class: "kv-section",
                                        div { class: "kv-stack-head",
                                            div { class: "kv-section-title", style: "margin-bottom: 0;",
                                                "{t!(\"sec-split-rules\")} ({app.spec.routes.iter().filter(|r| r.enabled).count()}/{app.spec.routes.len()})"
                                            }
                                        }
                                        div { class: "route-readonly-list",
                                            for rule in app.spec.routes.iter() {
                                                div {
                                                    key: "ro-rule-{rule.id}",
                                                    class: if rule.enabled { "route-ro-row" } else { "route-ro-row route-row-disabled" },
                                                    span { class: "route-kind-tag", "{rule.matcher.kind_badge()}" }
                                                    span { class: "mono", style: "font-size: 11.5px; flex: 1; overflow: hidden; text-overflow: ellipsis;",
                                                        "{rule.matcher.display_text()}"
                                                    }
                                                    Badge {
                                                        class: "{rule.action.css_class()}",
                                                        variant: BadgeVariant::Outline,
                                                        "{rule.action.short_badge()}"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            div { class: "kv-section",
                                div { class: "kv-section-title", "{t!(\"sec-launch-config\")}" }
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
                                onclick: move |_| {
                                    on_save_profile
                                        .call((default_profile_name.clone(), spec_save.clone()));
                                },
                                if is_warrant_saved {
                                    BookmarkCheck { size: "13px" }
                                    "{t!(\"btn-warrant-saved\")}"
                                } else {
                                    Bookmark { size: "13px" }
                                    "{t!(\"btn-save-warrant\")}"
                                }
                            }
                            if is_running {
                                Button {
                                    class: "pill-btn-destructive",
                                    variant: ButtonVariant::Destructive,
                                    size: ButtonSize::Sm,
                                    onclick: move |_| on_stop.call((app_id, false)),
                                    TruncheonIcon { size: 12 }
                                    "{t!(\"btn-stop\")}"
                                }
                                Button {
                                    class: "pill-btn-destructive",
                                    variant: ButtonVariant::Destructive,
                                    size: ButtonSize::Sm,
                                    onclick: move |_| on_stop.call((app_id, true)),
                                    "{t!(\"btn-kill\")}"
                                }
                            } else {
                                Button {
                                    class: "pill-btn-primary",
                                    variant: ButtonVariant::Primary,
                                    size: ButtonSize::Sm,
                                    onclick: move |_| on_relaunch.call(spec_relaunch.clone()),
                                    Play { size: "12px" }
                                    "{t!(\"btn-relaunch\")}"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
