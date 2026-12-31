use std::net::IpAddr;

use dioxus::prelude::*;
use dioxus_icons::lucide::{Check, X};
use mord_core::{DnsConfig, VpnProvider};
use uuid::Uuid;

use crate::brand_icons::VpnProviderIcon;
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::dialog::{Dialog, DialogDescription, DialogTitle};
use crate::components::input::Input;
use crate::components::label::Label;
use crate::components::separator::Separator;
use crate::components::tabs::{TabList, TabTrigger, Tabs};

/// Draft payload passed when configuring an unconfigured interface or editing/renaming
/// an existing configured connection or scoped tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDraft {
    pub existing_id: Option<Uuid>,
    pub is_scoped_tunnel: bool,
    pub interface: String,
    pub initial_name: String,
    pub initial_dns: DnsConfig,
    pub vpn_provider: Option<VpnProvider>,
    pub detected_dns: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedConnectionForm {
    pub existing_id: Option<Uuid>,
    pub is_scoped_tunnel: bool,
    pub name: String,
    pub interface: String,
    pub default_dns: DnsConfig,
    pub vpn_provider: Option<VpnProvider>,
}

#[derive(Store, Clone, Default)]
struct ConnectionFormState {
    conn_name: String,
    dns_mode: String,
    custom_dns_ips: String,
    custom_dns_domains: String,
    form_error: Option<String>,
}

#[store]
impl<Lens> Store<ConnectionFormState, Lens> {
    fn load_draft(&mut self, d: &ConnectionDraft) {
        self.conn_name().set(d.initial_name.clone());
        self.form_error().set(None);
        match &d.initial_dns {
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
}

/// Modal dialog to name and configure a raw OS network interface (or edit/rename an
/// existing configured connection / scoped tunnel).
#[component]
pub fn ConfigureConnectionModal(
    draft: ReadSignal<Option<ConnectionDraft>>,
    on_close: EventHandler<()>,
    on_save: EventHandler<SavedConnectionForm>,
) -> Element {
    let mut form = use_store(|| ConnectionFormState {
        dns_mode: "auto".to_string(),
        ..Default::default()
    });

    use_effect(move || {
        if let Some(d) = draft() {
            form.load_draft(&d);
        }
    });

    let current = draft();
    let is_open = current.is_some();

    let title = match &current {
        Some(d) if d.is_scoped_tunnel => "Rename Scoped Tunnel",
        Some(d) if d.existing_id.is_some() => "Edit Configured Connection",
        _ => "Configure & Name Connection",
    };
    let subtitle = match &current {
        Some(d) if d.is_scoped_tunnel => {
            "Choose a clear human-readable name shown everywhere apps are caged on this tunnel."
        }
        _ => {
            "Give this interface a memorable name so you can select it cleanly when caging apps."
        }
    };

    rsx! {
        Dialog {
            class: "mord-launcher-dialog",
            open: is_open,
            on_open_change: move |next| {
                if !next {
                    on_close.call(());
                }
            },

            if let Some(d) = current {
                {
                    let draft_for_submit = d.clone();
                    let detected_dns_text = d
                        .detected_dns
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    rsx! {
                        div { class: "mord-dialog-head",
                            div {
                                DialogTitle { "{title}" }
                                DialogDescription { "{subtitle}" }
                            }
                            Button {
                                variant: ButtonVariant::Ghost,
                                size: ButtonSize::IconSm,
                                r#type: "button",
                                aria_label: "Close",
                                onclick: move |_| on_close.call(()),
                                X { size: "15px" }
                            }
                        }

                        Separator { class: "mord-sep-flush" }

                        form {
                            style: "display: flex; flex-direction: column; flex: 1; min-height: 0;",
                            onsubmit: move |e: Event<FormData>| {
                                e.prevent_default();
                                let clean_name = form.conn_name()().trim().to_string();
                                if clean_name.is_empty() {
                                    form.form_error().set(Some(
                                        "Enter a human-readable connection name (e.g. Home Wi-Fi, Work VPN).".into(),
                                    ));
                                    return;
                                }
                                let default_dns = if draft_for_submit.is_scoped_tunnel {
                                    draft_for_submit.initial_dns.clone()
                                } else {
                                    match form.dns_mode()().as_str() {
                                        "auto" => DnsConfig::InterfaceDefault,
                                        "system" => DnsConfig::SystemDefault,
                                        _ => {
                                            let servers: Result<Vec<IpAddr>, _> = form
                                                .custom_dns_ips()()
                                                .split(',')
                                                .map(str::trim)
                                                .filter(|s| !s.is_empty())
                                                .map(|s| s.parse::<IpAddr>())
                                                .collect();
                                            let servers = match servers {
                                                Ok(v) if !v.is_empty() => v,
                                                _ => {
                                                    form.form_error().set(Some(
                                                        "Enter valid comma-separated DNS IPs (e.g. 10.8.0.1, 1.1.1.1).".into(),
                                                    ));
                                                    return;
                                                }
                                            };
                                            let search_domains = form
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
                                    }
                                };
                                form.form_error().set(None);
                                on_save.call(SavedConnectionForm {
                                    existing_id: draft_for_submit.existing_id,
                                    is_scoped_tunnel: draft_for_submit.is_scoped_tunnel,
                                    name: clean_name,
                                    interface: draft_for_submit.interface.clone(),
                                    default_dns,
                                    vpn_provider: draft_for_submit.vpn_provider,
                                });
                            },

                            div { class: "mord-dialog-body",
                                if let Some(err) = form.form_error()() {
                                    div { class: "error-banner", "{err}" }
                                }

                                if !d.interface.is_empty() {
                                    div { class: "kv-section",
                                        div { class: "kv-row",
                                            span { class: "kv-key", "OS Interface" }
                                            div { style: "display: inline-flex; align-items: center; gap: 6px;",
                                                if let Some(prov) = d.vpn_provider {
                                                    Badge {
                                                        class: "{prov.css_class()}",
                                                        variant: BadgeVariant::Outline,
                                                        VpnProviderIcon { provider: prov, size: 12 }
                                                        "{prov.display_name()}"
                                                    }
                                                }
                                                Badge {
                                                    class: "badge-nic",
                                                    variant: BadgeVariant::Outline,
                                                    span { class: "mono", "{d.interface}" }
                                                }
                                            }
                                        }
                                    }
                                }

                                div { class: "field",
                                    Label { html_for: "conn-name-input", "Display Name" }
                                    Input {
                                        id: "conn-name-input",
                                        r#type: "text",
                                        placeholder: "e.g. Home Wi-Fi, Work Amnezia, Office Ethernet",
                                        value: "{form.conn_name()}",
                                        oninput: move |e: FormEvent| form.conn_name().set(e.value()),
                                    }
                                    div { class: "muted", style: "font-size: 11.5px;",
                                        "Mord displays this name everywhere. The raw OS interface name is only appended if two configured connections share the same name."
                                    }
                                }

                                if !d.is_scoped_tunnel {
                                    div { class: "field",
                                        div { class: "field-head",
                                            Label { html_for: "conn-custom-dns", "Default DNS Policy" }
                                            Tabs {
                                                value: Some(form.dns_mode()()),
                                                on_value_change: move |v| form.dns_mode().set(v),
                                                horizontal: true,
                                                TabList {
                                                    TabTrigger { value: "auto".to_string(), index: 0usize, "Interface DNS" }
                                                    TabTrigger { value: "custom".to_string(), index: 1usize, "Custom" }
                                                    TabTrigger { value: "system".to_string(), index: 2usize, "System" }
                                                }
                                            }
                                        }
                                        if form.dns_mode()() == "auto" {
                                            div { class: "kv-section", style: "padding: 8px 12px; font-size: 12px;",
                                                if detected_dns_text.is_empty() {
                                                    span { class: "muted",
                                                        "Uses DNS advertised by this interface (or encrypted DoH fallback when blocked)."
                                                    }
                                                } else {
                                                    span { "Detected interface DNS: " }
                                                    span { class: "mono", style: "color: var(--sys-blue-text);", "{detected_dns_text}" }
                                                }
                                            }
                                        } else if form.dns_mode()() == "custom" {
                                            div { style: "display: grid; grid-template-columns: 1fr 1fr; gap: 8px;",
                                                Input {
                                                    id: "conn-custom-dns",
                                                    class: "mono",
                                                    r#type: "text",
                                                    placeholder: "DNS IPs (e.g. 10.8.0.1, 1.1.1.1)",
                                                    value: "{form.custom_dns_ips()}",
                                                    oninput: move |e: FormEvent| form.custom_dns_ips().set(e.value()),
                                                }
                                                Input {
                                                    class: "mono",
                                                    r#type: "text",
                                                    placeholder: "Search domains (optional)",
                                                    value: "{form.custom_dns_domains()}",
                                                    oninput: move |e: FormEvent| form.custom_dns_domains().set(e.value()),
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            Separator { class: "mord-sep-flush" }

                            div { class: "mord-dialog-foot",
                                span { class: "muted", style: "font-size: 11.5px;",
                                    "Saved to Mord connections config"
                                }
                                div { style: "display: flex; gap: 8px;",
                                    Button {
                                        class: "pill-btn",
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Sm,
                                        r#type: "button",
                                        onclick: move |_| on_close.call(()),
                                        "Cancel"
                                    }
                                    Button {
                                        class: "pill-btn-primary",
                                        variant: ButtonVariant::Primary,
                                        size: ButtonSize::Sm,
                                        r#type: "submit",
                                        Check { size: "13px" }
                                        if d.existing_id.is_some() { "Save Changes" } else { "Save Connection" }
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
