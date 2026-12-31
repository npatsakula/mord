use dioxus::prelude::*;
use dioxus_icons::lucide::{FolderOpen, Plus, X};
use mord_core::parse_wg_conf;

use crate::brand_icons::VpnProviderIcon;
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::dialog::{Dialog, DialogDescription, DialogTitle};
use crate::components::input::Input;
use crate::components::label::Label;
use crate::components::separator::Separator;

#[derive(Store, Clone, Default)]
struct ImportTunnelForm {
    tunnel_name: String,
    picked_file_name: Option<String>,
    conf_text: String,
    load_error: Option<String>,
}

#[store]
impl<Lens> Store<ImportTunnelForm, Lens> {
    fn reset(&mut self) {
        self.tunnel_name().set(String::new());
        self.picked_file_name().set(None);
        self.conf_text().set(String::new());
        self.load_error().set(None);
    }
}

/// Modal dialog for importing an AmneziaWG or WireGuard `.conf` file as a
/// Mord-managed **scoped tunnel** (`-ifscope` on macOS / dedicated routing table on Linux).
#[component]
pub fn ImportTunnelModal(
    open: ReadSignal<bool>,
    on_close: EventHandler<()>,
    on_import: EventHandler<(String, String)>,
) -> Element {
    let mut form = use_store(ImportTunnelForm::default);

    let parsed_preview = {
        let raw = form.conf_text()();
        if raw.trim().is_empty() {
            None
        } else {
            Some(parse_wg_conf(&raw))
        }
    };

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
                    DialogTitle { "Import Scoped AmneziaWG / WireGuard Tunnel" }
                    DialogDescription {
                        "Mord brings this tunnel up strictly `-ifscope`: your system traffic and DNS stay untouched while caged apps route 100% through the tunnel."
                    }
                }
                Button {
                    variant: ButtonVariant::Ghost,
                    size: ButtonSize::Icon,
                    aria_label: "Close",
                    onclick: move |_| on_close.call(()),
                    X { size: "15px" }
                }
            }

            Separator { class: "mord-sep-flush" }

            div { class: "mord-dialog-body",
                div { class: "field",
                    Label { html_for: "import-tun-name", "Tunnel Name" }
                    Input {
                        id: "import-tun-name",
                        r#type: "text",
                        placeholder: "e.g. Work Amnezia, Prod WireGuard",
                        value: "{form.tunnel_name()}",
                        oninput: move |e: FormEvent| form.tunnel_name().set(e.value()),
                    }
                }

                div { class: "field",
                    Label { html_for: "import-tun-file", "Configuration File (.conf)" }
                    label {
                        class: "file-picker-bar",
                        r#for: "import-tun-file",
                        input {
                            id: "import-tun-file",
                            class: "file-picker-hidden-input",
                            r#type: "file",
                            accept: ".conf,.txt,.wg",
                            onchange: move |evt: FormEvent| async move {
                                let files = evt.files();
                                if let Some(file) = files.into_iter().next() {
                                    let fname = file.name();
                                    match file.read_string().await {
                                        Ok(contents) => {
                                            if form.tunnel_name()().trim().is_empty()
                                                && let Some(stem) = std::path::Path::new(&fname)
                                                    .file_stem()
                                                    .and_then(|s| s.to_str())
                                            {
                                                form.tunnel_name().set(stem.to_string());
                                            }
                                            form.picked_file_name().set(Some(fname));
                                            form.conf_text().set(contents);
                                            form.load_error().set(None);
                                        }
                                        Err(e) => {
                                            form.load_error().set(Some(format!("Could not read `{fname}`: {e}")));
                                        }
                                    }
                                }
                            },
                        }
                        div { class: "file-picker-left",
                            div { class: "file-picker-icon", FolderOpen { size: "15px" } }
                            div { style: "min-width: 0;",
                                if let Some(ref fname) = form.picked_file_name()() {
                                    div { class: "file-picker-name mono", "{fname}" }
                                    div { class: "file-picker-hint", "Click to pick a different .conf file" }
                                } else {
                                    div { class: "file-picker-name", "Choose AmneziaWG / WireGuard .conf file…" }
                                    div { class: "file-picker-hint", "Opens Finder / system file picker, or paste below" }
                                }
                            }
                        }
                        span { class: "file-picker-pill", "Browse…" }
                    }
                }

                div { class: "field",
                    Label { html_for: "import-tun-conf", "WireGuard / AmneziaWG Configuration (.conf)" }
                    textarea {
                        id: "import-tun-conf",
                        class: "conf-textarea",
                        rows: "8",
                        placeholder: "[Interface]\nPrivateKey = ...\nAddress = 10.8.1.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = ...\n\n[Peer]\nPublicKey = ...\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0",
                        value: "{form.conf_text()}",
                        oninput: move |e: FormEvent| {
                            form.conf_text().set(e.value());
                            form.load_error().set(None);
                        },
                    }
                }

                if let Some(ref preview) = parsed_preview {
                    match preview {
                        Ok(cfg) => {
                            let prov = cfg.provider();
                            let prov_cls = prov.css_class();
                            let addr_str = cfg.addresses.join(", ");
                            let dns_str = if cfg.dns.is_empty() {
                                "None (system / custom)".to_string()
                            } else {
                                cfg.dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                            };
                            let obf = cfg.obfuscation_summary();
                            let obf_detail = cfg.obfuscation_detail();
                            rsx! {
                                div { class: "kv-section",
                                    div { style: "display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 8px; flex-wrap: wrap;",
                                        span { class: "kv-section-title", style: "margin: 0;", "Detected Configuration" }
                                        Badge {
                                            class: "{prov_cls}",
                                            variant: BadgeVariant::Outline,
                                            VpnProviderIcon { provider: prov, size: 12 }
                                            if let Some(o) = obf {
                                                "{o}"
                                            } else {
                                                "{prov.display_name()}"
                                            }
                                        }
                                    }
                                    if let Some(detail) = obf_detail {
                                        div { class: "kv-row",
                                            span { class: "kv-key", "Obfuscation" }
                                            span { class: "kv-val", "{detail}" }
                                        }
                                    }
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Endpoint" }
                                        span { class: "kv-val mono", "{cfg.peer_endpoint}" }
                                    }
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Tunnel Address" }
                                        span { class: "kv-val mono", "{addr_str}" }
                                    }
                                    div { class: "kv-row",
                                        span { class: "kv-key", "Scoped DNS" }
                                        span { class: "kv-val mono", "{dns_str}" }
                                    }
                                    div { class: "kv-row",
                                        span { class: "kv-key", "OS Routing Mode" }
                                        Badge { class: "badge-green", variant: BadgeVariant::Outline, "Scoped Only (-ifscope)" }
                                    }
                                }
                            }
                        }
                        Err(e) => rsx! {
                            div { class: "callout-box", style: "color: var(--sys-red); margin-top: 0;",
                                "Parse error: {e}"
                            }
                        },
                    }
                }

                if let Some(ref err) = form.load_error()() {
                    div { class: "callout-box", style: "color: var(--sys-red); margin-top: 0;",
                        "{err}"
                    }
                }
            }

            Separator { class: "mord-sep-flush" }

            div { class: "mord-dialog-foot",
                Button {
                    class: "pill-btn",
                    variant: ButtonVariant::Ghost,
                    size: ButtonSize::Sm,
                    onclick: move |_| on_close.call(()),
                    "Cancel"
                }
                Button {
                    class: "pill-btn-primary",
                    variant: ButtonVariant::Primary,
                    size: ButtonSize::Sm,
                    onclick: move |_| {
                        let name = form.tunnel_name()().trim().to_string();
                        let raw = form.conf_text()();
                        if name.is_empty() {
                            form.load_error().set(Some("Please enter a tunnel name.".into()));
                            return;
                        }
                        if let Err(e) = parse_wg_conf(&raw) {
                            form.load_error().set(Some(format!("Invalid .conf: {e}")));
                            return;
                        }
                        form.load_error().set(None);
                        on_import.call((name, raw));
                        form.reset();
                    },
                    Plus { size: "13px" }
                    "Import Scoped Tunnel"
                }
            }
        }
    }
}
