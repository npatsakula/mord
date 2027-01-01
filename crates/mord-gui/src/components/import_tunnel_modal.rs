use dioxus::prelude::*;
use dioxus_icons::lucide::{FolderOpen, Plus, Terminal, X};
use mord_core::{
    ParsedTunnelConfig, SshAuthMethod, SshConfigHost, SshTunnelConfig, VpnProvider,
    current_os_username, parse_tunnel_conf,
};

use crate::brand_icons::VpnProviderIcon;
use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};
use crate::components::dialog::{Dialog, DialogDescription, DialogTitle};
use crate::components::input::Input;
use crate::components::label::Label;
use crate::components::separator::Separator;
use crate::components::switch::Switch;
use crate::components::tabs::{TabList, TabTrigger, Tabs};

#[derive(Store, Clone)]
struct ImportTunnelForm {
    mode: String, // "vpn_file" | "ssh"
    tunnel_name: String,
    picked_file_name: Option<String>,
    conf_text: String,
    username: String,
    password: String,
    // SSH fields
    ssh_host: String,
    ssh_port: String,
    ssh_user: String,
    ssh_auth_mode: String, // "agent" | "key_file" | "password"
    ssh_key_path: String,
    ssh_passphrase: String,
    ssh_password: String,
    ssh_proxy_jump: String,
    ssh_tofu: bool,
    load_error: Option<String>,
}

impl Default for ImportTunnelForm {
    fn default() -> Self {
        Self {
            mode: "vpn_file".to_string(),
            tunnel_name: String::new(),
            picked_file_name: None,
            conf_text: String::new(),
            username: String::new(),
            password: String::new(),
            ssh_host: String::new(),
            ssh_port: "22".to_string(),
            ssh_user: current_os_username(),
            ssh_auth_mode: "agent".to_string(),
            ssh_key_path: "~/.ssh/id_ed25519".to_string(),
            ssh_passphrase: String::new(),
            ssh_password: String::new(),
            ssh_proxy_jump: String::new(),
            ssh_tofu: true,
            load_error: None,
        }
    }
}

#[store]
impl<Lens> Store<ImportTunnelForm, Lens> {
    fn reset(&mut self) {
        self.mode().set("vpn_file".to_string());
        self.tunnel_name().set(String::new());
        self.picked_file_name().set(None);
        self.conf_text().set(String::new());
        self.username().set(String::new());
        self.password().set(String::new());
        self.ssh_host().set(String::new());
        self.ssh_port().set("22".to_string());
        self.ssh_user().set(current_os_username());
        self.ssh_auth_mode().set("agent".to_string());
        self.ssh_key_path().set("~/.ssh/id_ed25519".to_string());
        self.ssh_passphrase().set(String::new());
        self.ssh_password().set(String::new());
        self.ssh_proxy_jump().set(String::new());
        self.ssh_tofu().set(true);
        self.load_error().set(None);
    }

    fn apply_ssh_config_host(&mut self, host: &SshConfigHost) {
        self.tunnel_name().set(host.alias.clone());
        self.ssh_host().set(host.host_name.clone());
        self.ssh_port().set(host.port.to_string());
        if let Some(ref u) = host.user {
            self.ssh_user().set(u.clone());
        }
        if let Some(ref key) = host.identity_file {
            self.ssh_auth_mode().set("key_file".to_string());
            self.ssh_key_path().set(key.clone());
        } else {
            self.ssh_auth_mode().set("agent".to_string());
        }
        self.ssh_proxy_jump()
            .set(host.proxy_jump.clone().unwrap_or_default());
        self.load_error().set(None);
    }
}

/// Modal dialog for importing a Mord-managed tunnel:
/// - AmneziaWG / WireGuard (`.conf`) or OpenVPN (`.ovpn`) scoped VPN tunnel
/// - Pure-Rust SSH dynamic tunnel (`russh`) with `~/.ssh/config` import, `ssh-agent`, key file,
///   password auth, and `ProxyJump` bastion chaining (zero root required).
#[component]
pub fn ImportTunnelModal(
    open: ReadSignal<bool>,
    #[props(default)] ssh_hosts: Vec<SshConfigHost>,
    #[props(default)] initial_mode: Option<String>,
    on_close: EventHandler<()>,
    on_import: EventHandler<(String, String, Option<String>, Option<String>)>,
    on_import_ssh: EventHandler<(String, SshTunnelConfig)>,
) -> Element {
    let mut form = use_store(move || {
        let mut f = ImportTunnelForm::default();
        if let Some(m) = initial_mode.clone() {
            f.mode = m;
        }
        f
    });
    let active_mode = form.mode()();

    let parsed_preview = {
        let raw = form.conf_text()();
        if raw.trim().is_empty() {
            None
        } else {
            Some(parse_tunnel_conf(&raw))
        }
    };

    let requires_auth = parsed_preview
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .is_some_and(ParsedTunnelConfig::requires_credentials);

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
                    DialogTitle { "Import Scoped Tunnel" }
                    DialogDescription {
                        "Add an AmneziaWG / WireGuard (.conf), OpenVPN (.ovpn), or pure-Rust SSH dynamic tunnel. System traffic and OS DNS stay untouched while caged apps route 100% through the tunnel."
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
                Tabs {
                    value: active_mode.clone(),
                    on_value_change: move |next: String| {
                        form.mode().set(next);
                        form.load_error().set(None);
                    },
                    TabList { class: "mord-tab-list-full",
                        TabTrigger { class: "mord-tab-trigger-primary", value: "vpn_file".to_string(), index: 0usize,
                            "VPN File (.conf / .ovpn)"
                        }
                        TabTrigger { class: "mord-tab-trigger-primary", value: "ssh".to_string(), index: 1usize,
                            Terminal { size: "13px" }
                            "SSH Tunnel (russh)"
                        }
                    }
                }

                if active_mode == "vpn_file" {
                    div { class: "field",
                        Label { html_for: "import-tun-name", "Tunnel Name" }
                        Input {
                            id: "import-tun-name",
                            r#type: "text",
                            placeholder: "e.g. Work Amnezia, Prod WireGuard, Corp OpenVPN",
                            value: "{form.tunnel_name()}",
                            oninput: move |e: FormEvent| form.tunnel_name().set(e.value()),
                        }
                    }

                    div { class: "field",
                        Label { html_for: "import-tun-file", "Configuration File (.conf / .ovpn)" }
                        label {
                            class: "file-picker-bar",
                            r#for: "import-tun-file",
                            input {
                                id: "import-tun-file",
                                class: "file-picker-hidden-input",
                                r#type: "file",
                                accept: ".conf,.ovpn,.txt,.wg",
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
                                        div { class: "file-picker-hint", "Click to pick a different .conf or .ovpn file" }
                                    } else {
                                        div { class: "file-picker-name", "Choose AmneziaWG / WireGuard (.conf) or OpenVPN (.ovpn)…" }
                                        div { class: "file-picker-hint", "Opens Finder / system file picker, or paste below" }
                                    }
                                }
                            }
                            span { class: "file-picker-pill", "Browse…" }
                        }
                    }

                    div { class: "field",
                        Label { html_for: "import-tun-conf", "Configuration (.conf / .ovpn)" }
                        textarea {
                            id: "import-tun-conf",
                            class: "conf-textarea",
                            rows: "7",
                            placeholder: "[Interface]\nPrivateKey = ...\nAddress = 10.8.1.2/32\n\n— or OpenVPN .ovpn —\nclient / remote vpn.corp.example 1194 / <ca>...</ca>",
                            value: "{form.conf_text()}",
                            oninput: move |e: FormEvent| {
                                form.conf_text().set(e.value());
                                form.load_error().set(None);
                            },
                        }
                    }

                    if requires_auth {
                        div { class: "kv-section",
                            div { class: "kv-section-title", "OpenVPN Credentials (`auth-user-pass`)" }
                            div { style: "display: grid; grid-template-columns: 1fr 1fr; gap: 10px;",
                                div { class: "field", style: "margin: 0;",
                                    Label { html_for: "import-ovpn-user", "Username" }
                                    Input {
                                        id: "import-ovpn-user",
                                        r#type: "text",
                                        placeholder: "corp-username",
                                        value: "{form.username()}",
                                        oninput: move |e: FormEvent| form.username().set(e.value()),
                                    }
                                }
                                div { class: "field", style: "margin: 0;",
                                    Label { html_for: "import-ovpn-pass", "Password" }
                                    Input {
                                        id: "import-ovpn-pass",
                                        r#type: "password",
                                        placeholder: "••••••••",
                                        value: "{form.password()}",
                                        oninput: move |e: FormEvent| form.password().set(e.value()),
                                    }
                                }
                            }
                        }
                    }

                    if let Some(ref preview) = parsed_preview {
                        match preview {
                            Ok(ParsedTunnelConfig::WireGuard(cfg)) => {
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
                            Ok(ParsedTunnelConfig::OpenVpn(ovpn)) => {
                                let prov = VpnProvider::OpenVpn;
                                let prov_cls = prov.css_class();
                                let ep = ovpn.primary_endpoint();
                                let certs = ovpn.inline_certs_summary();
                                let dns_str = if ovpn.static_dns.is_empty() {
                                    "Server-pushed on connect (scoped)".to_string()
                                } else {
                                    ovpn.static_dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                                };
                                rsx! {
                                    div { class: "kv-section",
                                        div { style: "display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 8px; flex-wrap: wrap;",
                                            span { class: "kv-section-title", style: "margin: 0;", "Detected Configuration" }
                                            Badge {
                                                class: "{prov_cls}",
                                                variant: BadgeVariant::Outline,
                                                VpnProviderIcon { provider: prov, size: 12 }
                                                "OpenVPN (TUN)"
                                            }
                                        }
                                        div { class: "kv-row",
                                            span { class: "kv-key", "Remote" }
                                            span { class: "kv-val mono", "{ep}" }
                                        }
                                        if let Some(ref cipher) = ovpn.cipher {
                                            div { class: "kv-row",
                                                span { class: "kv-key", "Cipher" }
                                                span { class: "kv-val mono", "{cipher}" }
                                            }
                                        }
                                        div { class: "kv-row",
                                            span { class: "kv-key", "Credentials & Keys" }
                                            span { class: "kv-val", "{certs}" }
                                        }
                                        div { class: "kv-row",
                                            span { class: "kv-key", "Scoped DNS" }
                                            span { class: "kv-val mono", "{dns_str}" }
                                        }
                                        div { class: "kv-row",
                                            span { class: "kv-key", "OS Routing Mode" }
                                            Badge {
                                                class: "badge-green",
                                                variant: BadgeVariant::Outline,
                                                if ovpn.redirect_gateway_present {
                                                    "Overrides redirect-gateway (--route-noexec)"
                                                } else {
                                                    "Scoped Only (--route-noexec)"
                                                }
                                            }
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
                } else {
                    // SSH Tunnel (pure-Rust russh) form
                    if !ssh_hosts.is_empty() {
                        div { class: "kv-section",
                            div { style: "display: flex; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 8px; flex-wrap: wrap;",
                                span { class: "kv-section-title", style: "margin: 0;", "Quick Import from ~/.ssh/config" }
                                span { style: "font-size: 11px; color: var(--text-secondary);", "Click a host to auto-fill, or enter details below" }
                            }
                            div { style: "display: flex; flex-wrap: wrap; gap: 6px;",
                                for host in ssh_hosts.iter().take(12).cloned() {
                                    {
                                        let label = host.alias.clone();
                                        let title = format!(
                                            "{}@{}:{}",
                                            host.user.as_deref().unwrap_or("user"),
                                            host.host_name,
                                            host.port
                                        );
                                        rsx! {
                                            Button {
                                                key: "ssh-host-{label}",
                                                class: "pill-btn",
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Sm,
                                                title: "{title}",
                                                onclick: move |_| form.apply_ssh_config_host(&host),
                                                Terminal { size: "11px" }
                                                "{label}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "field", style: "margin: 0;",
                        Label { html_for: "import-tun-name", "Tunnel Name" }
                        Input {
                            id: "import-tun-name",
                            r#type: "text",
                            placeholder: "e.g. Prod Bastion, EU Jump Box",
                            value: "{form.tunnel_name()}",
                            oninput: move |e: FormEvent| form.tunnel_name().set(e.value()),
                        }
                    }

                    div { style: "display: grid; grid-template-columns: 2fr 1fr; gap: 10px;",
                        div { class: "field", style: "margin: 0;",
                            Label { html_for: "import-ssh-host", "SSH Host" }
                            Input {
                                id: "import-ssh-host",
                                r#type: "text",
                                placeholder: "bastion.corp.example or 203.0.113.10",
                                value: "{form.ssh_host()}",
                                oninput: move |e: FormEvent| {
                                    form.ssh_host().set(e.value());
                                    form.load_error().set(None);
                                },
                            }
                        }
                        div { class: "field", style: "margin: 0;",
                            Label { html_for: "import-ssh-port", "Port" }
                            Input {
                                id: "import-ssh-port",
                                r#type: "text",
                                placeholder: "22",
                                value: "{form.ssh_port()}",
                                oninput: move |e: FormEvent| form.ssh_port().set(e.value()),
                            }
                        }
                    }

                    div { style: "display: grid; grid-template-columns: 1fr 2fr; gap: 10px;",
                        div { class: "field", style: "margin: 0;",
                            Label { html_for: "import-ssh-user", "Username" }
                            Input {
                                id: "import-ssh-user",
                                r#type: "text",
                                placeholder: "deploy",
                                value: "{form.ssh_user()}",
                                oninput: move |e: FormEvent| form.ssh_user().set(e.value()),
                            }
                        }
                        div { class: "field", style: "margin: 0;",
                            Label { html_for: "import-ssh-jump", "ProxyJump / Bastion (optional)" }
                            Input {
                                id: "import-ssh-jump",
                                r#type: "text",
                                placeholder: "user@jump.corp:22 or ~/.ssh/config alias",
                                value: "{form.ssh_proxy_jump()}",
                                oninput: move |e: FormEvent| form.ssh_proxy_jump().set(e.value()),
                            }
                        }
                    }

                    div { class: "field", style: "margin: 0;",
                        Label { html_for: "import-ssh-auth", "Authentication" }
                        Tabs {
                            value: form.ssh_auth_mode()(),
                            on_value_change: move |next: String| form.ssh_auth_mode().set(next),
                            TabList { class: "mord-tab-list",
                                TabTrigger { class: "mord-tab-trigger", value: "agent".to_string(), index: 0usize,
                                    "SSH Agent / Default Keys"
                                }
                                TabTrigger { class: "mord-tab-trigger", value: "key_file".to_string(), index: 1usize,
                                    "Private Key File"
                                }
                                TabTrigger { class: "mord-tab-trigger", value: "password".to_string(), index: 2usize,
                                    "Password"
                                }
                            }
                        }
                    }

                    if form.ssh_auth_mode()() == "agent" {
                        div { style: "font-size: 11.5px; color: var(--text-secondary); margin-top: -4px;",
                            "Uses your active ssh-agent ($SSH_AUTH_SOCK) or default keys (~/.ssh/id_ed25519, id_ecdsa, id_rsa) automatically."
                        }
                    } else if form.ssh_auth_mode()() == "key_file" {
                        div { style: "display: grid; grid-template-columns: 2fr 1fr; gap: 10px;",
                            div { class: "field", style: "margin: 0;",
                                Label { html_for: "import-ssh-key", "Private Key Path" }
                                Input {
                                    id: "import-ssh-key",
                                    r#type: "text",
                                    placeholder: "~/.ssh/id_ed25519",
                                    value: "{form.ssh_key_path()}",
                                    oninput: move |e: FormEvent| form.ssh_key_path().set(e.value()),
                                }
                            }
                            div { class: "field", style: "margin: 0;",
                                Label { html_for: "import-ssh-passphrase", "Passphrase (optional)" }
                                Input {
                                    id: "import-ssh-passphrase",
                                    r#type: "password",
                                    placeholder: "••••••••",
                                    value: "{form.ssh_passphrase()}",
                                    oninput: move |e: FormEvent| form.ssh_passphrase().set(e.value()),
                                }
                            }
                        }
                    } else if form.ssh_auth_mode()() == "password" {
                        div { class: "field", style: "margin: 0;",
                            Label { html_for: "import-ssh-password", "Password" }
                            Input {
                                id: "import-ssh-password",
                                r#type: "password",
                                placeholder: "••••••••",
                                value: "{form.ssh_password()}",
                                oninput: move |e: FormEvent| form.ssh_password().set(e.value()),
                            }
                        }
                    }

                    div { class: "kv-section", style: "padding: 10px 14px;",
                        div { style: "display: flex; align-items: center; justify-content: space-between; gap: 10px;",
                            div {
                                div { style: "font-size: 12.5px; font-weight: 600;", "Trust On First Use (known_hosts)" }
                                div { style: "font-size: 11.5px; color: var(--text-secondary);",
                                    "Learns new server keys into ~/.ssh/known_hosts while always blocking changed keys (MITM protection)."
                                }
                            }
                            Switch {
                                checked: form.ssh_tofu()(),
                                on_checked_change: move |v| form.ssh_tofu().set(v),
                            }
                        }
                        div { class: "kv-row", style: "margin-top: 8px; padding-top: 8px; padding-bottom: 0; border-top: 0.5px solid var(--border-hairline);",
                            span { class: "kv-key", "Engine" }
                            Badge { class: "badge-vpn-ssh", variant: BadgeVariant::Outline,
                                VpnProviderIcon { provider: VpnProvider::Ssh, size: 12 }
                                "Pure-Rust russh (Zero Root • Remote DNS)"
                            }
                        }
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
                        if name.is_empty() {
                            form.load_error().set(Some("Please enter a tunnel name.".into()));
                            return;
                        }
                        if form.mode()() == "ssh" {
                            let host = form.ssh_host()().trim().to_string();
                            let port: u16 = match form.ssh_port()().trim().parse() {
                                Ok(p) if p > 0 => p,
                                _ => {
                                    form.load_error().set(Some("Enter a valid SSH port (1–65535).".into()));
                                    return;
                                }
                            };
                            let username = form.ssh_user()().trim().to_string();
                            let auth = match form.ssh_auth_mode()().as_str() {
                                "key_file" => {
                                    let path = form.ssh_key_path()().trim().to_string();
                                    let pass = form.ssh_passphrase()();
                                    SshAuthMethod::KeyFile {
                                        path,
                                        passphrase: (!pass.is_empty()).then_some(pass),
                                    }
                                }
                                "password" => {
                                    let password = form.ssh_password()();
                                    if password.is_empty() {
                                        form.load_error().set(Some("Enter an SSH password.".into()));
                                        return;
                                    }
                                    SshAuthMethod::Password { password }
                                }
                                _ => SshAuthMethod::Agent,
                            };
                            let jump = form.ssh_proxy_jump()().trim().to_string();
                            let cfg = SshTunnelConfig {
                                host,
                                port,
                                username,
                                auth,
                                proxy_jump: (!jump.is_empty()).then_some(jump),
                                trust_on_first_use: form.ssh_tofu()(),
                                keepalive_secs: 15,
                            };
                            if let Err(e) = cfg.validate() {
                                form.load_error().set(Some(e.to_string()));
                                return;
                            }
                            form.load_error().set(None);
                            on_import_ssh.call((name, cfg));
                            form.reset();
                            return;
                        }

                        let raw = form.conf_text()();
                        match parse_tunnel_conf(&raw) {
                            Ok(parsed) => {
                                let user = form.username()().trim().to_string();
                                let pass = form.password()();
                                if parsed.requires_credentials() && (user.is_empty() || pass.is_empty()) {
                                    form.load_error().set(Some(
                                        "This OpenVPN profile uses `auth-user-pass` — please enter username and password.".into(),
                                    ));
                                    return;
                                }
                                form.load_error().set(None);
                                on_import.call((
                                    name,
                                    raw,
                                    (!user.is_empty()).then_some(user),
                                    (!pass.is_empty()).then_some(pass),
                                ));
                                form.reset();
                            }
                            Err(e) => {
                                form.load_error().set(Some(format!("Invalid config: {e}")));
                            }
                        }
                    },
                    Plus { size: "13px" }
                    if active_mode == "ssh" {
                        "Add SSH Tunnel"
                    } else {
                        "Import Scoped Tunnel"
                    }
                }
            }
        }
    }
}
