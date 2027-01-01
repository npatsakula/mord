use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{Download, RefreshCw};
use mord_core::{
    EngineHealth, LogEntry, VpnProvider, detect_openvpn_binary_with_source,
    detect_wg_binary_with_source, openvpn_install_hint, system_log_info,
};

use crate::components::badge::{Badge, BadgeVariant};
use crate::components::button::{Button, ButtonSize, ButtonVariant};

#[component]
pub fn EngineView(
    health: EngineHealth,
    logs: Vec<LogEntry>,
    on_recheck: EventHandler<()>,
    #[props(default)] on_provision_helper: EventHandler<()>,
) -> Element {
    let sys_log = system_log_info("gui");
    let wg_helper = detect_wg_binary_with_source(VpnProvider::Amnezia);
    let ovpn_helper = detect_openvpn_binary_with_source();
    let is_macos = cfg!(target_os = "macos");
    let in_applications = is_macos
        && std::env::current_exe()
            .ok()
            .is_some_and(|p| p.starts_with("/Applications/"));

    rsx! {
        div { style: "display: flex; flex-direction: column; gap: 16px;",
            div { class: "panel",
                div { class: "panel-header",
                    span { class: "panel-title", "{t!(\"sec-engine-status\")}" }
                    Button {
                        class: "pill-btn",
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Sm,
                        onclick: move |_| on_recheck.call(()),
                        RefreshCw { size: "12px" }
                        "{t!(\"btn-recheck-engine\")}"
                    }
                }
                div { class: "engine-kv-body",
                    div { class: "kv-row",
                        span { class: "kv-key", "Platform" }
                        span { class: "kv-val mono", "{health.platform}" }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "Active Engine" }
                        span { class: "kv-val mono", "{health.engine_name}" }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "Enforcement Mode" }
                        Badge {
                            class: "badge-green",
                            variant: BadgeVariant::Outline,
                            if health.connected { "Kernel Mode (Full OS)" } else { "Bridge Mode (Active)" }
                        }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "VPN DNS & DoH Guard" }
                        Badge { class: "badge-green", variant: BadgeVariant::Outline, "Active" }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "WireGuard / AmneziaWG Helper" }
                        div { style: "display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end;",
                            Badge {
                                class: if wg_helper.available { "badge-green" } else { "badge-amber" },
                                variant: BadgeVariant::Outline,
                                "{wg_helper.binary_name} • {wg_helper.source.label()}"
                            }
                            if !wg_helper.available {
                                Button {
                                    class: "pill-btn-primary",
                                    variant: ButtonVariant::Primary,
                                    size: ButtonSize::Sm,
                                    onclick: move |_| on_provision_helper.call(()),
                                    Download { size: "12px" }
                                    "Download Helper"
                                }
                            }
                        }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "Helper Path" }
                        span { class: "kv-val mono", style: "font-size: 11px;",
                            if let Some(ref p) = wg_helper.path {
                                "{p.display()}"
                            } else {
                                "{wg_helper.managed_dir.display()} (auto-downloads on first tunnel)"
                            }
                        }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "OpenVPN Helper" }
                        div { style: "display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end;",
                            Badge {
                                class: if ovpn_helper.available { "badge-green" } else { "badge-nic" },
                                variant: BadgeVariant::Outline,
                                if let Some(ref p) = ovpn_helper.path {
                                    "openvpn • {ovpn_helper.source.label()} ({p.display()})"
                                } else {
                                    "Not installed — {openvpn_install_hint()}"
                                }
                            }
                        }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "System Logging" }
                        Badge { class: "badge-nic", variant: BadgeVariant::Outline, "{sys_log.backend}" }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "Log Stream Cmd" }
                        span { class: "kv-val mono", style: "font-size: 11px;", "{sys_log.inspect_command}" }
                    }
                    div { class: "kv-row",
                        span { class: "kv-key", "Detail" }
                        span { class: "kv-val", "{health.detail}" }
                    }
                }
            }

            // Clear, actionable Installation & Enforcement Tiers guide
            div { class: "panel",
                div { class: "panel-header",
                    span { class: "panel-title", "{t!(\"sec-install-modes\")}" }
                    if is_macos {
                        Badge {
                            class: if in_applications { "badge-green" } else { "badge-amber" },
                            variant: BadgeVariant::Outline,
                            if in_applications { "Installed in /Applications" } else { "Running outside /Applications" }
                        }
                    }
                }
                div { class: "install-guide-grid",
                    div { class: "install-tier-card active-tier",
                        div { class: "install-tier-head",
                            span { class: "install-tier-title", "1. Interface Bridge Mode" }
                            Badge { class: "badge-green", variant: BadgeVariant::Secondary, "Active Now" }
                        }
                        p { class: "install-tier-desc",
                            "Already working out of the box — no root, Xcode, or reboot required. Every caged app gets its own local HTTP+SOCKS5 bridge pinned directly to your chosen interface via IP_BOUND_IF / SO_BINDTODEVICE, with Scoped DNS, encrypted DoH fallback, and Moon Door leak protection."
                        }
                        if is_macos {
                            div { class: "install-steps",
                                div { "• Drag Mord.app from the DMG into /Applications." }
                                div { "• Optional CLI symlink: "
                                    code { class: "mono", "ln -sf /Applications/Mord.app/Contents/Helpers/mord /usr/local/bin/mord" }
                                }
                            }
                        }
                    }

                    div { class: "install-tier-card",
                        div { class: "install-tier-head",
                            span { class: "install-tier-title",
                                if is_macos { "2. Kernel Extension Mode (Optional)" } else { "2. Linux mordd Daemon (Optional)" }
                            }
                            Badge {
                                class: if health.connected { "badge-green" } else { "badge-nic" },
                                variant: BadgeVariant::Secondary,
                                if health.connected { "Connected" } else { "Optional" }
                            }
                        }
                        if is_macos {
                            p { class: "install-tier-desc",
                                "Only needed to transparently intercept native macOS binaries that ignore HTTP/SOCKS5 proxy settings. Apple requires a paid Developer ID certificate with the Network Extension entitlement:"
                            }
                            div { class: "install-steps",
                                div { "1. Install Mord.app into /Applications." }
                                div { "2. Open macos/MordNetworkExtension in Xcode and sign with your Apple Developer ID." }
                                div { "3. Approve the System Extension in System Settings → Privacy & Security, then click Re-check Engine." }
                            }
                        } else {
                            p { class: "install-tier-desc",
                                "Enforces cgroup v2 + nftables policy routing and mount-namespace /etc/resolv.conf isolation for every binary (including apps that ignore proxy settings):"
                            }
                            div { class: "install-steps",
                                div { "• Run the bundled installer: "
                                    code { class: "mono", "sudo ./install.sh" }
                                }
                                div { "• Verify daemon status: "
                                    code { class: "mono", "systemctl status mordd" }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "panel",
                div { class: "panel-header",
                    span { class: "panel-title", "Engine & Launcher Event Log" }
                    span { class: "muted mono", style: "font-size: 11px;", "{logs.len()} entries" }
                }
                div { style: "padding: 12px;",
                    div { class: "log-box",
                        for entry in logs.iter().rev() {
                            {
                                let ts = entry.timestamp.format("%H:%M:%S").to_string();
                                rsx! {
                                    div { class: "log-line",
                                        span { class: "muted", "{ts}" }
                                        span { class: "log-level-{entry.level}", "[{entry.level}]" }
                                        span { class: "muted", "{entry.source}:" }
                                        span { "{entry.message}" }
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
