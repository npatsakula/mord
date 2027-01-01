use dioxus::prelude::*;
use mord_core::VpnProvider;

/// Bespoke **Mord (Eyrie / Sky Cells)** brand crest:
/// A geometric bastion shield combining three vertical Sky-Cell cage bars
/// with a subtle Vale crescent moon at the crown.
#[component]
pub fn MordCrestIcon(#[props(default = 18)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.75",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            // Vale crescent moon at crown (matches macOS Mord.icns)
            path {
                d: "M13.6 3.9a2.5 2.5 0 0 1-2.8-2.8 2.65 2.65 0 1 0 3.7 3.7c-.3-.2-.6-.5-.9-.9Z",
                fill: "currentColor",
                stroke: "none",
            }
            // Outer Eyrie bastion shield
            path { d: "M12 6.8C10.1 6.8 8.7 5.7 7.6 5.2L4.5 6.4V12.2C4.5 16.7 7.7 20.1 12 21.6C16.3 20.1 19.5 16.7 19.5 12.2V6.4L16.4 5.2C15.3 5.7 13.9 6.8 12 6.8Z" }
            // Sky-Cell vertical bars
            line { x1: "9.2", y1: "8.8", x2: "9.2", y2: "16.8" }
            line { x1: "12", y1: "8.2", x2: "12", y2: "17.9" }
            line { x1: "14.8", y1: "8.8", x2: "14.8", y2: "16.8" }
            // Horizontal lock rail
            line { x1: "7.5", y1: "12.4", x2: "16.5", y2: "12.4" }
        }
    }
}

/// **Iron Keyring** icon: Mord's heavy dungeon keyring with two forged cell keys (used for Connections / Cell Keys).
#[component]
pub fn IronKeyringIcon(#[props(default = 16)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            // Heavy forged ring
            circle { cx: "12", cy: "6.5", r: "3.5" }
            // Left hanging cell key
            line { x1: "9.8", y1: "9.2", x2: "7", y2: "19" }
            line { x1: "7.8", y1: "16.2", x2: "5.3", y2: "15.5" }
            line { x1: "7.2", y1: "18.2", x2: "5.1", y2: "17.6" }
            // Right hanging cell key
            line { x1: "14.2", y1: "9.2", x2: "17", y2: "19.5" }
            line { x1: "16.2", y1: "16.5", x2: "18.7", y2: "15.8" }
            line { x1: "16.8", y1: "18.6", x2: "19", y2: "18" }
        }
    }
}

/// **Mord's Truncheon (Club)** icon: studded dungeon club for stopping / force-killing prisoners.
#[component]
pub fn TruncheonIcon(#[props(default = 13)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.9",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            path { d: "M4.5 19.5l3.2-3.2" }
            path { d: "M7.2 15.8l8.8-11.2a2.7 2.7 0 0 1 4 3.6L9.4 17.8a1.4 1.4 0 0 1-2.2-2Z" }
            circle { cx: "16.5", cy: "7.5", r: "0.7", fill: "currentColor" }
            circle { cx: "14", cy: "10.5", r: "0.7", fill: "currentColor" }
        }
    }
}

/// **Moon Door (Kill-Switch)** icon: crescent moon suspended over the sheer Eyrie drop.
#[component]
pub fn MoonDoorIcon(#[props(default = 14)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "2",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            // Crescent moon
            path { d: "M16.5 13.5A5.8 5.8 0 0 1 10.5 4.8a6 6 0 1 0 8.2 8.2c-.7.3-1.4.5-2.2.5Z" }
            // Moon Door arch threshold below
            path { d: "M5 20h14" }
            path { d: "M9 20v-2.2a3 3 0 0 1 6 0V20" }
        }
    }
}

/// Refined architectural Sky-Cell emblem for the empty dashboard state.
#[component]
pub fn SkyCellEmblem(#[props(default = 46)] size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 48 48",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.5",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            // Outer rounded bastion frame
            rect { x: "6", y: "6", width: "36", height: "36", rx: "11", stroke_opacity: "0.35" }
            // Eyrie arch
            path { d: "M14 34V21a10 10 0 0 1 20 0v13", stroke_opacity: "0.75" }
            // Three Sky-Cell bars
            line { x1: "19", y1: "15", x2: "19", y2: "34", stroke_opacity: "0.55" }
            line { x1: "24", y1: "11.5", x2: "24", y2: "34", stroke_opacity: "0.7" }
            line { x1: "29", y1: "15", x2: "29", y2: "34", stroke_opacity: "0.55" }
            // Crescent moon glint in top-right
            path { d: "M35.5 14.5a3.2 3.2 0 0 1-3.4-4.2 3.4 3.4 0 1 0 4.6 4.6c-.4-.1-.8-.2-1.2-.4Z", fill: "currentColor", fill_opacity: "0.65", stroke: "none" }
            // Stone sill
            line { x1: "12", y1: "34", x2: "36", y2: "34", stroke_opacity: "0.6" }
        }
    }
}

/// Distinct crisp vector logo for every recognized VPN provider (AmneziaVPN, WireGuard,
/// Tailscale, OpenVPN, Cloudflare WARP, Mullvad, Proton VPN, Cisco, ZeroTier, IPSec).
#[component]
pub fn VpnProviderIcon(provider: VpnProvider, #[props(default = 14)] size: u32) -> Element {
    match provider {
        // AmneziaVPN: stylized geometric A-crest with obfuscation wave crossbar
        VpnProvider::Amnezia => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2.1",
                stroke_linecap: "round", stroke_linejoin: "round",
                path { d: "M12 3L4.5 20.5" }
                path { d: "M12 3L19.5 20.5" }
                path { d: "M7.4 14.5C9.2 13.2 10.6 15.8 12 14.5C13.4 13.2 14.8 15.8 16.6 14.5" }
                circle { cx: "12", cy: "8.8", r: "1.3", fill: "currentColor", stroke: "none" }
            }
        },
        // WireGuard: crisp crimson dragon-shield / coiled tunnel crest
        VpnProvider::WireGuard => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2",
                stroke_linecap: "round", stroke_linejoin: "round",
                circle { cx: "12", cy: "12", r: "9" }
                path { d: "M7.8 9.2L9.6 15.4L12 10.8L14.4 15.4L16.2 9.2" }
            }
        },
        // Tailscale: authentic minimalist 3x3 dot mesh matrix
        VpnProvider::Tailscale => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "currentColor",
                circle { cx: "6", cy: "6", r: "2", fill_opacity: "0.38" }
                circle { cx: "12", cy: "6", r: "2", fill_opacity: "0.38" }
                circle { cx: "18", cy: "6", r: "2", fill_opacity: "0.38" }
                circle { cx: "6", cy: "12", r: "2.2" }
                circle { cx: "12", cy: "12", r: "2.2" }
                circle { cx: "18", cy: "12", r: "2.2" }
                circle { cx: "6", cy: "18", r: "2", fill_opacity: "0.38" }
                circle { cx: "12", cy: "18", r: "2.2" }
                circle { cx: "18", cy: "18", r: "2", fill_opacity: "0.38" }
            }
        },
        // OpenVPN: iconic keyhole inside open ring
        VpnProvider::OpenVpn => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2.1",
                stroke_linecap: "round", stroke_linejoin: "round",
                path { d: "M17.8 18.2A8.5 8.5 0 1 0 6.2 18.2" }
                circle { cx: "12", cy: "11", r: "2.4", fill: "currentColor", stroke: "none" }
                path { d: "M12 13.4L10.3 20.5h3.4L12 13.4Z", fill: "currentColor", stroke: "none" }
            }
        },
        // SSH Tunnel: crisp terminal prompt `>_` in rounded frame
        VpnProvider::Ssh => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "1.8",
                stroke_linecap: "round", stroke_linejoin: "round",
                rect { x: "3", y: "4", width: "18", height: "16", rx: "3" }
                path { d: "M7.5 9.5L10.5 12L7.5 14.5" }
                line { x1: "12.5", y1: "14.5", x2: "16.5", y2: "14.5" }
            }
        },
        // Cloudflare WARP: cloud + lightning vector
        VpnProvider::CloudflareWarp => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2",
                stroke_linecap: "round", stroke_linejoin: "round",
                path { d: "M6.5 18h11a4 4 0 0 0 .8-7.9A5.5 5.5 0 0 0 7.6 8.5 3.8 3.8 0 0 0 6.5 18Z" }
                path { d: "M13 10.5L10.5 14h3L11.5 17.5" }
            }
        },
        // Proton VPN: layered geometric triangle prism
        VpnProvider::ProtonVpn => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2",
                stroke_linecap: "round", stroke_linejoin: "round",
                path { d: "M4.5 5.5L12 20L19.5 5.5Z" }
                path { d: "M8.2 8.2L12 15.5L15.8 8.2" }
            }
        },
        // Mullvad: faceted guardian shield
        VpnProvider::Mullvad => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2",
                stroke_linecap: "round", stroke_linejoin: "round",
                path { d: "M12 3L4.5 7v5.5c0 4.5 3.2 7.4 7.5 8.8 4.3-1.4 7.5-4.3 7.5-8.8V7L12 3Z" }
                path { d: "M9 11.5l3 3 3-3" }
            }
        },
        // Cisco: iconic 5-bar bridge signal
        VpnProvider::Cisco => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2.2",
                stroke_linecap: "round",
                line { x1: "4", y1: "14", x2: "4", y2: "17" }
                line { x1: "8", y1: "9", x2: "8", y2: "17" }
                line { x1: "12", y1: "6", x2: "12", y2: "17" }
                line { x1: "16", y1: "9", x2: "16", y2: "17" }
                line { x1: "20", y1: "14", x2: "20", y2: "17" }
            }
        },
        // ZeroTier: clean zero-with-bar geometric emblem
        VpnProvider::ZeroTier => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2",
                stroke_linecap: "round",
                circle { cx: "12", cy: "12", r: "8" }
                line { x1: "12", y1: "4", x2: "12", y2: "20" }
                line { x1: "6.5", y1: "8.5", x2: "17.5", y2: "8.5" }
            }
        },
        // IPSec / Generic VPN
        VpnProvider::Ipsec | VpnProvider::Generic => rsx! {
            svg {
                width: "{size}", height: "{size}", view_box: "0 0 24 24",
                fill: "none", stroke: "currentColor", stroke_width: "2",
                stroke_linecap: "round", stroke_linejoin: "round",
                rect { x: "5", y: "11", width: "14", height: "9", rx: "2.5" }
                path { d: "M8 11V7.5a4 4 0 0 1 8 0V11" }
            }
        },
    }
}
