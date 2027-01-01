use base64::Engine;
use dioxus::html::input_data::MouseButton;
use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{Activity, Bookmark, Globe, Terminal};
use mord_core::{AppLanguage, EngineHealth};

use crate::brand_icons::IronKeyringIcon;
use crate::views::NavTab;

const MORD_AVATAR_BYTES: &[u8] = include_bytes!("../../assets/mord-avatar.jpg");

#[component]
pub fn Sidebar(
    active_tab: NavTab,
    win_focused: bool,
    running_count: usize,
    profiles_count: usize,
    configured_count: usize,
    health: EngineHealth,
    #[props(default)] language: AppLanguage,
    #[props(default)] on_change_language: EventHandler<AppLanguage>,
    on_select_tab: EventHandler<NavTab>,
    on_drag_window: EventHandler<()>,
    on_toggle_maximize: EventHandler<()>,
    on_hide_to_tray: EventHandler<()>,
    on_minimize: EventHandler<()>,
) -> Element {
    let avatar_uri = use_hook(|| {
        format!(
            "data:image/jpeg;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(MORD_AVATAR_BYTES)
        )
    });

    rsx! {
        aside { class: "sidebar",
            div {
                class: "sidebar-window-bar drag-region",
                onmousedown: move |e: MouseEvent| {
                    if e.trigger_button() == Some(MouseButton::Primary) {
                        on_drag_window.call(());
                    }
                },
                ondoubleclick: move |_| on_toggle_maximize.call(()),

                div {
                    class: if win_focused { "win-controls" } else { "win-controls unfocused" },
                    onmousedown: move |e| e.stop_propagation(),
                    ondoubleclick: move |e| e.stop_propagation(),
                    button {
                        class: "win-dot win-dot-close",
                        r#type: "button",
                        title: "Hide to Tray",
                        aria_label: "Hide to Tray",
                        onclick: move |_| on_hide_to_tray.call(()),
                        svg {
                            width: "7", height: "7", view_box: "0 0 8 8",
                            fill: "none", stroke: "currentColor", stroke_width: "1.4",
                            stroke_linecap: "round",
                            path { d: "M1.5 1.5L6.5 6.5M6.5 1.5L1.5 6.5" }
                        }
                    }
                    button {
                        class: "win-dot win-dot-min",
                        r#type: "button",
                        title: "Minimize",
                        aria_label: "Minimize",
                        onclick: move |_| on_minimize.call(()),
                        svg {
                            width: "7", height: "7", view_box: "0 0 8 8",
                            fill: "none", stroke: "currentColor", stroke_width: "1.4",
                            stroke_linecap: "round",
                            path { d: "M1.5 4H6.5" }
                        }
                    }
                    button {
                        class: "win-dot win-dot-max",
                        r#type: "button",
                        title: "Expand",
                        aria_label: "Expand",
                        onclick: move |_| on_toggle_maximize.call(()),
                        svg {
                            width: "7", height: "7", view_box: "0 0 8 8",
                            fill: "none", stroke: "currentColor", stroke_width: "1.3",
                            stroke_linecap: "round",
                            path { d: "M1.5 4.8V6.5H3.2M6.5 3.2V1.5H4.8M1.8 6.2L6.2 1.8" }
                        }
                    }
                }
            }

            div { class: "brand",
                div { class: "brand-mark", title: "Mord",
                    img {
                        class: "brand-mark-img",
                        src: "{avatar_uri}",
                        alt: "Mord",
                    }
                }
                div {
                    div { class: "brand-title-row",
                        span { class: "brand-title", "Mord" }
                        span { class: "brand-version", "v{env!(\"CARGO_PKG_VERSION\")}" }
                    }
                    div { class: "brand-sub", "{t!(\"brand-subtitle\")}" }
                }
            }

            div { class: "sidebar-section-label", "{t!(\"sidebar-section\")}" }

            nav { class: "nav-section",
                button {
                    class: if active_tab == NavTab::Apps { "nav-btn active" } else { "nav-btn" },
                    onclick: move |_| on_select_tab.call(NavTab::Apps),
                    span { class: "nav-btn-left",
                        Activity { size: "16px" }
                        "{t!(\"nav-sky-cells\")}"
                    }
                    span { class: "nav-count", "{running_count}" }
                }
                button {
                    class: if active_tab == NavTab::Profiles { "nav-btn active" } else { "nav-btn" },
                    onclick: move |_| on_select_tab.call(NavTab::Profiles),
                    span { class: "nav-btn-left",
                        Bookmark { size: "16px" }
                        "{t!(\"nav-warrants\")}"
                    }
                    span { class: "nav-count", "{profiles_count}" }
                }
                button {
                    class: if active_tab == NavTab::Interfaces { "nav-btn active" } else { "nav-btn" },
                    onclick: move |_| on_select_tab.call(NavTab::Interfaces),
                    span { class: "nav-btn-left",
                        IronKeyringIcon { size: 16 }
                        "{t!(\"nav-cell-keys\")}"
                    }
                    span { class: "nav-count", "{configured_count}" }
                }
                button {
                    class: if active_tab == NavTab::Engine { "nav-btn active" } else { "nav-btn" },
                    onclick: move |_| on_select_tab.call(NavTab::Engine),
                    span { class: "nav-btn-left",
                        Terminal { size: "16px" }
                        "{t!(\"nav-dungeon-log\")}"
                    }
                }
            }

            // Compact live language switcher (English / 中文 / العربية RTL / हिन्दी / Русский / Português)
            div { class: "lang-switcher",
                span { class: "lang-switcher-icon", Globe { size: "13px" } }
                select {
                    class: "lang-select",
                    aria_label: "{t!(\"language-label\")}",
                    value: "{language.code()}",
                    onchange: move |e: Event<FormData>| {
                        on_change_language.call(AppLanguage::from_code(&e.value()));
                    },
                    for opt in AppLanguage::ALL {
                        option {
                            key: "lang-{opt.code()}",
                            value: "{opt.code()}",
                            selected: *opt == language,
                            "{opt.native_name()}"
                        }
                    }
                }
            }

            button {
                class: "engine-pill",
                onclick: move |_| on_select_tab.call(NavTab::Engine),
                div { class: "engine-pill-row",
                    span { class: "dot green" }
                    span {
                        if health.connected {
                            "{t!(\"engine-kernel-enforcing\")}"
                        } else {
                            "{t!(\"engine-bridge-enforcing\")}"
                        }
                    }
                }
                div { class: "engine-pill-sub", "{health.platform} • {health.engine_name}" }
            }
        }
    }
}
