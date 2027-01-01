mod brand_icons;
mod components;
mod i18n;
mod store;
mod tray;
mod views;

#[cfg(test)]
mod ui_tests;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use dioxus::desktop::trayicon::{MouseButton as TrayMouseButton, MouseButtonState, TrayIconEvent};
use dioxus::desktop::{
    Config, LogicalSize, WindowBuilder, WindowCloseBehaviour, use_muda_event_handler,
    use_tray_icon_event_handler, use_tray_menu_event_handler, use_window, use_wry_event_handler,
};
use dioxus::html::input_data::MouseButton;
use dioxus::prelude::*;
use dioxus_i18n::t;
use dioxus_icons::lucide::{Minimize2, Play, RefreshCw};
use dioxus_primitives::toast::{ToastOptions, use_toast};
use mord_backend::MordController;
use mord_core::{AppLanguage, InterfaceKind, LaunchSpec, ManagedApp, VpnIntegration};
use uuid::Uuid;

use components::button::{Button, ButtonSize, ButtonVariant};
use components::config_drawer::ConfigDrawer;
use components::configure_connection_modal::{ConfigureConnectionModal, SavedConnectionForm};
use components::import_tunnel_modal::ImportTunnelModal;
use components::launcher_modal::LauncherModal;
use components::toast::ToastProvider;
use store::{
    UiState, UiStateStoreExt, UiStateStoreImplExt, WorkspaceState, WorkspaceStateStoreExt,
    WorkspaceStateStoreImplExt,
};
use views::NavTab;
use views::apps_view::AppsView;
use views::engine_view::EngineView;
use views::interfaces_view::InterfacesView;
use views::profiles_view::ProfilesView;
use views::sidebar::Sidebar;

const DX_THEME_CSS: &str = include_str!("../assets/dx-components-theme.css");
const TOKENS_CSS: &str = include_str!("../assets/styles/tokens.css");
const LAYOUT_CSS: &str = include_str!("../assets/styles/layout.css");
const COMPONENTS_CSS: &str = include_str!("../assets/styles/components.css");
const MODALS_CSS: &str = include_str!("../assets/styles/modals.css");

fn main() {
    mord_core::init_logging("gui", true);
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting Mord GUI");

    let start_in_tray = std::env::args().any(|a| a == "--tray" || a == "--minimized");

    let mut window = WindowBuilder::new()
        .with_title("Mord — Eyrie Network Jailer")
        .with_inner_size(LogicalSize::new(1240.0, 820.0))
        .with_min_inner_size(LogicalSize::new(920.0, 620.0))
        .with_visible(!start_in_tray);

    if let Some(icon) = tray::build_window_icon() {
        window = window.with_window_icon(Some(icon));
    }

    #[cfg(target_os = "macos")]
    {
        use dioxus::desktop::tao::platform::macos::WindowBuilderExtMacOS;
        window = window
            .with_titlebar_transparent(true)
            .with_title_hidden(true)
            .with_fullsize_content_view(true)
            .with_titlebar_buttons_hidden(true);
    }

    let cfg = Config::new()
        .with_window(window)
        .with_close_behaviour(WindowCloseBehaviour::WindowHides)
        .with_tray_icon_show_window_on_click(false)
        .with_custom_head(format!(
            r#"<style>{DX_THEME_CSS}</style><style>{TOKENS_CSS}</style><style>{LAYOUT_CSS}</style><style>{COMPONENTS_CSS}</style><style>{MODALS_CSS}</style>"#
        ));

    dioxus::LaunchBuilder::desktop().with_cfg(cfg).launch(App);
}

#[component]
fn App() -> Element {
    rsx! {
        ToastProvider {
            MordWorkspace {}
        }
    }
}

#[component]
fn MordWorkspace() -> Element {
    let toast_api = use_toast();

    let controller = use_hook(|| {
        let ctrl = MordController::open_default()
            .expect("failed to initialize MordController");
        Arc::new(Mutex::new(ctrl))
    });

    let initial_lang = use_hook(|| {
        controller
            .lock()
            .map(|g| g.settings().language)
            .unwrap_or_default()
    });
    let mut i18n_handle = i18n::init_i18n(initial_lang);
    let active_lang = i18n::current_language();

    let start_hidden = std::env::args().any(|a| a == "--tray" || a == "--minimized");

    let mut workspace = use_store(|| {
        let mut guard = controller.lock().expect("controller lock poisoned");
        WorkspaceState::from_controller(&mut guard)
    });
    let mut ui = use_store(|| UiState::new(start_hidden));

    use_hook(tray::setup_tray);

    use_wry_event_handler(move |event, _| {
        if let dioxus::desktop::tao::event::Event::WindowEvent { event, .. } = event {
            match event {
                dioxus::desktop::tao::event::WindowEvent::CloseRequested => {
                    ui.win_visible().set(false);
                }
                dioxus::desktop::tao::event::WindowEvent::Focused(focused) => {
                    ui.win_focused().set(*focused);
                }
                _ => {}
            }
        }
    });

    let toggle_window = {
        let win = use_window();
        move || {
            let currently_visible = ui.win_visible()() && win.is_visible();
            if currently_visible {
                win.set_visible(false);
                ui.win_visible().set(false);
            } else {
                win.set_visible(true);
                win.set_minimized(false);
                win.set_focus();
                ui.win_visible().set(true);
            }
        }
    };

    let handle_menu_id = {
        let win = use_window();
        let toggle = toggle_window.clone();
        move |id: &str| match id {
            tray::MENU_SHOW_HIDE => toggle(),
            tray::MENU_LAUNCH_APP => {
                win.set_visible(true);
                win.set_minimized(false);
                win.set_focus();
                ui.win_visible().set(true);
                ui.open_launcher(None);
            }
            tray::MENU_QUIT => std::process::exit(0),
            _ => {}
        }
    };

    let mut muda_handler = handle_menu_id.clone();
    use_muda_event_handler(move |event| muda_handler(event.id.as_ref()));

    let mut tray_menu_handler = handle_menu_id;
    use_tray_menu_event_handler(move |event| tray_menu_handler(event.id.as_ref()));

    let toggle_on_click = toggle_window;
    use_tray_icon_event_handler(move |event| {
        if let TrayIconEvent::Click {
            button: TrayMouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = event
        {
            toggle_on_click();
        }
    });

    // Periodic 2-second refresh of live process status and child PIDs
    let poll_ctrl = Arc::clone(&controller);
    use_future(move || {
        let ctrl = Arc::clone(&poll_ctrl);
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if let Ok(mut guard) = ctrl.lock() {
                    workspace.sync_runtime(&mut guard);
                }
            }
        }
    });

    let refresh_all = {
        let ctrl = Arc::clone(&controller);
        move || {
            if let Ok(mut guard) = ctrl.lock() {
                workspace.sync_all(&mut guard);
            }
        }
    };

    let do_launch = {
        let ctrl = Arc::clone(&controller);
        move |spec: LaunchSpec| {
            let res = ctrl.lock().ok().map(|mut g| {
                let app = g.launch(spec)?;
                let label = g.connection_catalog().display_summary_for_spec(&app.spec);
                Ok::<(ManagedApp, String), anyhow::Error>((app, label))
            });
            match res {
                Some(Ok((app, egress_label))) => {
                    toast_api.success(
                        format!("Locked {} in Sky Cell", app.spec.display_name),
                        ToastOptions::new().description(format!(
                            "PID {} bound via {egress_label}",
                            app.pid,
                        )),
                    );
                    ui.show_launcher().set(false);
                    ui.launcher_prefill_conn().set(None);
                    ui.inspected_app_id().set(Some(app.id));
                    if let Ok(mut g) = ctrl.lock() {
                        workspace.sync_runtime(&mut g);
                    }
                }
                Some(Err(err)) => {
                    toast_api.error(
                        "Launch Failed".to_string(),
                        ToastOptions::new().description(err.to_string()),
                    );
                }
                None => {}
            }
        }
    };

    let do_stop = {
        let ctrl = Arc::clone(&controller);
        move |(id, force): (Uuid, bool)| {
            if let Ok(mut g) = ctrl.lock() {
                if let Err(err) = g.stop_app(id, force) {
                    toast_api.error(
                        "Stop Failed".to_string(),
                        ToastOptions::new().description(err.to_string()),
                    );
                } else {
                    toast_api.info(
                        "Application Stopped".to_string(),
                        ToastOptions::new().description("Sent stop signal to process tree."),
                    );
                }
                workspace.sync_runtime(&mut g);
            }
        }
    };

    let do_save_profile = {
        let ctrl = Arc::clone(&controller);
        move |(name, spec): (String, LaunchSpec)| {
            if let Ok(mut g) = ctrl.lock() {
                match g.save_profile(name.clone(), spec) {
                    Ok(_) => {
                        workspace.profiles().set(g.profiles().unwrap_or_default());
                        workspace.logs().set(g.logs().to_vec());
                        toast_api.success(
                            "Warrant Saved".to_string(),
                            ToastOptions::new().description(format!("Saved \"{name}\"")),
                        );
                    }
                    Err(err) => {
                        toast_api.error(
                            "Save Failed".to_string(),
                            ToastOptions::new().description(err.to_string()),
                        );
                    }
                }
            }
        }
    };

    let apps_snapshot = workspace.managed_apps()();
    let ifaces_snapshot = workspace.interfaces()();
    let vpns_snapshot = workspace.vpn_integrations()();
    let tunnels_snapshot = workspace.managed_tunnels()();
    let profiles_snapshot = workspace.profiles()();
    let health_snapshot = workspace.health()();
    let logs_snapshot = workspace.logs()();
    let catalog = workspace.connection_catalog();

    let configured_count = catalog.entries().len();
    let unconfigured_count = catalog.unconfigured_interfaces(&ifaces_snapshot).len();
    let running_count = apps_snapshot.iter().filter(|a| a.status.is_running()).count();
    let vpn_up_count = ifaces_snapshot
        .iter()
        .filter(|i| i.kind == InterfaceKind::Vpn && i.is_usable())
        .count();
    let dns_scoped_ifaces = ifaces_snapshot
        .iter()
        .filter(|i| i.is_usable() && !i.dns_servers.is_empty())
        .count();
    let inspected_app = ui
        .inspected_app_id()()
        .and_then(|id| apps_snapshot.iter().find(|a| a.id == id).cloned());
    let inspected_can_live_edit = inspected_app.as_ref().is_some_and(|a| {
        controller
            .lock()
            .map(|g| g.has_live_bridge(a.id))
            .unwrap_or(false)
    });

    let active_tab = ui.active_tab()();
    let page_title = match active_tab {
        NavTab::Apps => t!("page-apps-title"),
        NavTab::Profiles => t!("page-profiles-title"),
        NavTab::Interfaces => t!("page-interfaces-title"),
        NavTab::Engine => t!("page-engine-title"),
    };
    let page_subtitle = match active_tab {
        NavTab::Apps => t!(
            "apps-subtitle",
            running: running_count,
            configured: configured_count
        ),
        NavTab::Profiles => t!("profiles-subtitle", count: profiles_snapshot.len()),
        NavTab::Interfaces => t!(
            "interfaces-subtitle",
            configured: configured_count,
            unconfigured: unconfigured_count
        ),
        NavTab::Engine => health_snapshot.platform.clone(),
    };

    let desktop = use_window();
    let drag_sidebar = desktop.clone();
    let zoom_sidebar = desktop.clone();
    let hide_sidebar = desktop.clone();
    let min_sidebar = desktop.clone();
    let drag_topbar = desktop.clone();
    let zoom_topbar = desktop.clone();
    let hide_topbar = desktop.clone();

    let ctrl_clear = Arc::clone(&controller);
    let ctrl_del_prof = Arc::clone(&controller);
    let ctrl_toggle_vpn = Arc::clone(&controller);
    let ctrl_toggle_tun = Arc::clone(&controller);
    let ctrl_del_tun = Arc::clone(&controller);
    let ctrl_del_conn = Arc::clone(&controller);
    let ctrl_save_conn = Arc::clone(&controller);
    let ctrl_import_tun = Arc::clone(&controller);
    let ctrl_import_ssh = Arc::clone(&controller);
    let ssh_config_hosts = controller
        .lock()
        .ok()
        .map(|g| g.ssh_config_hosts())
        .unwrap_or_default();
    let ctrl_scoped_route = Arc::clone(&controller);
    let ctrl_seal_table = Arc::clone(&controller);
    let ctrl_seal_drawer = Arc::clone(&controller);
    let ctrl_reconfig = Arc::clone(&controller);
    let ctrl_lang = Arc::clone(&controller);
    let ctrl_prov_helper = Arc::clone(&controller);

    let do_toggle_seal = {
        move |ctrl_ref: &Arc<Mutex<MordController>>, id: Uuid, sealed: bool| {
            let res = ctrl_ref.lock().ok().map(|mut g| g.set_app_sealed(id, sealed));
            match res {
                Some(Ok(app)) => {
                    toast_api.success(
                        if sealed {
                            "Sky Cell Sealed".to_string()
                        } else {
                            "Sky Cell Unsealed".to_string()
                        },
                        ToastOptions::new().description(if sealed {
                            format!(
                                "{} network paused — active sockets severed",
                                app.spec.display_name
                            )
                        } else {
                            format!("{} network resumed", app.spec.display_name)
                        }),
                    );
                    if let Ok(mut g) = ctrl_ref.lock() {
                        workspace.sync_runtime(&mut g);
                    }
                }
                Some(Err(err)) => {
                    toast_api.error(
                        "Seal Failed".to_string(),
                        ToastOptions::new().description(err.to_string()),
                    );
                }
                None => {}
            }
        }
    };
    let mut toggle_seal_table = do_toggle_seal;
    let mut toggle_seal_drawer = do_toggle_seal;

    let mut refresh_topbar_cb = refresh_all.clone();
    let mut recheck_engine_cb = refresh_all;
    let launch_from_modal = do_launch.clone();
    let launch_from_drawer = do_launch.clone();
    let mut launch_from_profile = do_launch;
    let save_from_modal = do_save_profile.clone();
    let save_from_drawer = do_save_profile;
    let stop_from_table = do_stop.clone();
    let stop_from_drawer = do_stop;

    rsx! {
        div {
            class: "app-shell",
            dir: "{active_lang.dir()}",
            "data-platform": if cfg!(target_os = "macos") { "macos" } else { "linux" },

            Sidebar {
                active_tab,
                win_focused: ui.win_focused()(),
                running_count,
                profiles_count: profiles_snapshot.len(),
                configured_count,
                health: health_snapshot.clone(),
                language: active_lang,
                on_change_language: move |lang: AppLanguage| {
                    i18n_handle.set_language(i18n::lang_to_id(lang));
                    if let Ok(mut g) = ctrl_lang.lock() {
                        let _ = g.set_language(lang);
                        workspace.logs().set(g.logs().to_vec());
                    }
                },
                on_select_tab: move |tab| ui.active_tab().set(tab),
                on_drag_window: move |_| drag_sidebar.drag(),
                on_toggle_maximize: move |_| zoom_sidebar.toggle_maximized(),
                on_hide_to_tray: move |_| {
                    hide_sidebar.set_visible(false);
                    ui.win_visible().set(false);
                },
                on_minimize: move |_| min_sidebar.set_minimized(true),
            }

            main { class: "main-pane",
                header {
                    class: "topbar drag-region",
                    onmousedown: move |e: MouseEvent| {
                        if e.trigger_button() == Some(MouseButton::Primary) {
                            drag_topbar.drag();
                        }
                    },
                    ondoubleclick: move |_| zoom_topbar.toggle_maximized(),

                    div { class: "topbar-title-group",
                        div { class: "topbar-title", "{page_title}" }
                        div { class: "topbar-subtitle", "{page_subtitle}" }
                    }
                    div {
                        class: "topbar-actions",
                        onmousedown: move |e| e.stop_propagation(),
                        ondoubleclick: move |e| e.stop_propagation(),
                        Button {
                            class: "pill-btn",
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Sm,
                            title: "Hide Mord to menu bar / system tray",
                            onclick: move |_| {
                                hide_topbar.set_visible(false);
                                ui.win_visible().set(false);
                            },
                            Minimize2 { size: "13px" }
                            "{t!(\"btn-tray\")}"
                        }
                        Button {
                            class: "pill-btn",
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Sm,
                            onclick: move |_| refresh_topbar_cb(),
                            RefreshCw { size: "13px" }
                            "{t!(\"btn-refresh\")}"
                        }
                        Button {
                            class: "pill-btn-primary",
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Sm,
                            onclick: move |_| ui.open_launcher(None),
                            Play { size: "12px" }
                            "{t!(\"btn-cage-app\")}"
                        }
                    }
                }

                div { class: "content",
                    match active_tab {
                        NavTab::Apps => rsx! {
                            AppsView {
                                apps: apps_snapshot,
                                catalog: catalog.clone(),
                                interfaces: ifaces_snapshot.clone(),
                                health: health_snapshot.clone(),
                                running_count,
                                vpn_up_count,
                                dns_scoped_ifaces,
                                search_query: ui.search_query()(),
                                inspected_app_id: ui.inspected_app_id()(),
                                on_search_change: move |q| ui.search_query().set(q),
                                on_clear_exited: move |_| {
                                    if let Ok(mut g) = ctrl_clear.lock() {
                                        let _ = g.clear_exited();
                                        workspace.sync_runtime(&mut g);
                                    }
                                },
                                on_open_launcher: move |_| ui.open_launcher(None),
                                on_inspect_app: move |id| ui.inspected_app_id().set(Some(id)),
                                on_stop_app: stop_from_table,
                                on_toggle_seal: move |(id, sealed)| {
                                    toggle_seal_table(&ctrl_seal_table, id, sealed);
                                },
                            }
                        },
                        NavTab::Profiles => rsx! {
                            ProfilesView {
                                profiles: profiles_snapshot,
                                catalog: catalog.clone(),
                                on_open_launcher: move |_| ui.open_launcher(None),
                                on_launch_profile: move |spec| {
                                    launch_from_profile(spec);
                                    ui.active_tab().set(NavTab::Apps);
                                },
                                on_delete_profile: move |prof_id| {
                                    if let Ok(mut g) = ctrl_del_prof.lock() {
                                        let _ = g.delete_profile(prof_id);
                                        workspace.profiles().set(g.profiles().unwrap_or_default());
                                    }
                                },
                            }
                        },
                        NavTab::Interfaces => rsx! {
                            InterfacesView {
                                catalog: catalog.clone(),
                                tunnels: tunnels_snapshot,
                                vpns: vpns_snapshot,
                                interfaces: ifaces_snapshot.clone(),
                                query: ui.iface_tab_query()(),
                                filter: ui.iface_tab_filter()(),
                                on_query_change: move |q| ui.iface_tab_query().set(q),
                                on_filter_change: move |f| ui.iface_tab_filter().set(f),
                                on_open_import: move |_| ui.show_import_tunnel().set(true),
                                on_open_configure: move |draft| ui.configure_draft().set(Some(draft)),
                                on_cage_connection: move |cid| ui.open_launcher(Some(cid)),
                                on_toggle_tunnel: move |(tid, tname, is_conn): (Uuid, String, bool)| {
                                    let res = ctrl_toggle_tun.lock().ok().map(|mut g| {
                                        if is_conn {
                                            g.disconnect_tunnel(tid).map(|_| format!("Disconnected {tname}"))
                                        } else {
                                            g.connect_tunnel(tid).map(|t| {
                                                format!("Connected {} (-ifscope)", t.name)
                                            })
                                        }
                                    });
                                    match res {
                                        Some(Ok(msg)) => {
                                            toast_api.success(
                                                "Scoped Tunnel".to_string(),
                                                ToastOptions::new().description(msg),
                                            );
                                            if let Ok(mut g) = ctrl_toggle_tun.lock() {
                                                workspace.sync_all(&mut g);
                                            }
                                        }
                                        Some(Err(err)) => {
                                            toast_api.error(
                                                "Tunnel Error".to_string(),
                                                ToastOptions::new().description(err.to_string()),
                                            );
                                        }
                                        None => {}
                                    }
                                },
                                on_delete_tunnel: move |tid| {
                                    if let Ok(mut g) = ctrl_del_tun.lock() {
                                        let _ = g.delete_tunnel(tid);
                                        workspace.sync_all(&mut g);
                                    }
                                },
                                on_delete_connection: move |cid| {
                                    if let Ok(mut g) = ctrl_del_conn.lock() {
                                        let _ = g.delete_connection(cid);
                                        workspace.configured_connections().set(g.configured_connections());
                                        workspace.logs().set(g.logs().to_vec());
                                    }
                                },
                                on_toggle_vpn: move |(item, next_connect): (VpnIntegration, bool)| {
                                    let res = ctrl_toggle_vpn.lock().ok().map(|mut g| g.toggle_vpn(&item, next_connect));
                                    match res {
                                        Some(Ok(msg)) => {
                                            toast_api.success(
                                                item.provider.display_name().to_string(),
                                                ToastOptions::new().description(msg),
                                            );
                                            if let Ok(mut g) = ctrl_toggle_vpn.lock() {
                                                workspace.sync_all(&mut g);
                                            }
                                        }
                                        Some(Err(err)) => {
                                            toast_api.error(
                                                "VPN Control Error".to_string(),
                                                ToastOptions::new().description(err.to_string()),
                                            );
                                        }
                                        None => {}
                                    }
                                },
                                on_add_scoped_route: move |if_name: String| {
                                    let res = ctrl_scoped_route.lock().ok().map(|mut g| g.add_scoped_route(&if_name));
                                    match res {
                                        Some(Ok(msg)) => {
                                            toast_api.success(
                                                "Scoped Route Added".to_string(),
                                                ToastOptions::new().description(msg),
                                            );
                                            if let Ok(mut g) = ctrl_scoped_route.lock() {
                                                workspace.sync_all(&mut g);
                                            }
                                        }
                                        Some(Err(err)) => {
                                            toast_api.error(
                                                "Route Error".to_string(),
                                                ToastOptions::new().description(err.to_string()),
                                            );
                                        }
                                        None => {}
                                    }
                                },
                            }
                        },
                        NavTab::Engine => rsx! {
                            EngineView {
                                health: health_snapshot,
                                logs: logs_snapshot,
                                on_recheck: move |_| recheck_engine_cb(),
                                on_provision_helper: move |_| {
                                    let res = ctrl_prov_helper
                                        .lock()
                                        .ok()
                                        .map(|mut g| g.provision_tunnel_helper());
                                    match res {
                                        Some(Ok(st)) => {
                                            toast_api.success(
                                                "Tunnel Helper Installed".to_string(),
                                                ToastOptions::new().description(format!(
                                                    "{} ready ({})",
                                                    st.binary_name,
                                                    st.source.label()
                                                )),
                                            );
                                            if let Ok(mut g) = ctrl_prov_helper.lock() {
                                                workspace.sync_all(&mut g);
                                            }
                                        }
                                        Some(Err(err)) => {
                                            toast_api.error(
                                                "Download Failed".to_string(),
                                                ToastOptions::new().description(err.to_string()),
                                            );
                                        }
                                        None => {}
                                    }
                                },
                            }
                        },
                    }
                }
            }

            LauncherModal {
                open: ui.show_launcher()(),
                catalog: catalog.clone(),
                interfaces: ifaces_snapshot.clone(),
                installed_apps: workspace.installed_apps()(),
                initial_connection_id: ui.launcher_prefill_conn()(),
                on_close: move |_| ui.show_launcher().set(false),
                on_go_to_connections: move |_| {
                    ui.show_launcher().set(false);
                    ui.active_tab().set(NavTab::Interfaces);
                },
                on_launch: launch_from_modal,
                on_save_profile: save_from_modal,
            }

            ConfigureConnectionModal {
                draft: ui.configure_draft()(),
                on_close: move |_| ui.configure_draft().set(None),
                on_save: move |form: SavedConnectionForm| {
                    let res = ctrl_save_conn.lock().ok().map(|mut g| {
                        if form.is_scoped_tunnel {
                            let id = form
                                .existing_id
                                .ok_or_else(|| anyhow::anyhow!("missing tunnel id"))?;
                            g.rename_tunnel(id, form.name.clone())
                                .map(|t| format!("Renamed tunnel to \"{}\"", t.name))
                        } else {
                            g.save_connection(
                                form.existing_id,
                                form.name.clone(),
                                form.interface.clone(),
                                form.default_dns.clone(),
                                form.vpn_provider,
                            )
                            .map(|c| format!("Configured \"{}\"", c.name))
                        }
                    });
                    match res {
                        Some(Ok(msg)) => {
                            ui.configure_draft().set(None);
                            toast_api.success(
                                "Connection Saved".to_string(),
                                ToastOptions::new().description(msg),
                            );
                            if let Ok(mut g) = ctrl_save_conn.lock() {
                                workspace.configured_connections().set(g.configured_connections());
                                workspace.managed_tunnels().set(g.managed_tunnels());
                                workspace.logs().set(g.logs().to_vec());
                            }
                        }
                        Some(Err(err)) => {
                            toast_api.error(
                                "Save Failed".to_string(),
                                ToastOptions::new().description(err.to_string()),
                            );
                        }
                        None => {}
                    }
                },
            }

            ImportTunnelModal {
                open: ui.show_import_tunnel()(),
                ssh_hosts: ssh_config_hosts.clone(),
                on_close: move |_| ui.show_import_tunnel().set(false),
                on_import: move |(name, conf, username, password): (
                    String,
                    String,
                    Option<String>,
                    Option<String>,
                )| {
                    let res = ctrl_import_tun
                        .lock()
                        .ok()
                        .map(|mut g| g.import_tunnel_with_auth(name, &conf, username, password));
                    match res {
                        Some(Ok(t)) => {
                            ui.show_import_tunnel().set(false);
                            toast_api.success(
                                format!("Imported {}", t.name),
                                ToastOptions::new().description(format!(
                                    "{} scoped tunnel ready — click Connect to bring it up without touching system traffic.",
                                    t.provider.display_name()
                                )),
                            );
                            if let Ok(mut g) = ctrl_import_tun.lock() {
                                workspace.managed_tunnels().set(g.managed_tunnels());
                                workspace.logs().set(g.logs().to_vec());
                            }
                        }
                        Some(Err(err)) => {
                            toast_api.error(
                                "Import Failed".to_string(),
                                ToastOptions::new().description(err.to_string()),
                            );
                        }
                        None => {}
                    }
                },
                on_import_ssh: move |(name, ssh_cfg): (String, mord_core::SshTunnelConfig)| {
                    let res = ctrl_import_ssh
                        .lock()
                        .ok()
                        .map(|mut g| g.import_ssh_tunnel(name, ssh_cfg));
                    match res {
                        Some(Ok(t)) => {
                            ui.show_import_tunnel().set(false);
                            toast_api.success(
                                format!("Added {}", t.name),
                                ToastOptions::new().description(format!(
                                    "Pure-Rust SSH tunnel ({}) ready — click Connect (no root needed).",
                                    t.endpoint_summary()
                                )),
                            );
                            if let Ok(mut g) = ctrl_import_ssh.lock() {
                                workspace.managed_tunnels().set(g.managed_tunnels());
                                workspace.logs().set(g.logs().to_vec());
                            }
                        }
                        Some(Err(err)) => {
                            toast_api.error(
                                "SSH Tunnel Failed".to_string(),
                                ToastOptions::new().description(err.to_string()),
                            );
                        }
                        None => {}
                    }
                },
            }

            ConfigDrawer {
                app: inspected_app,
                catalog,
                interfaces: ifaces_snapshot,
                profiles: workspace.profiles()(),
                can_live_edit: inspected_can_live_edit,
                on_close: move |_| ui.inspected_app_id().set(None),
                on_stop: stop_from_drawer,
                on_relaunch: launch_from_drawer,
                on_save_profile: save_from_drawer,
                on_toggle_seal: move |(id, sealed)| {
                    toggle_seal_drawer(&ctrl_seal_drawer, id, sealed);
                },
                on_reconfigure: move |(id, new_spec, sever_active, unseal)| {
                    let res = ctrl_reconfig
                        .lock()
                        .ok()
                        .map(|mut g| g.reconfigure_app(id, new_spec, sever_active, unseal));
                    match res {
                        Some(Ok(app)) => {
                            toast_api.success(
                                "Routing Hot-Swapped".to_string(),
                                ToastOptions::new().description(format!(
                                    "{} updated live ({} active split rules)",
                                    app.spec.display_name,
                                    app.spec.routes.iter().filter(|r| r.enabled).count()
                                )),
                            );
                            if let Ok(mut g) = ctrl_reconfig.lock() {
                                workspace.sync_runtime(&mut g);
                            }
                        }
                        Some(Err(err)) => {
                            toast_api.error(
                                "Live Update Failed".to_string(),
                                ToastOptions::new().description(err.to_string()),
                            );
                        }
                        None => {}
                    }
                },
            }
        }
    }
}
