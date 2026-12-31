use dioxus::prelude::*;
use mord_backend::MordController;
use mord_core::{
    ConfiguredConnection, ConnectionCatalog, EngineHealth, InstalledApp, LaunchProfile, LogEntry,
    ManagedApp, ManagedTunnel, NetworkInterface, VpnIntegration,
};
use uuid::Uuid;

use crate::components::configure_connection_modal::ConnectionDraft;
use crate::views::NavTab;

/// Strongly-typed Dioxus 0.7 reactive store holding Mord's domain state.
///
/// Using `#[derive(Store)]` gives every field a compile-time checked reactive lens
/// (`workspace.managed_apps()`, `workspace.configured_connections()`, etc.) instead of
/// juggling a dozen disconnected `use_signal` hooks.
#[derive(Store, Clone)]
pub struct WorkspaceState {
    pub managed_apps: Vec<ManagedApp>,
    pub interfaces: Vec<NetworkInterface>,
    pub vpn_integrations: Vec<VpnIntegration>,
    pub managed_tunnels: Vec<ManagedTunnel>,
    pub configured_connections: Vec<ConfiguredConnection>,
    pub installed_apps: Vec<InstalledApp>,
    pub profiles: Vec<LaunchProfile>,
    pub health: EngineHealth,
    pub logs: Vec<LogEntry>,
}

impl WorkspaceState {
    pub fn from_controller(ctrl: &mut MordController) -> Self {
        Self {
            managed_apps: ctrl.managed_apps(),
            interfaces: ctrl.interfaces().unwrap_or_default(),
            vpn_integrations: ctrl.vpn_integrations(),
            managed_tunnels: ctrl.managed_tunnels(),
            configured_connections: ctrl.configured_connections(),
            installed_apps: ctrl.installed_apps(),
            profiles: ctrl.profiles().unwrap_or_default(),
            health: MordController::probe_engine_health(),
            logs: ctrl.logs().to_vec(),
        }
    }
}

#[store(pub)]
impl<Lens> Store<WorkspaceState, Lens> {
    /// Sync live process state and recent logs (used by the 2-second background poll).
    fn sync_runtime(&mut self, ctrl: &mut MordController) {
        self.managed_apps().set(ctrl.managed_apps());
        self.logs().set(ctrl.logs().to_vec());
    }

    /// Full refresh of interfaces, tunnels, connections, profiles, apps, logs, and engine health.
    fn sync_all(&mut self, ctrl: &mut MordController) {
        self.managed_apps().set(ctrl.managed_apps());
        if let Ok(ifaces) = ctrl.interfaces() {
            self.interfaces().set(ifaces);
        }
        self.vpn_integrations().set(ctrl.vpn_integrations());
        self.managed_tunnels().set(ctrl.managed_tunnels());
        self.configured_connections()
            .set(ctrl.configured_connections());
        if let Ok(profs) = ctrl.profiles() {
            self.profiles().set(profs);
        }
        self.logs().set(ctrl.logs().to_vec());
        self.health().set(MordController::probe_engine_health());
    }

    /// Build the unified, disambiguated connection catalog from current store lenses.
    fn connection_catalog(&self) -> ConnectionCatalog {
        let conns = self.configured_connections()();
        let tunnels = self.managed_tunnels()();
        let ifaces = self.interfaces()();
        ConnectionCatalog::build(&conns, &tunnels, &ifaces)
    }
}

/// Strongly-typed Dioxus 0.7 reactive store holding Mord's transient UI & modal state.
#[derive(Store, Clone)]
pub struct UiState {
    pub active_tab: NavTab,
    pub search_query: String,
    pub iface_tab_query: String,
    pub iface_tab_filter: String,
    pub show_launcher: bool,
    pub show_import_tunnel: bool,
    pub configure_draft: Option<ConnectionDraft>,
    pub launcher_prefill_conn: Option<Uuid>,
    pub inspected_app_id: Option<Uuid>,
    pub win_visible: bool,
    pub win_focused: bool,
}

impl UiState {
    pub fn new(start_hidden: bool) -> Self {
        Self {
            active_tab: NavTab::Apps,
            search_query: String::new(),
            iface_tab_query: String::new(),
            iface_tab_filter: "active".to_string(),
            show_launcher: false,
            show_import_tunnel: false,
            configure_draft: None,
            launcher_prefill_conn: None,
            inspected_app_id: None,
            win_visible: !start_hidden,
            win_focused: true,
        }
    }
}

#[store(pub)]
impl<Lens> Store<UiState, Lens> {
    fn open_launcher(&mut self, prefill: Option<Uuid>) {
        self.launcher_prefill_conn().set(prefill);
        self.show_launcher().set(true);
    }
}
