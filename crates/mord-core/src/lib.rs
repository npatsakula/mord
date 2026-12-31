pub mod apps;
pub mod config;
pub mod connection;
pub mod ipc;
pub mod logging;
pub mod model;
pub mod network;
pub mod proxy;
pub mod tunnel;
pub mod vpn;

pub use apps::discover_installed_apps;
pub use config::{ConfigStore, StorageFormat, StorageRoot, StoredRecord};
pub use connection::{
    ConfiguredConnection, ConnectionCatalog, ConnectionSource, ResolvedConnection,
};
pub use ipc::{IpcRequest, IpcResponse, default_socket_path};
pub use logging::{LOG_SUBSYSTEM, SystemLogInfo, init_logging, system_log_info};
pub use model::*;
pub use network::discover_interfaces;
pub use proxy::InterfaceBridgeProxy;
pub use tunnel::{
    ManagedTunnel, WgTunnelConfig, add_scoped_default_route, detect_wg_binary, parse_wg_conf,
    start_scoped_tunnel, stop_scoped_tunnel,
};
pub use vpn::{
    VpnControlKind, VpnIntegration, VpnProvider, discover_vpn_integrations, toggle_vpn_integration,
};
