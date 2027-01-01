pub mod apps;
pub mod config;
pub mod connection;
pub mod ipc;
pub mod logging;
pub mod model;
pub mod network;
pub mod proxy;
pub mod routing;
pub mod tunnel;
pub mod vpn;

pub use apps::discover_installed_apps;
pub use config::{ConfigStore, StorageFormat, StorageRoot, StoredRecord};
pub use connection::{
    ConfiguredConnection, ConnectionCatalog, ConnectionSource, ResolvedConnection,
};
pub use ipc::{DesktopSessionContext, IpcRequest, IpcResponse, default_socket_path};
pub use logging::{LOG_SUBSYSTEM, SystemLogInfo, init_logging, system_log_info};
pub use model::*;
pub use network::discover_interfaces;
pub use proxy::{InterfaceBridgeProxy, LiveBridgePolicy};
pub use routing::{
    IpCidr, RouteAction, RouteMatcher, RouteRule, detect_docker_subnets, docker_preset_rules,
    lan_preset_rules, match_domain_pattern, merge_unique_rules, parse_cli_route_rule,
};
pub use tunnel::{
    ManagedTunnel, OpenVpnTunnelConfig, ParsedTunnelConfig, SshAuthMethod, SshConfigHost,
    SshTunnelConfig, SshTunnelProxy, StartedTunnel, TunnelHelperSource, TunnelHelperStatus,
    WgTunnelConfig, add_scoped_default_route, amneziawg_asset_name, current_os_username,
    detect_openvpn_binary, detect_openvpn_binary_with_source, detect_wg_binary,
    detect_wg_binary_with_source, discover_ssh_config_hosts, ensure_wg_binary, expand_tilde_str,
    managed_helpers_dir, openvpn_install_hint, parse_ovpn_conf, parse_ssh_config,
    parse_tunnel_conf, parse_wg_conf, provision_amneziawg_go, run_uapi_tunnel_bringup,
    start_scoped_tunnel, stop_scoped_tunnel,
};
pub use vpn::{
    VpnControlKind, VpnIntegration, VpnProvider, discover_vpn_integrations, toggle_vpn_integration,
};
