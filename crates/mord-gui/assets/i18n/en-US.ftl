# Mord — English (en-US)

brand-subtitle = Gaoler of the Sky Cells
sidebar-section = The Eyrie
nav-sky-cells = Sky Cells
nav-warrants = Warrants
nav-cell-keys = Cell Keys
nav-dungeon-log = Dungeon Log
engine-kernel-enforcing = Kernel Enforcing
engine-bridge-enforcing = Bridge Enforcing
language-label = Language

page-apps-title = Sky Cells
page-profiles-title = Saved Warrants
page-interfaces-title = Cell Keys & Interfaces
page-engine-title = Dungeon Log & Engine
apps-subtitle = { $running } caged • { $configured } cell keys ready
profiles-subtitle = { $count } saved presets
interfaces-subtitle = { $configured } configured • { $unconfigured } unconfigured
btn-tray = Tray
btn-refresh = Refresh
btn-cage-app = Cage App

kpi-prisoners = Prisoners in Cells
kpi-keys-ready = Cell Keys Ready
kpi-scoped-dns = Scoped DNS Ready
kpi-enforcement = Enforcement Mode
kpi-kernel-mode = Kernel Mode
kpi-bridge-mode = Bridge Mode
kpi-dns-sub = Interfaces with DNS metadata
kpi-total-tracked = { $count } total tracked
kpi-vpn-up = { $count } VPN tunnels up
panel-managed-apps = Managed Applications & Active Configurations
filter-apps-placeholder = Filter apps, connections, proxies...
btn-clear-exited = Clear Exited
empty-cells-title = The Sky Cells are empty
empty-cells-body = No gold, no prisoners. Throw an application into a Sky Cell bound to a configured VPN tunnel, interface, or HTTP/SOCKS5 proxy.
btn-throw-in-cell = Throw App in Cell
col-app = Application
col-connection = Connection / Proxy
col-traffic = Traffic
col-dns = DNS
col-pid = PID / Tree
col-status = Status
col-uptime = Uptime
col-actions = Actions
status-running = Running
status-exited = Exited
status-sealed = Sealed
status-running-sealed = Running (Sealed)
btn-stop = Stop
btn-kill = Kill
btn-inspect = Inspect
btn-relaunch = Relaunch
badge-docker = Docker
rules-badge = { $count ->
    [one] +1 rule
   *[other] +{ $count } rules
}
active-rules-count = { $count ->
    [one] 1 active rule
   *[other] { $count } active rules
}

seal-banner-title = Sky Cell Sealed — Network Paused
seal-banner-sub = All egress (default, VPNs, and Docker routes) is blocked and active sockets are severed until you unseal.
btn-seal-network = Seal Network
btn-unseal = Unseal
btn-live-edit = Live Edit Routing
btn-edit-rules = Edit Rules
auto-seal-label = Auto-seal network while editing (zero leak)
live-edit-title = Live Hot-Swap Configuration
badge-zero-restart = Zero Restart
label-default-egress = Default Egress
tab-conn-vpn = Connection / VPN
tab-proxy = Proxy
label-dns-policy = DNS Policy
tab-dns-auto = Auto
tab-dns-custom = Custom
tab-dns-system = System
label-split-routes = Split Routes, Local Docker & Corporate VPNs
label-moon-door-short = Moon Door (Fail-Closed)
label-sever-sockets = Sever active sockets on apply
desc-sever-sockets = Drop existing keep-alive connections so the app switches routes immediately
btn-cancel = Cancel
btn-apply-live = Apply Live
btn-apply-unseal = Apply & Unseal
sec-process-runtime = Process Runtime
sec-traffic = Traffic & Connections
sec-egress-dns = Egress & DNS Binding
sec-launch-config = Launch Configuration
sec-split-rules = Split Routing Rules
stat-downloaded = ↓ Downloaded
stat-uploaded = ↑ Uploaded
stat-idle = Idle
stat-stopped = Stopped
btn-save-warrant = Save Warrant
btn-warrant-saved = Warrant Saved

preset-allow-docker = + Allow Local Docker
preset-local-lan = + Local LAN
route-priority-hint = Top-to-bottom · First match wins
route-empty-hint = No split rules yet — 100% of traffic uses the default connection. Click a preset or type any subnet/domain below.
route-smart-placeholder = e.g. 172.17.0.0/16, *.corp.internal
route-label-placeholder = Optional label (e.g. Docker API, Corp Git)
route-action-direct = Direct (Host)
route-action-conn = Connection / VPN
route-action-proxy = HTTP / SOCKS5 Proxy
route-action-block = Block (Moon Door)
route-direct-hint = Bypass VPN via host routing table
route-block-hint = Drop matching destinations unconditionally
btn-add-rule = Add

launcher-title = Throw App into a Sky Cell
launcher-desc = Bind an app or command to one of your configured Cell Keys (VPN tunnels, named interfaces, or HTTP/SOCKS5 proxies).
step-1-app = 1. Application or Command
step-2-egress = 2. Egress Connection
tab-installed = Installed
tab-custom-cmd = Custom Command
quick-docker-title = Allow Local Docker Access
quick-docker-desc = Auto-bypass Docker bridges (172.17/16, 172.18/15, 192.168.65/24) & *.docker.internal directly to host
advanced-section-title = Advanced: Split Routes, DNS & Kill-Switch Seal
moon-door-title = Moon Door (Strict Kill-Switch)
moon-door-desc = No gold buys fallback — if the tunnel drops, leaking packets fly straight out the Moon Door
start-sealed-title = Start Sealed (Pause network until ready)
start-sealed-desc = Launch app offline with all egress blocked until you finish tuning routes and unseal
optional-warrant-label = Optional: Save as Reusable Warrant
optional-warrant-placeholder = Warrant name (e.g. Work Browser)
btn-lock-in-cell = Lock in Cell
search-conns-placeholder = Search connections, VPN, IP...

empty-profiles-title = No saved launch warrants
empty-profiles-body = Save frequently used App + Connection + Split Route configurations for one-click launching.
btn-create-in-launcher = Create Warrant in Launcher
btn-launch = Launch

sec-configured-conns = Configured Connections
sec-configured-sub = Named interfaces and scoped VPN tunnels available when caging
sec-detected-vpns = Detected Host VPN Clients
sec-unconfigured-ifaces = Unconfigured System Interfaces
btn-import-conf = Import .conf / .ovpn
btn-configure = Configure
btn-connect = Connect
btn-open = Open
route-default-label = Default Route
search-ifaces-placeholder = Search interface, IP, DNS...

sec-engine-status = OS Networking Engine Status
sec-install-modes = Installation & Enforcement Modes
sec-event-log = Engine & Launcher Event Log
btn-recheck-engine = Re-check Engine
