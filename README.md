<p align="center">
  <img src="packaging/icons/mord-1024.png" width="128" height="128" alt="Mord">
</p>

<h1 align="center">Mord</h1>

<p align="center">
  <em>Gaoler of the Sky Cells.</em><br>
  Lock individual desktop and CLI apps to a specific VPN tunnel, SSH bastion, network interface, or proxy — without rerouting the rest of your machine.
</p>

<p align="center">
  <a href="https://github.com/npatsakula/mord/actions/workflows/ci.yml"><img src="https://github.com/npatsakula/mord/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/npatsakula/mord/releases"><img src="https://img.shields.io/github/v/release/npatsakula/mord?color=e0a83b&label=release" alt="Release"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-555" alt="Platforms">
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-555" alt="License">
</p>

---

## Why Mord

Forcing applications onto the right network in corporate or multi-VPN environments shouldn't be a chore. Some apps ignore `HTTP_PROXY`, others have no proxy support at all, and many spawn helper or child processes that quietly drop environment variables and connect straight over your default route. On the flip side, running untrusted software shouldn't grant it unrestricted access to every corporate VPN, LAN, and private subnet attached to your machine.

Manual `ip netns exec ...` scripts, veth pairs, policy routing tables, and custom DNS namespaces are not a solution for a civilized age — getting them genuinely leak-free is brittle and well beyond what most people should have to configure by hand.

Mord leaves host routing untouched, lets you name the networks and tunnels you care about, and cages individual apps (along with their child processes and DNS) inside them. Built in Rust with Dioxus Desktop for **macOS**, **Linux GNOME**, and **Linux KDE**.

## What it does

- **Scoped VPN & SSH tunnels without hijacking host traffic.**
  - **AmneziaWG (v1.x–v3.1) & WireGuard (`.conf`)**: brought up strictly `-ifscope` on macOS or in an isolated routing table on Linux; coexists alongside the AmneziaVPN client.
  - **OpenVPN (`.ovpn`)**: runs with `--route-noexec` and ignores `redirect-gateway`, capturing server-pushed DNS per tunnel.
  - **Pure-Rust SSH tunnels (`russh`)**: dynamic SOCKS5/HTTP tunneling with zero root privileges, `~/.ssh/config` import, `ssh-agent` / key-file / password auth, multi-hop `ProxyJump` bastions, `known_hosts` MITM verification, and remote DNS resolution.
- **Per-app binding, split routing, and live hot-swap.** Route an app through one default tunnel while carving out explicit exceptions — e.g. one-click local Docker bridge access, a secondary corporate VPN for `*.corp.internal`, or blocked CIDRs/domains. Change rules on the fly or **Seal the Sky Cell** to cut active sockets and block all egress until you finish reconfiguring.
- **Fail-closed isolation (Moon Door) & scoped DNS.** If the bound interface drops, traffic fails closed instead of leaking over Wi-Fi. DNS stays pinned to the bound interface (with automatic DoH `TCP:443` fallback when port 53 is blocked, and per-app mount-namespace `/etc/resolv.conf` on Linux).
- **Native OS APIs & telemetry.** Talks directly to kernel and OS APIs (`rtnetlink`, `NETLINK_SOCK_DIAG` / `SOCK_DESTROY`, `zbus` D-Bus for NetworkManager & `systemd-resolved`, `SCDynamicStore`, BSD `PF_ROUTE`, typed `nft -j`, `os_log`, and `systemd-journald`). Tracks live RX/TX traffic, throughput, process trees, and reusable launch presets (**Warrants**) across 6 languages (`en`, `zh`, `ar` RTL, `hi`, `ru`, `pt`).

## Install

Prebuilt packages are published on [GitHub Releases](https://github.com/npatsakula/mord/releases) and bundle `amneziawg-go` so scoped WireGuard/AmneziaWG tunnels work out of the box.

### macOS

Download `Mord-<version>-arm64.dmg` (Apple Silicon) or `Mord-<version>-x86_64.dmg` (Intel) from [Releases](https://github.com/npatsakula/mord/releases) and drag **Mord.app** into `/Applications`.

Optional CLI symlink:

```sh
ln -sf /Applications/Mord.app/Contents/Helpers/mord /usr/local/bin/mord
```

### Ubuntu / Debian (`.deb`)

Installs `mord-gui`, `mord`, the `mordd` systemd socket/service, Polkit rules, desktop launcher, and bundled `amneziawg-go`:

```sh
sudo apt install ./mord_<version>_amd64.deb   # or arm64
```

### Linux Portable (`.AppImage`)

No installation required (runs in Bridge Mode; bundles `amneziawg-go`):

```sh
chmod +x Mord-<version>-x86_64.AppImage       # or aarch64
./Mord-<version>-x86_64.AppImage
```

### Other Linux distros (`.tar.gz`)

```sh
tar -xzf mord-<version>-linux-$(uname -m).tar.gz
sudo ./mord-<version>-linux-$(uname -m)/install.sh
```

### Build from source

Requires Rust (2024 edition), Go (only if bundling `amneziawg-go`), and [`dioxus-cli`](https://dioxuslabs.com/learn/0.7/getting_started) (`dx`, macOS bundle).

```sh
# macOS .app + styled DMG
./scripts/package-macos.sh

# Linux packages (.deb, .AppImage, or .tar.gz)
./scripts/package-deb.sh
./scripts/package-appimage.sh
./scripts/package-linux.sh
```

## CLI

```sh
# Name an OS interface, import a VPN tunnel, or add an SSH bastion
mord connections add "Home Wi-Fi" en0
mord tunnels import "Work Amnezia" ~/work.conf
mord tunnels import "Corp OpenVPN" ~/corp.ovpn -u alice -p secret
mord tunnels ssh-hosts
mord tunnels ssh-import prod-bastion

# Bring a tunnel up (SSH requires no root; VPN adds scoped routes only)
mord tunnels up "Work Amnezia"
mord tunnels up prod-bastion

# Cage a command with optional Docker access & split rules
mord launch --iface "Work Amnezia" --allow-docker -- /usr/bin/curl https://ifconfig.me
mord launch --iface prod-bastion -- /usr/bin/curl https://ifconfig.me
mord launch --iface "Work Amnezia" --route "*.corp.internal=iface:utun5" --sealed -- firefox

# Inspect running cells and live traffic
mord ps
mord status
```

## Logs

```sh
# macOS (Apple Unified Logging)
/usr/bin/log stream --predicate 'subsystem == "io.mord.jailer"' --info

# Linux (systemd-journald)
journalctl -t mord-gui -f
journalctl -u mordd -f
```

## Enforcement modes

| Mode | Platforms | Requirements | Coverage |
| :--- | :--- | :--- | :--- |
| **Bridge Mode** | macOS, Linux | None (default) | Browsers, Electron apps, proxy-aware CLI & desktop apps via `IP_BOUND_IF` / `SO_BINDTODEVICE` + scoped DNS + Moon Door |
| **Kernel Mode** | Linux (`mordd`) | Root / systemd + Polkit | All binaries and child processes via cgroup v2 + `nftables` + `rtnetlink` policy routing + `NETLINK_SOCK_DIAG` socket severing + mount-namespace `/etc/resolv.conf` |
| **Kernel Mode** | macOS (`MordNetworkExtension`) | Apple Developer ID | All binaries via `NETransparentProxyProvider` + `NEDNSProxyProvider` (see [`macos/MordNetworkExtension`](macos/MordNetworkExtension/README.md)) |

## Workspace layout

| Path | Role |
| :--- | :--- |
| `crates/mord-core` | Native interface/VPN/DNS discovery (`SCDynamicStore`, `PF_ROUTE`, `rtnetlink`, `zbus`), AmneziaWG/WireGuard/OpenVPN/SSH (`russh`) tunnels, split-routing metered bridge, typed storage, native OS logging |
| `crates/mord-backend` | Cross-platform `MordController` bridging GUI/CLI with OS engines |
| `crates/mord-gui` | Dioxus 0.7 desktop UI (`dioxus-stores`, `dioxus-primitives`, `dioxus-i18n`) and tray icon |
| `crates/mord-cli` | `mord` command-line client |
| `crates/mord-daemon` | Privileged Linux `mordd` daemon with systemd socket activation and `SO_PEERCRED` auth |
| `crates/mord-linux` | cgroup v2, `nftables` (`nft -f` / `nft -j`), `rtnetlink`, `NETLINK_SOCK_DIAG`, mount-namespace DNS |
| `crates/mord-macos` | Process launcher, isolated browser profiles, `MordNetworkExtension` IPC |
| `crates/mord-hostile` | Red-team escape tester and integration harness |
| `macos/MordNetworkExtension` | Optional Swift `NETransparentProxy` + `NEDNSProxy` System Extension |

## Testing

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Linux privileged kernel-cage suite (veth netns, cgroup v2, nftables, rtnetlink, SOCK_DESTROY)
sudo cargo test -p mord-linux --test kernel_isolation -- --ignored --test-threads=1
```

## License

Dual-licensed under [MIT](https://opensource.org/licenses/MIT) or [Apache-2.0](https://opensource.org/licenses/Apache-2.0), at your option.
