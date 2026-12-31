<p align="center">
  <img src="packaging/icons/mord-1024.png" width="128" height="128" alt="Mord">
</p>

<h1 align="center">Mord</h1>

<p align="center">
  <em>Gaoler of the Sky Cells.</em><br>
  Bind individual desktop and CLI apps to a specific VPN tunnel, network interface, or proxy — without rerouting the rest of your machine.
</p>

<p align="center">
  <a href="https://github.com/npatsakula/mord/actions/workflows/ci.yml"><img src="https://github.com/npatsakula/mord/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/npatsakula/mord/releases"><img src="https://img.shields.io/github/v/release/npatsakula/mord?color=e0a83b&label=release" alt="Release"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-555" alt="Platforms">
  <img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-555" alt="License">
</p>

---

Most VPN clients take over your entire default route or force you to maintain fragile split-tunnel lists. Mord takes the opposite approach: leave host routing alone, name the connections you care about, and lock specific apps into them.

Built in Rust with Dioxus Desktop for **macOS**, **Linux GNOME**, and **Linux KDE**.

## What it does

- **Scoped VPN tunnels without touching system traffic.** Import a standard WireGuard or AmneziaWG (1.x, 2.x, and 3.0/3.1 with `HeaderProtectionKey`, `RandomTrailers`, `DisableCookies`) `.conf` file. Mord brings it up strictly `-ifscope` on macOS (or in an isolated routing table on Linux) and coexists alongside the AmneziaVPN client.
- **Per-app interface binding and scoped DNS.** Caged apps route through a dedicated local HTTP/SOCKS5 bridge pinned with `IP_BOUND_IF` / `SO_BINDTODEVICE`, with per-interface DNS resolution, automatic encrypted DoH (`TCP:443`) fallback if another firewall blocks port 53, and isolated browser profiles so Chromium/Electron/Firefox instances never collide.
- **Moon Door (fail-closed kill-switch).** If the bound tunnel drops, traffic fails closed instead of silently leaking over Wi-Fi.
- **Named connections, reusable Warrants, and live telemetry.** Configure raw OS interfaces (`en0`, `utun6`) under human-readable names, save app + connection + DNS presets as Warrants, and inspect live download/upload traffic, throughput, active connections, and process trees from the GUI or menu-bar tray.
- **Native OS logging.** Streams structured `tracing` events to Apple Unified Logging (`os_log`) on macOS and `systemd-journald` on Linux.

## Install

### macOS

Download `Mord-<version>-arm64.dmg` (or `x86_64`) from [Releases](https://github.com/npatsakula/mord/releases) and drag **Mord.app** into `/Applications`.

Optional CLI symlink:

```sh
ln -sf /Applications/Mord.app/Contents/Helpers/mord /usr/local/bin/mord
```

### Linux (GNOME & KDE)

Download the tarball from [Releases](https://github.com/npatsakula/mord/releases) and run the bundled installer (installs `mord-gui`, `mord`, `mordd`, desktop entry, icons, and systemd service):

```sh
tar -xzf mord-0.1.0-linux-$(uname -m).tar.gz
sudo ./mord-0.1.0-linux-$(uname -m)/install.sh
```

### Build from source

Requires Rust (2024 edition) and [`dioxus-cli`](https://dioxuslabs.com/learn/0.7/getting_started) (`dx`).

```sh
# macOS release app + styled DMG
./scripts/package-macos.sh

# Linux release archive
./scripts/package-linux.sh
```

## CLI

```sh
# Name an interface or import a scoped AmneziaWG / WireGuard tunnel
mord connections add "Home Wi-Fi" en0
mord tunnels import "Work Amnezia" ~/work.conf
mord tunnels up "Work Amnezia"

# Cage a command on a named connection or proxy
mord launch --iface "Work Amnezia" -- /usr/bin/curl https://ifconfig.me
mord launch --proxy socks5://127.0.0.1:1080 -- /usr/bin/curl https://ifconfig.me

# Inspect running prisoners and traffic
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
| **Kernel Mode** | Linux (`mordd`) | Root / systemd | All binaries via cgroup v2 + `nftables` policy routing + mount-namespace `/etc/resolv.conf` |
| **Kernel Mode** | macOS (`MordNetworkExtension`) | Apple Developer ID | All binaries via `NETransparentProxyProvider` + `NEDNSProxyProvider` (see [`macos/MordNetworkExtension`](macos/MordNetworkExtension/README.md)) |

## Workspace layout

| Path | Role |
| :--- | :--- |
| `crates/mord-core` | Interface/VPN/DNS discovery, AmneziaWG & WireGuard parser/runner, metered bridge proxy, typed storage, native OS logging |
| `crates/mord-backend` | Cross-platform `MordController` bridging GUI/CLI with OS engines |
| `crates/mord-gui` | Dioxus 0.7 desktop UI (`dioxus-stores` + `dioxus-primitives`) and tray icon |
| `crates/mord-cli` | `mord` command-line client |
| `crates/mord-daemon` | Privileged Linux `mordd` daemon |
| `crates/mord-linux` | cgroup v2, `nftables`, `ip rule`, `SO_BINDTODEVICE` DNS forwarder |
| `crates/mord-macos` | Process launcher, isolated browser profiles, `MordNetworkExtension` IPC |
| `crates/mord-hostile` | Red-team escape tester and integration harness (`cargo test --workspace`) |
| `macos/MordNetworkExtension` | Optional Swift `NETransparentProxy` + `NEDNSProxy` System Extension |

## Testing

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Linux full kernel-cage escape test (requires root / CAP_NET_ADMIN)
sudo ./scripts/test-linux-cage.sh
```

## CI / Releases

- Pushing a PR runs clippy, the full workspace test suite, and an unsigned `xcodebuild` check of `MordNetworkExtension` on `ubuntu-24.04` and `macos-15`.
- Tagging a release (`git tag v0.1.0 && git push --tags`) builds macOS `arm64` + `x86_64` DMGs and Linux `x86_64` + `aarch64` tarballs and attaches them to a GitHub Release.
- To enable Apple Developer ID signing, embedded `MordNetworkExtension`, and notarization in CI, add `APPLE_DEVELOPER_CERT_P12_BASE64`, `APPLE_DEVELOPER_CERT_PASSWORD`, `APPLE_TEAM_ID`, `APPLE_APP_PROVISIONING_PROFILE_BASE64`, `APPLE_EXT_PROVISIONING_PROFILE_BASE64`, `APPLE_ID`, and `APPLE_APP_SPECIFIC_PASSWORD` as repository secrets.

## License

Dual-licensed under [MIT](https://opensource.org/licenses/MIT) or [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0), at your option.
