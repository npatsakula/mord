# MordNetworkExtension (macOS System Extension)

This System Extension implements enterprise, SIP-compatible per-application network interface & VPN DNS binding on macOS using:

- **`NETransparentProxyProvider`** (`TransparentProxyProvider.swift`) — intercepts TCP/UDP flows by `sourceAppAuditToken` (including child/helper processes via `proc_pidinfo` lineage walking) and relays outbound connections via BSD `IP_BOUND_IF` / `IPV6_BOUND_IF` (`if_nametoindex`) so `utun*` VPN tunnels and physical NICs both work reliably.
- **`NEDNSProxyProvider`** (`DNSProxyProvider.swift`) — routes DNS queries from Mord-managed apps through `IP_BOUND_IF` to the target VPN/interface's DNS servers so `mDNSResponder` does not leak DNS.
- **IPC Control Socket** (`RuleStore.swift`) — listens on `/Library/Application Support/Mord/mordd.sock` using the exact JSON protocol defined in `crates/mord-core/src/ipc.rs`.

## Building & Signing (Enterprise / Developer ID)

1. Install **Xcode** and **XcodeGen** (`brew install xcodegen`).
2. Ensure your Apple Developer account has the **Network Extension (`app-proxy-provider-systemextension`, `dns-proxy-systemextension`)** capability enabled for `io.mord.jailer` and `io.mord.jailer.NetworkExtension`.
3. Set `DEVELOPMENT_TEAM` in `project.yml` and run:
   ```bash
   cd macos/MordNetworkExtension
   xcodegen generate
   xcodebuild -scheme MordNetworkExtension -configuration Release
   ```
4. Embed `MordNetworkExtension.systemextension` into `Mord.app/Contents/Library/SystemExtensions/`, place `Mord.app` in `/Applications`, and approve the System Extension in **System Settings → Privacy & Security** (or pre-approve via MDM `com.apple.system-extension-policy` payload for enterprise fleets).
