import Darwin
import Foundation
import Network
@preconcurrency import NetworkExtension
import os.log

/// macOS `NETransparentProxyProvider` that intercepts per-app TCP & UDP flows and either:
///  - binds outbound connections directly to the target network interface (`IP_BOUND_IF` / `IPV6_BOUND_IF`), OR
///  - tunnels outbound TCP transparently through an upstream HTTP (`CONNECT`) or SOCKS5 proxy.
///
/// Includes anti-escape defenses:
///  - Hardcoded UDP:53 queries (e.g., to 8.8.8.8) are transparently redirected to `rule.resolvedDns`.
///  - Direct DoT (TCP:853) is blocked when kill-switch + scoped DNS are active.
///  - Fails closed when kill-switch is enabled and target interface/proxy fails.
public final class TransparentProxyProvider: NETransparentProxyProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "io.mord.jailer", category: "TransparentProxy")
    private let ioQueue = DispatchQueue(label: "io.mord.proxy.io", attributes: .concurrent)

    public override func startProxy(
        options: [String: Any]? = nil,
        completionHandler: @escaping @Sendable (Error?) -> Void
    ) {
        RuleStore.shared.startControlServerIfNeeded()

        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4Rule = NENetworkRule(
            remoteNetworkEndpoint: NWEndpoint.hostPort(host: .ipv4(.any), port: .any),
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        let ipv6Rule = NENetworkRule(
            remoteNetworkEndpoint: NWEndpoint.hostPort(host: .ipv6(.any), port: .any),
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        settings.includedNetworkRules = [ipv4Rule, ipv6Rule]

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply transparent proxy settings: \(error.localizedDescription, privacy: .public)")
            } else {
                self?.logger.info("Mord TransparentProxyProvider active")
            }
            completionHandler(error)
        }
    }

    public override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping Mord TransparentProxyProvider (reason=\(reason.rawValue))")
        completionHandler()
    }

    public override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let rule = RuleStore.shared.match(metaData: flow.metaData) else {
            return false
        }

        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            handleTcpFlow(tcpFlow, rule: rule)
            return true
        }
        if let udpFlow = flow as? NEAppProxyUDPFlow {
            handleUdpFlow(udpFlow, rule: rule)
            return true
        }
        return false
    }

    private func handleTcpFlow(_ flow: NEAppProxyTCPFlow, rule: BindingRule) {
        guard case let .hostPort(host, nwPort) = flow.remoteFlowEndpoint else {
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
            return
        }
        let remoteHost: String
        switch host {
        case let .name(name, _): remoteHost = name
        case let .ipv4(addr): remoteHost = "\(addr)"
        case let .ipv6(addr): remoteHost = "\(addr)"
        @unknown default:
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
            return
        }
        let port = nwPort.rawValue

        // Fail closed immediately if the bound interface is currently unavailable/down
        // so macOS can NEVER route the flow over another interface (e.g., en0 Wi-Fi).
        let requiredIface = rule.interface ?? rule.proxy?.viaInterface
        if let reqIface = requiredIface, !reqIface.isEmpty,
           !BoundSocketRelay.isInterfaceAvailable(reqIface) {
            logger.warning("Blocking TCP flow: bound interface \(reqIface, privacy: .public) is unavailable")
            let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ENETDOWN))
            flow.closeReadWithError(err)
            flow.closeWriteWithError(err)
            return
        }

        // Anti-escape: block bypass DNS-over-TLS (port 853) when scoped DNS + kill-switch are enabled
        if port == 853 && rule.killSwitch && !rule.resolvedDns.isEmpty {
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
            return
        }

        ioQueue.async { [weak self] in
            do {
                let fd: Int32
                if let proxy = rule.proxy {
                    fd = try BoundSocketRelay.openViaProxy(
                        proxy: proxy,
                        destHost: remoteHost,
                        destPort: port
                    )
                } else {
                    fd = try BoundSocketRelay.openBoundTcp(
                        host: remoteHost,
                        port: port,
                        interfaceName: rule.interface
                    )
                }

                flow.open(withLocalFlowEndpoint: nil) { openErr in
                    if openErr != nil {
                        close(fd)
                        return
                    }
                    self?.pumpTcp(flow: flow, fd: fd)
                }
            } catch {
                self?.logger.error("TCP egress failed for \(remoteHost, privacy: .public):\(port) — failing closed")
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
            }
        }
    }

    private func pumpTcp(flow: NEAppProxyTCPFlow, fd: Int32) {
        func readFromApp() {
            flow.readData { data, err in
                guard err == nil, let data, !data.isEmpty else {
                    shutdown(fd, SHUT_WR)
                    return
                }
                let ok = data.withUnsafeBytes { raw -> Bool in
                    var sent = 0
                    while sent < data.count {
                        let n = send(fd, raw.baseAddress!.advanced(by: sent), data.count - sent, 0)
                        if n <= 0 { return false }
                        sent += n
                    }
                    return true
                }
                if ok {
                    readFromApp()
                } else {
                    close(fd)
                    flow.closeReadWithError(nil)
                }
            }
        }
        readFromApp()

        ioQueue.async {
            var buf = [UInt8](repeating: 0, count: 32_768)
            while true {
                let n = recv(fd, &buf, buf.count, 0)
                if n <= 0 {
                    close(fd)
                    flow.closeWriteWithError(nil)
                    break
                }
                let chunk = Data(buf[0..<n])
                let sem = DispatchSemaphore(value: 0)
                nonisolated(unsafe) var writeFailed = false
                flow.write(chunk) { err in
                    writeFailed = (err != nil)
                    sem.signal()
                }
                sem.wait()
                if writeFailed {
                    close(fd)
                    break
                }
            }
        }
    }

    private func handleUdpFlow(_ flow: NEAppProxyUDPFlow, rule: BindingRule) {
        // In proxy-only mode with kill-switch enabled, block direct UDP leaks (e.g., QUIC/443).
        if rule.proxy != nil && rule.interface == nil && rule.killSwitch {
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
            return
        }
        // Fail closed if the bound interface is unavailable/down so UDP never falls back to another NIC.
        let requiredIface = rule.interface ?? rule.proxy?.viaInterface
        if let reqIface = requiredIface, !reqIface.isEmpty,
           !BoundSocketRelay.isInterfaceAvailable(reqIface) {
            let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ENETDOWN))
            flow.closeReadWithError(err)
            flow.closeWriteWithError(err)
            return
        }
        flow.open(withLocalFlowEndpoint: nil) { [weak self] openErr in
            guard openErr == nil else { return }
            self?.pumpUdp(flow: flow, rule: rule)
        }
    }

    private func pumpUdp(flow: NEAppProxyUDPFlow, rule: BindingRule) {
        flow.readDatagrams { [weak self] datagrams, err in
            guard err == nil, let datagrams, !datagrams.isEmpty else {
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                return
            }

            let targetIface = rule.interface ?? rule.proxy?.viaInterface ?? ""
            for (payload, endpoint) in datagrams {
                guard case let .hostPort(host, nwPort) = endpoint else { continue }
                let hostStr: String
                switch host {
                case let .name(name, _): hostStr = name
                case let .ipv4(addr): hostStr = "\(addr)"
                case let .ipv6(addr): hostStr = "\(addr)"
                @unknown default: continue
                }
                let port = nwPort.rawValue

                self?.ioQueue.async {
                    // Anti-escape: redirect hardcoded UDP:53 queries (e.g., 8.8.8.8:53) to the rule's scoped DNS.
                    let dstHost = (port == 53 && !rule.resolvedDns.isEmpty)
                        ? rule.resolvedDns[0]
                        : hostStr

                    if !targetIface.isEmpty,
                       let resp = try? BoundSocketRelay.exchangeUdpDatagram(
                           payload: payload,
                           serverIp: dstHost,
                           port: port,
                           interfaceName: targetIface
                       ) {
                        flow.writeDatagrams([(resp, endpoint)]) { _ in }
                    }
                }
            }

            self?.pumpUdp(flow: flow, rule: rule)
        }
    }
}
