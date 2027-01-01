import Foundation
import Network
@preconcurrency import NetworkExtension
import os.log

/// macOS `NEDNSProxyProvider` that intercepts per-application DNS queries (which otherwise
/// originate from `mDNSResponder`) and forwards queries from Mord-managed apps over
/// `IP_BOUND_IF`-bound sockets to the bound VPN/interface's DNS servers.
public final class DNSProxyProvider: NEDNSProxyProvider, @unchecked Sendable {
    private let logger = Logger(subsystem: "io.mord.jailer", category: "DNSProxy")
    private let dnsQueue = DispatchQueue(label: "io.mord.dns.io", attributes: .concurrent)

    public override func startProxy(
        options: [String: Any]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        RuleStore.shared.startControlServerIfNeeded()
        logger.info("Mord DNSProxyProvider active")
        completionHandler(nil)
    }

    public override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping Mord DNSProxyProvider (reason=\(reason.rawValue))")
        completionHandler()
    }

    public override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let rule = RuleStore.shared.match(metaData: flow.metaData) else {
            return false
        }

        // Fail closed if the bound interface is unavailable/down so DNS never falls back to en0/default NIC!
        let targetIface = rule.interface ?? rule.proxy?.viaInterface ?? ""
        if !targetIface.isEmpty && !BoundSocketRelay.isInterfaceAvailable(targetIface) {
            logger.warning("Blocking DNS flow: bound interface \(targetIface, privacy: .public) is unavailable")
            let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ENETDOWN))
            flow.closeReadWithError(err)
            flow.closeWriteWithError(err)
            return true
        }

        guard !rule.resolvedDns.isEmpty else {
            return false
        }

        if let udpFlow = flow as? NEAppProxyUDPFlow {
            handleDnsUdpFlow(udpFlow, rule: rule)
            return true
        }
        return false
    }

    private func handleDnsUdpFlow(_ flow: NEAppProxyUDPFlow, rule: BindingRule) {
        flow.open(withLocalFlowEndpoint: nil) { [weak self] err in
            guard err == nil else { return }
            self?.pumpDnsDatagrams(flow: flow, rule: rule)
        }
    }

    private func pumpDnsDatagrams(flow: NEAppProxyUDPFlow, rule: BindingRule) {
        flow.readDatagrams { [weak self] datagrams, err in
            guard err == nil, let datagrams, !datagrams.isEmpty else {
                flow.closeReadWithError(err)
                flow.closeWriteWithError(err)
                return
            }

            let targetIface = rule.interface ?? rule.proxy?.viaInterface ?? ""
            guard !targetIface.isEmpty else { return }
            let logger = self?.logger
            for (query, originalEndpoint) in datagrams {
                self?.dnsQueue.async {
                    for dnsServer in rule.resolvedDns {
                        if let answer = try? BoundSocketRelay.exchangeUdpDatagram(
                            payload: query,
                            serverIp: dnsServer,
                            port: 53,
                            interfaceName: targetIface
                        ) {
                            flow.writeDatagrams([(answer, originalEndpoint)]) { _ in }
                            return
                        }
                    }
                    logger?.warning("DNS lookup failed on \(targetIface, privacy: .public) across \(rule.resolvedDns.count) servers")
                }
            }

            self?.pumpDnsDatagrams(flow: flow, rule: rule)
        }
    }
}
