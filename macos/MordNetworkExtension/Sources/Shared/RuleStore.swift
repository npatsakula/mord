import Darwin
import Foundation
import NetworkExtension
import os.log

public struct ProxyConfigPayload: Codable, Sendable {
    public let protocolName: String
    public let host: String
    public let port: UInt16
    public let username: String?
    public let password: String?
    public let viaInterface: String?

    enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case host
        case port
        case username
        case password
        case viaInterface = "via_interface"
    }
}

/// Active per-app routing, HTTP/SOCKS5 proxy, and DNS binding registered by `mord-gui` or `mord-cli`.
public struct BindingRule: Codable, Sendable {
    public let id: String
    public let pid: UInt32
    public let pgid: UInt32?
    public let bundleId: String?
    public let executablePath: String?
    public let interface: String?
    public let proxy: ProxyConfigPayload?
    public let resolvedDns: [String]
    public let killSwitch: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case pid
        case pgid
        case bundleId = "bundle_id"
        case executablePath = "executable_path"
        case interface
        case proxy
        case resolvedDns = "resolved_dns"
        case killSwitch = "kill_switch"
    }
}

/// Thread-safe registry of active app rules + Unix socket IPC server matching `mord-core::ipc`.
public final class RuleStore: @unchecked Sendable {
    public static let shared = RuleStore()

    private let logger = Logger(subsystem: "io.mord.jailer", category: "RuleStore")
    private let lock = NSLock()
    private var rulesById: [String: BindingRule] = [:]
    private var serverStarted = false

    public static let defaultSocketPath = "/Library/Application Support/Mord/mordd.sock"

    private init() {}

    public func upsert(_ rule: BindingRule) {
        lock.lock()
        rulesById[rule.id] = rule
        lock.unlock()
        logger.info("Registered rule \(rule.id, privacy: .public) pid=\(rule.pid) iface=\(rule.interface ?? "proxy", privacy: .public)")
    }

    public func remove(id: String) {
        lock.lock()
        rulesById.removeValue(forKey: id)
        lock.unlock()
        logger.info("Removed rule \(id, privacy: .public)")
    }

    /// Match an incoming Network Extension flow against registered rules using four layers
    /// to defeat subprocess/double-fork/daemonization escapes:
    ///   1. PID / ancestor PID lineage (`proc_pidinfo`)
    ///   2. Process Group ID (`pbi_pgid`)
    ///   3. Bundle signing identifier (`sourceAppSigningIdentifier`)
    ///   4. Executable path (`proc_pidpath`) — catches `setsid()` detached hostile grandchildren
    public func match(metaData: NEFlowMetaData) -> BindingRule? {
        let info = Self.inspectAuditToken(metaData.sourceAppAuditToken)
        let signingId = metaData.sourceAppSigningIdentifier

        lock.lock()
        defer { lock.unlock() }

        // 1. Exact PID or ancestor PID match
        for pid in info.lineage {
            if let rule = rulesById.values.first(where: { $0.pid == pid }) {
                return rule
            }
        }

        // 2. Process Group ID match (defeats single-fork reparenting to PID 1)
        if let pgid = info.pgid {
            if let rule = rulesById.values.first(where: { $0.pgid == pgid || $0.pid == pgid }) {
                return rule
            }
        }

        // 3. Bundle signing identifier match (covers LaunchServices single-instance apps)
        if !signingId.isEmpty {
            if let rule = rulesById.values.first(where: { $0.bundleId == signingId }) {
                return rule
            }
        }

        // 4. Executable path match (defeats double-fork + setsid() re-exec escape)
        if let execPath = info.executablePath {
            if let rule = rulesById.values.first(where: { $0.executablePath == execPath }) {
                return rule
            }
        }

        return nil
    }

    public struct ProcessIdentity {
        public let lineage: [UInt32]
        public let pgid: UInt32?
        public let executablePath: String?
    }

    public static func inspectAuditToken(_ tokenData: Data?) -> ProcessIdentity {
        guard let tokenData, tokenData.count == MemoryLayout<audit_token_t>.size else {
            return ProcessIdentity(lineage: [], pgid: nil, executablePath: nil)
        }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { dst in
            tokenData.copyBytes(to: dst)
        }
        let leafPid = UInt32(bitPattern: Int32(bitPattern: token.val.5))
        var pgid: UInt32?
        var lineage: [UInt32] = []

        var cur = leafPid
        var depth = 0
        while cur > 1 && depth < 16 {
            lineage.append(cur)
            var bsdInfo = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            let ret = proc_pidinfo(Int32(cur), PROC_PIDTBSDINFO, 0, &bsdInfo, size)
            if ret != size {
                break
            }
            if depth == 0 && bsdInfo.pbi_pgid > 1 {
                pgid = bsdInfo.pbi_pgid
            }
            if bsdInfo.pbi_ppid == 0 || bsdInfo.pbi_ppid == cur {
                break
            }
            cur = bsdInfo.pbi_ppid
            depth += 1
        }

        var pathBuf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let pathLen = proc_pidpath(Int32(leafPid), &pathBuf, UInt32(pathBuf.count))
        let execPath = pathLen > 0
            ? String(decoding: pathBuf[0..<Int(pathLen)].map { UInt8(bitPattern: $0) }, as: UTF8.self)
            : nil

        return ProcessIdentity(lineage: lineage, pgid: pgid, executablePath: execPath)
    }

    /// Start the newline-delimited JSON Unix socket control server for `mord-gui` & `mord-cli`.
    public func startControlServerIfNeeded(socketPath: String = RuleStore.defaultSocketPath) {
        lock.lock()
        if serverStarted {
            lock.unlock()
            return
        }
        serverStarted = true
        lock.unlock()

        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.runSocketLoop(socketPath: socketPath)
        }
    }

    private func runSocketLoop(socketPath: String) {
        let dir = (socketPath as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        unlink(socketPath)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            logger.error("Failed to create control socket")
            return
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxSunPath = MemoryLayout.size(ofValue: addr.sun_path)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = socketPath.withCString { strncpy(raw, $0, maxSunPath - 1) }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0, listen(fd, 16) == 0 else {
            logger.error("Failed to bind/listen on control socket \(socketPath, privacy: .public)")
            close(fd)
            return
        }
        chmod(socketPath, 0o666)
        logger.info("MordNetworkExtension control socket listening at \(socketPath, privacy: .public)")

        while true {
            let client = accept(fd, nil, nil)
            if client < 0 { continue }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleClient(fd: client)
            }
        }
    }

    private func handleClient(fd: Int32) {
        defer { close(fd) }
        var buf = [UInt8](repeating: 0, count: 16_384)
        let n = read(fd, &buf, buf.count)
        guard n > 0 else { return }
        let lineData = Data(buf[0..<n])
        let reply = processJsonCommand(lineData) + "\n"
        _ = reply.withCString { ptr in
            write(fd, ptr, strlen(ptr))
        }
    }

    private func processJsonCommand(_ data: Data) -> String {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let op = obj["op"] as? String else {
            return #"{"status":"error","message":"invalid JSON request"}"#
        }
        switch op {
        case "ping":
            return #"{"status":"pong","version":"0.1.0"}"#
        case "register_rule":
            if let rule = try? JSONDecoder().decode(BindingRule.self, from: data) {
                upsert(rule)
                return #"{"status":"ok"}"#
            }
            return #"{"status":"error","message":"malformed register_rule payload"}"#
        case "unregister_rule":
            if let id = obj["id"] as? String {
                remove(id: id)
                return #"{"status":"ok"}"#
            }
            return #"{"status":"error","message":"missing id"}"#
        default:
            return #"{"status":"error","message":"unsupported op"}"#
        }
    }
}
