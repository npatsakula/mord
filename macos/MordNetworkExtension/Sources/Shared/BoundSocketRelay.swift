import Darwin
import Foundation

/// Helper for opening BSD TCP/UDP sockets explicitly bound to a macOS network interface
/// via `IP_BOUND_IF` / `IPV6_BOUND_IF`, OR tunneled transparently through an upstream
/// HTTP (`CONNECT`) or SOCKS5 (RFC 1928/1929) proxy.
public enum BoundSocketError: Error {
    case interfaceNotFound(String)
    case socketCreationFailed(Int32)
    case bindInterfaceFailed(Int32)
    case connectFailed(Int32)
    case resolveFailed(String)
    case proxyHandshakeFailed(String)
}

public enum BoundSocketRelay {
    /// Returns true ONLY if `interfaceName` currently exists AND has `IFF_UP | IFF_RUNNING`.
    /// Prevents falling back to another interface when a VPN tunnel drops or is missing.
    public static func isInterfaceAvailable(_ interfaceName: String) -> Bool {
        guard !interfaceName.isEmpty, if_nametoindex(interfaceName) != 0 else {
            return false
        }
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let head = ifap else {
            return false
        }
        defer { freeifaddrs(head) }

        var cur: UnsafeMutablePointer<ifaddrs>? = head
        while let ptr = cur {
            if let cname = ptr.pointee.ifa_name, String(cString: cname) == interfaceName {
                let flags = Int32(ptr.pointee.ifa_flags)
                if (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0 {
                    return true
                }
            }
            cur = ptr.pointee.ifa_next
        }
        return false
    }

    /// Open a connected TCP socket (optionally bound via `IP_BOUND_IF` when `interfaceName` is set).
    public static func openBoundTcp(
        host: String,
        port: UInt16,
        interfaceName: String?
    ) throws -> Int32 {
        var ifindex: UInt32 = 0
        if let interfaceName, !interfaceName.isEmpty {
            guard isInterfaceAvailable(interfaceName) else {
                throw BoundSocketError.interfaceNotFound(interfaceName)
            }
            ifindex = if_nametoindex(interfaceName)
            guard ifindex != 0 else {
                throw BoundSocketError.interfaceNotFound(interfaceName)
            }
        }

        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_family = AF_UNSPEC
        var res: UnsafeMutablePointer<addrinfo>?
        let gai = getaddrinfo(host, String(port), &hints, &res)
        guard gai == 0, let first = res else {
            throw BoundSocketError.resolveFailed(host)
        }
        defer { freeaddrinfo(res) }

        var lastErrno: Int32 = EHOSTUNREACH
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            let fd = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd >= 0 {
                var boundOk = true
                if ifindex != 0 {
                    var idx = ifindex
                    let level = info.pointee.ai_family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP
                    let opt = info.pointee.ai_family == AF_INET6 ? IPV6_BOUND_IF : IP_BOUND_IF
                    if setsockopt(fd, level, opt, &idx, socklen_t(MemoryLayout<UInt32>.size)) != 0 {
                        lastErrno = errno
                        boundOk = false
                    }
                }
                if boundOk && connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    return fd
                }
                if boundOk { lastErrno = errno }
                close(fd)
            }
            cur = info.pointee.ai_next
        }
        throw BoundSocketError.connectFailed(lastErrno)
    }

    /// Open a TCP tunnel through an upstream HTTP (`CONNECT`) or SOCKS5 proxy.
    public static func openViaProxy(
        proxy: ProxyConfigPayload,
        destHost: String,
        destPort: UInt16
    ) throws -> Int32 {
        let fd = try openBoundTcp(
            host: proxy.host,
            port: proxy.port,
            interfaceName: proxy.viaInterface
        )
        do {
            if proxy.protocolName == "socks5" {
                try performSocks5Handshake(fd: fd, proxy: proxy, destHost: destHost, destPort: destPort)
            } else {
                try performHttpConnectHandshake(fd: fd, proxy: proxy, destHost: destHost, destPort: destPort)
            }
            return fd
        } catch {
            close(fd)
            throw error
        }
    }

    private static func sendAll(fd: Int32, bytes: [UInt8]) throws {
        var sent = 0
        while sent < bytes.count {
            let n = bytes.withUnsafeBytes { raw in
                send(fd, raw.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
            }
            if n <= 0 { throw BoundSocketError.proxyHandshakeFailed("short write") }
            sent += n
        }
    }

    private static func recvExact(fd: Int32, count: Int) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = out.withUnsafeMutableBytes { raw in
                recv(fd, raw.baseAddress!.advanced(by: got), count - got, 0)
            }
            if n <= 0 { throw BoundSocketError.proxyHandshakeFailed("unexpected EOF") }
            got += n
        }
        return out
    }

    private static func performHttpConnectHandshake(
        fd: Int32,
        proxy: ProxyConfigPayload,
        destHost: String,
        destPort: UInt16
    ) throws {
        let authority = destHost.contains(":") ? "[\(destHost)]:\(destPort)" : "\(destHost):\(destPort)"
        var req = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\nProxy-Connection: keep-alive\r\n"
        if let user = proxy.username, !user.isEmpty {
            let pass = proxy.password ?? ""
            let token = Data("\(user):\(pass)".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(token)\r\n"
        }
        req += "\r\n"
        try sendAll(fd: fd, bytes: Array(req.utf8))

        var respBuf = [UInt8]()
        let sentinel: [UInt8] = [13, 10, 13, 10]
        while respBuf.count < 8192 {
            let b = try recvExact(fd: fd, count: 1)
            respBuf.append(b[0])
            if respBuf.count >= 4 && Array(respBuf.suffix(4)) == sentinel {
                break
            }
        }
        let headerText = String(decoding: respBuf, as: UTF8.self)
        guard let firstLine = headerText.split(separator: "\r\n").first,
              firstLine.contains(" 200") else {
            throw BoundSocketError.proxyHandshakeFailed("HTTP CONNECT rejected: \(headerText)")
        }
    }

    private static func performSocks5Handshake(
        fd: Int32,
        proxy: ProxyConfigPayload,
        destHost: String,
        destPort: UInt16
    ) throws {
        let hasAuth = !(proxy.username ?? "").isEmpty
        try sendAll(fd: fd, bytes: hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00])
        let mresp = try recvExact(fd: fd, count: 2)
        guard mresp[0] == 0x05 else { throw BoundSocketError.proxyHandshakeFailed("bad SOCKS5 version") }
        if mresp[1] == 0x02 {
            let u = Array((proxy.username ?? "").utf8)
            let p = Array((proxy.password ?? "").utf8)
            var auth: [UInt8] = [0x01, UInt8(u.count)]
            auth.append(contentsOf: u)
            auth.append(UInt8(p.count))
            auth.append(contentsOf: p)
            try sendAll(fd: fd, bytes: auth)
            let aresp = try recvExact(fd: fd, count: 2)
            guard aresp[1] == 0x00 else { throw BoundSocketError.proxyHandshakeFailed("SOCKS5 auth denied") }
        } else if mresp[1] != 0x00 {
            throw BoundSocketError.proxyHandshakeFailed("SOCKS5 method rejected")
        }

        let hostBytes = Array(destHost.utf8)
        var req: [UInt8] = [0x05, 0x01, 0x00, 0x03, UInt8(hostBytes.count)]
        req.append(contentsOf: hostBytes)
        req.append(UInt8((destPort >> 8) & 0xff))
        req.append(UInt8(destPort & 0xff))
        try sendAll(fd: fd, bytes: req)

        let hdr = try recvExact(fd: fd, count: 4)
        guard hdr[0] == 0x05, hdr[1] == 0x00 else {
            throw BoundSocketError.proxyHandshakeFailed("SOCKS5 CONNECT failed code \(hdr[1])")
        }
        switch hdr[3] {
        case 0x01: _ = try recvExact(fd: fd, count: 6)
        case 0x03:
            let len = try recvExact(fd: fd, count: 1)[0]
            _ = try recvExact(fd: fd, count: Int(len) + 2)
        case 0x04: _ = try recvExact(fd: fd, count: 18)
        default: throw BoundSocketError.proxyHandshakeFailed("bad SOCKS5 ATYP")
        }
    }

    /// Open a UDP socket bound to `interfaceName` (IPv4 or IPv6).
    public static func openBoundUdp(
        ipv6: Bool,
        interfaceName: String
    ) throws -> Int32 {
        let ifindex = if_nametoindex(interfaceName)
        guard ifindex != 0 else {
            throw BoundSocketError.interfaceNotFound(interfaceName)
        }

        let family = ipv6 ? AF_INET6 : AF_INET
        let fd = socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw BoundSocketError.socketCreationFailed(errno)
        }

        var idx = ifindex
        let level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP
        let opt = ipv6 ? IPV6_BOUND_IF : IP_BOUND_IF
        guard setsockopt(fd, level, opt, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            let err = errno
            close(fd)
            throw BoundSocketError.bindInterfaceFailed(err)
        }
        return fd
    }

    /// Send a single UDP datagram (e.g., DNS query) over an `IP_BOUND_IF`-bound socket.
    public static func exchangeUdpDatagram(
        payload: Data,
        serverIp: String,
        port: UInt16 = 53,
        interfaceName: String,
        timeoutSeconds: Int = 3
    ) throws -> Data {
        let isV6 = serverIp.contains(":")
        let fd = try openBoundUdp(ipv6: isV6, interfaceName: interfaceName)
        defer { close(fd) }

        var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var hints = addrinfo()
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_family = isV6 ? AF_INET6 : AF_INET
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(serverIp, String(port), &hints, &res) == 0, let addr = res else {
            throw BoundSocketError.resolveFailed(serverIp)
        }
        defer { freeaddrinfo(res) }

        let sent = payload.withUnsafeBytes { ptr -> Int in
            sendto(fd, ptr.baseAddress, payload.count, 0, addr.pointee.ai_addr, addr.pointee.ai_addrlen)
        }
        guard sent >= 0 else {
            throw BoundSocketError.connectFailed(errno)
        }

        var recvBuf = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &recvBuf, recvBuf.count, 0)
        guard n > 0 else {
            throw BoundSocketError.connectFailed(errno)
        }
        return Data(recvBuf[0..<n])
    }
}
