import Foundation
import Darwin

// MARK: - IPv4 Validation Helpers

public struct IPv4Address: Sendable, Equatable {
    public let rawHostOrder: UInt32
    public let stringValue: String

    public init?(_ string: String) {
        var addr = in_addr()
        guard inet_pton(AF_INET, string, &addr) == 1 else {
            return nil
        }
        self.rawHostOrder = UInt32(bigEndian: addr.s_addr)
        self.stringValue = string
    }

    /// RFC 6598 Tailscale CGNAT range: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255).
    public var isTailscaleCGNAT: Bool {
        (rawHostOrder & 0xFFC0_0000) == 0x6440_0000
    }

    public var isWildcard: Bool {
        rawHostOrder == 0
    }

    public var isLoopback: Bool {
        (rawHostOrder & 0xFF00_0000) == 0x7F00_0000
    }
}

// MARK: - Transport Profiles & Config

public enum TransportProfile: String, Codable, CaseIterable, Sendable {
    case directLAN = "lan"
    case tailscaleE2E = "tailscale-e2e"
    case tailscaleVBAN = "tailscale-vban"

    public var displayName: String {
        switch self {
        case .directLAN: return "Direct LAN (Encrypted)"
        case .tailscaleE2E: return "Tailscale E2E (Encrypted)"
        case .tailscaleVBAN: return "Tailscale Native VBAN"
        }
    }

    public var defaultWireFormat: WireFormat {
        switch self {
        case .directLAN, .tailscaleE2E: return .ab01
        case .tailscaleVBAN: return .vban
        }
    }
}

public enum WireFormat: String, Codable, Sendable {
    case ab01 = "ab01"
    case vban = "vban"
}

public enum StreamDirection: String, Codable, Sendable {
    case sendToRemote = "send"
    case receiveFromRemote = "receive"
    case bidirectional = "bidirectional"
}

public enum TransportConfigError: Error, LocalizedError, Equatable, Sendable {
    case plaintextRefusedOnLAN
    case plaintextRefusedOnTailscaleE2E
    case invalidIPv4(field: String, value: String)
    case tailscaleRequiresCGNAT(field: String, value: String)
    case tailscaleRefusesWildcard(field: String)
    case invalidStreamName(String)
    case invalidPort(UInt16)

    public var errorDescription: String? {
        switch self {
        case .plaintextRefusedOnLAN:
            return "Security policy: plaintext VBAN is refused on Direct LAN; AB01 AEAD is mandatory."
        case .plaintextRefusedOnTailscaleE2E:
            return "Security policy: tailscale-e2e requires AB01 AEAD."
        case .invalidIPv4(let field, let val):
            return "Invalid IPv4 address for \(field): '\(val)'"
        case .tailscaleRequiresCGNAT(let field, let val):
            return "Tailscale profile requires \(field) in 100.64.0.0/10 (got '\(val)')"
        case .tailscaleRefusesWildcard(let field):
            return "Tailscale profile refuses wildcard 0.0.0.0 for \(field)"
        case .invalidStreamName(let s):
            return "Invalid stream name '\(s)' (must match ^[A-Za-z0-9_-]{1,16}$)"
        case .invalidPort(let p):
            return "Invalid UDP port: \(p)"
        }
    }
}

public struct TransportConfig: Codable, Sendable, Equatable {
    public var profile: TransportProfile
    public var wireFormat: WireFormat
    public var direction: StreamDirection
    public var localBindIP: String
    public var remoteHost: String
    public var sendPort: UInt16
    public var receivePort: UInt16
    public var streamName: String
    public var keyFilePath: String
    public var allowPeerIP: String?
    public var maxClockSkewSec: UInt64

    public init(
        profile: TransportProfile = .tailscaleE2E,
        wireFormat: WireFormat? = nil,
        direction: StreamDirection = .sendToRemote,
        localBindIP: String = "100.64.0.1",
        remoteHost: String = "100.64.0.2",
        sendPort: UInt16 = 6980,
        receivePort: UInt16 = 6981,
        streamName: String = "MacBookPro",
        keyFilePath: String = KeyStore.defaultKeyURL.path,
        allowPeerIP: String? = nil,
        maxClockSkewSec: UInt64 = AB01Receiver.defaultMaxClockSkewSec
    ) {
        self.profile = profile
        self.wireFormat = wireFormat ?? profile.defaultWireFormat
        self.direction = direction
        self.localBindIP = localBindIP
        self.remoteHost = remoteHost
        self.sendPort = sendPort
        self.receivePort = receivePort
        self.streamName = streamName
        self.keyFilePath = keyFilePath
        self.allowPeerIP = allowPeerIP
        self.maxClockSkewSec = maxClockSkewSec
    }

    public var keyFileURL: URL {
        URL(fileURLWithPath: (keyFilePath as NSString).expandingTildeInPath)
    }

    public func validate() throws {
        guard sendPort > 0 else { throw TransportConfigError.invalidPort(sendPort) }
        guard receivePort > 0 else { throw TransportConfigError.invalidPort(receivePort) }

        guard let localIP = IPv4Address(localBindIP) else {
            throw TransportConfigError.invalidIPv4(field: "localBindIP", value: localBindIP)
        }
        guard let peerIP = IPv4Address(remoteHost) else {
            throw TransportConfigError.invalidIPv4(field: "remoteHost", value: remoteHost)
        }

        let parsedAllowPeer: IPv4Address?
        if let allow = allowPeerIP, !allow.isEmpty {
            guard let ip = IPv4Address(allow) else {
                throw TransportConfigError.invalidIPv4(field: "allowPeerIP", value: allow)
            }
            parsedAllowPeer = ip
        } else {
            parsedAllowPeer = nil
        }

        switch profile {
        case .directLAN:
            guard wireFormat == .ab01 else {
                throw TransportConfigError.plaintextRefusedOnLAN
            }
        case .tailscaleE2E:
            guard wireFormat == .ab01 else {
                throw TransportConfigError.plaintextRefusedOnTailscaleE2E
            }
            try Self.requireTailscaleIP(localIP, field: "localBindIP")
            try Self.requireTailscaleIP(peerIP, field: "remoteHost")
            if let allow = parsedAllowPeer {
                try Self.requireTailscaleIP(allow, field: "allowPeerIP")
            }
        case .tailscaleVBAN:
            try Self.requireTailscaleIP(localIP, field: "localBindIP")
            try Self.requireTailscaleIP(peerIP, field: "remoteHost")
            if let allow = parsedAllowPeer {
                try Self.requireTailscaleIP(allow, field: "allowPeerIP")
            }
            guard VBANCodec.validateStreamName(streamName) else {
                throw TransportConfigError.invalidStreamName(streamName)
            }
        }
    }

    private static func requireTailscaleIP(_ ip: IPv4Address, field: String) throws {
        if ip.isWildcard {
            throw TransportConfigError.tailscaleRefusesWildcard(field: field)
        }
        guard ip.isTailscaleCGNAT else {
            throw TransportConfigError.tailscaleRequiresCGNAT(field: field, value: ip.stringValue)
        }
    }

    // MARK: - Persistence (~/.config/audiobridge/macos.json, 0600)

    public static var defaultConfigURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/audiobridge/macos.json")
    }

    public static func load(from url: URL = defaultConfigURL) throws -> TransportConfig {
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(TransportConfig.self, from: data)
    }

    public static func loadOrDefault(from url: URL = defaultConfigURL) -> TransportConfig {
        if let cfg = try? load(from: url) {
            return cfg
        }
        return TransportConfig()
    }

    public func save(to url: URL = defaultConfigURL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)

        let tmpURL = dir.appendingPathComponent(".tmp-config-\(UUID().uuidString)")
        let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw KeyStoreError.ioError("Failed to open config temp file: \(String(cString: strerror(errno)))")
        }
        var cleanupTmp = true
        defer {
            Darwin.close(fd)
            if cleanupTmp { _ = Darwin.unlink(tmpURL.path) }
        }

        let written = data.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.write(fd, base, data.count)
        }
        guard written == data.count else {
            throw KeyStoreError.ioError("Short write saving config")
        }
        _ = Darwin.fsync(fd)
        guard Darwin.rename(tmpURL.path, url.path) == 0 else {
            throw KeyStoreError.ioError("Failed to rename config file")
        }
        cleanupTmp = false
    }
}
