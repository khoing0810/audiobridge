import Foundation
import os

// MARK: - Minimal Logger (never logs key material)

public final class AudioBridgeLogger: @unchecked Sendable {
    public static let shared = AudioBridgeLogger()
    public let logPath: String
    private let lock = OSAllocatedUnfairLock()
    private let formatter: ISO8601DateFormatter

    private init() {
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.logPath = dir.appendingPathComponent("AudioBridge.log").path
        self.formatter = ISO8601DateFormatter()
        self.formatter.formatOptions = [.withInternetDateTime]
    }

    public func log(_ message: String) {
        let line = "[\(formatter.string(from: Date()))] \(message)\n"
        lock.withLock {
            if let data = line.data(using: .utf8) {
                if FileManager.default.fileExists(atPath: logPath),
                   let fh = FileHandle(forWritingAtPath: logPath) {
                    defer { try? fh.close() }
                    _ = try? fh.seekToEnd()
                    try? fh.write(contentsOf: data)
                } else {
                    try? data.write(to: URL(fileURLWithPath: logPath), options: .atomic)
                }
            }
        }
    }
}

// MARK: - FFI Error

public enum BridgeError: Error, LocalizedError, Sendable {
    case ffi(code: Int32, message: String)
    case encoding(String)
    case decoding(String)

    public var errorDescription: String? {
        switch self {
        case .ffi(let code, let message):
            return message.isEmpty ? "AudioBridge FFI error (\(code))" : message
        case .encoding(let msg):
            return "JSON encode error: \(msg)"
        case .decoding(let msg):
            return "JSON decode error: \(msg)"
        }
    }
}

// MARK: - Codable Mirrors for Rust PoolConfig / Engine JSON DTOs

public struct NodeConfigModel: Codable, Sendable, Equatable {
    public var name: String
    public var listen_ip: String?
    public var listen_port: UInt16
    public var expose_sinks: [String]
    public var default_profile: String

    public init(
        name: String = "Mac",
        listen_ip: String? = nil,
        listen_port: UInt16 = 6980,
        expose_sinks: [String] = ["*"],
        default_profile: String = "tailscale-e2e"
    ) {
        self.name = name
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.expose_sinks = expose_sinks
        self.default_profile = default_profile
    }
}

public struct AdvancedConfigModel: Codable, Sendable, Equatable {
    public var frame_count: UInt16
    public var target_latency_ms: UInt32
    public var ring_capacity_frames: Int
    public var drift_compensation: String
    public var max_drift_ppm: UInt32
    public var max_clock_skew_sec: UInt64
    public var hkdf_rate_limit_per_sec: UInt32
    public var sink_switch_rate_limit_per_sec: UInt32
    public var contention_policy: String
    public var max_concurrent_senders: UInt8

    public init(
        frame_count: UInt16 = 256,
        target_latency_ms: UInt32 = 25,
        ring_capacity_frames: Int = 4096,
        drift_compensation: String = "auto",
        max_drift_ppm: UInt32 = 500,
        max_clock_skew_sec: UInt64 = 30,
        hkdf_rate_limit_per_sec: UInt32 = 8,
        sink_switch_rate_limit_per_sec: UInt32 = 2,
        contention_policy: String = "mix",
        max_concurrent_senders: UInt8 = 4
    ) {
        self.frame_count = frame_count
        self.target_latency_ms = target_latency_ms
        self.ring_capacity_frames = ring_capacity_frames
        self.drift_compensation = drift_compensation
        self.max_drift_ppm = max_drift_ppm
        self.max_clock_skew_sec = max_clock_skew_sec
        self.hkdf_rate_limit_per_sec = hkdf_rate_limit_per_sec
        self.sink_switch_rate_limit_per_sec = sink_switch_rate_limit_per_sec
        self.contention_policy = contention_policy
        self.max_concurrent_senders = max_concurrent_senders
    }
}

public struct PeerEntryModel: Codable, Sendable, Equatable {
    public var id: String
    public var name: String
    public var profile: String
    public var host: String
    public var port: UInt16
    public var key_file: String?
    public var key_mode: String
    public var pool_domain: String?
    public var stream_name: String
    public var static_sink_slot: UInt8?

    public init(
        id: String,
        name: String,
        profile: String = "tailscale-e2e",
        host: String,
        port: UInt16 = 6980,
        key_file: String? = nil,
        key_mode: String = "pairwise",
        pool_domain: String? = nil,
        stream_name: String = "AudioBridge",
        static_sink_slot: UInt8? = nil
    ) {
        self.id = id
        self.name = name
        self.profile = profile
        self.host = host
        self.port = port
        self.key_file = key_file
        self.key_mode = key_mode
        self.pool_domain = pool_domain
        self.stream_name = stream_name
        self.static_sink_slot = static_sink_slot
    }
}

public struct PoolConfigModel: Codable, Sendable, Equatable {
    public var node: NodeConfigModel
    public var advanced: AdvancedConfigModel
    public var peers: [PeerEntryModel]

    public static var defaultPoolURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/audiobridge/pool.toml")
    }

    public static var defaultKeyURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/audiobridge/audiobridge.key")
    }
}

public struct SinkDescriptorModel: Codable, Sendable, Equatable {
    public var slot: UInt8
    public var name: String
    public var rate: UInt32
    public var `default`: Bool
}

public struct TailscalePeerModel: Codable, Sendable, Equatable {
    public var hostname: String
    public var dns_name: String
    public var ip: String
    public var os: String
    public var online: Bool
}

public struct ExposedSinkModel: Codable, Sendable, Equatable {
    public var slot: UInt8
    public var os_id: String
    public var name: String
    public var sample_rate: UInt32
    public var is_default: Bool
}

public struct TargetConfigModel: Codable, Sendable, Equatable {
    public var profile: String
    public var wire_format: String?
    public var peer_host: String
    public var port: UInt16
    public var bind_ip: String?
    public var key_file: String?
    public var pool_domain: String?
    public var stream_name: String
    public var sink_slot: UInt8

    public init(
        profile: String,
        wire_format: String? = nil,
        peer_host: String,
        port: UInt16 = 6980,
        bind_ip: String? = nil,
        key_file: String? = nil,
        pool_domain: String? = nil,
        stream_name: String = "AudioBridge",
        sink_slot: UInt8 = 0
    ) {
        self.profile = profile
        self.wire_format = wire_format
        self.peer_host = peer_host
        self.port = port
        self.bind_ip = bind_ip
        self.key_file = key_file
        self.pool_domain = pool_domain
        self.stream_name = stream_name
        self.sink_slot = sink_slot
    }

    public static func fromPeer(_ peer: PeerEntryModel, bindIP: String?, sinkSlot: UInt8) -> TargetConfigModel {
        TargetConfigModel(
            profile: peer.profile,
            wire_format: nil,
            peer_host: peer.host,
            port: peer.port,
            bind_ip: bindIP,
            key_file: peer.key_file,
            pool_domain: peer.pool_domain,
            stream_name: peer.stream_name,
            sink_slot: sinkSlot
        )
    }
}

public struct SenderConfigModel: Codable, Sendable, Equatable {
    public var target: TargetConfigModel
    public var sample_rate: UInt32
    public var channels: UInt8
    public var frame_count: UInt16
    public var ring_capacity_frames: Int

    public init(
        target: TargetConfigModel,
        sample_rate: UInt32 = 48000,
        channels: UInt8 = 2,
        frame_count: UInt16 = 256,
        ring_capacity_frames: Int = 4096
    ) {
        self.target = target
        self.sample_rate = sample_rate
        self.channels = channels
        self.frame_count = frame_count
        self.ring_capacity_frames = ring_capacity_frames
    }
}

public struct ReceiverConfigModel: Codable, Sendable, Equatable {
    public var profile: String
    public var wire_format: String?
    public var bind_ip: String
    public var port: UInt16
    public var allowed_peer_ip: String?
    public var allow_wildcard_bind: Bool
    public var key_file: String?
    public var pool_domain: String?
    public var stream_name: String
    public var sample_rate: UInt32
    public var channels: UInt8
    public var advanced: AdvancedConfigModel

    public init(
        profile: String,
        wire_format: String? = nil,
        bind_ip: String,
        port: UInt16 = 6980,
        allowed_peer_ip: String? = nil,
        allow_wildcard_bind: Bool = false,
        key_file: String? = nil,
        pool_domain: String? = nil,
        stream_name: String = "AudioBridge",
        sample_rate: UInt32 = 48000,
        channels: UInt8 = 2,
        advanced: AdvancedConfigModel = AdvancedConfigModel()
    ) {
        self.profile = profile
        self.wire_format = wire_format
        self.bind_ip = bind_ip
        self.port = port
        self.allowed_peer_ip = allowed_peer_ip
        self.allow_wildcard_bind = allow_wildcard_bind
        self.key_file = key_file
        self.pool_domain = pool_domain
        self.stream_name = stream_name
        self.sample_rate = sample_rate
        self.channels = channels
        self.advanced = advanced
    }
}

// MARK: - Thin FFI Functions

public enum BridgeFFI {
    private static let errBufLen = 512

    private static func readError(_ buf: [CChar]) -> String {
        String(cString: buf)
    }

    private static func encodeJSON<T: Encodable>(_ value: T) throws -> String {
        do {
            let data = try JSONEncoder().encode(value)
            guard let str = String(data: data, encoding: .utf8) else {
                throw BridgeError.encoding("UTF-8 conversion failed")
            }
            return str
        } catch let e as BridgeError {
            throw e
        } catch {
            throw BridgeError.encoding(error.localizedDescription)
        }
    }

    private static func decodeJSON<T: Decodable>(_ type: T.Type, from json: String) throws -> T {
        guard let data = json.data(using: .utf8) else {
            throw BridgeError.decoding("Invalid UTF-8 JSON")
        }
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw BridgeError.decoding(error.localizedDescription)
        }
    }

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { ab_free_string(ptr) }
        return String(cString: ptr)
    }

    public static func version() -> String {
        guard let ptr = ab_version() else { return "unknown" }
        return String(cString: ptr)
    }

    public static func keygen(path: String, force: Bool = false) throws {
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_keygen_file(path, force, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
    }

    public static func verifyVectors(path: String) throws -> String {
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_verify_vectors(path, &outPtr, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return takeCString(outPtr)
    }

    public static func poolLoadOrDefault(path: String = PoolConfigModel.defaultPoolURL.path) throws -> PoolConfigModel {
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_pool_load_or_default(path, &outPtr, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        let json = takeCString(outPtr)
        return try decodeJSON(PoolConfigModel.self, from: json)
    }

    public static func poolSave(path: String = PoolConfigModel.defaultPoolURL.path, pool: PoolConfigModel) throws {
        let json = try encodeJSON(pool)
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_pool_save(path, json, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
    }

    public static func poolQuerySinks(
        poolPath: String = PoolConfigModel.defaultPoolURL.path,
        peerId: String,
        bindIP: String? = nil,
        timeoutMs: UInt64 = 1500
    ) throws -> [SinkDescriptorModel] {
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc: Int32
        if let bindIP {
            rc = ab_pool_query_sinks(poolPath, peerId, bindIP, timeoutMs, &outPtr, &err, errBufLen)
        } else {
            rc = ab_pool_query_sinks(poolPath, peerId, nil, timeoutMs, &outPtr, &err, errBufLen)
        }
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return try decodeJSON([SinkDescriptorModel].self, from: takeCString(outPtr))
    }

    public static func querySinksDirect(
        target: TargetConfigModel,
        timeoutMs: UInt64 = 1500
    ) throws -> String {
        let targetJSON = try encodeJSON(target)
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_query_sinks_direct(targetJSON, timeoutMs, &outPtr, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return takeCString(outPtr)
    }

    public static func discoverTailscale() throws -> [TailscalePeerModel] {
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_pool_discover_tailscale(&outPtr, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return try decodeJSON([TailscalePeerModel].self, from: takeCString(outPtr))
    }

    public static func sendTestTone(
        target: TargetConfigModel,
        durationMs: UInt32 = 650,
        amplitude: Float = 0.25
    ) throws -> UInt64 {
        let targetJSON = try encodeJSON(target)
        var outPackets: UInt64 = 0
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_send_test_tone(targetJSON, durationMs, amplitude, &outPackets, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return outPackets
    }

    public static func sendPacketsJson(
        target: TargetConfigModel,
        packets: UInt64,
        paceMs: UInt64 = 4
    ) throws -> String {
        let targetJSON = try encodeJSON(target)
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_send_packets_json(targetJSON, packets, paceMs, &outPtr, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return takeCString(outPtr)
    }

    public static func recvCaptureJson(
        config: ReceiverConfigModel,
        exposedSinks: [ExposedSinkModel] = [],
        expectPackets: UInt64,
        timeoutSec: UInt64
    ) throws -> String {
        let cfgJSON = try encodeJSON(config)
        let sinksJSON = try encodeJSON(exposedSinks)
        var outPtr: UnsafeMutablePointer<CChar>?
        var err = [CChar](repeating: 0, count: errBufLen)
        let rc = ab_recv_capture_json(cfgJSON, sinksJSON, expectPackets, timeoutSec, &outPtr, &err, errBufLen)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: readError(err))
        }
        return takeCString(outPtr)
    }
}

// MARK: - Live Sender & Receiver FFI Handle Wrappers

public final class SenderFFI: @unchecked Sendable {
    public private(set) var rawHandle: OpaquePointer?

    public init(config: SenderConfigModel) throws {
        let data = try JSONEncoder().encode(config)
        guard let json = String(data: data, encoding: .utf8) else {
            throw BridgeError.encoding("UTF-8 conversion failed")
        }
        var err = [CChar](repeating: 0, count: 512)
        guard let handle = ab_sender_start(json, &err, 512) else {
            throw BridgeError.ffi(code: AB_ERR_INTERNAL, message: String(cString: err))
        }
        self.rawHandle = handle
    }

    deinit {
        stop()
    }

    public func setGain(_ gain: Float) {
        guard let h = rawHandle else { return }
        ab_sender_set_gain(h, gain)
    }

    public func setMuted(_ muted: Bool) {
        guard let h = rawHandle else { return }
        ab_sender_set_muted(h, muted)
    }

    public func setSinkSlot(_ slot: UInt8) {
        guard let h = rawHandle else { return }
        ab_sender_set_sink_slot(h, slot)
    }

    public func switchTarget(_ target: TargetConfigModel) throws {
        guard let h = rawHandle else {
            throw BridgeError.ffi(code: AB_ERR_NULL, message: "sender is not running")
        }
        let data = try JSONEncoder().encode(target)
        guard let json = String(data: data, encoding: .utf8) else {
            throw BridgeError.encoding("UTF-8 conversion failed")
        }
        var err = [CChar](repeating: 0, count: 512)
        let rc = ab_sender_switch_target(h, json, &err, 512)
        if rc != AB_OK {
            throw BridgeError.ffi(code: rc, message: String(cString: err))
        }
    }

    public func stats() -> AbSenderStats {
        var st = AbSenderStats()
        if let h = rawHandle {
            _ = ab_sender_stats(h, &st)
        }
        return st
    }

    public func stop() {
        if let h = rawHandle {
            rawHandle = nil
            ab_sender_stop(h)
        }
    }
}

public final class ReceiverFFI: @unchecked Sendable {
    public private(set) var rawHandle: OpaquePointer?

    public init(config: ReceiverConfigModel, exposedSinks: [ExposedSinkModel]) throws {
        let cfgData = try JSONEncoder().encode(config)
        let sinksData = try JSONEncoder().encode(exposedSinks)
        guard let cfgJSON = String(data: cfgData, encoding: .utf8),
              let sinksJSON = String(data: sinksData, encoding: .utf8) else {
            throw BridgeError.encoding("UTF-8 conversion failed")
        }
        var err = [CChar](repeating: 0, count: 512)
        guard let handle = ab_receiver_start(cfgJSON, sinksJSON, &err, 512) else {
            throw BridgeError.ffi(code: AB_ERR_INTERNAL, message: String(cString: err))
        }
        self.rawHandle = handle
    }

    deinit {
        stop()
    }

    public var localPort: UInt16 {
        guard let h = rawHandle else { return 0 }
        return ab_receiver_local_port(h)
    }

    public func stats() -> AbReceiverStats {
        var st = AbReceiverStats()
        if let h = rawHandle {
            _ = ab_receiver_stats(h, &st)
        }
        return st
    }

    public func stop() {
        if let h = rawHandle {
            rawHandle = nil
            ab_receiver_stop(h)
        }
    }
}
