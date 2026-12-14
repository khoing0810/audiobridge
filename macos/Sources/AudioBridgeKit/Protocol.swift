import Foundation
import CryptoKit
import Security
import os

// MARK: - AB01 Wire Protocol Constants & Types

public enum AB01Error: Error, LocalizedError, Equatable, Sendable {
    case invalidPacketLength(Int)
    case invalidMagic
    case unsupportedVersion(UInt8)
    case invalidPacketType(UInt8)
    case invalidSampleFormat(UInt8)
    case invalidChannelCount(UInt8)
    case unsupportedSampleRate(UInt32)
    case invalidFrameCount(UInt16)
    case unknownFlags(UInt16)
    case invalidSessionIDLength(Int)
    case invalidSequenceZero
    case sequenceExhausted
    case invalidPSKLength(Int)
    case payloadLengthMismatch(expected: Int, actual: Int)
    case peerIPNotAllowed(String)
    case timestampSkewExceeded(delta: UInt64, maxAllowed: UInt64)
    case replayDetected(UInt64)
    case rateLimited
    case authenticationFailed
    case randomGenerationFailed

    public var errorDescription: String? {
        switch self {
        case .invalidPacketLength(let n): return "Invalid AB01 packet length: \(n)"
        case .invalidMagic: return "Invalid AB01 magic bytes"
        case .unsupportedVersion(let v): return "Unsupported AB01 version: \(v)"
        case .invalidPacketType(let t): return "Invalid AB01 packet type: \(t)"
        case .invalidSampleFormat(let f): return "Invalid AB01 sample format: \(f)"
        case .invalidChannelCount(let c): return "Invalid AB01 channel count: \(c)"
        case .unsupportedSampleRate(let sr): return "Unsupported AB01 sample rate: \(sr)"
        case .invalidFrameCount(let fc): return "Invalid AB01 frame count: \(fc)"
        case .unknownFlags(let fl): return "Unknown AB01 flags bits set: 0x\(String(fl, radix: 16))"
        case .invalidSessionIDLength(let n): return "Invalid session_id length: \(n) (expected 16)"
        case .invalidSequenceZero: return "AB01 sequence 0 is invalid"
        case .sequenceExhausted: return "AB01 sequence counter exhausted; refusing nonce wrap"
        case .invalidPSKLength(let n): return "Invalid PSK length: \(n) (expected 32)"
        case .payloadLengthMismatch(let e, let a): return "Payload length mismatch: expected \(e), got \(a)"
        case .peerIPNotAllowed(let ip): return "Peer IP not allowed: \(ip)"
        case .timestampSkewExceeded(let d, let m): return "Timestamp skew \(d)s exceeds max \(m)s"
        case .replayDetected(let seq): return "Replay detected for sequence \(seq)"
        case .rateLimited: return "Unknown-session HKDF rate limit exceeded"
        case .authenticationFailed: return "ChaCha20-Poly1305 authentication failed"
        case .randomGenerationFailed: return "CSPRNG random generation failed"
        }
    }
}

public enum AB01PacketType: UInt8, Sendable, Equatable {
    case audio = 1
    case testTone = 2
    case keepalive = 3
}

public enum AB01SampleFormat: UInt8, Sendable, Equatable {
    case s16le = 1
    case f32le = 2

    public var bytesPerSample: Int {
        switch self {
        case .s16le: return 2
        case .f32le: return 4
        }
    }
}

public enum AB01Flags {
    public static let muted: UInt16 = 0x0001
    public static let allowedMask: UInt16 = 0x0001
}

/// Exact 48-byte AB01 wire header (little-endian).
public struct AB01Header: Sendable, Equatable {
    public static let magic: [UInt8] = [0x41, 0x42, 0x30, 0x31] // "AB01"
    public static let version: UInt8 = 0x01
    public static let size: Int = 48
    public static let tagSize: Int = 16
    public static let minPacketBytes: Int = 64
    public static let maxPacketBytes: Int = 1232
    public static let maxFrames: UInt16 = 288
    public static let allowedSampleRates: Set<UInt32> = [44100, 48000, 96000]

    public let packetType: AB01PacketType
    public let sampleFormat: AB01SampleFormat
    public let channels: UInt8
    public let sampleRate: UInt32
    public let frameCount: UInt16
    public let flags: UInt16
    public let sessionID: Data
    public let sequence: UInt64
    public let timestampSec: UInt64

    public var isMuted: Bool {
        (flags & AB01Flags.muted) != 0
    }

    public var expectedPayloadBytes: Int {
        Int(frameCount) * Int(channels) * sampleFormat.bytesPerSample
    }

    public init(
        packetType: AB01PacketType,
        sampleFormat: AB01SampleFormat,
        channels: UInt8,
        sampleRate: UInt32,
        frameCount: UInt16,
        flags: UInt16 = 0,
        sessionID: Data,
        sequence: UInt64,
        timestampSec: UInt64
    ) throws {
        guard channels == 1 || channels == 2 else {
            throw AB01Error.invalidChannelCount(channels)
        }
        guard Self.allowedSampleRates.contains(sampleRate) else {
            throw AB01Error.unsupportedSampleRate(sampleRate)
        }
        switch packetType {
        case .keepalive:
            guard frameCount == 0 else { throw AB01Error.invalidFrameCount(frameCount) }
        case .audio, .testTone:
            guard frameCount >= 1 && frameCount <= Self.maxFrames else {
                throw AB01Error.invalidFrameCount(frameCount)
            }
        }
        let payloadLen = Int(frameCount) * Int(channels) * sampleFormat.bytesPerSample
        guard Self.size + payloadLen + Self.tagSize <= Self.maxPacketBytes else {
            throw AB01Error.invalidFrameCount(frameCount)
        }
        guard (flags & ~AB01Flags.allowedMask) == 0 else {
            throw AB01Error.unknownFlags(flags)
        }
        guard sessionID.count == 16 else {
            throw AB01Error.invalidSessionIDLength(sessionID.count)
        }
        guard sequence >= 1 else {
            throw AB01Error.invalidSequenceZero
        }

        self.packetType = packetType
        self.sampleFormat = sampleFormat
        self.channels = channels
        self.sampleRate = sampleRate
        self.frameCount = frameCount
        self.flags = flags
        self.sessionID = sessionID
        self.sequence = sequence
        self.timestampSec = timestampSec
    }

    public func encode() -> Data {
        var bytes = [UInt8](repeating: 0, count: Self.size)
        bytes[0] = Self.magic[0]
        bytes[1] = Self.magic[1]
        bytes[2] = Self.magic[2]
        bytes[3] = Self.magic[3]
        bytes[4] = Self.version
        bytes[5] = packetType.rawValue
        bytes[6] = sampleFormat.rawValue
        bytes[7] = channels
        writeLE32(sampleRate, into: &bytes, at: 8)
        writeLE16(frameCount, into: &bytes, at: 12)
        writeLE16(flags, into: &bytes, at: 14)
        sessionID.withUnsafeBytes { raw in
            for i in 0..<16 {
                bytes[16 + i] = raw[i]
            }
        }
        writeLE64(sequence, into: &bytes, at: 32)
        writeLE64(timestampSec, into: &bytes, at: 40)
        return Data(bytes)
    }

    public static func decode(_ data: Data) throws -> AB01Header {
        guard data.count >= Self.size else {
            throw AB01Error.invalidPacketLength(data.count)
        }
        return try data.withUnsafeBytes { raw in
            guard raw[0] == magic[0], raw[1] == magic[1], raw[2] == magic[2], raw[3] == magic[3] else {
                throw AB01Error.invalidMagic
            }
            let ver = raw[4]
            guard ver == version else {
                throw AB01Error.unsupportedVersion(ver)
            }
            guard let pktType = AB01PacketType(rawValue: raw[5]) else {
                throw AB01Error.invalidPacketType(raw[5])
            }
            guard let fmt = AB01SampleFormat(rawValue: raw[6]) else {
                throw AB01Error.invalidSampleFormat(raw[6])
            }
            let ch = raw[7]
            let sr = readLE32(raw, at: 8)
            let fc = readLE16(raw, at: 12)
            let fl = readLE16(raw, at: 14)
            let sid = Data(raw[16..<32])
            let seq = readLE64(raw, at: 32)
            let ts = readLE64(raw, at: 40)
            return try AB01Header(
                packetType: pktType,
                sampleFormat: fmt,
                channels: ch,
                sampleRate: sr,
                frameCount: fc,
                flags: fl,
                sessionID: sid,
                sequence: seq,
                timestampSec: ts
            )
        }
    }
}

// MARK: - AB01 Crypto (HKDF-SHA256 + ChaCha20-Poly1305)

public enum AB01Crypto {
    public static let hkdfInfo = Data("audiobridge-ab01-session-key-v1".utf8)
    public static let pskSize = 32
    public static let sessionIDSize = 16

    public static func deriveSessionKey(psk: Data, sessionID: Data) throws -> SymmetricKey {
        guard psk.count == pskSize else {
            throw AB01Error.invalidPSKLength(psk.count)
        }
        guard sessionID.count == sessionIDSize else {
            throw AB01Error.invalidSessionIDLength(sessionID.count)
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: psk),
            salt: sessionID,
            info: hkdfInfo,
            outputByteCount: 32
        )
    }

    public static func makeNonce(sequence: UInt64) throws -> ChaChaPoly.Nonce {
        var nonceBytes = [UInt8](repeating: 0, count: 12)
        writeLE64(sequence, into: &nonceBytes, at: 4)
        return try ChaChaPoly.Nonce(data: nonceBytes)
    }

    public static func generateRandomBytes(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw AB01Error.randomGenerationFailed
        }
        return Data(bytes)
    }
}

// MARK: - AB01 Sender

public final class AB01Sender: @unchecked Sendable {
    public let sessionID: Data
    private let sessionKey: SymmetricKey
    private let stateLock: OSAllocatedUnfairLock<(nextSequence: UInt64, exhausted: Bool)>

    public init(psk: Data) throws {
        guard psk.count == AB01Crypto.pskSize else {
            throw AB01Error.invalidPSKLength(psk.count)
        }
        let sid = try AB01Crypto.generateRandomBytes(count: AB01Crypto.sessionIDSize)
        self.sessionID = sid
        self.sessionKey = try AB01Crypto.deriveSessionKey(psk: psk, sessionID: sid)
        self.stateLock = OSAllocatedUnfairLock(initialState: (nextSequence: 1, exhausted: false))
    }

    /// Deterministic initializer for golden test vectors and regression tests.
    public init(psk: Data, sessionID: Data, initialSequence: UInt64 = 1) throws {
        guard psk.count == AB01Crypto.pskSize else {
            throw AB01Error.invalidPSKLength(psk.count)
        }
        guard sessionID.count == AB01Crypto.sessionIDSize else {
            throw AB01Error.invalidSessionIDLength(sessionID.count)
        }
        guard initialSequence >= 1 else {
            throw AB01Error.invalidSequenceZero
        }
        self.sessionID = sessionID
        self.sessionKey = try AB01Crypto.deriveSessionKey(psk: psk, sessionID: sessionID)
        let alreadyExhausted = (initialSequence == UInt64.max)
        self.stateLock = OSAllocatedUnfairLock(initialState: (nextSequence: initialSequence, exhausted: alreadyExhausted))
    }

    public func sealPacket(
        packetType: AB01PacketType,
        sampleFormat: AB01SampleFormat,
        channels: UInt8,
        sampleRate: UInt32,
        frameCount: UInt16,
        flags: UInt16 = 0,
        payload: Data,
        timestampSec: UInt64 = UInt64(Date().timeIntervalSince1970)
    ) throws -> Data {
        let seq: UInt64 = try stateLock.withLock { st in
            if st.exhausted || st.nextSequence == UInt64.max {
                st.exhausted = true
                throw AB01Error.sequenceExhausted
            }
            let current = st.nextSequence
            st.nextSequence = current + 1
            if st.nextSequence == UInt64.max {
                st.exhausted = true
            }
            return current
        }

        let header = try AB01Header(
            packetType: packetType,
            sampleFormat: sampleFormat,
            channels: channels,
            sampleRate: sampleRate,
            frameCount: frameCount,
            flags: flags,
            sessionID: sessionID,
            sequence: seq,
            timestampSec: timestampSec
        )

        guard payload.count == header.expectedPayloadBytes else {
            throw AB01Error.payloadLengthMismatch(expected: header.expectedPayloadBytes, actual: payload.count)
        }

        let headerData = header.encode()
        let nonce = try AB01Crypto.makeNonce(sequence: seq)
        let sealed = try ChaChaPoly.seal(payload, using: sessionKey, nonce: nonce, authenticating: headerData)

        var wire = Data(capacity: AB01Header.size + payload.count + AB01Header.tagSize)
        wire.append(headerData)
        wire.append(sealed.ciphertext)
        wire.append(sealed.tag)
        return wire
    }
}

// MARK: - Anti-Replay 64-Packet Sliding Window

public struct AntiReplayWindow: Sendable, Equatable {
    public private(set) var highestSequence: UInt64 = 0
    public private(set) var bitmap: UInt64 = 0

    public init() {}

    /// Non-mutating check: returns true if `sequence` is fresh and acceptable.
    public func check(sequence: UInt64) -> Bool {
        guard sequence >= 1 else { return false }
        if highestSequence == 0 { return true }
        if sequence > highestSequence { return true }
        let diff = highestSequence - sequence
        if diff >= 64 { return false }
        return (bitmap & (UInt64(1) << diff)) == 0
    }

    /// Commits `sequence` after AEAD verification has succeeded.
    public mutating func commit(sequence: UInt64) {
        guard sequence >= 1 else { return }
        if highestSequence == 0 {
            highestSequence = sequence
            bitmap = 1
            return
        }
        if sequence > highestSequence {
            let shift = sequence - highestSequence
            if shift >= 64 {
                bitmap = 1
            } else {
                bitmap = (bitmap << shift) | 1
            }
            highestSequence = sequence
        } else {
            let diff = highestSequence - sequence
            if diff < 64 {
                bitmap |= (UInt64(1) << diff)
            }
        }
    }
}

// MARK: - Token Bucket Rate Limiter (for unknown-session HKDF DoS protection)

public struct TokenBucketRateLimiter: Sendable {
    public let ratePerSec: Double
    public let burst: Double
    private var tokens: Double
    private var lastRefillSec: Double?

    public init(ratePerSec: Double = 8.0, burst: Double = 8.0) {
        self.ratePerSec = ratePerSec
        self.burst = burst
        self.tokens = burst
        self.lastRefillSec = nil
    }

    public mutating func tryConsume(nowSec: Double) -> Bool {
        if let last = lastRefillSec {
            let elapsed = max(0.0, nowSec - last)
            tokens = min(burst, tokens + elapsed * ratePerSec)
        }
        lastRefillSec = nowSec
        if tokens >= 1.0 {
            tokens -= 1.0
            return true
        }
        return false
    }
}

// MARK: - AB01 Receiver (Fail-Closed Verification Order)

public struct AB01DecodedPacket: Sendable, Equatable {
    public let header: AB01Header
    public let payload: Data
}

public final class AB01Receiver: @unchecked Sendable {
    public static let defaultSessionCacheCapacity = 4
    public static let defaultMaxClockSkewSec: UInt64 = 30

    private struct SessionEntry {
        let sessionID: Data
        let sessionKey: SymmetricKey
        var replayWindow: AntiReplayWindow
    }

    private struct State {
        var lruSessions: [SessionEntry] = [] // most-recently-used at end
        var unknownSessionLimiter: TokenBucketRateLimiter
    }

    private let psk: Data
    public let maxClockSkewSec: UInt64
    public let allowedPeerIP: String?
    public let sessionCacheCapacity: Int
    private let lock: OSAllocatedUnfairLock<State>

    public init(
        psk: Data,
        maxClockSkewSec: UInt64 = AB01Receiver.defaultMaxClockSkewSec,
        allowedPeerIP: String? = nil,
        sessionCacheCapacity: Int = AB01Receiver.defaultSessionCacheCapacity,
        unknownSessionRatePerSec: Double = 8.0,
        unknownSessionBurst: Double = 8.0
    ) throws {
        guard psk.count == AB01Crypto.pskSize else {
            throw AB01Error.invalidPSKLength(psk.count)
        }
        self.psk = psk
        self.maxClockSkewSec = maxClockSkewSec
        self.allowedPeerIP = allowedPeerIP
        self.sessionCacheCapacity = max(1, sessionCacheCapacity)
        self.lock = OSAllocatedUnfairLock(initialState: State(
            lruSessions: [],
            unknownSessionLimiter: TokenBucketRateLimiter(
                ratePerSec: unknownSessionRatePerSec,
                burst: unknownSessionBurst
            )
        ))
    }

    /// Fail-closed verification order strictly matching docs/PROTOCOL.md §3.4.
    public func openPacket(
        _ packet: Data,
        sourceIP: String? = nil,
        nowUnixSec: UInt64 = UInt64(Date().timeIntervalSince1970),
        nowMonotonicSec: Double = ProcessInfo.processInfo.systemUptime
    ) throws -> AB01DecodedPacket {
        // 1. Verify 64 <= packet.len() <= 1232
        guard packet.count >= AB01Header.minPacketBytes && packet.count <= AB01Header.maxPacketBytes else {
            throw AB01Error.invalidPacketLength(packet.count)
        }

        // 2. Parse & strictly validate 48-byte header + exact payload length match
        let headerData = packet.subdata(in: 0..<AB01Header.size)
        let header = try AB01Header.decode(headerData)
        let payloadLen = packet.count - AB01Header.minPacketBytes
        guard payloadLen == header.expectedPayloadBytes else {
            throw AB01Error.payloadLengthMismatch(expected: header.expectedPayloadBytes, actual: payloadLen)
        }

        // 3. Verify source IP matches allowlist (when configured)
        if let expectedIP = allowedPeerIP {
            guard let src = sourceIP, src == expectedIP else {
                throw AB01Error.peerIPNotAllowed(sourceIP ?? "<missing>")
            }
        }

        // 4. Verify timestamp freshness: |now - timestamp_sec| <= maxClockSkewSec
        let delta = nowUnixSec >= header.timestampSec
            ? (nowUnixSec - header.timestampSec)
            : (header.timestampSec - nowUnixSec)
        guard delta <= maxClockSkewSec else {
            throw AB01Error.timestampSkewExceeded(delta: delta, maxAllowed: maxClockSkewSec)
        }

        // 5 & 6. Lookup cached session (non-mutating replay pre-check) OR rate-limited candidate HKDF
        let candidateKey: SymmetricKey = try lock.withLock { st in
            if let entry = st.lruSessions.first(where: { $0.sessionID == header.sessionID }) {
                guard entry.replayWindow.check(sequence: header.sequence) else {
                    throw AB01Error.replayDetected(header.sequence)
                }
                return entry.sessionKey
            } else {
                guard st.unknownSessionLimiter.tryConsume(nowSec: nowMonotonicSec) else {
                    throw AB01Error.rateLimited
                }
                // Derive candidate key WITHOUT inserting into cache or evicting existing sessions!
                return try AB01Crypto.deriveSessionKey(psk: psk, sessionID: header.sessionID)
            }
        }

        // 7. Run ChaCha20-Poly1305 open; on failure drop silently with ZERO state mutation
        let ciphertextEnd = AB01Header.size + payloadLen
        let ciphertext = packet.subdata(in: AB01Header.size..<ciphertextEnd)
        let tag = packet.subdata(in: ciphertextEnd..<packet.count)
        let nonce = try AB01Crypto.makeNonce(sequence: header.sequence)

        var plaintext: Data
        do {
            let sealedBox = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            plaintext = try ChaChaPoly.open(sealedBox, using: candidateKey, authenticating: headerData)
        } catch {
            throw AB01Error.authenticationFailed
        }

        // 8. ONLY after AEAD succeeds: insert/promote in LRU cache & commit replay window
        try lock.withLock { st in
            if let idx = st.lruSessions.firstIndex(where: { $0.sessionID == header.sessionID }) {
                var entry = st.lruSessions.remove(at: idx)
                // Re-check under lock in case of concurrent threads
                guard entry.replayWindow.check(sequence: header.sequence) else {
                    st.lruSessions.append(entry)
                    throw AB01Error.replayDetected(header.sequence)
                }
                entry.replayWindow.commit(sequence: header.sequence)
                st.lruSessions.append(entry)
            } else {
                var window = AntiReplayWindow()
                window.commit(sequence: header.sequence)
                let newEntry = SessionEntry(
                    sessionID: header.sessionID,
                    sessionKey: candidateKey,
                    replayWindow: window
                )
                if st.lruSessions.count >= sessionCacheCapacity {
                    st.lruSessions.removeFirst()
                }
                st.lruSessions.append(newEntry)
            }
        }

        // Sanitize payload: honor FLAG_MUTED and sanitize F32LE NaN/Inf/subnormals
        if header.isMuted {
            plaintext = Data(count: plaintext.count)
        } else if header.sampleFormat == .f32le {
            AudioDSP.sanitizeF32LEBytes(&plaintext)
        }

        return AB01DecodedPacket(header: header, payload: plaintext)
    }

    public var cachedSessionCount: Int {
        lock.withLock { $0.lruSessions.count }
    }
}

// MARK: - VBAN 28-Byte Codec

public enum VBANError: Error, LocalizedError, Equatable, Sendable {
    case invalidPacketLength(Int)
    case invalidMagic
    case unsupportedProtocol(UInt8)
    case unsupportedSampleRate(UInt32)
    case unsupportedSampleRateIndex(UInt8)
    case invalidFrameCount(Int)
    case invalidChannelCount(Int)
    case unsupportedSampleFormat(UInt8)
    case invalidStreamName(String)
    case payloadLengthMismatch(expected: Int, actual: Int)

    public var errorDescription: String? {
        switch self {
        case .invalidPacketLength(let n): return "Invalid VBAN packet length: \(n)"
        case .invalidMagic: return "Invalid VBAN magic"
        case .unsupportedProtocol(let p): return "Unsupported VBAN sub-protocol: \(p)"
        case .unsupportedSampleRate(let sr): return "Unsupported VBAN sample rate: \(sr)"
        case .unsupportedSampleRateIndex(let i): return "Unsupported VBAN sample rate index: \(i)"
        case .invalidFrameCount(let n): return "Invalid VBAN frame count: \(n)"
        case .invalidChannelCount(let c): return "Invalid VBAN channel count: \(c)"
        case .unsupportedSampleFormat(let f): return "Unsupported VBAN sample format byte: 0x\(String(f, radix: 16))"
        case .invalidStreamName(let s): return "Invalid VBAN stream name: '\(s)'"
        case .payloadLengthMismatch(let e, let a): return "VBAN payload length mismatch: expected \(e), got \(a)"
        }
    }
}

public enum VBANSampleFormat: UInt8, Sendable, Equatable {
    case s16le = 0x01
    case f32le = 0x04

    public var bytesPerSample: Int {
        switch self {
        case .s16le: return 2
        case .f32le: return 4
        }
    }
}

public struct VBANDecodedPacket: Sendable, Equatable {
    public let sampleRate: UInt32
    public let frameCount: Int
    public let channels: Int
    public let sampleFormat: VBANSampleFormat
    public let streamName: String
    public let frameCounter: UInt32
    public let payload: Data
}

public enum VBANCodec {
    public static let headerSize = 28
    public static let maxPacketBytes = 1232
    public static let maxPayloadBytes = maxPacketBytes - headerSize // 1204

    private static let srToIndex: [UInt32: UInt8] = [
        48000: 3,
        96000: 4,
        44100: 16,
    ]

    private static let indexToSR: [UInt8: UInt32] = [
        3: 48000,
        4: 96000,
        16: 44100,
    ]

    public static func validateStreamName(_ name: String) -> Bool {
        let utf8 = Array(name.utf8)
        guard utf8.count >= 1 && utf8.count <= 16 else { return false }
        for b in utf8 {
            let isUpper = (b >= 0x41 && b <= 0x5A)
            let isLower = (b >= 0x61 && b <= 0x7A)
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isUnderscoreOrDash = (b == 0x5F || b == 0x2D)
            if !(isUpper || isLower || isDigit || isUnderscoreOrDash) {
                return false
            }
        }
        return true
    }

    public static func encode(
        sampleRate: UInt32,
        frameCount: Int,
        channels: Int,
        sampleFormat: VBANSampleFormat,
        streamName: String,
        frameCounter: UInt32,
        payload: Data
    ) throws -> Data {
        guard let srIdx = srToIndex[sampleRate] else {
            throw VBANError.unsupportedSampleRate(sampleRate)
        }
        guard frameCount >= 1 && frameCount <= 256 else {
            throw VBANError.invalidFrameCount(frameCount)
        }
        guard channels == 1 || channels == 2 else {
            throw VBANError.invalidChannelCount(channels)
        }
        guard validateStreamName(streamName) else {
            throw VBANError.invalidStreamName(streamName)
        }
        let expectedLen = frameCount * channels * sampleFormat.bytesPerSample
        guard payload.count == expectedLen else {
            throw VBANError.payloadLengthMismatch(expected: expectedLen, actual: payload.count)
        }
        guard headerSize + payload.count <= maxPacketBytes else {
            throw VBANError.invalidPacketLength(headerSize + payload.count)
        }

        var header = [UInt8](repeating: 0, count: headerSize)
        header[0] = UInt8(ascii: "V")
        header[1] = UInt8(ascii: "B")
        header[2] = UInt8(ascii: "A")
        header[3] = UInt8(ascii: "N")
        header[4] = srIdx // upper 3 bits 0x00 (Audio)
        header[5] = UInt8(frameCount - 1)
        header[6] = UInt8(channels - 1)
        header[7] = sampleFormat.rawValue // upper 5 bits 0x00 (PCM)

        let nameBytes = Array(streamName.utf8)
        for i in 0..<nameBytes.count {
            header[8 + i] = nameBytes[i]
        }
        writeLE32(frameCounter, into: &header, at: 24)

        var packet = Data(capacity: headerSize + payload.count)
        packet.append(contentsOf: header)
        packet.append(payload)
        return packet
    }

    public static func decode(_ packet: Data) throws -> VBANDecodedPacket {
        guard packet.count > headerSize && packet.count <= maxPacketBytes else {
            throw VBANError.invalidPacketLength(packet.count)
        }
        return try packet.withUnsafeBytes { raw in
            guard raw[0] == UInt8(ascii: "V"),
                  raw[1] == UInt8(ascii: "B"),
                  raw[2] == UInt8(ascii: "A"),
                  raw[3] == UInt8(ascii: "N") else {
                throw VBANError.invalidMagic
            }
            let formatSR = raw[4]
            let proto = formatSR & 0xE0
            guard proto == 0x00 else {
                throw VBANError.unsupportedProtocol(proto)
            }
            let srIdx = formatSR & 0x1F
            guard let sr = indexToSR[srIdx] else {
                throw VBANError.unsupportedSampleRateIndex(srIdx)
            }
            let frameCount = Int(raw[5]) + 1
            let channels = Int(raw[6]) + 1
            guard channels == 1 || channels == 2 else {
                throw VBANError.invalidChannelCount(channels)
            }
            let formatBit = raw[7]
            guard let fmt = VBANSampleFormat(rawValue: formatBit) else {
                throw VBANError.unsupportedSampleFormat(formatBit)
            }

            // Stream name: ASCII up to first NUL, remaining bytes must be NUL
            var nameBytes: [UInt8] = []
            var seenNul = false
            for i in 8..<24 {
                let b = raw[i]
                if b == 0 {
                    seenNul = true
                } else {
                    if seenNul {
                        throw VBANError.invalidStreamName("<embedded-nul>")
                    }
                    nameBytes.append(b)
                }
            }
            guard let streamName = String(bytes: nameBytes, encoding: .ascii),
                  validateStreamName(streamName) else {
                throw VBANError.invalidStreamName(String(bytes: nameBytes, encoding: .utf8) ?? "")
            }

            let frameCounter = readLE32(raw, at: 24)
            let expectedPayload = frameCount * channels * fmt.bytesPerSample
            let actualPayload = packet.count - headerSize
            guard actualPayload == expectedPayload else {
                throw VBANError.payloadLengthMismatch(expected: expectedPayload, actual: actualPayload)
            }

            let payload = packet.subdata(in: headerSize..<packet.count)
            return VBANDecodedPacket(
                sampleRate: sr,
                frameCount: frameCount,
                channels: channels,
                sampleFormat: fmt,
                streamName: streamName,
                frameCounter: frameCounter,
                payload: payload
            )
        }
    }
}

// MARK: - Little-Endian Helpers

@inline(__always)
private func writeLE16(_ value: UInt16, into buf: inout [UInt8], at offset: Int) {
    buf[offset] = UInt8(truncatingIfNeeded: value)
    buf[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
}

@inline(__always)
private func writeLE32(_ value: UInt32, into buf: inout [UInt8], at offset: Int) {
    buf[offset] = UInt8(truncatingIfNeeded: value)
    buf[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
    buf[offset + 2] = UInt8(truncatingIfNeeded: value >> 16)
    buf[offset + 3] = UInt8(truncatingIfNeeded: value >> 24)
}

@inline(__always)
private func writeLE64(_ value: UInt64, into buf: inout [UInt8], at offset: Int) {
    for i in 0..<8 {
        buf[offset + i] = UInt8(truncatingIfNeeded: value >> (i * 8))
    }
}

@inline(__always)
private func readLE16(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt16 {
    UInt16(raw[offset]) | (UInt16(raw[offset + 1]) << 8)
}

@inline(__always)
private func readLE32(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt32 {
    UInt32(raw[offset])
        | (UInt32(raw[offset + 1]) << 8)
        | (UInt32(raw[offset + 2]) << 16)
        | (UInt32(raw[offset + 3]) << 24)
}

@inline(__always)
private func readLE64(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt64 {
    var result: UInt64 = 0
    for i in 0..<8 {
        result |= UInt64(raw[offset + i]) << (i * 8)
    }
    return result
}
