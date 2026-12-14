import Foundation
import Testing
import CryptoKit
import Darwin
@testable import AudioBridgeKit

@Suite("Security Adversarial Tests")
struct SecurityAdversarialTests {
    private let fixedPSK = Data((0..<32).map { UInt8($0) })
    private let fixedSessionID = Data((0..<16).map { UInt8(0xA0 + $0) })
    private let fixedTimestamp: UInt64 = 1_760_000_000

    private func makeValidPacket(
        sender: AB01Sender,
        frames: UInt16 = 4,
        flags: UInt16 = 0,
        timestampSec: UInt64? = nil
    ) throws -> Data {
        let payload = Data(repeating: 0x33, count: Int(frames) * 4)
        return try sender.sealPacket(
            packetType: .audio,
            sampleFormat: .s16le,
            channels: 2,
            sampleRate: 48000,
            frameCount: frames,
            flags: flags,
            payload: payload,
            timestampSec: timestampSec ?? fixedTimestamp
        )
    }

    @Test("Tampered ciphertext is rejected without mutating cache")
    func tamperedCiphertextRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)
        var wire = try makeValidPacket(sender: sender)

        wire[48] ^= 0x01
        #expect(throws: AB01Error.authenticationFailed) {
            _ = try receiver.openPacket(wire, nowUnixSec: fixedTimestamp)
        }
        #expect(receiver.cachedSessionCount == 0)
    }

    @Test("Tampered AAD header is rejected without mutating cache")
    func tamperedAADRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)
        var wire = try makeValidPacket(sender: sender)

        wire[14] ^= 0x01
        #expect(throws: AB01Error.authenticationFailed) {
            _ = try receiver.openPacket(wire, nowUnixSec: fixedTimestamp)
        }
        #expect(receiver.cachedSessionCount == 0)
    }

    @Test("Tampered Poly1305 tag is rejected")
    func tamperedTagRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)
        var wire = try makeValidPacket(sender: sender)

        wire[wire.count - 1] ^= 0x80
        #expect(throws: AB01Error.authenticationFailed) {
            _ = try receiver.openPacket(wire, nowUnixSec: fixedTimestamp)
        }
    }

    @Test("Duplicate packet replay is rejected")
    func replayDuplicateRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)
        let pkt1 = try makeValidPacket(sender: sender)

        let decoded = try receiver.openPacket(pkt1, nowUnixSec: fixedTimestamp)
        #expect(decoded.header.sequence == 1)

        #expect(throws: AB01Error.replayDetected(1)) {
            _ = try receiver.openPacket(pkt1, nowUnixSec: fixedTimestamp)
        }
    }

    @Test("Replay outside 64-packet window is rejected")
    func replayOutsideWindowRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)

        let pkt1 = try makeValidPacket(sender: sender) // seq 1
        var lastPkt = pkt1
        for _ in 0..<70 {
            lastPkt = try makeValidPacket(sender: sender) // seq 2..71
        }

        _ = try receiver.openPacket(lastPkt, nowUnixSec: fixedTimestamp)

        #expect(throws: AB01Error.replayDetected(1)) {
            _ = try receiver.openPacket(pkt1, nowUnixSec: fixedTimestamp)
        }
    }

    @Test("Forged high sequence does not poison anti-replay window")
    func forgedHighSequenceDoesNotPoisonWindow() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)

        let pkt1 = try makeValidPacket(sender: sender)
        _ = try receiver.openPacket(pkt1, nowUnixSec: fixedTimestamp)

        let fakeSender = try AB01Sender(
            psk: Data(repeating: 0xFF, count: 32),
            sessionID: fixedSessionID,
            initialSequence: UInt64.max - 1
        )
        let forged = try makeValidPacket(sender: fakeSender)

        #expect(throws: AB01Error.authenticationFailed) {
            _ = try receiver.openPacket(forged, nowUnixSec: fixedTimestamp)
        }

        let pkt2 = try makeValidPacket(sender: sender)
        let decoded2 = try receiver.openPacket(pkt2, nowUnixSec: fixedTimestamp)
        #expect(decoded2.header.sequence == 2)
    }

    @Test("Unknown session flood is rate-limited and preserves active session")
    func unknownSessionFloodRateLimitedAndPreservesActiveSession() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(
            psk: fixedPSK,
            unknownSessionRatePerSec: 8.0,
            unknownSessionBurst: 8.0
        )

        let legit1 = try makeValidPacket(sender: sender)
        _ = try receiver.openPacket(legit1, nowUnixSec: fixedTimestamp, nowMonotonicSec: 100.0)
        #expect(receiver.cachedSessionCount == 1)

        var authFailures = 0
        var rateLimited = 0
        let wrongPSK = Data(repeating: 0xEE, count: 32)
        for i in 0..<20 {
            var sid = Data(repeating: 0x10, count: 16)
            sid[0] = UInt8(i)
            let attacker = try AB01Sender(psk: wrongPSK, sessionID: sid)
            let forged = try makeValidPacket(sender: attacker)
            do {
                _ = try receiver.openPacket(forged, nowUnixSec: fixedTimestamp, nowMonotonicSec: 100.0)
                Issue.record("Forged packet should never succeed")
            } catch AB01Error.authenticationFailed {
                authFailures += 1
            } catch AB01Error.rateLimited {
                rateLimited += 1
            }
        }

        // legit1 legitimately consumed 1 token of burst=8 at t=100.0, leaving 7 for the flood
        #expect(authFailures == 7)
        #expect(rateLimited == 13)
        #expect(receiver.cachedSessionCount == 1)

        let legit2 = try makeValidPacket(sender: sender)
        let decoded2 = try receiver.openPacket(legit2, nowUnixSec: fixedTimestamp, nowMonotonicSec: 100.0)
        #expect(decoded2.header.sequence == 2)
    }

    @Test("Stale and future timestamp skew rejected")
    func staleAndFutureTimestampSkewRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK, maxClockSkewSec: 30)

        let stale = try makeValidPacket(sender: sender, timestampSec: fixedTimestamp - 31)
        #expect(throws: AB01Error.timestampSkewExceeded(delta: 31, maxAllowed: 30)) {
            _ = try receiver.openPacket(stale, nowUnixSec: fixedTimestamp)
        }

        let future = try makeValidPacket(sender: sender, timestampSec: fixedTimestamp + 31)
        #expect(throws: AB01Error.timestampSkewExceeded(delta: 31, maxAllowed: 30)) {
            _ = try receiver.openPacket(future, nowUnixSec: fixedTimestamp)
        }

        let boundary = try makeValidPacket(sender: sender, timestampSec: fixedTimestamp - 30)
        _ = try receiver.openPacket(boundary, nowUnixSec: fixedTimestamp)
    }

    @Test("Truncated and oversized packets rejected")
    func truncatedAndOversizedPacketsRejected() throws {
        let receiver = try AB01Receiver(psk: fixedPSK)

        let truncated = Data(repeating: 0, count: 63)
        #expect(throws: AB01Error.invalidPacketLength(63)) {
            _ = try receiver.openPacket(truncated, nowUnixSec: fixedTimestamp)
        }

        let oversized = Data(repeating: 0, count: 1233)
        #expect(throws: AB01Error.invalidPacketLength(1233)) {
            _ = try receiver.openPacket(oversized, nowUnixSec: fixedTimestamp)
        }
    }

    @Test("Mismatched payload length rejected")
    func mismatchedPayloadLengthRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK)
        var wire = try makeValidPacket(sender: sender, frames: 4)
        wire.append(0x00)

        #expect(throws: AB01Error.payloadLengthMismatch(expected: 16, actual: 17)) {
            _ = try receiver.openPacket(wire, nowUnixSec: fixedTimestamp)
        }
    }

    @Test("Unknown flags bits rejected")
    func unknownFlagsRejected() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        #expect(throws: AB01Error.unknownFlags(0x0002)) {
            _ = try makeValidPacket(sender: sender, flags: 0x0002)
        }
    }

    @Test("Sequence exhaustion fails closed before UInt64.max")
    func sequenceExhaustionFailsClosed() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID, initialSequence: UInt64.max - 1)
        _ = try makeValidPacket(sender: sender)
        #expect(throws: AB01Error.sequenceExhausted) {
            _ = try makeValidPacket(sender: sender)
        }
    }

    @Test("Distinct sessions derive distinct HKDF keys")
    func distinctSessionsDeriveDistinctKeys() throws {
        let sidA = Data(repeating: 0x01, count: 16)
        let sidB = Data(repeating: 0x02, count: 16)
        let kA = try AB01Crypto.deriveSessionKey(psk: fixedPSK, sessionID: sidA)
        let kB = try AB01Crypto.deriveSessionKey(psk: fixedPSK, sessionID: sidB)
        #expect(kA.withUnsafeBytes { Data($0) } != kB.withUnsafeBytes { Data($0) })
    }

    @Test("Peer IP allowlist enforced")
    func peerIPAllowlistEnforced() throws {
        let sender = try AB01Sender(psk: fixedPSK, sessionID: fixedSessionID)
        let receiver = try AB01Receiver(psk: fixedPSK, allowedPeerIP: "100.64.0.10")
        let wire = try makeValidPacket(sender: sender)

        #expect(throws: AB01Error.peerIPNotAllowed("100.64.0.99")) {
            _ = try receiver.openPacket(wire, sourceIP: "100.64.0.99", nowUnixSec: fixedTimestamp)
        }

        let ok = try receiver.openPacket(wire, sourceIP: "100.64.0.10", nowUnixSec: fixedTimestamp)
        #expect(ok.header.sequence == 1)
    }

    @Test("Keygen writes 0600 atomic and insecure 0644 keyfile is refused")
    func insecureKeyfilePermissionsRejected() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("audiobridge-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let keyURL = tmpDir.appendingPathComponent("peer.key")
        let psk = try KeyStore.generatePSK()
        try KeyStore.writeKeyFileAtomic(psk: psk, to: keyURL)

        let attrs = try FileManager.default.attributesOfItem(atPath: keyURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
        #expect((perms & 0o777) == 0o600)

        let loaded = try KeyStore.readKeyFileStrict(from: keyURL)
        #expect(loaded == psk)

        #expect(Darwin.chmod(keyURL.path, 0o644) == 0)
        #expect(throws: KeyStoreError.insecurePermissions(0o644)) {
            _ = try KeyStore.readKeyFileStrict(from: keyURL)
        }
    }

    @Test("Direct LAN refuses plaintext VBAN")
    func lanRefusesPlaintext() throws {
        let cfg = TransportConfig(
            profile: .directLAN,
            wireFormat: .vban,
            localBindIP: "192.168.1.10",
            remoteHost: "192.168.1.20"
        )
        #expect(throws: TransportConfigError.plaintextRefusedOnLAN) {
            try cfg.validate()
        }

        let validLAN = TransportConfig(
            profile: .directLAN,
            wireFormat: .ab01,
            localBindIP: "192.168.1.10",
            remoteHost: "192.168.1.20"
        )
        try validLAN.validate()
    }

    @Test("Tailscale profiles reject non-CGNAT and wildcard IPs")
    func tailscaleRejectsNonCGNATAndWildcard() throws {
        let wildcardVBAN = TransportConfig(
            profile: .tailscaleVBAN,
            wireFormat: .vban,
            localBindIP: "0.0.0.0",
            remoteHost: "100.100.10.2"
        )
        #expect(throws: TransportConfigError.tailscaleRefusesWildcard(field: "localBindIP")) {
            try wildcardVBAN.validate()
        }

        let lanPeerVBAN = TransportConfig(
            profile: .tailscaleVBAN,
            wireFormat: .vban,
            localBindIP: "100.64.1.1",
            remoteHost: "192.168.1.50"
        )
        #expect(throws: TransportConfigError.tailscaleRequiresCGNAT(field: "remoteHost", value: "192.168.1.50")) {
            try lanPeerVBAN.validate()
        }

        let lanLocalE2E = TransportConfig(
            profile: .tailscaleE2E,
            wireFormat: .ab01,
            localBindIP: "10.0.0.5",
            remoteHost: "100.120.1.2"
        )
        #expect(throws: TransportConfigError.tailscaleRequiresCGNAT(field: "localBindIP", value: "10.0.0.5")) {
            try lanLocalE2E.validate()
        }

        let validTS = TransportConfig(
            profile: .tailscaleVBAN,
            wireFormat: .vban,
            localBindIP: "100.64.0.1",
            remoteHost: "100.127.255.254",
            streamName: "MacBookPro"
        )
        try validTS.validate()
    }
}
