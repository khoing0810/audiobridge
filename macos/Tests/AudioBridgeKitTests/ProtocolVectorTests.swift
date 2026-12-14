import Foundation
import Testing
import CryptoKit
@testable import AudioBridgeKit

@Suite("Protocol & Canonical Vector Tests")
struct ProtocolVectorTests {
    @Test("AB01 keepalive and 48-byte header layout")
    func ab01KeepaliveAndAudioHeaderLayout() throws {
        let psk = Data((0..<32).map { UInt8($0) })
        let sid = Data((0..<16).map { UInt8(0x10 + $0) })
        let ts: UInt64 = 1_760_000_000

        let sender = try AB01Sender(psk: psk, sessionID: sid, initialSequence: 1)
        let keepalive = try sender.sealPacket(
            packetType: .keepalive,
            sampleFormat: .s16le,
            channels: 2,
            sampleRate: 48000,
            frameCount: 0,
            flags: 0,
            payload: Data(),
            timestampSec: ts
        )
        #expect(keepalive.count == 64)
        #expect(Array(keepalive.prefix(4)) == [0x41, 0x42, 0x30, 0x31]) // "AB01"
        #expect(keepalive[4] == 0x01)
        #expect(keepalive[5] == 0x03)
        #expect(keepalive[6] == 0x01)
        #expect(keepalive[7] == 0x02)

        let receiver = try AB01Receiver(psk: psk)
        let decoded = try receiver.openPacket(keepalive, nowUnixSec: ts)
        #expect(decoded.header.packetType == .keepalive)
        #expect(decoded.header.frameCount == 0)
        #expect(decoded.payload.isEmpty)
    }

    @Test("Canonical spec/test-vectors.json verification (when present)")
    func canonicalSpecVectorsIfPresent() throws {
        let thisFile = URL(fileURLWithPath: #filePath)
        let repoRoot = thisFile
            .deletingLastPathComponent() // AudioBridgeKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // audiobridge
        let vectorsURL = repoRoot.appendingPathComponent("spec/test-vectors.json")

        guard FileManager.default.fileExists(atPath: vectorsURL.path) else {
            return
        }

        let report = try TestVectorVerifier.verifyFile(at: vectorsURL)
        #expect(report.totalPassed > 0)
    }
}
