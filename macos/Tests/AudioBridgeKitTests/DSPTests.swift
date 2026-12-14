import Foundation
import Testing
@testable import AudioBridgeKit

@Suite("DSP & VBAN Tests")
struct DSPTests {
    @Test("Sanitize float zeroes NaN/Inf/subnormals and clamps [-1, 1]")
    func sanitizeFloatNaNInfSubnormalAndClamp() {
        #expect(AudioDSP.sanitizeFloatSample(.nan) == 0.0)
        #expect(AudioDSP.sanitizeFloatSample(.infinity) == 0.0)
        #expect(AudioDSP.sanitizeFloatSample(-.infinity) == 0.0)
        #expect(AudioDSP.sanitizeFloatSample(Float.leastNonzeroMagnitude) == 0.0)
        #expect(AudioDSP.sanitizeFloatSample(-Float.leastNonzeroMagnitude) == 0.0)
        #expect(AudioDSP.sanitizeFloatSample(-0.0).bitPattern == Float(0.0).bitPattern)
        #expect(AudioDSP.sanitizeFloatSample(5.0) == 1.0)
        #expect(AudioDSP.sanitizeFloatSample(-999.0) == -1.0)
        #expect(AudioDSP.sanitizeFloatSample(0.25) == 0.25)
    }

    @Test("FLAG_MUTED zeroes decrypted payload")
    func mutedFlagZeroesPayloadOnReceive() throws {
        let psk = Data(repeating: 0x42, count: 32)
        let sid = Data(repeating: 0x24, count: 16)
        let sender = try AB01Sender(psk: psk, sessionID: sid)
        let receiver = try AB01Receiver(psk: psk)
        let ts: UInt64 = 1_760_000_000

        let nonZeroPCM = Data(repeating: 0x7F, count: 16)
        let wire = try sender.sealPacket(
            packetType: .audio,
            sampleFormat: .s16le,
            channels: 2,
            sampleRate: 48000,
            frameCount: 4,
            flags: AB01Flags.muted,
            payload: nonZeroPCM,
            timestampSec: ts
        )

        let decoded = try receiver.openPacket(wire, nowUnixSec: ts)
        #expect(decoded.header.isMuted)
        #expect(decoded.payload == Data(count: 16))
    }

    @Test("F32LE payload sanitized on receive")
    func f32LEPayloadSanitizedOnReceive() throws {
        let psk = Data(repeating: 0x55, count: 32)
        let sid = Data(repeating: 0x66, count: 16)
        let sender = try AB01Sender(psk: psk, sessionID: sid)
        let receiver = try AB01Receiver(psk: psk)
        let ts: UInt64 = 1_760_000_000

        let hostileSamples: [Float] = [.nan, .infinity, 1e9, -1e9, Float.leastNonzeroMagnitude, 0.5]
        var rawF32 = Data()
        for f in hostileSamples {
            var le = f.bitPattern.littleEndian
            withUnsafeBytes(of: &le) { rawF32.append(contentsOf: $0) }
        }

        let wire = try sender.sealPacket(
            packetType: .audio,
            sampleFormat: .f32le,
            channels: 2,
            sampleRate: 48000,
            frameCount: 3,
            flags: 0,
            payload: rawF32,
            timestampSec: ts
        )

        let decoded = try receiver.openPacket(wire, nowUnixSec: ts)
        let outFloats = AudioDSP.f32LEToF32Sanitized(decoded.payload)
        #expect(outFloats == [0.0, 0.0, 1.0, -1.0, 0.0, 0.5])
    }

    @Test("Ring buffer overrun drops oldest and underrun outputs silence")
    func ringBufferOverrunAndUnderrun() {
        let ring = JitterRingBuffer(capacityFrames: 64, prebufferFrames: 0)

        let leftIn = (0..<80).map { Float($0) / 100.0 }
        let rightIn = (0..<80).map { -Float($0) / 100.0 }
        ring.writeStereo(left: leftIn, right: rightIn)

        let st1 = ring.stats
        #expect(st1.bufferedFrames == 64)
        #expect(st1.overruns == 16)

        var outL = [Float](repeating: 9.0, count: 80)
        var outR = [Float](repeating: 9.0, count: 80)
        outL.withUnsafeMutableBufferPointer { lBuf in
            outR.withUnsafeMutableBufferPointer { rBuf in
                ring.readStereoPlanar(left: lBuf.baseAddress!, right: rBuf.baseAddress!, frameCount: 80)
            }
        }

        #expect(abs(outL[0] - 0.16) < 1e-5)
        #expect(abs(outR[0] - (-0.16)) < 1e-5)
        #expect(abs(outL[63] - 0.79) < 1e-5)
        for i in 64..<80 {
            #expect(outL[i] == 0.0)
            #expect(outR[i] == 0.0)
        }
        #expect(ring.stats.underruns == 1)
    }

    @Test("VBAN round-trip and stream name validation")
    func vbanRoundTripAndValidation() throws {
        let pcm = AudioDSP.generateTestToneS16LE(sampleRate: 48000, frameCount: 256, packetIndex: 0)
        let pkt = try VBANCodec.encode(
            sampleRate: 48000,
            frameCount: 256,
            channels: 2,
            sampleFormat: .s16le,
            streamName: "MacBookPro",
            frameCounter: 42,
            payload: pcm
        )
        #expect(pkt.count == 1052)

        let decoded = try VBANCodec.decode(pkt)
        #expect(decoded.sampleRate == 48000)
        #expect(decoded.frameCount == 256)
        #expect(decoded.channels == 2)
        #expect(decoded.sampleFormat == .s16le)
        #expect(decoded.streamName == "MacBookPro")
        #expect(decoded.frameCounter == 42)
        #expect(decoded.payload == pcm)

        #expect(!VBANCodec.validateStreamName(""))
        #expect(!VBANCodec.validateStreamName("has space"))
        #expect(!VBANCodec.validateStreamName("bad;injection"))
        #expect(!VBANCodec.validateStreamName("12345678901234567"))
    }

    @Test("Perceptual gain and slewer")
    func perceptualGainAndSlewer() {
        #expect(abs(AudioDSP.perceptualGain(volume: 0.5, muted: false) - 0.25) < 1e-6)
        #expect(AudioDSP.perceptualGain(volume: 0.5, muted: true) == 0.0)

        var slewer = GainSlewer(initialGain: 0.0, slewRate: 0.5)
        #expect(abs(slewer.next(target: 1.0) - 0.5) < 1e-6)
        #expect(abs(slewer.next(target: 1.0) - 0.75) < 1e-6)
    }
}
