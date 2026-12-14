import Foundation
import os

public enum AudioDSP {
    /// Zeroes NaN, +/-Inf, subnormals, and -0.0; clamps finite normal values to [-1.0, 1.0].
    @inline(__always)
    public static func sanitizeFloatSample(_ sample: Float) -> Float {
        if !sample.isFinite || sample.isSubnormal || sample == 0.0 {
            return 0.0
        }
        if sample > 1.0 { return 1.0 }
        if sample < -1.0 { return -1.0 }
        return sample
    }

    /// Sanitizes an in-place buffer of little-endian IEEE 754 Float32 bytes.
    public static func sanitizeF32LEBytes(_ data: inout Data) {
        let count = data.count / 4
        guard count > 0 else { return }
        data.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            for i in 0..<count {
                let offset = i * 4
                let bits = UInt32(base.load(fromByteOffset: offset, as: UInt8.self))
                    | (UInt32(base.load(fromByteOffset: offset + 1, as: UInt8.self)) << 8)
                    | (UInt32(base.load(fromByteOffset: offset + 2, as: UInt8.self)) << 16)
                    | (UInt32(base.load(fromByteOffset: offset + 3, as: UInt8.self)) << 24)
                let val = Float(bitPattern: bits)
                let clean = sanitizeFloatSample(val)
                let cleanBits = clean.bitPattern
                base.storeBytes(of: UInt8(truncatingIfNeeded: cleanBits), toByteOffset: offset, as: UInt8.self)
                base.storeBytes(of: UInt8(truncatingIfNeeded: cleanBits >> 8), toByteOffset: offset + 1, as: UInt8.self)
                base.storeBytes(of: UInt8(truncatingIfNeeded: cleanBits >> 16), toByteOffset: offset + 2, as: UInt8.self)
                base.storeBytes(of: UInt8(truncatingIfNeeded: cleanBits >> 24), toByteOffset: offset + 3, as: UInt8.self)
            }
        }
    }

    /// Perceptual loudness curve (quadratic) matching macOS speaker volume feel; 0.0 when muted.
    @inline(__always)
    public static func perceptualGain(volume: Float, muted: Bool) -> Float {
        if muted { return 0.0 }
        guard volume.isFinite else { return 0.0 }
        let v = max(0.0, min(1.0, volume))
        return v * v
    }

    /// Converts interleaved Float32 samples into little-endian S16LE bytes (sanitized & clamped).
    public static func f32ToS16LE(_ samples: [Float]) -> Data {
        var out = Data(count: samples.count * 2)
        out.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<samples.count {
                let clean = sanitizeFloatSample(samples[i])
                let s16 = Int16((clean * 32767.0).rounded())
                let u16 = UInt16(bitPattern: s16)
                base[i * 2] = UInt8(truncatingIfNeeded: u16)
                base[i * 2 + 1] = UInt8(truncatingIfNeeded: u16 >> 8)
            }
        }
        return out
    }

    /// Converts little-endian S16LE bytes into Float32 samples in [-1.0, 1.0].
    public static func s16LEToF32(_ data: Data) -> [Float] {
        let count = data.count / 2
        var out = [Float](repeating: 0.0, count: count)
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<count {
                let u16 = UInt16(base[i * 2]) | (UInt16(base[i * 2 + 1]) << 8)
                let s16 = Int16(bitPattern: u16)
                out[i] = max(-1.0, min(1.0, Float(s16) / 32768.0))
            }
        }
        return out
    }

    /// Converts little-endian F32LE bytes into sanitized Float32 samples in [-1.0, 1.0].
    public static func f32LEToF32Sanitized(_ data: Data) -> [Float] {
        let count = data.count / 4
        var out = [Float](repeating: 0.0, count: count)
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<count {
                let off = i * 4
                let bits = UInt32(base[off])
                    | (UInt32(base[off + 1]) << 8)
                    | (UInt32(base[off + 2]) << 16)
                    | (UInt32(base[off + 3]) << 24)
                out[i] = sanitizeFloatSample(Float(bitPattern: bits))
            }
        }
        return out
    }

    /// Generates a gentle stereo S16LE two-note chime packet (C5 523.25 Hz -> E5 659.25 Hz).
    public static func generateTestToneS16LE(
        sampleRate: Int = 48000,
        frameCount: Int = 256,
        packetIndex: Int = 0
    ) -> Data {
        var out = Data(count: frameCount * 4)
        let sr = Double(sampleRate)
        let baseSample = packetIndex * frameCount

        out.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<frameCount {
                let t = Double(baseSample + i) / sr
                let freq = t < 0.25 ? 523.25 : 659.25
                let localT = t < 0.25 ? t : (t - 0.25)
                let attack = min(1.0, localT / 0.015)
                let decay = exp(-localT * 6.0)
                let sample = 0.14 * attack * decay * sin(2.0 * .pi * freq * t)
                let s16 = Int16(max(-1.0, min(1.0, sample)) * 32767.0)
                let u16 = UInt16(bitPattern: s16)
                let lo = UInt8(truncatingIfNeeded: u16)
                let hi = UInt8(truncatingIfNeeded: u16 >> 8)
                let off = i * 4
                base[off] = lo
                base[off + 1] = hi
                base[off + 2] = lo
                base[off + 3] = hi
            }
        }
        return out
    }
}

/// Smooth one-pole gain slewer to avoid clicks on mute/volume transitions.
public struct GainSlewer: Sendable {
    public private(set) var currentGain: Float
    public let slewRate: Float

    public init(initialGain: Float = 1.0, slewRate: Float = 0.005) {
        self.currentGain = initialGain
        self.slewRate = slewRate
    }

    @inline(__always)
    public mutating func next(target: Float) -> Float {
        let clampedTarget = AudioDSP.sanitizeFloatSample(max(0.0, target))
        currentGain += (clampedTarget - currentGain) * slewRate
        if abs(clampedTarget - currentGain) < 1e-6 {
            currentGain = clampedTarget
        }
        return currentGain
    }

    public mutating func reset(to gain: Float = 1.0) {
        currentGain = gain
    }
}

/// Thread-safe, fixed-capacity stereo Float32 ring buffer.
/// Zero heap allocations occur in write/read hot paths; underruns output silence, overruns drop oldest frames.
public final class JitterRingBuffer: @unchecked Sendable {
    public struct Stats: Sendable, Equatable {
        public var bufferedFrames: Int = 0
        public var overruns: UInt64 = 0
        public var underruns: UInt64 = 0
        public var totalWrittenFrames: UInt64 = 0
        public var totalReadFrames: UInt64 = 0
    }

    private struct Storage {
        var left: [Float]
        var right: [Float]
        let capacity: Int
        var readIndex: Int = 0
        var writeIndex: Int = 0
        var count: Int = 0
        var overruns: UInt64 = 0
        var underruns: UInt64 = 0
        var totalWrittenFrames: UInt64 = 0
        var totalReadFrames: UInt64 = 0
        var prebuffering: Bool
        let prebufferFrames: Int
    }

    public let capacityFrames: Int
    private let lock: OSAllocatedUnfairLock<Storage>

    public init(capacityFrames: Int = 8192, prebufferFrames: Int = 0) {
        let cap = max(64, capacityFrames)
        let pre = max(0, min(cap / 2, prebufferFrames))
        self.capacityFrames = cap
        let storage = Storage(
            left: [Float](repeating: 0.0, count: cap),
            right: [Float](repeating: 0.0, count: cap),
            capacity: cap,
            prebuffering: pre > 0,
            prebufferFrames: pre
        )
        self.lock = OSAllocatedUnfairLock(initialState: storage)
    }

    public func reset() {
        lock.withLock { st in
            st.readIndex = 0
            st.writeIndex = 0
            st.count = 0
            st.prebuffering = st.prebufferFrames > 0
        }
    }

    public var stats: Stats {
        lock.withLock { st in
            Stats(
                bufferedFrames: st.count,
                overruns: st.overruns,
                underruns: st.underruns,
                totalWrittenFrames: st.totalWrittenFrames,
                totalReadFrames: st.totalReadFrames
            )
        }
    }

    /// Writes interleaved S16LE PCM frames (mono or stereo) into the ring buffer.
    public func writeS16LE(_ data: Data, channels: Int) {
        guard channels == 1 || channels == 2 else { return }
        let bytesPerFrame = channels * 2
        let frameCount = data.count / bytesPerFrame
        guard frameCount > 0 else { return }

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            lock.withLockUnchecked { st in
                for i in 0..<frameCount {
                    let off = i * bytesPerFrame
                    let l16 = Int16(bitPattern: UInt16(base[off]) | (UInt16(base[off + 1]) << 8))
                    let l = max(-1.0, min(1.0, Float(l16) / 32768.0))
                    let r: Float
                    if channels == 2 {
                        let r16 = Int16(bitPattern: UInt16(base[off + 2]) | (UInt16(base[off + 3]) << 8))
                        r = max(-1.0, min(1.0, Float(r16) / 32768.0))
                    } else {
                        r = l
                    }
                    Self.pushFrameLocked(&st, left: l, right: r)
                }
            }
        }
    }

    /// Writes interleaved F32LE PCM frames (mono or stereo) into the ring buffer with sanitization.
    public func writeF32LE(_ data: Data, channels: Int) {
        guard channels == 1 || channels == 2 else { return }
        let bytesPerFrame = channels * 4
        let frameCount = data.count / bytesPerFrame
        guard frameCount > 0 else { return }

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            lock.withLockUnchecked { st in
                for i in 0..<frameCount {
                    let off = i * bytesPerFrame
                    let lBits = UInt32(base[off])
                        | (UInt32(base[off + 1]) << 8)
                        | (UInt32(base[off + 2]) << 16)
                        | (UInt32(base[off + 3]) << 24)
                    let l = AudioDSP.sanitizeFloatSample(Float(bitPattern: lBits))
                    let r: Float
                    if channels == 2 {
                        let rBits = UInt32(base[off + 4])
                            | (UInt32(base[off + 5]) << 8)
                            | (UInt32(base[off + 6]) << 16)
                            | (UInt32(base[off + 7]) << 24)
                        r = AudioDSP.sanitizeFloatSample(Float(bitPattern: rBits))
                    } else {
                        r = l
                    }
                    Self.pushFrameLocked(&st, left: l, right: r)
                }
            }
        }
    }

    /// Writes stereo planar Float32 frames directly (sanitized).
    public func writeStereo(left: [Float], right: [Float]) {
        let frameCount = min(left.count, right.count)
        guard frameCount > 0 else { return }
        lock.withLock { st in
            for i in 0..<frameCount {
                Self.pushFrameLocked(
                    &st,
                    left: AudioDSP.sanitizeFloatSample(left[i]),
                    right: AudioDSP.sanitizeFloatSample(right[i])
                )
            }
        }
    }

    @inline(__always)
    private static func pushFrameLocked(_ st: inout Storage, left: Float, right: Float) {
        if st.count == st.capacity {
            // Drop oldest frame so latency stays strictly bounded
            st.readIndex = (st.readIndex + 1) % st.capacity
            st.count -= 1
            st.overruns &+= 1
        }
        st.left[st.writeIndex] = left
        st.right[st.writeIndex] = right
        st.writeIndex = (st.writeIndex + 1) % st.capacity
        st.count += 1
        st.totalWrittenFrames &+= 1
        if st.prebuffering && st.count >= st.prebufferFrames {
            st.prebuffering = false
        }
    }

    /// Real-time audio callback safe: zero allocations, fills underrun tail with 0.0 silence.
    @inline(__always)
    public func readStereoPlanar(
        left: UnsafeMutablePointer<Float>,
        right: UnsafeMutablePointer<Float>,
        frameCount: Int
    ) {
        guard frameCount > 0 else { return }
        lock.withLockUnchecked { st in
            if st.prebuffering {
                for i in 0..<frameCount {
                    left[i] = 0.0
                    right[i] = 0.0
                }
                return
            }

            let available = min(frameCount, st.count)
            for i in 0..<available {
                left[i] = st.left[st.readIndex]
                right[i] = st.right[st.readIndex]
                st.readIndex = (st.readIndex + 1) % st.capacity
            }
            st.count -= available
            st.totalReadFrames &+= UInt64(available)

            if available < frameCount {
                for i in available..<frameCount {
                    left[i] = 0.0
                    right[i] = 0.0
                }
                st.underruns &+= 1
                if st.prebufferFrames > 0 {
                    st.prebuffering = true
                }
            }
        }
    }
}
