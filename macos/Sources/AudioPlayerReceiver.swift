import Foundation
import AVFoundation
import CoreAudio
import os

/// Thin native macOS receiver linked directly to Rust `libaudiobridge_ffi.a`.
///
/// `AVAudioSourceNode` render callback ONLY calls `ab_receiver_pull_planar_f32`
/// (ZERO heap allocations, ZERO locks; runs Rust's `AdaptiveDriftResampler`).
public final class AudioPlayerReceiver: @unchecked Sendable {
    public enum PlayerError: Error, LocalizedError, Sendable {
        case audioFormatFailed
        case engineStartFailed(String)

        public var errorDescription: String? {
            switch self {
            case .audioFormatFailed:
                return "Failed to construct 48 kHz stereo AVAudioFormat"
            case .engineStartFailed(let m):
                return "AVAudioEngine failed to start: \(m)"
            }
        }
    }

    private var receiverFFI: ReceiverFFI?
    private var audioEngine: AVAudioEngine?
    private var sourceNode: AVAudioSourceNode?
    private var slotPollTimer: DispatchSourceTimer?
    private var slotToDeviceID: [UInt8: AudioDeviceID] = [:]
    private var currentActiveSlot: UInt8 = 0

    private let stateLock = OSAllocatedUnfairLock(initialState: Optional<String>.none)

    public init() {}

    deinit {
        stop()
    }

    public var isRunning: Bool {
        receiverFFI != nil
    }

    public var lastError: String? {
        stateLock.withLock { $0 }
    }

    public func stats() -> AbReceiverStats {
        receiverFFI?.stats() ?? AbReceiverStats()
    }

    public func start(config: ReceiverConfigModel, exposeRules: [String]) throws {
        if isRunning { return }
        stateLock.withLock { $0 = nil }

        let (exposedSinks, slotMap) = CoreAudioDevices.enumerateExposedSinks(exposeRules: exposeRules)
        self.slotToDeviceID = slotMap

        let ffi: ReceiverFFI
        do {
            ffi = try ReceiverFFI(config: config, exposedSinks: exposedSinks)
        } catch {
            recordError(error.localizedDescription)
            throw error
        }
        self.receiverFFI = ffi
        self.currentActiveSlot = ffi.stats().active_sink_slot

        guard let rawHandle = ffi.rawHandle else {
            stop()
            throw BridgeError.ffi(code: AB_ERR_NULL, message: "Receiver handle was null")
        }

        guard let format = AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: Double(config.sample_rate),
            channels: AVAudioChannelCount(config.channels),
            interleaved: false
        ) else {
            stop()
            let err = PlayerError.audioFormatFailed
            recordError(err.localizedDescription)
            throw err
        }

        let engine = AVAudioEngine()
        // Real-time render block: ZERO heap allocations, ZERO locks!
        let node = AVAudioSourceNode(format: format) { _, _, frameCount, audioBufferList -> OSStatus in
            let abl = UnsafeMutableAudioBufferListPointer(audioBufferList)
            let frames = Int(frameCount)
            if abl.count >= 2,
               let lRaw = abl[0].mData,
               let rRaw = abl[1].mData {
                let lPtr = lRaw.assumingMemoryBound(to: Float.self)
                let rPtr = rRaw.assumingMemoryBound(to: Float.self)
                _ = ab_receiver_pull_planar_f32(rawHandle, lPtr, rPtr, frames)
            } else if abl.count == 1, let raw = abl[0].mData {
                let ptr = raw.assumingMemoryBound(to: Float.self)
                _ = ab_receiver_pull_interleaved_f32(rawHandle, ptr, frames)
            }
            return noErr
        }

        engine.attach(node)
        engine.connect(node, to: engine.mainMixerNode, format: format)

        if let initialDev = slotMap[currentActiveSlot] {
            CoreAudioDevices.setOutputDevice(engine: engine, deviceID: initialDev)
        }

        do {
            try engine.start()
        } catch {
            stop()
            let err = PlayerError.engineStartFailed(error.localizedDescription)
            recordError(err.localizedDescription)
            throw err
        }

        self.audioEngine = engine
        self.sourceNode = node

        // Poll active_sink_slot on a background timer to retarget CoreAudio output on slot change
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250))
        timer.setEventHandler { [weak self] in
            self?.checkSinkRetarget()
        }
        timer.resume()
        self.slotPollTimer = timer

        AudioBridgeLogger.shared.log(
            "AudioPlayerReceiver: listening on \(config.bind_ip):\(ffi.localPort) (exposed \(exposedSinks.count) macOS sinks)"
        )
    }

    public func stop() {
        let wasRunning = isRunning
        slotPollTimer?.cancel()
        slotPollTimer = nil

        // CRITICAL: Stop AVAudioEngine BEFORE stopping/freeing the Rust FFI handle!
        if let engine = audioEngine {
            engine.stop()
            if let node = sourceNode {
                engine.detach(node)
            }
            audioEngine = nil
            sourceNode = nil
        }

        receiverFFI?.stop()
        receiverFFI = nil
        slotToDeviceID.removeAll()
        currentActiveSlot = 0

        if wasRunning {
            AudioBridgeLogger.shared.log("AudioPlayerReceiver: stopped")
        }
    }

    private func checkSinkRetarget() {
        guard let ffi = receiverFFI, let engine = audioEngine else { return }
        let slot = ffi.stats().active_sink_slot
        guard slot != 0, slot != currentActiveSlot else { return }
        currentActiveSlot = slot
        if let devID = slotToDeviceID[slot] {
            if CoreAudioDevices.setOutputDevice(engine: engine, deviceID: devID) {
                AudioBridgeLogger.shared.log("AudioPlayerReceiver: retargeted output to sink slot \(slot) (AudioDeviceID \(devID))")
            }
        }
    }

    private func recordError(_ msg: String) {
        stateLock.withLock { $0 = msg }
        AudioBridgeLogger.shared.log("AudioPlayerReceiver: \(msg)")
    }
}
