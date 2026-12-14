import Foundation
import CoreAudio
import AudioToolbox
import os

/// Thin CoreAudio Process Tap sender linked directly to Rust `libaudiobridge_ffi.a`.
///
/// Inside the real-time CoreAudio IOProc block: ONLY calls `ab_sender_push_planar_f32` or
/// `ab_sender_push_interleaved_f32` — ZERO Swift allocations, ZERO locks, ZERO syscalls!
@available(macOS 14.2, *)
public final class AudioTapSender: @unchecked Sendable {
    public enum TapError: Error, LocalizedError, Sendable {
        case tapCreationFailed(OSStatus)
        case aggregateCreationFailed(OSStatus)
        case ioProcCreationFailed(OSStatus)
        case deviceStartFailed(OSStatus)

        public var errorDescription: String? {
            switch self {
            case .tapCreationFailed(let s):
                return "AudioHardwareCreateProcessTap failed (OSStatus \(s)). Grant System Audio Recording permission."
            case .aggregateCreationFailed(let s):
                return "AudioHardwareCreateAggregateDevice failed (OSStatus \(s))."
            case .ioProcCreationFailed(let s):
                return "AudioDeviceCreateIOProcIDWithBlock failed (OSStatus \(s))."
            case .deviceStartFailed(let s):
                return "AudioDeviceStart failed (OSStatus \(s))."
            }
        }
    }

    private var tapID: AudioObjectID = kAudioObjectUnknown
    private var aggregateDeviceID: AudioObjectID = kAudioObjectUnknown
    private var ioProcID: AudioDeviceIOProcID?
    private var senderFFI: SenderFFI?

    private let stateLock = OSAllocatedUnfairLock(initialState: (sampleRate: UInt32(48000), lastError: Optional<String>.none))

    public init() {}

    deinit {
        stop()
    }

    public var isRunning: Bool {
        senderFFI != nil
    }

    public var sampleRate: UInt32 {
        stateLock.withLock { $0.sampleRate }
    }

    public var lastError: String? {
        stateLock.withLock { $0.lastError }
    }

    public func stats() -> AbSenderStats {
        senderFFI?.stats() ?? AbSenderStats()
    }

    public func applyVolume(gain: Float, muted: Bool) {
        senderFFI?.setGain(gain)
        senderFFI?.setMuted(muted)
    }

    /// Hot-switches the active peer/sink target without restarting the CoreAudio Process Tap.
    public func switchTarget(_ target: TargetConfigModel) throws {
        try senderFFI?.switchTarget(target)
    }

    /// Instantly updates the outgoing `AB01` sink slot (lock-free).
    public func setSinkSlot(_ slot: UInt8) {
        senderFFI?.setSinkSlot(slot)
    }

    public func start(
        target: TargetConfigModel,
        advanced: AdvancedConfigModel,
        initialGain: Float,
        initialMuted: Bool
    ) throws {
        if isRunning { return }
        stateLock.withLock { $0.lastError = nil }

        // 1. Create global stereo CoreAudio Process Tap (mutes local speakers while tapped)
        let tapDesc = CATapDescription(stereoGlobalTapButExcludeProcesses: [])
        tapDesc.name = "AudioBridgeProcessTap"
        tapDesc.muteBehavior = .mutedWhenTapped
        tapDesc.isExclusive = true
        tapDesc.isPrivate = true

        var newTapID = AudioObjectID(kAudioObjectUnknown)
        let tapStatus = AudioHardwareCreateProcessTap(tapDesc, &newTapID)
        guard tapStatus == noErr, newTapID != kAudioObjectUnknown else {
            cleanupCoreAudio()
            let err = TapError.tapCreationFailed(tapStatus)
            recordError(err.localizedDescription)
            throw err
        }
        self.tapID = newTapID

        var tapASBD = AudioStreamBasicDescription()
        var asbdSize = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        var fmtAddr = AudioObjectPropertyAddress(
            mSelector: kAudioTapPropertyFormat,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        _ = AudioObjectGetPropertyData(newTapID, &fmtAddr, 0, nil, &asbdSize, &tapASBD)
        let tapUID = tapDesc.uuid.uuidString

        // 2. Create private Aggregate Device containing our Process Tap
        let aggUID = "com.audiobridge.agg.\(UUID().uuidString)"
        let aggDesc: [String: Any] = [
            kAudioAggregateDeviceNameKey: "AudioBridgeAggregate",
            kAudioAggregateDeviceUIDKey: aggUID,
            kAudioAggregateDeviceIsPrivateKey: true,
            kAudioAggregateDeviceIsStackedKey: false,
            kAudioAggregateDeviceTapAutoStartKey: true,
            kAudioAggregateDeviceTapListKey: [
                [
                    kAudioSubTapUIDKey: tapUID,
                    kAudioSubTapDriftCompensationKey: true,
                ]
            ],
        ]

        var newAggID = AudioObjectID(kAudioObjectUnknown)
        let aggStatus = AudioHardwareCreateAggregateDevice(aggDesc as CFDictionary, &newAggID)
        guard aggStatus == noErr, newAggID != kAudioObjectUnknown else {
            cleanupCoreAudio()
            let err = TapError.aggregateCreationFailed(aggStatus)
            recordError(err.localizedDescription)
            throw err
        }
        self.aggregateDeviceID = newAggID

        // Request configured low-latency frame quantum
        var desiredFrames = UInt32(advanced.frame_count)
        var bufSizeAddr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyBufferFrameSize,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        _ = AudioObjectSetPropertyData(
            newAggID,
            &bufSizeAddr,
            0,
            nil,
            UInt32(MemoryLayout<UInt32>.size),
            &desiredFrames
        )

        var streamASBD = tapASBD
        var streamASBDSize = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        var streamFmtAddr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyStreamFormat,
            mScope: kAudioDevicePropertyScopeInput,
            mElement: kAudioObjectPropertyElementMain
        )
        _ = AudioObjectGetPropertyData(newAggID, &streamFmtAddr, 0, nil, &streamASBDSize, &streamASBD)

        let rawSR = streamASBD.mSampleRate > 0 ? streamASBD.mSampleRate : (tapASBD.mSampleRate > 0 ? tapASBD.mSampleRate : 48000.0)
        let roundedSR = UInt32(rawSR.rounded())
        let allowedSR: UInt32 = (roundedSR == 44100 || roundedSR == 48000 || roundedSR == 96000) ? roundedSR : 48000
        stateLock.withLock { $0.sampleRate = allowedSR }

        // 3. Start Rust live sender engine (validates policy, loads 0600 PSK, binds socket, creates SPSC ring)
        let senderCfg = SenderConfigModel(
            target: target,
            sample_rate: allowedSR,
            channels: 2,
            frame_count: advanced.frame_count,
            ring_capacity_frames: advanced.ring_capacity_frames
        )
        let ffi: SenderFFI
        do {
            ffi = try SenderFFI(config: senderCfg)
        } catch {
            cleanupCoreAudio()
            recordError(error.localizedDescription)
            throw error
        }
        ffi.setGain(initialGain)
        ffi.setMuted(initialMuted)
        ffi.setSinkSlot(target.sink_slot)
        self.senderFFI = ffi

        guard let rawHandle = ffi.rawHandle else {
            cleanupAll()
            throw BridgeError.ffi(code: AB_ERR_NULL, message: "Sender handle was null")
        }

        // 4. Attach real-time IOProc: ZERO allocations, ZERO locks, ZERO syscalls!
        var newIOProcID: AudioDeviceIOProcID?
        let ioStatus = AudioDeviceCreateIOProcIDWithBlock(&newIOProcID, newAggID, nil) { _, inInputData, _, _, _ in
            let abl = UnsafeMutableAudioBufferListPointer(UnsafeMutablePointer(mutating: inInputData))
            guard !abl.isEmpty else { return }

            if abl.count >= 2, let lData = abl[0].mData, let rData = abl[1].mData {
                let frameCount = Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size
                guard frameCount > 0 else { return }
                let lPtr = lData.assumingMemoryBound(to: Float.self)
                let rPtr = rData.assumingMemoryBound(to: Float.self)
                _ = ab_sender_push_planar_f32(rawHandle, lPtr, rPtr, frameCount)
            } else if let data = abl[0].mData {
                let channels = max(1, Int(abl[0].mNumberChannels))
                let totalFloats = Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size
                let frameCount = totalFloats / channels
                guard frameCount > 0 else { return }
                let basePtr = data.assumingMemoryBound(to: Float.self)
                if channels == 2 {
                    _ = ab_sender_push_interleaved_f32(rawHandle, basePtr, frameCount)
                } else {
                    _ = ab_sender_push_planar_f32(rawHandle, basePtr, basePtr, frameCount)
                }
            }
        }

        guard ioStatus == noErr, let procID = newIOProcID else {
            cleanupAll()
            let err = TapError.ioProcCreationFailed(ioStatus)
            recordError(err.localizedDescription)
            throw err
        }
        self.ioProcID = procID

        let startStatus = AudioDeviceStart(newAggID, procID)
        guard startStatus == noErr else {
            cleanupAll()
            let err = TapError.deviceStartFailed(startStatus)
            recordError(err.localizedDescription)
            throw err
        }

        AudioBridgeLogger.shared.log(
            "AudioTapSender: started [\(target.profile)] -> \(target.peer_host):\(target.port) slot=\(target.sink_slot) (\(allowedSR) Hz)"
        )
    }

    public func stop() {
        let wasRunning = isRunning
        cleanupAll()
        if wasRunning {
            AudioBridgeLogger.shared.log("AudioTapSender: stopped")
        }
    }

    private func recordError(_ msg: String) {
        stateLock.withLock { $0.lastError = msg }
        AudioBridgeLogger.shared.log("AudioTapSender: \(msg)")
    }

    private func cleanupCoreAudio() {
        if aggregateDeviceID != kAudioObjectUnknown {
            if let procID = ioProcID {
                _ = AudioDeviceStop(aggregateDeviceID, procID)
                _ = AudioDeviceDestroyIOProcID(aggregateDeviceID, procID)
                ioProcID = nil
            }
            _ = AudioHardwareDestroyAggregateDevice(aggregateDeviceID)
            aggregateDeviceID = kAudioObjectUnknown
        }
        if tapID != kAudioObjectUnknown {
            _ = AudioHardwareDestroyProcessTap(tapID)
            tapID = kAudioObjectUnknown
        }
    }

    private func cleanupAll() {
        // CRITICAL: Stop and destroy IOProc BEFORE stopping/freeing the Rust FFI handle!
        cleanupCoreAudio()
        senderFFI?.stop()
        senderFFI = nil
    }
}
