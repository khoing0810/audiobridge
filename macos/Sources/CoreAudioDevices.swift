import Foundation
import CoreAudio
import AudioToolbox
import AVFoundation

public struct CoreAudioOutputDevice: Sendable, Equatable {
    public let deviceID: AudioDeviceID
    public let uid: String
    public let name: String
    public let sampleRate: UInt32
    public let isDefault: Bool
}

public enum CoreAudioDevices {
    /// Returns the AudioDeviceID of the current system default output device, if available.
    public static func defaultOutputDeviceID() -> AudioDeviceID {
        var deviceID = AudioDeviceID(kAudioObjectUnknown)
        var size = UInt32(MemoryLayout<AudioDeviceID>.size)
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDefaultOutputDevice,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        let status = AudioObjectGetPropertyData(
            AudioObjectID(kAudioObjectSystemObject),
            &addr,
            0,
            nil,
            &size,
            &deviceID
        )
        return status == noErr ? deviceID : AudioDeviceID(kAudioObjectUnknown)
    }

    /// Enumerates all macOS CoreAudio devices that have at least one output channel.
    public static func enumerateOutputDevices() -> [CoreAudioOutputDevice] {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDevices,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var dataSize: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(
            AudioObjectID(kAudioObjectSystemObject),
            &addr,
            0,
            nil,
            &dataSize
        ) == noErr, dataSize > 0 else {
            return []
        }

        let count = Int(dataSize) / MemoryLayout<AudioDeviceID>.size
        var deviceIDs = [AudioDeviceID](repeating: AudioDeviceID(kAudioObjectUnknown), count: count)
        guard AudioObjectGetPropertyData(
            AudioObjectID(kAudioObjectSystemObject),
            &addr,
            0,
            nil,
            &dataSize,
            &deviceIDs
        ) == noErr else {
            return []
        }

        let defaultID = defaultOutputDeviceID()
        var results: [CoreAudioOutputDevice] = []

        for devID in deviceIDs where devID != kAudioObjectUnknown {
            guard hasOutputStreams(devID) else { continue }
            let uid = readStringProperty(devID, selector: kAudioDevicePropertyDeviceUID) ?? "coreaudio-\(devID)"
            let name = readStringProperty(devID, selector: kAudioObjectPropertyName) ?? "Output #\(devID)"
            let sr = readSampleRate(devID)
            results.append(CoreAudioOutputDevice(
                deviceID: devID,
                uid: uid,
                name: name,
                sampleRate: sr,
                isDefault: devID == defaultID
            ))
        }
        return results
    }

    /// Filters local macOS output devices against `[node].expose_sinks` allowlist rules
    /// and assigns deterministic wire slots `1..=255` for `ab_receiver_start`.
    public static func enumerateExposedSinks(exposeRules: [String]) -> ([ExposedSinkModel], [UInt8: AudioDeviceID]) {
        guard !exposeRules.isEmpty else { return ([], [:]) }
        let allowAll = exposeRules.contains("*")
        let devices = enumerateOutputDevices()

        var sinks: [ExposedSinkModel] = []
        var slotToDevice: [UInt8: AudioDeviceID] = [:]

        for dev in devices {
            if sinks.count >= Int(UInt8.max) { break }
            let matched = allowAll || exposeRules.contains { rule in
                dev.uid == rule || dev.name.caseInsensitiveCompare(rule) == .orderedSame
            }
            guard matched else { continue }
            let slot = UInt8(sinks.count + 1)
            sinks.append(ExposedSinkModel(
                slot: slot,
                os_id: dev.uid,
                name: dev.name,
                sample_rate: dev.sampleRate,
                is_default: dev.isDefault
            ))
            slotToDevice[slot] = dev.deviceID
        }

        // Ensure at least one default if non-empty
        if !sinks.isEmpty && !sinks.contains(where: { $0.is_default }) {
            sinks[0].is_default = true
        }
        return (sinks, slotToDevice)
    }

    /// Retargets `AVAudioEngine`'s output node to a specific macOS `AudioDeviceID`.
    @discardableResult
    public static func setOutputDevice(engine: AVAudioEngine, deviceID: AudioDeviceID) -> Bool {
        guard deviceID != kAudioObjectUnknown, let audioUnit = engine.outputNode.audioUnit else {
            return false
        }
        var targetID = deviceID
        let status = AudioUnitSetProperty(
            audioUnit,
            kAudioOutputUnitProperty_CurrentDevice,
            kAudioUnitScope_Global,
            0,
            &targetID,
            UInt32(MemoryLayout<AudioDeviceID>.size)
        )
        return status == noErr
    }

    private static func hasOutputStreams(_ deviceID: AudioDeviceID) -> Bool {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyStreamConfiguration,
            mScope: kAudioDevicePropertyScopeOutput,
            mElement: kAudioObjectPropertyElementMain
        )
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(deviceID, &addr, 0, nil, &size) == noErr,
              size >= UInt32(MemoryLayout<AudioBufferList>.size) else {
            return false
        }
        let raw = UnsafeMutableRawPointer.allocate(byteCount: Int(size), alignment: MemoryLayout<AudioBufferList>.alignment)
        defer { raw.deallocate() }
        guard AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, raw) == noErr else {
            return false
        }
        let ablPtr = raw.assumingMemoryBound(to: AudioBufferList.self)
        let buffers = UnsafeMutableAudioBufferListPointer(ablPtr)
        return buffers.contains { $0.mNumberChannels > 0 }
    }

    private static func readStringProperty(_ deviceID: AudioDeviceID, selector: AudioObjectPropertySelector) -> String? {
        var cfStr: Unmanaged<CFString>?
        var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
        var addr = AudioObjectPropertyAddress(
            mSelector: selector,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        let status = AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &cfStr)
        guard status == noErr, let value = cfStr?.takeUnretainedValue() else { return nil }
        return value as String
    }

    private static func readSampleRate(_ deviceID: AudioDeviceID) -> UInt32 {
        var sr: Float64 = 48000.0
        var size = UInt32(MemoryLayout<Float64>.size)
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyNominalSampleRate,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        let status = AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &sr)
        if status == noErr {
            let rounded = UInt32(sr.rounded())
            if rounded == 44100 || rounded == 48000 || rounded == 96000 {
                return rounded
            }
        }
        return 48000
    }
}
