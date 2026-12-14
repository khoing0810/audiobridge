import Foundation
import CoreAudio
import AudioToolbox
import os

public final class VolumeMonitor: @unchecked Sendable {
    public struct State: Sendable, Equatable {
        public var volume: Float = 1.0
        public var isMuted: Bool = false
        public var deviceName: String = "Default Output"

        public init(volume: Float = 1.0, isMuted: Bool = false, deviceName: String = "Default Output") {
            self.volume = volume
            self.isMuted = isMuted
            self.deviceName = deviceName
        }
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private var currentDeviceID: AudioDeviceID = kAudioObjectUnknown
    private var defaultDeviceListener: AudioObjectPropertyListenerBlock?
    private var volumeListener: AudioObjectPropertyListenerBlock?
    private var muteListener: AudioObjectPropertyListenerBlock?
    private let listenerQueue = DispatchQueue(label: "com.audiobridge.volume-monitor")

    public var onChange: (@Sendable (State) -> Void)?

    public init() {}

    deinit {
        stop()
    }

    public func start() {
        installDefaultDeviceListener()
        attachToCurrentDefaultDevice()
    }

    public func stop() {
        detachFromCurrentDevice()
        if let block = defaultDeviceListener {
            var addr = AudioObjectPropertyAddress(
                mSelector: kAudioHardwarePropertyDefaultOutputDevice,
                mScope: kAudioObjectPropertyScopeGlobal,
                mElement: kAudioObjectPropertyElementMain
            )
            AudioObjectRemovePropertyListenerBlock(
                AudioObjectID(kAudioObjectSystemObject),
                &addr,
                listenerQueue,
                block
            )
            defaultDeviceListener = nil
        }
    }

    /// Real-time safe gain value (quadratic perceptual curve, 0 when muted).
    public var effectiveGain: Float {
        stateLock.withLock { st in
            AudioDSP.perceptualGain(volume: st.volume, muted: st.isMuted)
        }
    }

    public var isMuted: Bool {
        stateLock.withLock { $0.isMuted }
    }

    public var currentState: State {
        stateLock.withLock { $0 }
    }

    private func installDefaultDeviceListener() {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDefaultOutputDevice,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        let block: AudioObjectPropertyListenerBlock = { [weak self] _, _ in
            self?.attachToCurrentDefaultDevice()
        }
        defaultDeviceListener = block
        AudioObjectAddPropertyListenerBlock(
            AudioObjectID(kAudioObjectSystemObject),
            &addr,
            listenerQueue,
            block
        )
    }

    private func attachToCurrentDefaultDevice() {
        detachFromCurrentDevice()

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
        guard status == noErr, deviceID != kAudioObjectUnknown else {
            AudioBridgeLogger.shared.log("VolumeMonitor: failed to get default output device (status=\(status))")
            return
        }

        currentDeviceID = deviceID
        let name = readDeviceName(deviceID)
        AudioBridgeLogger.shared.log("VolumeMonitor: attached to default output device \(deviceID) (\(name))")

        var volAddr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwareServiceDeviceProperty_VirtualMainVolume,
            mScope: kAudioDevicePropertyScopeOutput,
            mElement: kAudioObjectPropertyElementMain
        )
        let volBlock: AudioObjectPropertyListenerBlock = { [weak self] _, _ in
            self?.refreshVolumeAndMute()
        }
        volumeListener = volBlock
        AudioObjectAddPropertyListenerBlock(deviceID, &volAddr, listenerQueue, volBlock)

        var muteAddr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyMute,
            mScope: kAudioDevicePropertyScopeOutput,
            mElement: kAudioObjectPropertyElementMain
        )
        let muteBlock: AudioObjectPropertyListenerBlock = { [weak self] _, _ in
            self?.refreshVolumeAndMute()
        }
        muteListener = muteBlock
        AudioObjectAddPropertyListenerBlock(deviceID, &muteAddr, listenerQueue, muteBlock)

        refreshVolumeAndMute(deviceName: name)
    }

    private func detachFromCurrentDevice() {
        guard currentDeviceID != kAudioObjectUnknown else { return }
        if let block = volumeListener {
            var volAddr = AudioObjectPropertyAddress(
                mSelector: kAudioHardwareServiceDeviceProperty_VirtualMainVolume,
                mScope: kAudioDevicePropertyScopeOutput,
                mElement: kAudioObjectPropertyElementMain
            )
            AudioObjectRemovePropertyListenerBlock(currentDeviceID, &volAddr, listenerQueue, block)
            volumeListener = nil
        }
        if let block = muteListener {
            var muteAddr = AudioObjectPropertyAddress(
                mSelector: kAudioDevicePropertyMute,
                mScope: kAudioDevicePropertyScopeOutput,
                mElement: kAudioObjectPropertyElementMain
            )
            AudioObjectRemovePropertyListenerBlock(currentDeviceID, &muteAddr, listenerQueue, block)
            muteListener = nil
        }
        currentDeviceID = kAudioObjectUnknown
    }

    private func refreshVolumeAndMute(deviceName: String? = nil) {
        guard currentDeviceID != kAudioObjectUnknown else { return }

        var vol: Float32 = 1.0
        var volSize = UInt32(MemoryLayout<Float32>.size)
        var volAddr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwareServiceDeviceProperty_VirtualMainVolume,
            mScope: kAudioDevicePropertyScopeOutput,
            mElement: kAudioObjectPropertyElementMain
        )
        if AudioObjectHasProperty(currentDeviceID, &volAddr) {
            _ = AudioObjectGetPropertyData(currentDeviceID, &volAddr, 0, nil, &volSize, &vol)
        } else {
            var ch1Addr = AudioObjectPropertyAddress(
                mSelector: kAudioDevicePropertyVolumeScalar,
                mScope: kAudioDevicePropertyScopeOutput,
                mElement: 1
            )
            if AudioObjectHasProperty(currentDeviceID, &ch1Addr) {
                _ = AudioObjectGetPropertyData(currentDeviceID, &ch1Addr, 0, nil, &volSize, &vol)
            }
        }

        var muted: UInt32 = 0
        var muteSize = UInt32(MemoryLayout<UInt32>.size)
        var muteAddr = AudioObjectPropertyAddress(
            mSelector: kAudioDevicePropertyMute,
            mScope: kAudioDevicePropertyScopeOutput,
            mElement: kAudioObjectPropertyElementMain
        )
        if AudioObjectHasProperty(currentDeviceID, &muteAddr) {
            _ = AudioObjectGetPropertyData(currentDeviceID, &muteAddr, 0, nil, &muteSize, &muted)
        }

        let finalVol = vol
        let finalMuted = (muted != 0)
        let newState = stateLock.withLock { st -> State in
            st.volume = finalVol
            st.isMuted = finalMuted
            if let name = deviceName { st.deviceName = name }
            return st
        }
        onChange?(newState)
    }

    private func readDeviceName(_ deviceID: AudioDeviceID) -> String {
        var name: Unmanaged<CFString>?
        var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioObjectPropertyName,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        let status = AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &name)
        if status == noErr, let cfStr = name?.takeUnretainedValue() {
            return cfStr as String
        }
        return "Output #\(deviceID)"
    }
}
