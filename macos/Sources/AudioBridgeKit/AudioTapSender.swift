import Foundation
import CoreAudio
import AudioToolbox
import Darwin
import os

/// CoreAudio Process Tap sender supporting both AB01 AEAD (directLAN / tailscaleE2E)
/// and VBAN (tailscaleVBAN) with 256-frame stereo S16LE packets (<= 1088 B, zero MTU fragmentation).
@available(macOS 14.2, *)
public final class AudioTapSender: @unchecked Sendable {
    public static let framesPerPacket = 256
    public static let ab01PacketBytes = AB01Header.size + framesPerPacket * 4 + AB01Header.tagSize // 1088
    public static let vbanPacketBytes = VBANCodec.headerSize + framesPerPacket * 4 // 1052

    public enum SenderError: Error, LocalizedError, Sendable {
        case tapCreationFailed(OSStatus)
        case aggregateCreationFailed(OSStatus)
        case ioProcCreationFailed(OSStatus)
        case deviceStartFailed(OSStatus)
        case socketCreationFailed(String)
        case bindFailed(String)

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
            case .socketCreationFailed(let msg):
                return "UDP socket creation failed: \(msg)"
            case .bindFailed(let msg):
                return "UDP socket bind failed: \(msg)"
            }
        }
    }

    public struct Stats: Sendable, Equatable {
        public var packetsSent: UInt64 = 0
        public var sendErrors: UInt64 = 0
        public var sampleRate: UInt32 = 48000
        public var isRunning: Bool = false
        public var lastError: String? = nil
    }

    private let volumeMonitor: VolumeMonitor
    private var config: TransportConfig

    private var tapID: AudioObjectID = kAudioObjectUnknown
    private var aggregateDeviceID: AudioObjectID = kAudioObjectUnknown
    private var ioProcID: AudioDeviceIOProcID?

    private var sockFD: Int32 = -1
    private var destAddr = sockaddr_in()
    private var ab01Sender: AB01Sender?
    private var vbanFrameCounter: UInt32 = 0
    private var pcmBuffer = [UInt8](repeating: 0, count: framesPerPacket * 4)
    private var bufferedFrames: Int = 0
    private var slewer = GainSlewer(initialGain: 1.0, slewRate: 0.005)
    private var activeSampleRate: UInt32 = 48000

    private let statsLock = OSAllocatedUnfairLock(initialState: Stats())

    public init(config: TransportConfig, volumeMonitor: VolumeMonitor) {
        self.config = config
        self.volumeMonitor = volumeMonitor
    }

    deinit {
        stop()
    }

    public func updateConfig(_ newConfig: TransportConfig) {
        let wasRunning = isRunning
        if wasRunning { stop() }
        self.config = newConfig
        if wasRunning {
            try? start()
        }
    }

    public var isRunning: Bool {
        statsLock.withLock { $0.isRunning }
    }

    public var stats: Stats {
        statsLock.withLock { $0 }
    }

    public var wirePacketSize: Int {
        config.wireFormat == .ab01 ? Self.ab01PacketBytes : Self.vbanPacketBytes
    }

    public func start() throws {
        if isRunning { return }
        statsLock.withLock { $0.lastError = nil }

        // Strictly validate security profile & IP constraints before opening sockets or taps
        try config.validate()

        // Initialize AB01 crypto sender if encrypted profile
        if config.wireFormat == .ab01 {
            let psk = try KeyStore.readKeyFileStrict(from: config.keyFileURL)
            self.ab01Sender = try AB01Sender(psk: psk)
        } else {
            self.ab01Sender = nil
        }

        try setupSocket()

        // 1. Create global stereo CoreAudio Process Tap (muting local speakers while tapped)
        let tapDesc = CATapDescription(stereoGlobalTapButExcludeProcesses: [])
        tapDesc.name = "AudioBridgeProcessTap"
        tapDesc.muteBehavior = .mutedWhenTapped
        tapDesc.isExclusive = true
        tapDesc.isPrivate = true

        var newTapID = AudioObjectID(kAudioObjectUnknown)
        let tapStatus = AudioHardwareCreateProcessTap(tapDesc, &newTapID)
        guard tapStatus == noErr, newTapID != kAudioObjectUnknown else {
            cleanup()
            let err = SenderError.tapCreationFailed(tapStatus)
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
            cleanup()
            let err = SenderError.aggregateCreationFailed(aggStatus)
            recordError(err.localizedDescription)
            throw err
        }
        self.aggregateDeviceID = newAggID

        // Request low-latency 256-frame buffer size
        var desiredFrames = UInt32(Self.framesPerPacket)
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
        let allowedSR: UInt32 = AB01Header.allowedSampleRates.contains(roundedSR) ? roundedSR : 48000
        self.activeSampleRate = allowedSR
        self.bufferedFrames = 0
        self.vbanFrameCounter = 0
        self.slewer.reset(to: volumeMonitor.effectiveGain)
        statsLock.withLock { $0.sampleRate = allowedSR }

        // 3. Attach IOProc
        let volRef = self.volumeMonitor
        var newIOProcID: AudioDeviceIOProcID?
        let ioStatus = AudioDeviceCreateIOProcIDWithBlock(&newIOProcID, newAggID, nil) { [weak self] _, inInputData, _, _, _ in
            guard let self else { return }
            let abl = UnsafeMutableAudioBufferListPointer(UnsafeMutablePointer(mutating: inInputData))
            guard !abl.isEmpty else { return }

            let gain = volRef.effectiveGain
            let muted = volRef.isMuted

            if abl.count >= 2, let lData = abl[0].mData, let rData = abl[1].mData {
                let frameCount = Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size
                guard frameCount > 0 else { return }
                let lPtr = lData.assumingMemoryBound(to: Float.self)
                let rPtr = rData.assumingMemoryBound(to: Float.self)
                self.pushStereoFloat(left: lPtr, right: rPtr, stride: 1, frameCount: frameCount, targetGain: gain, isMuted: muted)
            } else if let data = abl[0].mData {
                let channels = max(1, Int(abl[0].mNumberChannels))
                let totalFloats = Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size
                let frameCount = totalFloats / channels
                guard frameCount > 0 else { return }
                let basePtr = data.assumingMemoryBound(to: Float.self)
                if channels >= 2 {
                    self.pushStereoFloat(left: basePtr, right: basePtr.advanced(by: 1), stride: channels, frameCount: frameCount, targetGain: gain, isMuted: muted)
                } else {
                    self.pushStereoFloat(left: basePtr, right: basePtr, stride: 1, frameCount: frameCount, targetGain: gain, isMuted: muted)
                }
            }
        }

        guard ioStatus == noErr, let procID = newIOProcID else {
            cleanup()
            let err = SenderError.ioProcCreationFailed(ioStatus)
            recordError(err.localizedDescription)
            throw err
        }
        self.ioProcID = procID

        let startStatus = AudioDeviceStart(newAggID, procID)
        guard startStatus == noErr else {
            cleanup()
            let err = SenderError.deviceStartFailed(startStatus)
            recordError(err.localizedDescription)
            throw err
        }

        statsLock.withLock { $0.isRunning = true }
        AudioBridgeLogger.shared.log(
            "AudioTapSender: started [\(config.profile.rawValue)/\(config.wireFormat.rawValue)] -> \(config.remoteHost):\(config.sendPort) (\(allowedSR) Hz, \(wirePacketSize) B/pkt)"
        )
    }

    public func stop() {
        let wasRunning = isRunning
        cleanup()
        statsLock.withLock { $0.isRunning = false }
        if wasRunning {
            AudioBridgeLogger.shared.log("AudioTapSender: stopped")
        }
    }

    /// Sends a gentle 0.65s two-note chime over the active transport (AB01 encrypted or VBAN).
    public func sendTestTone(completion: (@Sendable (Result<Int, Error>) -> Void)? = nil) {
        let cfg = self.config
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try cfg.validate()
                let toneSender: AB01Sender?
                if cfg.wireFormat == .ab01 {
                    let psk = try KeyStore.readKeyFileStrict(from: cfg.keyFileURL)
                    toneSender = try AB01Sender(psk: psk)
                } else {
                    toneSender = nil
                }

                let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
                guard fd >= 0 else {
                    throw SenderError.socketCreationFailed(String(cString: strerror(errno)))
                }
                defer { Darwin.close(fd) }

                // Bind to localBindIP when non-wildcard (mandatory on Tailscale profiles)
                if let localIP = IPv4Address(cfg.localBindIP), !localIP.isWildcard {
                    var localAddr = sockaddr_in()
                    localAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    localAddr.sin_family = sa_family_t(AF_INET)
                    localAddr.sin_port = 0
                    inet_pton(AF_INET, cfg.localBindIP, &localAddr.sin_addr)
                    let bindRes = withUnsafePointer(to: &localAddr) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                    if bindRes != 0 {
                        throw SenderError.bindFailed("\(cfg.localBindIP): \(String(cString: strerror(errno)))")
                    }
                }

                var addr = sockaddr_in()
                addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = cfg.sendPort.bigEndian
                inet_pton(AF_INET, cfg.remoteHost, &addr.sin_addr)

                let sr: UInt32 = 48000
                let nbs = Self.framesPerPacket
                let totalPackets = Int((0.65 * Double(sr)) / Double(nbs))
                let startNs = DispatchTime.now().uptimeNanoseconds
                let pktDurationNs = UInt64((Double(nbs) / Double(sr)) * 1_000_000_000.0)
                var sentCount = 0

                for i in 0..<totalPackets {
                    let pcm = AudioDSP.generateTestToneS16LE(sampleRate: Int(sr), frameCount: nbs, packetIndex: i)
                    let wire: Data
                    if let ab01 = toneSender {
                        wire = try ab01.sealPacket(
                            packetType: .testTone,
                            sampleFormat: .s16le,
                            channels: 2,
                            sampleRate: sr,
                            frameCount: UInt16(nbs),
                            flags: 0,
                            payload: pcm
                        )
                    } else {
                        wire = try VBANCodec.encode(
                            sampleRate: sr,
                            frameCount: nbs,
                            channels: 2,
                            sampleFormat: .s16le,
                            streamName: cfg.streamName,
                            frameCounter: UInt32(i),
                            payload: pcm
                        )
                    }

                    let sent = wire.withUnsafeBytes { rawBuf -> Int in
                        withUnsafePointer(to: &addr) { addrPtr in
                            addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                                Darwin.sendto(fd, rawBuf.baseAddress, wire.count, 0, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                            }
                        }
                    }
                    if sent == wire.count { sentCount += 1 }

                    let targetNs = startNs + UInt64(i + 1) * pktDurationNs
                    let nowNs = DispatchTime.now().uptimeNanoseconds
                    if targetNs > nowNs {
                        usleep(useconds_t((targetNs - nowNs) / 1000))
                    }
                }

                AudioBridgeLogger.shared.log("AudioTapSender: test tone sent (\(sentCount)/\(totalPackets) packets)")
                completion?(.success(sentCount))
            } catch {
                AudioBridgeLogger.shared.log("AudioTapSender: test tone failed: \(error.localizedDescription)")
                completion?(.failure(error))
            }
        }
    }

    // MARK: - Private Hot Path

    private func setupSocket() throws {
        sockFD = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sockFD >= 0 else {
            throw SenderError.socketCreationFailed(String(cString: strerror(errno)))
        }
        let flags = fcntl(sockFD, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(sockFD, F_SETFL, flags | O_NONBLOCK)
        }

        if let localIP = IPv4Address(config.localBindIP), !localIP.isWildcard {
            var localAddr = sockaddr_in()
            localAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            localAddr.sin_family = sa_family_t(AF_INET)
            localAddr.sin_port = 0
            inet_pton(AF_INET, config.localBindIP, &localAddr.sin_addr)
            let bindRes = withUnsafePointer(to: &localAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(sockFD, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if bindRes != 0 {
                let msg = "\(config.localBindIP): \(String(cString: strerror(errno)))"
                cleanup()
                throw SenderError.bindFailed(msg)
            }
        }

        destAddr = sockaddr_in()
        destAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        destAddr.sin_family = sa_family_t(AF_INET)
        destAddr.sin_port = config.sendPort.bigEndian
        inet_pton(AF_INET, config.remoteHost, &destAddr.sin_addr)
    }

    @inline(__always)
    private func pushStereoFloat(
        left: UnsafePointer<Float>,
        right: UnsafePointer<Float>,
        stride: Int,
        frameCount: Int,
        targetGain: Float,
        isMuted: Bool
    ) {
        for i in 0..<frameCount {
            let gain = slewer.next(target: targetGain)
            let idx = i * stride
            let l = AudioDSP.sanitizeFloatSample(left[idx] * gain)
            let r = AudioDSP.sanitizeFloatSample(right[idx] * gain)

            let l16 = Int16(l * 32767.0)
            let r16 = Int16(r * 32767.0)
            let lu16 = UInt16(bitPattern: l16)
            let ru16 = UInt16(bitPattern: r16)

            let off = bufferedFrames * 4
            pcmBuffer[off] = UInt8(truncatingIfNeeded: lu16)
            pcmBuffer[off + 1] = UInt8(truncatingIfNeeded: lu16 >> 8)
            pcmBuffer[off + 2] = UInt8(truncatingIfNeeded: ru16)
            pcmBuffer[off + 3] = UInt8(truncatingIfNeeded: ru16 >> 8)

            bufferedFrames += 1
            if bufferedFrames == Self.framesPerPacket {
                flushPacket(isMuted: isMuted)
                bufferedFrames = 0
            }
        }
    }

    private func flushPacket(isMuted: Bool) {
        guard sockFD >= 0 else { return }
        let pcmData = Data(pcmBuffer)

        let wire: Data
        do {
            if let ab01 = ab01Sender {
                wire = try ab01.sealPacket(
                    packetType: .audio,
                    sampleFormat: .s16le,
                    channels: 2,
                    sampleRate: activeSampleRate,
                    frameCount: UInt16(Self.framesPerPacket),
                    flags: isMuted ? AB01Flags.muted : 0,
                    payload: pcmData
                )
            } else {
                let fc = vbanFrameCounter
                vbanFrameCounter &+= 1
                wire = try VBANCodec.encode(
                    sampleRate: activeSampleRate,
                    frameCount: Self.framesPerPacket,
                    channels: 2,
                    sampleFormat: .s16le,
                    streamName: config.streamName,
                    frameCounter: fc,
                    payload: pcmData
                )
            }
        } catch {
            statsLock.withLock { $0.sendErrors &+= 1 }
            return
        }

        let sent = wire.withUnsafeBytes { rawBuf -> Int in
            withUnsafePointer(to: &destAddr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.sendto(sockFD, rawBuf.baseAddress, wire.count, 0, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        if sent == wire.count {
            statsLock.withLock { $0.packetsSent &+= 1 }
        } else {
            statsLock.withLock { $0.sendErrors &+= 1 }
        }
    }

    private func recordError(_ msg: String) {
        statsLock.withLock { $0.lastError = msg }
        AudioBridgeLogger.shared.log("AudioTapSender: \(msg)")
    }

    private func cleanup() {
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
        if sockFD >= 0 {
            Darwin.close(sockFD)
            sockFD = -1
        }
        ab01Sender = nil
    }
}
