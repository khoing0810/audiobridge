import Foundation
import AVFoundation
import Darwin
import os

/// Authenticated UDP receiver and CoreAudio/AVAudioEngine playback engine (enables Linux -> macOS).
/// Silently drops all unauthenticated/invalid packets with ZERO UDP replies.
public final class AudioPlayerReceiver: @unchecked Sendable {
    public enum ReceiverError: Error, LocalizedError, Sendable {
        case plaintextReceiveRefused
        case socketCreationFailed(String)
        case bindFailed(String)
        case audioFormatFailed
        case engineStartFailed(String)

        public var errorDescription: String? {
            switch self {
            case .plaintextReceiveRefused:
                return "AudioPlayerReceiver only accepts authenticated AB01 streams."
            case .socketCreationFailed(let m):
                return "Receiver socket creation failed: \(m)"
            case .bindFailed(let m):
                return "Receiver UDP bind failed: \(m)"
            case .audioFormatFailed:
                return "Failed to construct 48 kHz stereo AVAudioFormat"
            case .engineStartFailed(let m):
                return "AVAudioEngine failed to start: \(m)"
            }
        }
    }

    public struct Stats: Sendable, Equatable {
        public var acceptedPackets: UInt64 = 0
        public var rejectedPackets: UInt64 = 0
        public var receivedFrames: UInt64 = 0
        public var sampleRate: UInt32 = 48000
        public var isRunning: Bool = false
        public var lastError: String? = nil
    }

    private var config: TransportConfig
    private let ringBuffer: JitterRingBuffer
    private let statsLock = OSAllocatedUnfairLock(initialState: Stats())
    private let runFlag = OSAllocatedUnfairLock(initialState: false)

    private var sockFD: Int32 = -1
    private var receiver: AB01Receiver?
    private var receiveQueue = DispatchQueue(label: "com.audiobridge.udp-receiver", qos: .userInteractive)
    private var audioEngine: AVAudioEngine?
    private var sourceNode: AVAudioSourceNode?

    public init(config: TransportConfig, ringCapacityFrames: Int = 8192, prebufferFrames: Int = 512) {
        self.config = config
        self.ringBuffer = JitterRingBuffer(capacityFrames: ringCapacityFrames, prebufferFrames: prebufferFrames)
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

    public var bufferStats: JitterRingBuffer.Stats {
        ringBuffer.stats
    }

    public func start() throws {
        if isRunning { return }
        statsLock.withLock { $0.lastError = nil }

        try config.validate()
        guard config.wireFormat == .ab01 else {
            throw ReceiverError.plaintextReceiveRefused
        }

        let psk = try KeyStore.readKeyFileStrict(from: config.keyFileURL)
        let allowedPeer = (config.allowPeerIP?.isEmpty == false) ? config.allowPeerIP : nil
        let ab01Recv = try AB01Receiver(
            psk: psk,
            maxClockSkewSec: config.maxClockSkewSec,
            allowedPeerIP: allowedPeer
        )
        self.receiver = ab01Recv

        // 1. Bind UDP socket strictly to configured localBindIP & receivePort
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            let err = ReceiverError.socketCreationFailed(String(cString: strerror(errno)))
            recordError(err.localizedDescription)
            throw err
        }

        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var bindAddr = sockaddr_in()
        bindAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = config.receivePort.bigEndian
        inet_pton(AF_INET, config.localBindIP, &bindAddr.sin_addr)

        let bindRes = withUnsafePointer(to: &bindAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let msg = "\(config.localBindIP):\(config.receivePort): \(String(cString: strerror(errno)))"
            Darwin.close(fd)
            let err = ReceiverError.bindFailed(msg)
            recordError(err.localizedDescription)
            throw err
        }
        self.sockFD = fd

        // 2. Start AVAudioEngine + AVAudioSourceNode with zero-allocation render block
        ringBuffer.reset()
        try startAudioEngine(sampleRate: 48000.0)

        // 3. Start UDP receive loop
        runFlag.withLock { $0 = true }
        statsLock.withLock { $0.isRunning = true }

        let capturedFD = fd
        let capturedRecv = ab01Recv
        let capturedRing = self.ringBuffer
        receiveQueue.async { [weak self] in
            self?.receiveLoop(fd: capturedFD, ab01Receiver: capturedRecv, ring: capturedRing)
        }

        AudioBridgeLogger.shared.log(
            "AudioPlayerReceiver: listening on \(config.localBindIP):\(config.receivePort) (AB01 AEAD)"
        )
    }

    public func stop() {
        runFlag.withLock { $0 = false }
        let wasRunning = isRunning

        if let engine = audioEngine {
            engine.stop()
            if let node = sourceNode {
                engine.detach(node)
            }
            audioEngine = nil
            sourceNode = nil
        }

        if sockFD >= 0 {
            Darwin.close(sockFD)
            sockFD = -1
        }
        receiver = nil
        ringBuffer.reset()
        statsLock.withLock { $0.isRunning = false }

        if wasRunning {
            AudioBridgeLogger.shared.log("AudioPlayerReceiver: stopped")
        }
    }

    // MARK: - Private Audio & Network Internals

    private func startAudioEngine(sampleRate: Double) throws {
        guard let format = AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: sampleRate,
            channels: 2,
            interleaved: false
        ) else {
            throw ReceiverError.audioFormatFailed
        }

        let engine = AVAudioEngine()
        let ring = self.ringBuffer

        // Real-time render block: ZERO heap allocations, smooth silence on underrun.
        let node = AVAudioSourceNode(format: format) { _, _, frameCount, audioBufferList -> OSStatus in
            let abl = UnsafeMutableAudioBufferListPointer(audioBufferList)
            let frames = Int(frameCount)
            if abl.count >= 2,
               let lRaw = abl[0].mData,
               let rRaw = abl[1].mData {
                let lPtr = lRaw.assumingMemoryBound(to: Float.self)
                let rPtr = rRaw.assumingMemoryBound(to: Float.self)
                ring.readStereoPlanar(left: lPtr, right: rPtr, frameCount: frames)
            } else if abl.count == 1, let raw = abl[0].mData {
                memset(raw, 0, Int(abl[0].mDataByteSize))
            }
            return noErr
        }

        engine.attach(node)
        engine.connect(node, to: engine.mainMixerNode, format: format)

        do {
            try engine.start()
        } catch {
            let err = ReceiverError.engineStartFailed(error.localizedDescription)
            recordError(err.localizedDescription)
            throw err
        }

        self.audioEngine = engine
        self.sourceNode = node
    }

    private func receiveLoop(fd: Int32, ab01Receiver: AB01Receiver, ring: JitterRingBuffer) {
        var buf = [UInt8](repeating: 0, count: 2048)
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)

        while runFlag.withLock({ $0 }) {
            pfd.revents = 0
            let ready = Darwin.poll(&pfd, 1, 50)
            if ready <= 0 {
                if ready < 0 && errno != EINTR {
                    break
                }
                continue
            }

            var peerAddr = sockaddr_in()
            var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let received = withUnsafeMutablePointer(to: &peerAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.recvfrom(fd, &buf, buf.count, 0, sa, &addrLen)
                }
            }
            guard received > 0 else {
                if received < 0 && (errno == EBADF || errno == EINVAL) {
                    break
                }
                continue
            }

            var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var sinAddr = peerAddr.sin_addr
            let sourceIP: String? = inet_ntop(AF_INET, &sinAddr, &ipBuf, socklen_t(INET_ADDRSTRLEN)) != nil
                ? String(decoding: ipBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                : nil

            let packetData = Data(buf.prefix(received))
            do {
                let decoded = try ab01Receiver.openPacket(packetData, sourceIP: sourceIP)
                statsLock.withLock { st in
                    st.acceptedPackets &+= 1
                    st.receivedFrames &+= UInt64(decoded.header.frameCount)
                    st.sampleRate = decoded.header.sampleRate
                }
                if decoded.header.packetType != .keepalive && decoded.header.frameCount > 0 {
                    switch decoded.header.sampleFormat {
                    case .s16le:
                        ring.writeS16LE(decoded.payload, channels: Int(decoded.header.channels))
                    case .f32le:
                        ring.writeF32LE(decoded.payload, channels: Int(decoded.header.channels))
                    }
                }
            } catch {
                // Fail-closed & strictly silent: ZERO UDP replies ever sent on invalid packets.
                statsLock.withLock { $0.rejectedPackets &+= 1 }
            }
        }
    }

    private func recordError(_ msg: String) {
        statsLock.withLock { $0.lastError = msg }
        AudioBridgeLogger.shared.log("AudioPlayerReceiver: \(msg)")
    }
}
