import Foundation
import CryptoKit
import Darwin
import AudioBridgeKit

private func stderrPrint(_ msg: String) {
    FileHandle.standardError.write(Data((msg + "\n").utf8))
}

private func printUsage() {
    stderrPrint("""
    Usage:
      AudioBridgeInterop verify-vectors <path-to-test-vectors.json>
      AudioBridgeInterop send-udp --host <ip> --port <port> --key-file <path> --packets <n> [--vban] [--stream-name <name>] [--bind <ip>]
      AudioBridgeInterop recv-udp --bind <ip> --port <port> --key-file <path> --expect <n> --timeout <sec> [--allow-peer <ip>]
    """)
}

private func parseOptions(_ args: [String]) -> [String: String] {
    var result: [String: String] = [:]
    var i = 0
    while i < args.count {
        let arg = args[i]
        if arg == "--vban" {
            result["--vban"] = "true"
            i += 1
        } else if arg.hasPrefix("--"), i + 1 < args.count {
            result[arg] = args[i + 1]
            i += 2
        } else {
            i += 1
        }
    }
    return result
}

private func cmdVerifyVectors(_ args: [String]) -> Int32 {
    guard let path = args.first else {
        stderrPrint("verify-vectors requires <path-to-test-vectors.json>")
        return 2
    }
    do {
        let report = try TestVectorVerifier.verifyFile(at: URL(fileURLWithPath: path))
        print("{\"ab01_passed\":\(report.ab01Passed),\"negative_passed\":\(report.negativePassed),\"vban_passed\":\(report.vbanPassed),\"total_passed\":\(report.totalPassed)}")
        return 0
    } catch {
        stderrPrint("verify-vectors failed: \(error.localizedDescription)")
        return 1
    }
}

private func cmdSendUDP(_ args: [String]) -> Int32 {
    let opts = parseOptions(args)
    guard let host = opts["--host"],
          let portStr = opts["--port"], let port = UInt16(portStr),
          let packetsStr = opts["--packets"], let packetCount = Int(packetsStr), packetCount > 0 else {
        stderrPrint("send-udp requires --host, --port, --packets (and --key-file unless --vban)")
        return 2
    }
    let isVBAN = opts["--vban"] == "true"
    let streamName = opts["--stream-name"] ?? "AudioBridge"

    do {
        let sender: AB01Sender?
        if isVBAN {
            sender = nil
        } else {
            guard let keyFile = opts["--key-file"] else {
                stderrPrint("send-udp requires --key-file for AB01 mode")
                return 2
            }
            let psk = try KeyStore.readKeyFileStrict(from: URL(fileURLWithPath: keyFile))
            sender = try AB01Sender(psk: psk)
        }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            stderrPrint("socket() failed: \(String(cString: strerror(errno)))")
            return 1
        }
        defer { Darwin.close(fd) }

        if let bindIP = opts["--bind"] {
            var localAddr = sockaddr_in()
            localAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            localAddr.sin_family = sa_family_t(AF_INET)
            localAddr.sin_port = 0
            guard inet_pton(AF_INET, bindIP, &localAddr.sin_addr) == 1 else {
                stderrPrint("Invalid --bind IP: \(bindIP)")
                return 2
            }
            let bres = withUnsafePointer(to: &localAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bres == 0 else {
                stderrPrint("bind(\(bindIP)) failed: \(String(cString: strerror(errno)))")
                return 1
            }
        }

        var destAddr = sockaddr_in()
        destAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        destAddr.sin_family = sa_family_t(AF_INET)
        destAddr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &destAddr.sin_addr) == 1 else {
            stderrPrint("Invalid --host IP: \(host)")
            return 2
        }

        var hasher = SHA256()
        var sentCount = 0
        var totalFrames = 0
        let nbs = 256

        for i in 0..<packetCount {
            let pcm = AudioDSP.generateTestToneS16LE(sampleRate: 48000, frameCount: nbs, packetIndex: i)
            hasher.update(data: pcm)

            let wire: Data
            if let ab01 = sender {
                wire = try ab01.sealPacket(
                    packetType: .testTone,
                    sampleFormat: .s16le,
                    channels: 2,
                    sampleRate: 48000,
                    frameCount: UInt16(nbs),
                    flags: 0,
                    payload: pcm
                )
            } else {
                wire = try VBANCodec.encode(
                    sampleRate: 48000,
                    frameCount: nbs,
                    channels: 2,
                    sampleFormat: .s16le,
                    streamName: streamName,
                    frameCounter: UInt32(i),
                    payload: pcm
                )
            }

            let sent = wire.withUnsafeBytes { rawBuf -> Int in
                withUnsafePointer(to: &destAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.sendto(fd, rawBuf.baseAddress, wire.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            if sent == wire.count {
                sentCount += 1
                totalFrames += nbs
            }
            usleep(2000) // gentle pacing so UDP buffers never drop in loopback tests
        }

        let digestHex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        print("{\"sent\":\(sentCount),\"frames\":\(totalFrames),\"sha256_pcm\":\"\(digestHex)\"}")
        return sentCount == packetCount ? 0 : 1
    } catch {
        stderrPrint("send-udp error: \(error.localizedDescription)")
        return 1
    }
}

private func cmdRecvUDP(_ args: [String]) -> Int32 {
    let opts = parseOptions(args)
    guard let bindIP = opts["--bind"],
          let portStr = opts["--port"], let port = UInt16(portStr),
          let keyFile = opts["--key-file"],
          let expectStr = opts["--expect"], let expectCount = Int(expectStr),
          let timeoutStr = opts["--timeout"], let timeoutSec = Double(timeoutStr) else {
        stderrPrint("recv-udp requires --bind, --port, --key-file, --expect, --timeout")
        return 2
    }
    let allowPeer = opts["--allow-peer"]

    do {
        let psk = try KeyStore.readKeyFileStrict(from: URL(fileURLWithPath: keyFile))
        let receiver = try AB01Receiver(psk: psk, maxClockSkewSec: 30, allowedPeerIP: allowPeer)

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            stderrPrint("socket() failed: \(String(cString: strerror(errno)))")
            return 1
        }
        defer { Darwin.close(fd) }

        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var bindAddr = sockaddr_in()
        bindAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, bindIP, &bindAddr.sin_addr) == 1 else {
            stderrPrint("Invalid --bind IP: \(bindIP)")
            return 2
        }

        let bres = withUnsafePointer(to: &bindAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bres == 0 else {
            stderrPrint("bind(\(bindIP):\(port)) failed: \(String(cString: strerror(errno)))")
            return 1
        }

        var accepted = 0
        var rejected = 0
        var totalFrames = 0
        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 2048)
        let deadline = Date().addingTimeInterval(timeoutSec)

        while accepted < expectCount && Date() < deadline {
            let remainingMs = max(1, Int32(deadline.timeIntervalSinceNow * 1000.0))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, min(remainingMs, 100))
            if ready <= 0 { continue }

            var peerAddr = sockaddr_in()
            var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &peerAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.recvfrom(fd, &buf, buf.count, 0, sa, &addrLen)
                }
            }
            guard n > 0 else { continue }

            var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var sinAddr = peerAddr.sin_addr
            let srcIP = inet_ntop(AF_INET, &sinAddr, &ipBuf, socklen_t(INET_ADDRSTRLEN)) != nil
                ? String(decoding: ipBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                : nil

            do {
                let decoded = try receiver.openPacket(Data(buf.prefix(n)), sourceIP: srcIP)
                accepted += 1
                totalFrames += Int(decoded.header.frameCount)
                hasher.update(data: decoded.payload)
            } catch {
                rejected += 1
            }
        }

        let digestHex = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        print("{\"accepted\":\(accepted),\"rejected\":\(rejected),\"frames\":\(totalFrames),\"sha256_pcm\":\"\(digestHex)\"}")
        return accepted >= expectCount ? 0 : 1
    } catch {
        stderrPrint("recv-udp error: \(error.localizedDescription)")
        return 1
    }
}

let allArgs = Array(CommandLine.arguments.dropFirst())
guard let subcmd = allArgs.first else {
    printUsage()
    exit(2)
}
let rest = Array(allArgs.dropFirst())

switch subcmd {
case "verify-vectors":
    exit(cmdVerifyVectors(rest))
case "send-udp":
    exit(cmdSendUDP(rest))
case "recv-udp":
    exit(cmdRecvUDP(rest))
default:
    stderrPrint("Unknown subcommand: \(subcmd)")
    printUsage()
    exit(2)
}
