import Foundation

private func fail(_ message: String) -> Never {
    fputs("error: \(message)\n", stderr)
    exit(1)
}

private func parseFlagValue(_ args: [String], index: inout Int, flag: String) -> String {
    guard index + 1 < args.count else {
        fail("missing value for \(flag)")
    }
    index += 1
    return args[index]
}

private func usage() -> Never {
    fputs("""
    Usage:
      AudioBridgeInterop verify-vectors <path-to-test-vectors.json>
      AudioBridgeInterop send-udp --host <ip> --port <port> --key-file <path> --packets <n> [--sink-slot <u8>] [--pool-domain <str>] [--vban] [--stream-name <name>] [--bind <ip>]
      AudioBridgeInterop recv-udp --bind <ip> --port <port> --key-file <path> --expect <n> --timeout <sec> [--allow-peer <ip>] [--pool-domain <str>] [--expose-sinks <csv>]
      AudioBridgeInterop query-sinks --host <ip> --port <port> --key-file <path> [--bind <ip>] [--pool-domain <str>] [--timeout-ms <u64>]
    """, stderr)
    exit(2)
}

@main
struct InteropCLI {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let subcmd = args.first else { usage() }
        let rest = Array(args.dropFirst())

        do {
    switch subcmd {
    case "verify-vectors":
        guard rest.count == 1 else { usage() }
        let json = try BridgeFFI.verifyVectors(path: rest[0])
        print(json)

    case "send-udp":
        var host = "127.0.0.1"
        var port: UInt16 = 6980
        var keyFile: String?
        var packets: UInt64 = 10
        var sinkSlot: UInt8 = 0
        var poolDomain: String?
        var useVban = false
        var streamName = "AudioBridge"
        var bindIP: String?

        var i = 0
        while i < rest.count {
            let flag = rest[i]
            switch flag {
            case "--host":
                host = parseFlagValue(rest, index: &i, flag: flag)
            case "--port":
                guard let p = UInt16(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --port") }
                port = p
            case "--key-file":
                keyFile = parseFlagValue(rest, index: &i, flag: flag)
            case "--packets":
                guard let n = UInt64(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --packets") }
                packets = n
            case "--sink-slot":
                guard let s = UInt8(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --sink-slot") }
                sinkSlot = s
            case "--pool-domain":
                poolDomain = parseFlagValue(rest, index: &i, flag: flag)
            case "--vban":
                useVban = true
            case "--stream-name":
                streamName = parseFlagValue(rest, index: &i, flag: flag)
            case "--bind":
                bindIP = parseFlagValue(rest, index: &i, flag: flag)
            default:
                fail("unknown flag: \(flag)")
            }
            i += 1
        }

        let target = TargetConfigModel(
            profile: useVban ? "tailscale-vban" : "lan",
            wire_format: useVban ? "vban" : "ab01",
            peer_host: host,
            port: port,
            bind_ip: bindIP,
            key_file: keyFile,
            pool_domain: poolDomain,
            stream_name: streamName,
            sink_slot: sinkSlot
        )
        let json = try BridgeFFI.sendPacketsJson(target: target, packets: packets, paceMs: 4)
        print(json)

    case "recv-udp":
        var bindIP = "127.0.0.1"
        var port: UInt16 = 6980
        var keyFile: String?
        var expectPackets: UInt64 = 10
        var timeoutSec: UInt64 = 10
        var allowPeer: String?
        var poolDomain: String?
        var exposeSinksCSV: String?

        var i = 0
        while i < rest.count {
            let flag = rest[i]
            switch flag {
            case "--bind":
                bindIP = parseFlagValue(rest, index: &i, flag: flag)
            case "--port":
                guard let p = UInt16(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --port") }
                port = p
            case "--key-file":
                keyFile = parseFlagValue(rest, index: &i, flag: flag)
            case "--expect":
                guard let n = UInt64(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --expect") }
                expectPackets = n
            case "--timeout":
                guard let t = UInt64(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --timeout") }
                timeoutSec = t
            case "--allow-peer":
                allowPeer = parseFlagValue(rest, index: &i, flag: flag)
            case "--pool-domain":
                poolDomain = parseFlagValue(rest, index: &i, flag: flag)
            case "--expose-sinks":
                exposeSinksCSV = parseFlagValue(rest, index: &i, flag: flag)
            default:
                fail("unknown flag: \(flag)")
            }
            i += 1
        }

        var exposedSinks: [ExposedSinkModel] = []
        if let csv = exposeSinksCSV {
            let names = csv.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            for (idx, name) in names.enumerated() where idx < 255 {
                exposedSinks.append(ExposedSinkModel(
                    slot: UInt8(idx + 1),
                    os_id: "interop-sink-\(idx + 1)",
                    name: name,
                    sample_rate: 48000,
                    is_default: idx == 0
                ))
            }
        }

        let recvCfg = ReceiverConfigModel(
            profile: "lan",
            wire_format: "ab01",
            bind_ip: bindIP,
            port: port,
            allowed_peer_ip: allowPeer,
            allow_wildcard_bind: false,
            key_file: keyFile,
            pool_domain: poolDomain,
            stream_name: "AudioBridge",
            sample_rate: 48000,
            channels: 2,
            advanced: AdvancedConfigModel()
        )
        let json = try BridgeFFI.recvCaptureJson(
            config: recvCfg,
            exposedSinks: exposedSinks,
            expectPackets: expectPackets,
            timeoutSec: timeoutSec
        )
        print(json)

    case "query-sinks":
        var host = "127.0.0.1"
        var port: UInt16 = 6980
        var keyFile: String?
        var bindIP: String?
        var poolDomain: String?
        var timeoutMs: UInt64 = 1500

        var i = 0
        while i < rest.count {
            let flag = rest[i]
            switch flag {
            case "--host":
                host = parseFlagValue(rest, index: &i, flag: flag)
            case "--port":
                guard let p = UInt16(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --port") }
                port = p
            case "--key-file":
                keyFile = parseFlagValue(rest, index: &i, flag: flag)
            case "--bind":
                bindIP = parseFlagValue(rest, index: &i, flag: flag)
            case "--pool-domain":
                poolDomain = parseFlagValue(rest, index: &i, flag: flag)
            case "--timeout-ms":
                guard let ms = UInt64(parseFlagValue(rest, index: &i, flag: flag)) else { fail("invalid --timeout-ms") }
                timeoutMs = ms
            default:
                fail("unknown flag: \(flag)")
            }
            i += 1
        }

        let target = TargetConfigModel(
            profile: "lan",
            wire_format: "ab01",
            peer_host: host,
            port: port,
            bind_ip: bindIP,
            key_file: keyFile,
            pool_domain: poolDomain,
            stream_name: "AudioBridge",
            sink_slot: 0
        )
        let json = try BridgeFFI.querySinksDirect(target: target, timeoutMs: timeoutMs)
        print(json)

    default:
        usage()
    }
        } catch {
            fail(error.localizedDescription)
        }
    }
}
