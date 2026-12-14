import Foundation
import CryptoKit

public enum VectorVerificationError: Error, LocalizedError, Sendable {
    case invalidJSON(String)
    case invalidHex(field: String, value: String)
    case mismatch(vector: String, field: String, expected: String, actual: String)
    case unexpectedSuccess(vector: String, expectedFailure: String)
    case unexpectedFailure(vector: String, detail: String)

    public var errorDescription: String? {
        switch self {
        case .invalidJSON(let m): return "Invalid test vector JSON: \(m)"
        case .invalidHex(let f, let v): return "Invalid hex in \(f): \(v)"
        case .mismatch(let vec, let field, let exp, let act):
            return "Vector '\(vec)' mismatch in \(field): expected \(exp), got \(act)"
        case .unexpectedSuccess(let vec, let exp):
            return "Negative vector '\(vec)' unexpectedly succeeded (expected \(exp))"
        case .unexpectedFailure(let vec, let detail):
            return "Vector '\(vec)' failed: \(detail)"
        }
    }
}

public struct VectorVerificationReport: Sendable, Equatable {
    public let ab01Passed: Int
    public let negativePassed: Int
    public let vbanPassed: Int
    public let totalPassed: Int
}

public enum DataHex {
    public static func encode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func decode(_ hex: String) -> Data? {
        let cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(cleaned.count / 2)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 2)
            guard let byte = UInt8(cleaned[idx..<next], radix: 16) else { return nil }
            bytes.append(byte)
            idx = next
        }
        return Data(bytes)
    }
}

/// Verifies canonical `spec/test-vectors.json` files against `AudioBridgeKit` AB01 & VBAN codecs.
public enum TestVectorVerifier {
    public static func verifyFile(at url: URL) throws -> VectorVerificationReport {
        let data = try Data(contentsOf: url)
        return try verifyJSON(data)
    }

    public static func verifyJSON(_ data: Data) throws -> VectorVerificationReport {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw VectorVerificationError.invalidJSON("Top-level JSON must be an object")
        }

        // Optional top-level shared key_material block
        var sharedPSK: Data? = nil
        if let km = root["key_material"] as? [String: Any] {
            let psk = try requireHex(km, keys: ["psk_hex", "psk"], vector: "key_material")
            sharedPSK = psk

            if let b64 = km["psk_base64url"] as? String {
                let encoded = try KeyStore.encodeBase64URL(psk)
                if encoded != b64 {
                    throw VectorVerificationError.mismatch(
                        vector: "key_material",
                        field: "psk_base64url",
                        expected: b64,
                        actual: encoded
                    )
                }
                let decoded = try KeyStore.decodeBase64URL(b64)
                if decoded != psk {
                    throw VectorVerificationError.mismatch(
                        vector: "key_material",
                        field: "psk_base64url_decode",
                        expected: DataHex.encode(psk),
                        actual: DataHex.encode(decoded)
                    )
                }
            }

            if let sid = try optionalHex(km, keys: ["session_id_hex", "session_id"], vector: "key_material"),
               let expectedKey = try optionalHex(km, keys: ["session_key_hex", "session_key"], vector: "key_material") {
                let derived = try AB01Crypto.deriveSessionKey(psk: psk, sessionID: sid)
                let derivedData = derived.withUnsafeBytes { Data($0) }
                if derivedData != expectedKey {
                    throw VectorVerificationError.mismatch(
                        vector: "key_material",
                        field: "session_key_hex",
                        expected: DataHex.encode(expectedKey),
                        actual: DataHex.encode(derivedData)
                    )
                }
            }
        }

        var ab01Count = 0
        var negativeCount = 0
        var vbanCount = 0

        let ab01List = (root["ab01_vectors"] as? [[String: Any]])
            ?? (root["ab01"] as? [[String: Any]])
            ?? []
        for (index, item) in ab01List.enumerated() {
            let name = (item["name"] as? String) ?? "ab01[\(index)]"
            try verifyAB01Vector(item, name: name, fallbackPSK: sharedPSK)
            ab01Count += 1
        }

        let negativeList = (root["negative_ab01_vectors"] as? [[String: Any]]) ?? []
        for (index, item) in negativeList.enumerated() {
            let name = (item["name"] as? String) ?? "negative_ab01[\(index)]"
            try verifyNegativeAB01Vector(item, name: name, fallbackPSK: sharedPSK)
            negativeCount += 1
        }

        let vbanList = (root["vban_vectors"] as? [[String: Any]])
            ?? (root["vban"] as? [[String: Any]])
            ?? []
        for (index, item) in vbanList.enumerated() {
            let name = (item["name"] as? String) ?? "vban[\(index)]"
            try verifyVBANVector(item, name: name)
            vbanCount += 1
        }

        return VectorVerificationReport(
            ab01Passed: ab01Count,
            negativePassed: negativeCount,
            vbanPassed: vbanCount,
            totalPassed: ab01Count + negativeCount + vbanCount
        )
    }

    private static func requireHex(_ dict: [String: Any], keys: [String], vector: String) throws -> Data {
        for key in keys {
            if let str = dict[key] as? String {
                guard let decoded = DataHex.decode(str) else {
                    throw VectorVerificationError.invalidHex(field: "\(vector).\(key)", value: str)
                }
                return decoded
            }
        }
        throw VectorVerificationError.invalidJSON("Missing required hex field \(keys.joined(separator: "/")) in \(vector)")
    }

    private static func optionalHex(_ dict: [String: Any], keys: [String], vector: String) throws -> Data? {
        for key in keys {
            if let str = dict[key] as? String {
                guard let decoded = DataHex.decode(str) else {
                    throw VectorVerificationError.invalidHex(field: "\(vector).\(key)", value: str)
                }
                return decoded
            }
        }
        return nil
    }

    private static func requireUInt64(_ dict: [String: Any], keys: [String], vector: String) throws -> UInt64 {
        for key in keys {
            if let num = dict[key] as? NSNumber {
                return num.uint64Value
            }
        }
        throw VectorVerificationError.invalidJSON("Missing integer field \(keys.joined(separator: "/")) in \(vector)")
    }

    private static func verifyAB01Vector(_ item: [String: Any], name: String, fallbackPSK: Data?) throws {
        let psk: Data
        if let explicitPSK = try optionalHex(item, keys: ["psk_hex", "psk"], vector: name) {
            psk = explicitPSK
        } else if let shared = fallbackPSK {
            psk = shared
        } else {
            throw VectorVerificationError.invalidJSON("Missing psk_hex in \(name) and no top-level key_material")
        }

        let sessionID = try requireHex(item, keys: ["session_id_hex", "session_id"], vector: name)
        let sequence = try requireUInt64(item, keys: ["sequence"], vector: name)
        let timestampSec = try requireUInt64(item, keys: ["timestamp_sec", "timestamp"], vector: name)
        let packetTypeRaw = UInt8(try requireUInt64(item, keys: ["packet_type"], vector: name))
        let sampleFormatRaw = UInt8(try requireUInt64(item, keys: ["sample_format"], vector: name))
        let channels = UInt8(try requireUInt64(item, keys: ["channels"], vector: name))
        let sampleRate = UInt32(try requireUInt64(item, keys: ["sample_rate"], vector: name))
        let frameCount = UInt16(try requireUInt64(item, keys: ["frame_count"], vector: name))
        let flags = UInt16((item["flags"] as? NSNumber)?.uint64Value ?? 0)
        let plaintext = try requireHex(item, keys: ["plaintext_pcm_hex", "plaintext_hex", "payload_hex", "plaintext"], vector: name)
        let expectedWire = try requireHex(item, keys: ["wire_packet_hex", "wire_hex", "packet_hex"], vector: name)

        if let expectedSessionKey = try optionalHex(item, keys: ["session_key_hex", "session_key"], vector: name) {
            let derived = try AB01Crypto.deriveSessionKey(psk: psk, sessionID: sessionID)
            let derivedData = derived.withUnsafeBytes { Data($0) }
            if derivedData != expectedSessionKey {
                throw VectorVerificationError.mismatch(
                    vector: name,
                    field: "session_key",
                    expected: DataHex.encode(expectedSessionKey),
                    actual: DataHex.encode(derivedData)
                )
            }
        }

        if let expectedNonce = try optionalHex(item, keys: ["nonce_hex"], vector: name) {
            let nonce = try AB01Crypto.makeNonce(sequence: sequence)
            let nonceData = nonce.withUnsafeBytes { Data($0) }
            if nonceData != expectedNonce {
                throw VectorVerificationError.mismatch(
                    vector: name,
                    field: "nonce_hex",
                    expected: DataHex.encode(expectedNonce),
                    actual: DataHex.encode(nonceData)
                )
            }
        }

        guard let pktType = AB01PacketType(rawValue: packetTypeRaw) else {
            throw VectorVerificationError.unexpectedFailure(vector: name, detail: "invalid packet_type \(packetTypeRaw)")
        }
        guard let fmt = AB01SampleFormat(rawValue: sampleFormatRaw) else {
            throw VectorVerificationError.unexpectedFailure(vector: name, detail: "invalid sample_format \(sampleFormatRaw)")
        }

        let sender = try AB01Sender(psk: psk, sessionID: sessionID, initialSequence: sequence)
        let actualWire = try sender.sealPacket(
            packetType: pktType,
            sampleFormat: fmt,
            channels: channels,
            sampleRate: sampleRate,
            frameCount: frameCount,
            flags: flags,
            payload: plaintext,
            timestampSec: timestampSec
        )

        if actualWire != expectedWire {
            throw VectorVerificationError.mismatch(
                vector: name,
                field: "wire_packet_hex",
                expected: DataHex.encode(expectedWire),
                actual: DataHex.encode(actualWire)
            )
        }

        if let expectedHeader = try optionalHex(item, keys: ["header_hex", "aad_hex"], vector: name) {
            let actualHeader = actualWire.prefix(AB01Header.size)
            if actualHeader != expectedHeader {
                throw VectorVerificationError.mismatch(
                    vector: name,
                    field: "header_hex",
                    expected: DataHex.encode(expectedHeader),
                    actual: DataHex.encode(actualHeader)
                )
            }
        }

        if let expectedTag = try optionalHex(item, keys: ["tag_hex"], vector: name) {
            let actualTag = actualWire.suffix(AB01Header.tagSize)
            if actualTag != expectedTag {
                throw VectorVerificationError.mismatch(
                    vector: name,
                    field: "tag_hex",
                    expected: DataHex.encode(expectedTag),
                    actual: DataHex.encode(actualTag)
                )
            }
        }

        let receiver = try AB01Receiver(psk: psk, maxClockSkewSec: 30)
        let decoded = try receiver.openPacket(expectedWire, nowUnixSec: timestampSec)

        let expectedDecodedPayload: Data
        if let explicitOut = try optionalHex(item, keys: ["expected_opened_pcm_hex", "expected_output_hex", "sanitized_plaintext_hex"], vector: name) {
            expectedDecodedPayload = explicitOut
        } else if (flags & AB01Flags.muted) != 0 {
            expectedDecodedPayload = Data(count: plaintext.count)
        } else if fmt == .f32le {
            var copy = plaintext
            AudioDSP.sanitizeF32LEBytes(&copy)
            expectedDecodedPayload = copy
        } else {
            expectedDecodedPayload = plaintext
        }

        if decoded.payload != expectedDecodedPayload {
            throw VectorVerificationError.mismatch(
                vector: name,
                field: "expected_opened_pcm_hex",
                expected: DataHex.encode(expectedDecodedPayload),
                actual: DataHex.encode(decoded.payload)
            )
        }
    }

    private static func verifyNegativeAB01Vector(_ item: [String: Any], name: String, fallbackPSK: Data?) throws {
        let psk: Data
        if let explicitPSK = try optionalHex(item, keys: ["psk_hex", "psk"], vector: name) {
            psk = explicitPSK
        } else if let shared = fallbackPSK {
            psk = shared
        } else {
            throw VectorVerificationError.invalidJSON("Missing psk_hex in negative vector \(name)")
        }

        let wire = try requireHex(item, keys: ["wire_packet_hex", "wire_hex", "packet_hex"], vector: name)
        let nowUnixSec = try requireUInt64(item, keys: ["now_unix_sec", "timestamp_sec"], vector: name)
        let expectedFailure = (item["expected_failure"] as? String) ?? "error"

        let receiver = try AB01Receiver(psk: psk, maxClockSkewSec: 30)
        do {
            _ = try receiver.openPacket(wire, nowUnixSec: nowUnixSec)
            throw VectorVerificationError.unexpectedSuccess(vector: name, expectedFailure: expectedFailure)
        } catch let err as AB01Error {
            // Confirm expected failure category when recognized
            switch expectedFailure {
            case "authentication_failed":
                guard err == .authenticationFailed else {
                    throw VectorVerificationError.mismatch(vector: name, field: "expected_failure", expected: expectedFailure, actual: "\(err)")
                }
            case "invalid_magic":
                guard err == .invalidMagic else {
                    throw VectorVerificationError.mismatch(vector: name, field: "expected_failure", expected: expectedFailure, actual: "\(err)")
                }
            case "reserved_flags_set":
                if case .unknownFlags = err {
                    break
                }
                throw VectorVerificationError.mismatch(vector: name, field: "expected_failure", expected: expectedFailure, actual: "\(err)")
            default:
                break
            }
        }
    }

    private static func verifyVBANVector(_ item: [String: Any], name: String) throws {
        let sampleRate = UInt32(try requireUInt64(item, keys: ["sample_rate"], vector: name))
        let frameCount = Int(try requireUInt64(item, keys: ["frame_count"], vector: name))
        let channels = Int(try requireUInt64(item, keys: ["channels"], vector: name))
        let sampleFormatRaw = UInt8(try requireUInt64(item, keys: ["sample_format_bit", "sample_format", "format_bit"], vector: name))
        guard let streamName = item["stream_name"] as? String else {
            throw VectorVerificationError.invalidJSON("Missing stream_name in \(name)")
        }
        let frameCounter = UInt32(try requireUInt64(item, keys: ["nu_frame", "frame_counter"], vector: name))
        let payload = try requireHex(item, keys: ["plaintext_pcm_hex", "payload_hex", "pcm_hex", "plaintext_hex"], vector: name)
        let expectedWire = try requireHex(item, keys: ["wire_packet_hex", "wire_hex", "packet_hex"], vector: name)

        guard let fmt = VBANSampleFormat(rawValue: sampleFormatRaw) else {
            throw VectorVerificationError.unexpectedFailure(vector: name, detail: "invalid VBAN format_bit \(sampleFormatRaw)")
        }

        let encoded = try VBANCodec.encode(
            sampleRate: sampleRate,
            frameCount: frameCount,
            channels: channels,
            sampleFormat: fmt,
            streamName: streamName,
            frameCounter: frameCounter,
            payload: payload
        )

        if encoded != expectedWire {
            throw VectorVerificationError.mismatch(
                vector: name,
                field: "wire_packet_hex",
                expected: DataHex.encode(expectedWire),
                actual: DataHex.encode(encoded)
            )
        }

        if let expectedHeader = try optionalHex(item, keys: ["header_hex"], vector: name) {
            let actualHeader = encoded.prefix(VBANCodec.headerSize)
            if actualHeader != expectedHeader {
                throw VectorVerificationError.mismatch(
                    vector: name,
                    field: "header_hex",
                    expected: DataHex.encode(expectedHeader),
                    actual: DataHex.encode(actualHeader)
                )
            }
        }

        let decoded = try VBANCodec.decode(expectedWire)
        if decoded.payload != payload || decoded.streamName != streamName || decoded.frameCounter != frameCounter {
            throw VectorVerificationError.unexpectedFailure(vector: name, detail: "VBAN round-trip decode mismatch")
        }
    }
}
