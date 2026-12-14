import Foundation
import Darwin
import Security

public enum KeyStoreError: Error, LocalizedError, Equatable, Sendable {
    case randomGenerationFailed
    case invalidBase64URL
    case invalidKeyLength(Int)
    case insecurePermissions(UInt16)
    case fileNotFound(String)
    case ioError(String)

    public var errorDescription: String? {
        switch self {
        case .randomGenerationFailed:
            return "Failed to generate 32-byte CSPRNG pre-shared key"
        case .invalidBase64URL:
            return "Invalid base64url key encoding"
        case .invalidKeyLength(let n):
            return "Invalid PSK length: \(n) bytes (expected 32)"
        case .insecurePermissions(let mode):
            return "Refusing key file with insecure permissions 0o\(String(mode, radix: 8)) (must be 0600)"
        case .fileNotFound(let path):
            return "Key file not found: \(path)"
        case .ioError(let msg):
            return "Key file I/O error: \(msg)"
        }
    }
}

public enum KeyStore {
    public static let pskByteLength = 32

    public static var defaultKeyURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/audiobridge/peer.key")
    }

    public static func generatePSK() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: pskByteLength)
        let status = SecRandomCopyBytes(kSecRandomDefault, pskByteLength, &bytes)
        guard status == errSecSuccess else {
            throw KeyStoreError.randomGenerationFailed
        }
        return Data(bytes)
    }

    /// Encodes a 32-byte PSK as unpadded base64url (43 ASCII chars).
    public static func encodeBase64URL(_ data: Data) throws -> String {
        guard data.count == pskByteLength else {
            throw KeyStoreError.invalidKeyLength(data.count)
        }
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes an unpadded base64url PSK string (trims surrounding whitespace/newlines).
    public static func decodeBase64URL(_ string: String) throws -> Data {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("="), !trimmed.contains("+"), !trimmed.contains("/") else {
            throw KeyStoreError.invalidBase64URL
        }
        var standard = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = standard.count % 4
        if rem == 1 {
            throw KeyStoreError.invalidBase64URL
        } else if rem == 2 {
            standard += "=="
        } else if rem == 3 {
            standard += "="
        }
        guard let decoded = Data(base64Encoded: standard) else {
            throw KeyStoreError.invalidBase64URL
        }
        guard decoded.count == pskByteLength else {
            throw KeyStoreError.invalidKeyLength(decoded.count)
        }
        return decoded
    }

    /// Writes a 32-byte PSK atomically with strict 0o600 permissions (never transiently world-readable).
    public static func writeKeyFileAtomic(psk: Data, to url: URL) throws {
        let encoded = try encodeBase64URL(psk)
        let payload = Data((encoded + "\n").utf8)

        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let tmpURL = dir.appendingPathComponent(".tmp-key-\(UUID().uuidString)")
        let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw KeyStoreError.ioError("open(\(tmpURL.path)) failed: \(String(cString: strerror(errno)))")
        }

        var cleanupTmp = true
        defer {
            Darwin.close(fd)
            if cleanupTmp {
                _ = Darwin.unlink(tmpURL.path)
            }
        }

        let written = payload.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            return Darwin.write(fd, base, payload.count)
        }
        guard written == payload.count else {
            throw KeyStoreError.ioError("short write to \(tmpURL.path)")
        }
        _ = Darwin.fsync(fd)

        guard Darwin.rename(tmpURL.path, url.path) == 0 else {
            throw KeyStoreError.ioError("rename failed: \(String(cString: strerror(errno)))")
        }
        cleanupTmp = false
    }

    /// Reads a PSK file strictly, refusing any file with group or world permission bits (`mode & 0o077 != 0`).
    public static func readKeyFileStrict(from url: URL) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            if errno == ENOENT {
                throw KeyStoreError.fileNotFound(url.path)
            }
            throw KeyStoreError.ioError("open(\(url.path)) failed: \(String(cString: strerror(errno)))")
        }
        defer { Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0 else {
            throw KeyStoreError.ioError("fstat failed: \(String(cString: strerror(errno)))")
        }

        let perms = UInt16(st.st_mode) & 0o777
        if (perms & 0o077) != 0 {
            throw KeyStoreError.insecurePermissions(perms)
        }

        var buffer = [UInt8](repeating: 0, count: 256)
        let bytesRead = Darwin.read(fd, &buffer, buffer.count)
        guard bytesRead > 0 else {
            throw KeyStoreError.ioError("empty or unreadable key file")
        }
        guard let text = String(bytes: buffer.prefix(bytesRead), encoding: .utf8) else {
            throw KeyStoreError.invalidBase64URL
        }
        return try decodeBase64URL(text)
    }
}
