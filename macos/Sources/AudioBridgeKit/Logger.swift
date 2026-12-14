import Foundation
import os

public final class AudioBridgeLogger: @unchecked Sendable {
    public static let shared = AudioBridgeLogger()

    public let logPath: String
    private let lock = OSAllocatedUnfairLock()
    private let formatter: ISO8601DateFormatter

    private init() {
        let logDir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/AudioBridge", isDirectory: true)
        try? FileManager.default.createDirectory(at: logDir, withIntermediateDirectories: true)
        self.logPath = logDir.appendingPathComponent("audiobridge.log").path

        let df = ISO8601DateFormatter()
        df.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        self.formatter = df
    }

    public func log(_ message: String) {
        lock.withLock {
            let line = "[\(formatter.string(from: Date()))] \(message)\n"
            guard let data = line.data(using: .utf8) else { return }
            if FileManager.default.fileExists(atPath: logPath) {
                if let handle = try? FileHandle(forWritingTo: URL(fileURLWithPath: logPath)) {
                    defer { try? handle.close() }
                    _ = try? handle.seekToEnd()
                    try? handle.write(contentsOf: data)
                }
            } else {
                FileManager.default.createFile(
                    atPath: logPath,
                    contents: data,
                    attributes: [.posixPermissions: 0o600]
                )
            }
        }
    }
}
