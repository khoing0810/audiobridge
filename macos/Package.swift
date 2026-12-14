// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AudioBridge",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "AudioBridgeKit",
            targets: ["AudioBridgeKit"]
        ),
        .executable(
            name: "AudioBridgeApp",
            targets: ["AudioBridgeApp"]
        ),
        .executable(
            name: "AudioBridgeInterop",
            targets: ["AudioBridgeInterop"]
        ),
    ],
    targets: [
        .target(
            name: "AudioBridgeKit",
            path: "Sources/AudioBridgeKit",
            linkerSettings: [
                .linkedFramework("CoreAudio"),
                .linkedFramework("AudioToolbox"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("Security"),
            ]
        ),
        .executableTarget(
            name: "AudioBridgeApp",
            dependencies: ["AudioBridgeKit"],
            path: "Sources/AudioBridgeApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("CoreAudio"),
                .linkedFramework("AudioToolbox"),
                .linkedFramework("AVFoundation"),
            ]
        ),
        .executableTarget(
            name: "AudioBridgeInterop",
            dependencies: ["AudioBridgeKit"],
            path: "Sources/AudioBridgeInterop"
        ),
        .testTarget(
            name: "AudioBridgeKitTests",
            dependencies: ["AudioBridgeKit"],
            path: "Tests/AudioBridgeKitTests"
        ),
    ]
)
