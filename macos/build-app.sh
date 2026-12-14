#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FFI_HEADER="$REPO_ROOT/crates/audiobridge-ffi/include/audiobridge_ffi.h"
FFI_LIB="$REPO_ROOT/target/release/libaudiobridge_ffi.a"

BUILD_DIR="$SCRIPT_DIR/build"
APP_DIR="$BUILD_DIR/AudioBridge.app"
BIN_DIR="$APP_DIR/Contents/MacOS"
RES_DIR="$APP_DIR/Contents/Resources"
INTEROP_BIN="$BUILD_DIR/AudioBridgeInterop"

# 1. Build Rust C-ABI staticlib (libaudiobridge_ffi.a)
XCODE_SDK="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
if [ -d "$XCODE_SDK" ]; then
    export SDKROOT="$XCODE_SDK"
fi

echo "==> Building libaudiobridge_ffi.a (release)..."
(cd "$REPO_ROOT" && cargo build --release -p audiobridge-ffi)

if [ ! -f "$FFI_LIB" ]; then
    echo "Error: static library not found at $FFI_LIB" >&2
    exit 1
fi

# 2. Locate swiftc and macOS SDK (direct swiftc, ZERO SwiftPM!)
if [ -x "/Library/Developer/CommandLineTools/usr/bin/swiftc" ]; then
    SWIFTC="/Library/Developer/CommandLineTools/usr/bin/swiftc"
else
    SWIFTC="$(command -v swiftc)"
fi

SWIFT_SDK=""
if [ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" ]; then
    SWIFT_SDK="/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
elif [ -d "$XCODE_SDK" ]; then
    SWIFT_SDK="$XCODE_SDK"
else
    SWIFT_SDK="$(xcrun --show-sdk-path)"
fi

ARCH="$(uname -m)"
TARGET="${ARCH}-apple-macosx14.2"

rm -rf "$APP_DIR" "$INTEROP_BIN"
mkdir -p "$BIN_DIR" "$RES_DIR"

COMMON_SWIFT_FLAGS=(
    -O
    -target "$TARGET"
    -sdk "$SWIFT_SDK"
    -import-objc-header "$FFI_HEADER"
    "$FFI_LIB"
    -framework CoreAudio
    -framework AudioToolbox
    -framework AVFoundation
    -framework AppKit
    -framework Security
)

# 3. Compile native macOS menu bar app (AudioBridge.app)
echo "==> Compiling AudioBridge.app ($TARGET)..."
"$SWIFTC" \
    "$SCRIPT_DIR/Sources/BridgeFFI.swift" \
    "$SCRIPT_DIR/Sources/CoreAudioDevices.swift" \
    "$SCRIPT_DIR/Sources/VolumeMonitor.swift" \
    "$SCRIPT_DIR/Sources/AudioTapSender.swift" \
    "$SCRIPT_DIR/Sources/AudioPlayerReceiver.swift" \
    "$SCRIPT_DIR/Sources/AdvancedSettingsWindow.swift" \
    "$SCRIPT_DIR/Sources/AppDelegate.swift" \
    "$SCRIPT_DIR/Sources/main.swift" \
    "${COMMON_SWIFT_FLAGS[@]}" \
    -o "$BIN_DIR/AudioBridge"

cp "$SCRIPT_DIR/Resources/Info.plist" "$APP_DIR/Contents/Info.plist"
chmod 755 "$BIN_DIR/AudioBridge"

# 4. Compile thin Swift+FFI interop CLI (AudioBridgeInterop)
echo "==> Compiling AudioBridgeInterop ($TARGET)..."
"$SWIFTC" \
    "$SCRIPT_DIR/Sources/BridgeFFI.swift" \
    "$SCRIPT_DIR/Sources/InteropMain.swift" \
    "${COMMON_SWIFT_FLAGS[@]}" \
    -o "$INTEROP_BIN"
chmod 755 "$INTEROP_BIN"

# 5. Ad-hoc sign & strictly verify AudioBridge.app
echo "==> Signing and verifying AudioBridge.app..."
codesign --force --deep --sign - -i com.audiobridge.app "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

echo "Built and signed:"
echo "  App:     $APP_DIR"
echo "  Interop: $INTEROP_BIN"
