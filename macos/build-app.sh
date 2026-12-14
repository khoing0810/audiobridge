#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$SCRIPT_DIR/build/AudioBridge.app"
BIN_DIR="$APP_DIR/Contents/MacOS"
RES_DIR="$APP_DIR/Contents/Resources"

PM_FIX_DIR=""
cleanup_tmp() {
    if [ -n "$PM_FIX_DIR" ] && [ -d "$PM_FIX_DIR" ]; then
        rm -rf "$PM_FIX_DIR"
    fi
}
trap cleanup_tmp EXIT

SWIFT_ENV=()
CLT_DIR="/Library/Developer/CommandLineTools"
if [ -x "$CLT_DIR/usr/bin/swift" ]; then
    SWIFT_ENV+=("DEVELOPER_DIR=$CLT_DIR")
    CLT_PM="$CLT_DIR/usr/lib/swift/pm"
    if ls "$CLT_PM/ManifestAPI/PackageDescription.swiftmodule/"*.private.swiftinterface >/dev/null 2>&1; then
        PM_FIX_DIR="$(mktemp -d)"
        mkdir -p "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule"
        cp -R "$CLT_PM/ManifestAPI/CompilerPluginSupport.swiftmodule" "$PM_FIX_DIR/ManifestAPI/"
        ln -s "$CLT_PM/ManifestAPI/libPackageDescription.dylib" "$PM_FIX_DIR/ManifestAPI/libPackageDescription.dylib"
        cp "$CLT_PM/ManifestAPI/PackageDescription.swiftmodule/"*.swiftinterface "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule/"
        rm -f "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule/"*.private.swiftinterface
        cp "$CLT_PM/ManifestAPI/PackageDescription.swiftmodule/"*.swiftdoc "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule/"
        ln -s "$CLT_PM/PluginAPI" "$PM_FIX_DIR/PluginAPI"
        SWIFT_ENV+=("SWIFTPM_CUSTOM_LIBS_DIR=$PM_FIX_DIR")
    fi
fi

cd "$SCRIPT_DIR"
env "${SWIFT_ENV[@]}" swift build -c release --product AudioBridgeApp

BIN_ROOT="$(env "${SWIFT_ENV[@]}" swift build -c release --show-bin-path)"
BUILT_BIN="$BIN_ROOT/AudioBridgeApp"
if [ ! -x "$BUILT_BIN" ]; then
    echo "Error: release binary not found at $BUILT_BIN" >&2
    exit 1
fi

rm -rf "$APP_DIR"
mkdir -p "$BIN_DIR" "$RES_DIR"
cp "$SCRIPT_DIR/Resources/Info.plist" "$APP_DIR/Contents/Info.plist"
cp "$BUILT_BIN" "$BIN_DIR/AudioBridgeApp"
chmod 755 "$BIN_DIR/AudioBridgeApp"

codesign --force --deep --sign - -i com.audiobridge.app "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"

echo "Built and signed: $APP_DIR"
