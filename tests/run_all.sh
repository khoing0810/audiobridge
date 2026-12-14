#!/usr/bin/env bash
set -euo pipefail

# AudioBridge full regression, build, and adversarial security verification gate.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OS_NAME="$(uname -s)"

PM_FIX_DIR=""
cleanup_tmp() {
    if [[ -n "$PM_FIX_DIR" && -d "$PM_FIX_DIR" ]]; then
        rm -rf "$PM_FIX_DIR"
    fi
}
trap cleanup_tmp EXIT

# Portable macOS toolchain helpers:
# - On standard GitHub Actions macos-15 / Linux, no overrides are applied.
# - On macOS hosts where CLT SDK mismatches Xcode or has stale .private.swiftinterface
#   files under /Library/Developer/CommandLineTools, apply the same workaround as macos/build-app.sh.
CARGO_ENV=()
SWIFT_ENV=()
SWIFT_TEST_ARGS=()

if [[ "$OS_NAME" == "Darwin" ]]; then
    XCODE_SDK="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
    if [[ -z "${SDKROOT:-}" && -d "$XCODE_SDK" ]]; then
        CARGO_ENV+=("SDKROOT=$XCODE_SDK")
    fi

    CLT_DIR="/Library/Developer/CommandLineTools"
    CLT_PM="$CLT_DIR/usr/lib/swift/pm"
    if [[ -x "$CLT_DIR/usr/bin/swift" ]] && ls "$CLT_PM/ManifestAPI/PackageDescription.swiftmodule/"*.private.swiftinterface >/dev/null 2>&1; then
        PM_FIX_DIR="$(mktemp -d)"
        mkdir -p "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule"
        cp -R "$CLT_PM/ManifestAPI/CompilerPluginSupport.swiftmodule" "$PM_FIX_DIR/ManifestAPI/"
        ln -s "$CLT_PM/ManifestAPI/libPackageDescription.dylib" "$PM_FIX_DIR/ManifestAPI/libPackageDescription.dylib"
        cp "$CLT_PM/ManifestAPI/PackageDescription.swiftmodule/"*.swiftinterface "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule/"
        rm -f "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule/"*.private.swiftinterface
        cp "$CLT_PM/ManifestAPI/PackageDescription.swiftmodule/"*.swiftdoc "$PM_FIX_DIR/ManifestAPI/PackageDescription.swiftmodule/"
        ln -s "$CLT_PM/PluginAPI" "$PM_FIX_DIR/PluginAPI"
        SWIFT_ENV+=("DEVELOPER_DIR=$CLT_DIR" "SWIFTPM_CUSTOM_LIBS_DIR=$PM_FIX_DIR")
        TESTING_MACROS_DYLIB="$CLT_DIR/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"
        if [[ -f "$TESTING_MACROS_DYLIB" ]]; then
            SWIFT_TEST_ARGS+=(-Xswiftc -load-plugin-library -Xswiftc "$TESTING_MACROS_DYLIB")
        fi
    fi
fi

run_cargo() {
    if (( ${#CARGO_ENV[@]} > 0 )); then
        env "${CARGO_ENV[@]}" cargo "$@"
    else
        cargo "$@"
    fi
}

run_swift() {
    if (( ${#SWIFT_ENV[@]} > 0 )); then
        env "${SWIFT_ENV[@]}" swift "$@"
    else
        swift "$@"
    fi
}

step() {
    printf '\n==> %s\n' "$1"
}

cd "$REPO_ROOT"

step "1/4 Shell syntax verification"
bash -n linux/install-receiver.sh linux/install-sender.sh macos/build-app.sh tests/run_all.sh
echo "Shell syntax checks passed."

step "2/4 Rust format, clippy, unit/integration tests, and CLI build"
run_cargo fmt --all -- --check
run_cargo clippy --workspace --all-targets -- -D warnings
run_cargo test --workspace
run_cargo build --bin audiobridge

if [[ "$OS_NAME" == "Darwin" ]]; then
    step "3/4 Swift package tests, AudioBridgeInterop build, and signed macOS app bundle"
    (
        cd "$REPO_ROOT/macos"
        if (( ${#SWIFT_TEST_ARGS[@]} > 0 )); then
            run_swift test "${SWIFT_TEST_ARGS[@]}"
        else
            run_swift test
        fi
        run_swift build --product AudioBridgeInterop
        ./build-app.sh
    )
    codesign --verify --deep --strict "$REPO_ROOT/macos/build/AudioBridge.app"
    echo "macOS app codesign verification passed."
else
    step "3/4 Swift & macOS app checks (skipped on $OS_NAME)"
fi

step "4/4 Live cross-language UDP interop & adversarial MITM security suite"
python3 "$REPO_ROOT/tests/interop_test.py"

printf '\nALL AUDIOBRIDGE VERIFICATION GATES PASSED.\n'
