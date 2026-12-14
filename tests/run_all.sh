#!/usr/bin/env bash
set -euo pipefail

# AudioBridge v0.2 full regression, build, and adversarial security verification gate.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OS_NAME="$(uname -s)"

CARGO_ENV=()
if [[ "$OS_NAME" == "Darwin" ]]; then
    XCODE_SDK="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
    if [[ -d "$XCODE_SDK" ]]; then
        CARGO_ENV+=("SDKROOT=$XCODE_SDK")
    fi
fi

run_cargo() {
    if (( ${#CARGO_ENV[@]} > 0 )); then
        env "${CARGO_ENV[@]}" cargo "$@"
    else
        cargo "$@"
    fi
}

step() {
    printf '\n==> %s\n' "$1"
}

cd "$REPO_ROOT"

step "1/4 Shell syntax verification"
bash -n linux/install-receiver.sh linux/install-sender.sh macos/build-app.sh macos/install-app.sh scripts/pair-peers.sh tests/run_all.sh
echo "Shell syntax checks passed."

step "2/4 Rust 5-crate workspace format, clippy, tests, and CLI build"
run_cargo fmt --all -- --check
run_cargo clippy --workspace --all-targets -- -D warnings
run_cargo test --workspace
run_cargo build --bin audiobridge

if [[ "$OS_NAME" == "Darwin" ]]; then
    step "3/4 macOS libaudiobridge_ffi.a, AudioBridge.app, AudioBridgeInterop & codesign"
    (
        cd "$REPO_ROOT/macos"
        ./build-app.sh
    )
    codesign --verify --deep --strict "$REPO_ROOT/macos/build/AudioBridge.app"
    echo "macOS app codesign verification passed."
else
    step "3/4 macOS Swift+FFI app & interop build (skipped on $OS_NAME)"
fi

step "4/4 Live cross-language UDP interop, LIST_SINKS & 35-attack MITM suite"
python3 "$REPO_ROOT/tests/interop_test.py"

printf '\nALL AUDIOBRIDGE VERIFICATION GATES PASSED.\n'
