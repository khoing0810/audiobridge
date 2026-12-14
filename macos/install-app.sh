#!/usr/bin/env bash
set -euo pipefail
umask 077

# AudioBridge macOS Installer and Uninstaller (zero sudo, Bash 3.2 compatible)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

INSTALL_DIR="${HOME}/Applications"
BIN_DIR="${HOME}/.local/bin"
PLIST_PATH="${HOME}/Library/LaunchAgents/com.audiobridge.app.plist"
LOG_DIR="${HOME}/Library/Logs/AudioBridge"
AUTO_SEND=1
AUTO_RECEIVE=1
NO_LAUNCHAGENT=0
SKIP_BUILD=0
UNINSTALL=0
DRY_RUN=0

LABEL="com.audiobridge.app"

usage() {
    cat <<'EOF'
Usage: install-app.sh [OPTIONS]

Install or remove AudioBridge.app, the audiobridge CLI, and the user LaunchAgent on macOS.
Requires zero sudo. Writes the LaunchAgent plist with mode 0600.

Options:
  --install-dir <dir>    Target directory for AudioBridge.app (default: $HOME/Applications)
  --bin-dir <dir>        Target directory for audiobridge CLI (default: $HOME/.local/bin)
  --plist-path <path>    Target LaunchAgent plist path (default: $HOME/Library/LaunchAgents/com.audiobridge.app.plist)
  --auto-send            Start sending audio automatically at login (default: on)
  --no-auto-send         Disable automatic send at login
  --auto-receive         Start receiving audio automatically at login (default: on)
  --no-auto-receive      Disable automatic receive at login
  --no-launchagent       Do not install or load the LaunchAgent
  --skip-build           Use prebuilt CLI and AudioBridge.app without running cargo build
  --uninstall            Unload LaunchAgent and remove AudioBridge.app, CLI, and plist
  --dry-run              Validate inputs and print planned actions without modifying files
  -h, --help             Show this help message and exit

Examples:
  # Build and install AudioBridge.app, CLI, and LaunchAgent:
  ./macos/install-app.sh

  # Preview install actions without writing files:
  ./macos/install-app.sh --dry-run

  # Install prebuilt artifacts without LaunchAgent:
  ./macos/install-app.sh --skip-build --no-launchagent

  # Remove AudioBridge.app, CLI, and LaunchAgent:
  ./macos/install-app.sh --uninstall
EOF
}

die() {
    printf 'Error: %s\n' "$1" >&2
    exit 1
}

validate_safe_path() {
    local p="$1"
    local label="$2"

    if [[ -z "$p" ]]; then
        die "${label} cannot be empty"
    fi
    if [[ "$p" == *$'\n'* || "$p" == *$'\r'* || "$p" == *$'\t'* ]]; then
        die "Invalid control character in ${label}"
    fi
    case "$p" in
        *"<"*|*">"*|*"&"*|*"\""*|*"'"*)
            die "Invalid XML character in ${label}"
            ;;
        *";"*|*"\`"*|*"\$"*|*"|"*|*"("*|*")"*|*"{"*|*"}"*|*"\\"*|*"*"*|*"?"*|*"["*|*"]"*|*"!"*)
            die "Invalid shell metacharacter in ${label}"
            ;;
        *".."*)
            die "Path traversal '..' is forbidden in ${label}"
            ;;
    esac
}

render_plist() {
    local app_exec="${INSTALL_DIR}/AudioBridge.app/Contents/MacOS/AudioBridge"
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${app_exec}</string>
EOF
    if (( AUTO_SEND == 1 )); then
        printf '        <string>--auto-send</string>\n'
    fi
    if (( AUTO_RECEIVE == 1 )); then
        printf '        <string>--auto-receive</string>\n'
    fi
    cat <<EOF
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/AudioBridge.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/AudioBridge.stderr.log</string>
</dict>
</plist>
EOF
}

find_prebuilt_cli() {
    local candidate
    for candidate in \
        "${REPO_ROOT}/target/release/audiobridge" \
        "${REPO_ROOT}/bin/audiobridge" \
        "${REPO_ROOT}/audiobridge" \
        "${SCRIPT_DIR}/build/audiobridge"
    do
        if [[ -x "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

find_prebuilt_app() {
    local candidate
    for candidate in \
        "${SCRIPT_DIR}/build/AudioBridge.app" \
        "${REPO_ROOT}/AudioBridge.app" \
        "${SCRIPT_DIR}/AudioBridge.app"
    do
        if [[ -d "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-dir)
            [[ $# -ge 2 ]] || die "--install-dir requires a value"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --bin-dir)
            [[ $# -ge 2 ]] || die "--bin-dir requires a value"
            BIN_DIR="$2"
            shift 2
            ;;
        --plist-path)
            [[ $# -ge 2 ]] || die "--plist-path requires a value"
            PLIST_PATH="$2"
            shift 2
            ;;
        --auto-send)
            AUTO_SEND=1
            shift
            ;;
        --no-auto-send)
            AUTO_SEND=0
            shift
            ;;
        --auto-receive)
            AUTO_RECEIVE=1
            shift
            ;;
        --no-auto-receive)
            AUTO_RECEIVE=0
            shift
            ;;
        --no-launchagent)
            NO_LAUNCHAGENT=1
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: $1 (use --help for usage)"
            ;;
    esac
done

validate_safe_path "$INSTALL_DIR" "--install-dir"
validate_safe_path "$BIN_DIR" "--bin-dir"
validate_safe_path "$PLIST_PATH" "--plist-path"
validate_safe_path "$LOG_DIR" "log directory"

if [[ "$PLIST_PATH" == */ ]]; then
    die "--plist-path must be a file path, not a directory"
fi

TARGET_APP="${INSTALL_DIR}/AudioBridge.app"
TARGET_BIN="${BIN_DIR}/audiobridge"

if (( UNINSTALL == 1 )); then
    if (( DRY_RUN == 1 )); then
        printf '[dry-run] AudioBridge macOS Uninstall Plan\n'
        printf '  Would unload LaunchAgent: %s\n' "$LABEL"
        printf '  Would remove plist:       %s\n' "$PLIST_PATH"
        printf '  Would remove app:         %s\n' "$TARGET_APP"
        printf '  Would remove CLI:         %s\n' "$TARGET_BIN"
        printf '  Preserved config dir:     %s/.config/audiobridge\n' "$HOME"
        exit 0
    fi

    if [[ "$(uname -s)" != "Darwin" ]]; then
        die "install-app.sh --uninstall requires macOS"
    fi

    UID_NUM="$(id -u)"
    launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true

    if [[ -f "$PLIST_PATH" ]]; then
        rm -f "$PLIST_PATH"
        printf 'Removed LaunchAgent plist: %s\n' "$PLIST_PATH"
    fi
    if [[ -d "$TARGET_APP" ]]; then
        rm -rf "$TARGET_APP"
        printf 'Removed app bundle: %s\n' "$TARGET_APP"
    fi
    if [[ -f "$TARGET_BIN" ]]; then
        rm -f "$TARGET_BIN"
        printf 'Removed CLI binary: %s\n' "$TARGET_BIN"
    fi

    printf '\nAudioBridge uninstall complete.\n'
    printf 'Your pool config and key files remain in %s/.config/audiobridge.\n' "$HOME"
    exit 0
fi

if (( DRY_RUN == 1 )); then
    printf '[dry-run] AudioBridge macOS Install Plan\n'
    printf '  App target:    %s\n' "$TARGET_APP"
    printf '  CLI target:    %s\n' "$TARGET_BIN"
    printf '  Skip build:    %s\n' "$( (( SKIP_BUILD == 1 )) && printf 'yes' || printf 'no' )"
    printf '  Auto-send:     %s\n' "$( (( AUTO_SEND == 1 )) && printf 'on' || printf 'off' )"
    printf '  Auto-receive:  %s\n' "$( (( AUTO_RECEIVE == 1 )) && printf 'on' || printf 'off' )"
    if (( NO_LAUNCHAGENT == 1 )); then
        printf '  LaunchAgent:   disabled (--no-launchagent)\n'
    else
        printf '  LaunchAgent:   %s (mode 0600)\n' "$PLIST_PATH"
        printf '  Log directory: %s (mode 0700)\n' "$LOG_DIR"
        printf '\n--- %s ---\n' "$PLIST_PATH"
        render_plist
    fi
    exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
    die "install-app.sh requires macOS (use --dry-run to validate on other systems)"
fi

XCODE_SDK="/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
if [[ -d "$XCODE_SDK" ]]; then
    export SDKROOT="$XCODE_SDK"
fi

SRC_CLI=""
SRC_APP=""

if (( SKIP_BUILD == 1 )); then
    SRC_CLI="$(find_prebuilt_cli || true)"
    [[ -n "$SRC_CLI" ]] || die "Prebuilt audiobridge CLI not found; omit --skip-build to build from source"

    SRC_APP="$(find_prebuilt_app || true)"
    if [[ -z "$SRC_APP" ]]; then
        if [[ -x "${SCRIPT_DIR}/build-app.sh" ]]; then
            printf 'Prebuilt AudioBridge.app not found; running build-app.sh...\n'
            "${SCRIPT_DIR}/build-app.sh"
            SRC_APP="${SCRIPT_DIR}/build/AudioBridge.app"
        else
            die "Prebuilt AudioBridge.app not found and build-app.sh is unavailable"
        fi
    fi
else
    printf 'Building audiobridge CLI (release)...\n'
    (cd "$REPO_ROOT" && cargo build --release --bin audiobridge)
    SRC_CLI="${REPO_ROOT}/target/release/audiobridge"

    printf 'Building AudioBridge.app...\n'
    "${SCRIPT_DIR}/build-app.sh"
    SRC_APP="${SCRIPT_DIR}/build/AudioBridge.app"
fi

[[ -x "$SRC_CLI" ]] || die "Built CLI binary not found at ${SRC_CLI}"
[[ -d "$SRC_APP" ]] || die "Built app bundle not found at ${SRC_APP}"

mkdir -p "$BIN_DIR" "$INSTALL_DIR"

# Atomically install audiobridge CLI
TMP_BIN="$(mktemp "${BIN_DIR}/.audiobridge.tmp.XXXXXX")"
cp "$SRC_CLI" "$TMP_BIN"
chmod 755 "$TMP_BIN"
mv -f "$TMP_BIN" "$TARGET_BIN"
printf 'Installed CLI: %s\n' "$TARGET_BIN"

# Atomically install AudioBridge.app via ditto + temp dir + mv
TMP_STAGE="$(mktemp -d "${INSTALL_DIR}/.AudioBridge.app.tmp.XXXXXX")"
cleanup_stage() {
    rm -rf "$TMP_STAGE"
}
trap cleanup_stage EXIT

ditto "$SRC_APP" "${TMP_STAGE}/AudioBridge.app"
codesign --verify --deep --strict "${TMP_STAGE}/AudioBridge.app"

if [[ -d "$TARGET_APP" ]]; then
    mv "$TARGET_APP" "${TMP_STAGE}/AudioBridge.app.old"
fi
mv "${TMP_STAGE}/AudioBridge.app" "$TARGET_APP"
rm -rf "$TMP_STAGE"
trap - EXIT

codesign --verify --deep --strict "$TARGET_APP"
printf 'Installed and verified app: %s\n' "$TARGET_APP"

if (( NO_LAUNCHAGENT == 0 )); then
    PLIST_DIR="$(dirname "$PLIST_PATH")"
    mkdir -p "$PLIST_DIR" "$LOG_DIR"
    chmod 700 "$LOG_DIR"

    TMP_PLIST="$(mktemp "${PLIST_DIR}/.com.audiobridge.app.plist.tmp.XXXXXX")"
    render_plist > "$TMP_PLIST"
    chmod 600 "$TMP_PLIST"
    mv -f "$TMP_PLIST" "$PLIST_PATH"
    printf 'Installed LaunchAgent plist (0600): %s\n' "$PLIST_PATH"

    UID_NUM="$(id -u)"
    launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
    launchctl bootstrap "gui/${UID_NUM}" "$PLIST_PATH"
    launchctl kickstart -k "gui/${UID_NUM}/${LABEL}"
    printf 'Loaded and started LaunchAgent: %s\n' "$LABEL"
fi

printf '\nNext steps:\n'
printf '1. Allow System Audio Recording for AudioBridge:\n'
printf '   Open System Settings > Privacy & Security > Screen & System Audio Recording, then enable AudioBridge.\n'
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        printf '2. Add %s to your PATH:\n' "$BIN_DIR"
        printf '   export PATH="%s:$PATH"\n' "$BIN_DIR"
        ;;
esac
printf '3. Pair a peer and create your pool config:\n'
printf '   ./scripts/pair-peers.sh --profile tailscale-e2e --local-id mac-host --local-ip 100.64.0.20 --peer-id linux-host --peer-ip 100.64.0.10\n'
