#!/usr/bin/env bash
set -euo pipefail
umask 077

# AudioBridge Peer Pairing Helper (zero sudo, Bash 3.2 compatible, macOS and Linux)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROFILE="tailscale-e2e"
LOCAL_ID=""
LOCAL_NAME=""
LOCAL_IP=""
PEER_ID=""
PEER_NAME=""
PEER_IP=""
PORT="6981"
CONFIG_PATH="${HOME}/.config/audiobridge/pool.toml"
KEY_FILE=""
EXPOSE_SINKS=""
SSH_TARGET=""
CONFIGURE_REMOTE=0
AUDIOBRIDGE_BIN=""
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: pair-peers.sh --local-id <id> --local-ip <ipv4> --peer-id <id> --peer-ip <ipv4> [OPTIONS]

Create a 0600 key file, initialize or update pool.toml, and print or apply remote peer pairing steps.
Requires zero sudo. Never prints key bytes to stdout, stderr, or logs.

Options:
  --profile <profile>        Security profile: tailscale-e2e | lan (default: tailscale-e2e)
  --local-id <id>            Local peer ID [A-Za-z0-9_-]{1,32} (required)
  --local-name <name>        Local peer display name (default: --local-id)
  --local-ip <ipv4>          Local IPv4 address (required; 100.64.0.0/10 for tailscale-e2e)
  --peer-id <id>             Remote peer ID [A-Za-z0-9_-]{1,32} (required)
  --peer-name <name>         Remote peer display name (default: --peer-id)
  --peer-ip <ipv4>           Remote IPv4 address (required; 100.64.0.0/10 for tailscale-e2e)
  --port <port>              UDP port 1024..65535 (default: 6981)
  --config <path>            Local pool.toml path (default: $HOME/.config/audiobridge/pool.toml)
  --key-file <path>          Local 0600 key file path (default: $HOME/.config/audiobridge/keys/PEER_ID.key)
  --expose-sinks <list>      Optional sink allowlist for local pool init ('*', 'none', or comma-separated names)
  --ssh-target <user@host>   Optional SSH target to copy the key file over encrypted SSH stdin
  --configure-remote         Initialize and add this host on the remote peer over SSH (requires --ssh-target)
  --audiobridge-bin <path>   Path to audiobridge CLI (default: auto-detect)
  --dry-run                  Validate inputs and print planned actions without modifying files
  -h, --help                 Show this help message and exit

Examples:
  # Pair mac-host and linux-host over Tailscale E2E:
  ./scripts/pair-peers.sh --profile tailscale-e2e \
    --local-id mac-host --local-name "Mac Host" --local-ip 100.64.0.20 \
    --peer-id linux-host --peer-name "Linux Host" --peer-ip 100.64.0.10

  # Pair over LAN and transfer the key file via encrypted SSH stdin:
  ./scripts/pair-peers.sh --profile lan \
    --local-id mac-host --local-ip 192.168.1.42 \
    --peer-id linux-host --peer-ip 192.168.1.50 \
    --ssh-target alice@192.168.1.50 --configure-remote
EOF
}

die() {
    printf 'Error: %s\n' "$1" >&2
    exit 1
}

validate_peer_id() {
    local id="$1"
    local label="$2"
    if [[ "$id" == *$'\n'* || "$id" == *$'\r'* ]]; then
        die "Invalid ${label}: newlines are forbidden"
    fi
    if [[ ! "$id" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
        die "Invalid ${label} '${id}': must match ^[A-Za-z0-9_-]{1,32}$"
    fi
}

validate_display_name() {
    local name="$1"
    local label="$2"
    if [[ -z "$name" || ${#name} -gt 64 ]]; then
        die "Invalid ${label} length (must be 1..64 chars)"
    fi
    if [[ "$name" == *$'\n'* || "$name" == *$'\r'* || "$name" == *$'\t'* ]]; then
        die "Invalid control character in ${label}"
    fi
    if [[ ! "$name" =~ ^[A-Za-z0-9\ ._-]+$ ]]; then
        die "Invalid ${label} '${name}': must match ^[A-Za-z0-9 ._-]+$"
    fi
}

validate_ipv4() {
    local ip="$1"
    local label="$2"
    if [[ "$ip" == *$'\n'* || "$ip" == *$'\r'* ]]; then
        die "Invalid IPv4 address for ${label}: newlines are forbidden"
    fi
    if [[ ! "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        die "Invalid IPv4 address for ${label}: '${ip}'"
    fi
    local o1="${BASH_REMATCH[1]}"
    local o2="${BASH_REMATCH[2]}"
    local o3="${BASH_REMATCH[3]}"
    local o4="${BASH_REMATCH[4]}"
    local o
    for o in "$o1" "$o2" "$o3" "$o4"; do
        if [[ "$o" =~ ^0[0-9]+$ ]]; then
            die "Invalid IPv4 address (leading zeros) for ${label}: '${ip}'"
        fi
        if (( o < 0 || o > 255 )); then
            die "Invalid IPv4 octet out of range for ${label}: '${ip}'"
        fi
    done
    if [[ "$ip" == "0.0.0.0" || "$ip" == "255.255.255.255" ]]; then
        die "Wildcard or broadcast address not allowed for ${label}: '${ip}'"
    fi
}

validate_tailscale_ip() {
    local ip="$1"
    local label="$2"
    validate_ipv4 "$ip" "$label"
    local o1 o2 _rest
    IFS='.' read -r o1 o2 _rest <<< "$ip"
    if (( o1 != 100 || o2 < 64 || o2 > 127 )); then
        die "${label} ('${ip}') must be in 100.64.0.0/10 for profile '${PROFILE}'"
    fi
}

validate_port() {
    local p="$1"
    local label="$2"
    if [[ "$p" == *$'\n'* || "$p" == *$'\r'* ]]; then
        die "Invalid ${label}: newlines are forbidden"
    fi
    if [[ ! "$p" =~ ^[0-9]{4,5}$ ]] || (( p < 1024 || p > 65535 )); then
        die "Invalid port for ${label}: '${p}' (must be 1024..65535)"
    fi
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
        *"\""*|*"'"*|*";"*|*"\`"*|*"\$"*|*"|"*|*"&"*|*"<"*|*">"*|*"("*|*")"*|*"{"*|*"}"*|*"\\"*)
            die "Invalid metacharacter in ${label}"
            ;;
        *".."*)
            die "Path traversal '..' is forbidden in ${label}"
            ;;
    esac
}

validate_expose_sinks() {
    local raw="$1"
    if [[ -z "$raw" || "$raw" == "none" ]]; then
        return 0
    fi
    if [[ "$raw" == *$'\n'* || "$raw" == *$'\r'* ]]; then
        die "Invalid --expose-sinks: newlines are forbidden"
    fi
    if [[ "$raw" == *, || "$raw" == ,* || "$raw" == *,,* ]]; then
        die "Invalid --expose-sinks '${raw}': empty sink entry"
    fi
    local -a items=()
    local item
    IFS=',' read -r -a items <<< "$raw"
    for item in "${items[@]}"; do
        if [[ "$item" != "*" ]]; then
            if [[ -z "$item" || ${#item} -gt 256 ]]; then
                die "Invalid --expose-sinks entry length (must be 1..256 chars)"
            fi
            if [[ ! "$item" =~ ^[A-Za-z0-9._:-]+$ ]]; then
                die "Invalid --expose-sinks entry '${item}': must be '*' or match ^[A-Za-z0-9._:-]+$"
            fi
            if [[ "$item" == *".."* ]]; then
                die "Invalid --expose-sinks entry '${item}': path traversal '..' is forbidden"
            fi
        fi
    done
}

validate_ssh_target() {
    local target="$1"
    if [[ "$target" == *$'\n'* || "$target" == *$'\r'* ]]; then
        die "Invalid --ssh-target: newlines are forbidden"
    fi
    if [[ ! "$target" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$ ]]; then
        die "Invalid --ssh-target '${target}': expected user@host"
    fi
    local user_part="${target%@*}"
    local host_part="${target#*@}"
    if [[ "$user_part" == -* || "$host_part" == -* ]]; then
        die "Invalid --ssh-target '${target}': user and host cannot start with '-'"
    fi
}

resolve_audiobridge_bin() {
    if [[ -n "$AUDIOBRIDGE_BIN" ]]; then
        return 0
    fi
    if command -v audiobridge >/dev/null 2>&1; then
        AUDIOBRIDGE_BIN="$(command -v audiobridge)"
    elif [[ -x "${REPO_ROOT}/target/release/audiobridge" ]]; then
        AUDIOBRIDGE_BIN="${REPO_ROOT}/target/release/audiobridge"
    elif [[ -x "${REPO_ROOT}/target/debug/audiobridge" ]]; then
        AUDIOBRIDGE_BIN="${REPO_ROOT}/target/debug/audiobridge"
    else
        AUDIOBRIDGE_BIN="${HOME}/.local/bin/audiobridge"
    fi
}

print_next_steps() {
    local remote_key="\$HOME/.config/audiobridge/keys/${LOCAL_ID}.key"
    local remote_cfg="\$HOME/.config/audiobridge/pool.toml"

    printf '\nNext steps:\n'
    if [[ -z "$SSH_TARGET" ]]; then
        printf '1. Copy the key file to %s over encrypted SSH stdin (never pass secrets on the command line):\n' "$PEER_ID"
        printf '   ssh -- alice@%s '\''umask 077 && mkdir -p "$HOME/.config/audiobridge/keys" && chmod 700 "$HOME/.config/audiobridge" "$HOME/.config/audiobridge/keys" && cat > "%s" && chmod 600 "%s"'\'' < '\''%s'\''\n' \
            "$PEER_IP" "$remote_key" "$remote_key" "$KEY_FILE"
        printf '2. Configure %s on the remote host:\n' "$PEER_ID"
        printf '   audiobridge pool init --output "%s" --name '\''%s'\'' --profile %s --listen-ip %s --listen-port %s\n' \
            "$remote_cfg" "$PEER_NAME" "$PROFILE" "$PEER_IP" "$PORT"
        printf '   audiobridge pool add --config "%s" --id %s --name '\''%s'\'' --profile %s --host %s --port %s --key-file "%s"\n' \
            "$remote_cfg" "$LOCAL_ID" "$LOCAL_NAME" "$PROFILE" "$LOCAL_IP" "$PORT" "$remote_key"
        printf '3. Verify connectivity and exposed sinks from this host:\n'
    elif (( CONFIGURE_REMOTE == 0 )); then
        printf '1. Configure %s on the remote host (%s):\n' "$PEER_ID" "$SSH_TARGET"
        printf '   audiobridge pool init --output "%s" --name '\''%s'\'' --profile %s --listen-ip %s --listen-port %s\n' \
            "$remote_cfg" "$PEER_NAME" "$PROFILE" "$PEER_IP" "$PORT"
        printf '   audiobridge pool add --config "%s" --id %s --name '\''%s'\'' --profile %s --host %s --port %s --key-file "%s"\n' \
            "$remote_cfg" "$LOCAL_ID" "$LOCAL_NAME" "$PROFILE" "$LOCAL_IP" "$PORT" "$remote_key"
        printf '2. Verify connectivity and exposed sinks from this host:\n'
    else
        printf '1. Verify connectivity and exposed sinks from this host:\n'
    fi
    printf '   audiobridge ping --config '\''%s'\'' --peer %s\n' "$CONFIG_PATH" "$PEER_ID"
    printf '   audiobridge sinks --config '\''%s'\'' --peer %s\n' "$CONFIG_PATH" "$PEER_ID"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)
            [[ $# -ge 2 ]] || die "--profile requires a value"
            PROFILE="$2"
            shift 2
            ;;
        --local-id)
            [[ $# -ge 2 ]] || die "--local-id requires a value"
            LOCAL_ID="$2"
            shift 2
            ;;
        --local-name)
            [[ $# -ge 2 ]] || die "--local-name requires a value"
            LOCAL_NAME="$2"
            shift 2
            ;;
        --local-ip)
            [[ $# -ge 2 ]] || die "--local-ip requires a value"
            LOCAL_IP="$2"
            shift 2
            ;;
        --peer-id)
            [[ $# -ge 2 ]] || die "--peer-id requires a value"
            PEER_ID="$2"
            shift 2
            ;;
        --peer-name)
            [[ $# -ge 2 ]] || die "--peer-name requires a value"
            PEER_NAME="$2"
            shift 2
            ;;
        --peer-ip)
            [[ $# -ge 2 ]] || die "--peer-ip requires a value"
            PEER_IP="$2"
            shift 2
            ;;
        --port)
            [[ $# -ge 2 ]] || die "--port requires a value"
            PORT="$2"
            shift 2
            ;;
        --config)
            [[ $# -ge 2 ]] || die "--config requires a value"
            CONFIG_PATH="$2"
            shift 2
            ;;
        --key-file)
            [[ $# -ge 2 ]] || die "--key-file requires a value"
            KEY_FILE="$2"
            shift 2
            ;;
        --expose-sinks)
            [[ $# -ge 2 ]] || die "--expose-sinks requires a value"
            EXPOSE_SINKS="$2"
            shift 2
            ;;
        --ssh-target)
            [[ $# -ge 2 ]] || die "--ssh-target requires a value"
            SSH_TARGET="$2"
            shift 2
            ;;
        --configure-remote)
            CONFIGURE_REMOTE=1
            shift
            ;;
        --audiobridge-bin)
            [[ $# -ge 2 ]] || die "--audiobridge-bin requires a value"
            AUDIOBRIDGE_BIN="$2"
            shift 2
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

case "$PROFILE" in
    tailscale-e2e|lan) ;;
    *) die "Invalid --profile '${PROFILE}': expected tailscale-e2e or lan" ;;
esac

[[ -n "$LOCAL_ID" ]] || die "--local-id is required"
[[ -n "$LOCAL_IP" ]] || die "--local-ip is required"
[[ -n "$PEER_ID" ]] || die "--peer-id is required"
[[ -n "$PEER_IP" ]] || die "--peer-ip is required"

validate_peer_id "$LOCAL_ID" "--local-id"
validate_peer_id "$PEER_ID" "--peer-id"
if [[ "$LOCAL_ID" == "$PEER_ID" ]]; then
    die "--local-id and --peer-id must be different"
fi

if [[ -z "$LOCAL_NAME" ]]; then
    LOCAL_NAME="$LOCAL_ID"
fi
if [[ -z "$PEER_NAME" ]]; then
    PEER_NAME="$PEER_ID"
fi
validate_display_name "$LOCAL_NAME" "--local-name"
validate_display_name "$PEER_NAME" "--peer-name"

if [[ "$PROFILE" == "tailscale-e2e" ]]; then
    validate_tailscale_ip "$LOCAL_IP" "--local-ip"
    validate_tailscale_ip "$PEER_IP" "--peer-ip"
else
    validate_ipv4 "$LOCAL_IP" "--local-ip"
    validate_ipv4 "$PEER_IP" "--peer-ip"
fi

validate_port "$PORT" "--port"
validate_safe_path "$CONFIG_PATH" "--config"

if [[ -z "$KEY_FILE" ]]; then
    KEY_FILE="${HOME}/.config/audiobridge/keys/${PEER_ID}.key"
fi
validate_safe_path "$KEY_FILE" "--key-file"

if [[ -n "$EXPOSE_SINKS" ]]; then
    validate_expose_sinks "$EXPOSE_SINKS"
fi

if [[ -n "$SSH_TARGET" ]]; then
    validate_ssh_target "$SSH_TARGET"
fi
if (( CONFIGURE_REMOTE == 1 )) && [[ -z "$SSH_TARGET" ]]; then
    die "--configure-remote requires --ssh-target"
fi

resolve_audiobridge_bin
validate_safe_path "$AUDIOBRIDGE_BIN" "--audiobridge-bin"

if (( DRY_RUN == 1 )); then
    printf '[dry-run] AudioBridge Peer Pairing Plan\n'
    printf '  Profile:          %s\n' "$PROFILE"
    printf '  Local peer:       %s (%s) at %s:%s\n' "$LOCAL_ID" "$LOCAL_NAME" "$LOCAL_IP" "$PORT"
    printf '  Remote peer:      %s (%s) at %s:%s\n' "$PEER_ID" "$PEER_NAME" "$PEER_IP" "$PORT"
    printf '  Local config:     %s (mode 0600)\n' "$CONFIG_PATH"
    printf '  Key file:         %s (mode 0600; key bytes never printed)\n' "$KEY_FILE"
    printf '  CLI binary:       %s\n' "$AUDIOBRIDGE_BIN"
    if [[ -n "$EXPOSE_SINKS" ]]; then
        printf '  Expose sinks:     %s\n' "$EXPOSE_SINKS"
    fi
    if [[ -n "$SSH_TARGET" ]]; then
        printf '  SSH key copy:     stdin -> %s:~/.config/audiobridge/keys/%s.key (mode 0600)\n' "$SSH_TARGET" "$LOCAL_ID"
        printf '  Configure remote: %s\n' "$( (( CONFIGURE_REMOTE == 1 )) && printf 'yes' || printf 'no' )"
    else
        printf '  SSH key copy:     disabled (manual out-of-band transfer)\n'
    fi
    print_next_steps
    exit 0
fi

[[ -x "$AUDIOBRIDGE_BIN" ]] || die "audiobridge CLI not executable at '${AUDIOBRIDGE_BIN}'; pass --audiobridge-bin"

CONFIG_DIR="$(dirname "$CONFIG_PATH")"
KEY_DIR="$(dirname "$KEY_FILE")"
mkdir -p "$CONFIG_DIR" "$KEY_DIR"
chmod 700 "$CONFIG_DIR" "$KEY_DIR"

if [[ ! -f "$KEY_FILE" ]]; then
    "$AUDIOBRIDGE_BIN" keygen --output "$KEY_FILE" >/dev/null
    chmod 600 "$KEY_FILE"
    printf 'Created key file (mode 0600): %s\n' "$KEY_FILE"
else
    chmod 600 "$KEY_FILE"
    printf 'Using existing key file (mode 0600): %s\n' "$KEY_FILE"
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
    if [[ -n "$EXPOSE_SINKS" && "$EXPOSE_SINKS" != "none" ]]; then
        "$AUDIOBRIDGE_BIN" pool init \
            --output "$CONFIG_PATH" \
            --name "$LOCAL_NAME" \
            --profile "$PROFILE" \
            --listen-ip "$LOCAL_IP" \
            --listen-port "$PORT" \
            --expose-sinks "$EXPOSE_SINKS"
    else
        "$AUDIOBRIDGE_BIN" pool init \
            --output "$CONFIG_PATH" \
            --name "$LOCAL_NAME" \
            --profile "$PROFILE" \
            --listen-ip "$LOCAL_IP" \
            --listen-port "$PORT"
    fi
    chmod 600 "$CONFIG_PATH"
    printf 'Initialized pool config (mode 0600): %s\n' "$CONFIG_PATH"
fi

"$AUDIOBRIDGE_BIN" pool add \
    --config "$CONFIG_PATH" \
    --id "$PEER_ID" \
    --name "$PEER_NAME" \
    --profile "$PROFILE" \
    --host "$PEER_IP" \
    --port "$PORT" \
    --key-file "$KEY_FILE"
chmod 600 "$CONFIG_PATH"
printf 'Added peer %s to pool config: %s\n' "$PEER_ID" "$CONFIG_PATH"

if [[ -n "$SSH_TARGET" ]]; then
    command -v ssh >/dev/null 2>&1 || die "ssh command not found"
    REMOTE_KEY_CMD="umask 077 && mkdir -p \"\$HOME/.config/audiobridge/keys\" && chmod 700 \"\$HOME/.config/audiobridge\" \"\$HOME/.config/audiobridge/keys\" && cat > \"\$HOME/.config/audiobridge/keys/${LOCAL_ID}.key\" && chmod 600 \"\$HOME/.config/audiobridge/keys/${LOCAL_ID}.key\""
    ssh -- "$SSH_TARGET" "$REMOTE_KEY_CMD" < "$KEY_FILE"
    printf 'Copied key file via encrypted SSH stdin to %s (mode 0600).\n' "$SSH_TARGET"

    if (( CONFIGURE_REMOTE == 1 )); then
        REMOTE_CFG_CMD="umask 077; AB_BIN=\"\$(command -v audiobridge || printf '%s' \"\$HOME/.local/bin/audiobridge\")\"; [ -x \"\$AB_BIN\" ] || { printf 'Error: audiobridge not found on remote host\\n' >&2; exit 1; }; CFG=\"\$HOME/.config/audiobridge/pool.toml\"; KEY=\"\$HOME/.config/audiobridge/keys/${LOCAL_ID}.key\"; if [ ! -f \"\$CFG\" ]; then \"\$AB_BIN\" pool init --output \"\$CFG\" --name '${PEER_NAME}' --profile '${PROFILE}' --listen-ip '${PEER_IP}' --listen-port '${PORT}'; fi; \"\$AB_BIN\" pool add --config \"\$CFG\" --id '${LOCAL_ID}' --name '${LOCAL_NAME}' --profile '${PROFILE}' --host '${LOCAL_IP}' --port '${PORT}' --key-file \"\$KEY\"; chmod 600 \"\$CFG\""
        ssh -- "$SSH_TARGET" "$REMOTE_CFG_CMD"
        printf 'Configured remote pool on %s.\n' "$SSH_TARGET"
    fi
fi

print_next_steps
