#!/usr/bin/env bash
set -euo pipefail
umask 077

# AudioBridge Linux Receiver Installer (zero sudo, user-space PipeWire + systemd)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE_DIR="${SCRIPT_DIR}/templates"

PROFILE=""
BIND_IP=""
PEER_IP=""
PORT=""
LOOPBACK_PORT="16980"
SINK=""
EXPOSE_SINKS_RAW=""
CONTENTION_POLICY="mix"
STREAM_NAME="AudioBridge"
KEY_FILE=""
AUDIOBRIDGE_BIN=""
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: install-receiver.sh --profile <lan|tailscale-e2e|tailscale-vban> --bind-ip <ipv4> [OPTIONS]

Install user-space AudioBridge receiver configuration for Linux (PipeWire + systemd).
Requires ZERO sudo. All configs and keys are written with mode 0600 (umask 077).

Options:
  --profile <profile>           Transport profile: lan | tailscale-e2e | tailscale-vban (required)
  --bind-ip <ipv4>              Local IPv4 address to bind (required; must be 100.64.0.0/10 for Tailscale)
  --peer-ip <ipv4>              Allowed sender IPv4 address (required for Tailscale profiles)
  --port <port>                 UDP listen port (default: 6981 for AB01 AEAD, 6980 for tailscale-vban)
  --loopback-port <port>        Local 127.0.0.1 PipeWire handoff port for AB01 modes (default: 16980)
  --sink <name>                 Target PipeWire sink name (default: auto-detect via pactl get-default-sink)
  --expose-sinks <list>         Comma-separated sink allowlist for LIST_SINKS ('*', 'none', or sink names; default: --sink)
  --contention-policy <policy>  Multi-sender policy: mix | reject-busy | last-sender-wins (default: mix)
  --stream-name <name>          Stream name [A-Za-z0-9_-]{1,16} (default: AudioBridge)
  --key-file <path>             Path to 0600 PSK file for lan/tailscale-e2e (default: ~/.config/audiobridge/peer.key)
  --audiobridge-bin <path>      Path to audiobridge binary (default: auto-detect or ~/.local/bin/audiobridge)
  --dry-run                     Validate inputs and print planned files without writing anything
  -h, --help                    Show this help message and exit

Examples:
  # Direct LAN (mandatory AB01 AEAD encryption):
  ./install-receiver.sh --profile lan --bind-ip 192.168.1.50 --peer-ip 192.168.1.42

  # Tailscale E2E (WireGuard + AB01 AEAD, exposing multiple sinks):
  ./install-receiver.sh --profile tailscale-e2e --bind-ip 100.64.0.10 --peer-ip 100.64.0.20 \
    --expose-sinks "alsa_output.usb,alsa_output.hdmi" --contention-policy mix

  # Tailscale Native VBAN Fast-Path (zero daemon, direct into PipeWire):
  ./install-receiver.sh --profile tailscale-vban --bind-ip 100.64.0.10 --peer-ip 100.64.0.20
EOF
}

die() {
    printf 'Error: %s\n' "$1" >&2
    exit 1
}

validate_ipv4() {
    local ip="$1"
    local label="$2"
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
        die "Wildcard/broadcast address not allowed for ${label}: '${ip}'"
    fi
}

validate_tailscale_ip() {
    local ip="$1"
    local label="$2"
    validate_ipv4 "$ip" "$label"
    local o1 o2 _rest
    IFS='.' read -r o1 o2 _rest <<< "$ip"
    if (( o1 != 100 || o2 < 64 || o2 > 127 )); then
        die "${label} ('${ip}') must be a Tailscale CGNAT address (100.64.0.0/10) for profile '${PROFILE}'"
    fi
}

validate_port() {
    local p="$1"
    local label="$2"
    if [[ ! "$p" =~ ^[0-9]{4,5}$ ]] || (( p < 1024 || p > 65535 )); then
        die "Invalid port for ${label}: '${p}' (must be 1024..65535)"
    fi
}

validate_sink() {
    local s="$1"
    if [[ -z "$s" || ${#s} -gt 256 ]]; then
        die "Invalid --sink length (must be 1..256 chars)"
    fi
    if [[ ! "$s" =~ ^[A-Za-z0-9._:-]+$ ]]; then
        die "Invalid --sink '${s}': must match ^[A-Za-z0-9._:-]+$ (quotes, braces, spaces, and shell metacharacters are forbidden)"
    fi
    if [[ "$s" == *".."* ]]; then
        die "Invalid --sink '${s}': path traversal sequence '..' is forbidden"
    fi
}

validate_expose_sinks() {
    local raw="$1"
    EXPOSE_SINKS_TOML="[]"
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
    local formatted=""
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
        if [[ -n "$formatted" ]]; then
            formatted+=", "
        fi
        formatted+="\"${item}\""
    done
    EXPOSE_SINKS_TOML="[${formatted}]"
}

validate_contention_policy() {
    local policy="$1"
    case "$policy" in
        mix|reject-busy|last-sender-wins) ;;
        *) die "Invalid --contention-policy '${policy}': expected mix, reject-busy, or last-sender-wins" ;;
    esac
}

validate_stream_name() {
    local n="$1"
    if [[ ! "$n" =~ ^[A-Za-z0-9_-]{1,16}$ ]]; then
        die "Invalid --stream-name '${n}': must match ^[A-Za-z0-9_-]{1,16}$"
    fi
}

validate_safe_path() {
    local p="$1"
    local label="$2"
    if [[ -z "$p" ]]; then
        die "${label} cannot be empty"
    fi
    if [[ "$p" == *$'\n'* || "$p" == *$'\r'* || "$p" == *'"'* || "$p" == *"'"* || "$p" == *';'* || "$p" == *'`'* ]]; then
        die "Invalid characters in ${label}"
    fi
}

render_template() {
    local tmpl_file="$1"
    [[ -f "$tmpl_file" ]] || die "Missing template file: ${tmpl_file}"
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line//__BIND_IP__/$BIND_IP}"
        line="${line//__PEER_IP__/$PEER_IP}"
        line="${line//__PORT__/$PORT}"
        line="${line//__LOOPBACK_PORT__/$LOOPBACK_PORT}"
        line="${line//__SINK__/$SINK}"
        line="${line//__STREAM_NAME__/$STREAM_NAME}"
        line="${line//__AUDIOBRIDGE_BIN__/$AUDIOBRIDGE_BIN}"
        printf '%s\n' "$line"
    done < "$tmpl_file"
}

render_receiver_toml() {
    cat <<EOF
# AudioBridge Receiver Configuration (mode 0600)
profile = "${PROFILE}"
bind_ip = "${BIND_IP}"
port = ${PORT}
EOF
    if [[ -n "$PEER_IP" ]]; then
        printf 'peer_ip = "%s"\n' "$PEER_IP"
    fi
    cat <<EOF
key_file = "${KEY_FILE}"
stream_name = "${STREAM_NAME}"
sink = "${SINK}"
expose_sinks = ${EXPOSE_SINKS_TOML}
loopback_port = ${LOOPBACK_PORT}
sample_rate = 48000
channels = 2
max_clock_skew_sec = 30

[advanced]
frame_count = 256
target_latency_ms = 25
ring_capacity_frames = 4096
drift_compensation = "auto"
max_drift_ppm = 500
max_clock_skew_sec = 30
hkdf_rate_limit_per_sec = 8
sink_switch_rate_limit_per_sec = 2
contention_policy = "${CONTENTION_POLICY}"
max_concurrent_senders = 4
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile)
            [[ $# -ge 2 ]] || die "--profile requires a value"
            PROFILE="$2"
            shift 2
            ;;
        --bind-ip)
            [[ $# -ge 2 ]] || die "--bind-ip requires a value"
            BIND_IP="$2"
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
        --loopback-port)
            [[ $# -ge 2 ]] || die "--loopback-port requires a value"
            LOOPBACK_PORT="$2"
            shift 2
            ;;
        --sink)
            [[ $# -ge 2 ]] || die "--sink requires a value"
            SINK="$2"
            shift 2
            ;;
        --expose-sinks)
            [[ $# -ge 2 ]] || die "--expose-sinks requires a value"
            if [[ -n "$EXPOSE_SINKS_RAW" && "$EXPOSE_SINKS_RAW" != "none" ]]; then
                EXPOSE_SINKS_RAW="${EXPOSE_SINKS_RAW},$2"
            else
                EXPOSE_SINKS_RAW="$2"
            fi
            shift 2
            ;;
        --contention-policy)
            [[ $# -ge 2 ]] || die "--contention-policy requires a value"
            CONTENTION_POLICY="$2"
            shift 2
            ;;
        --stream-name)
            [[ $# -ge 2 ]] || die "--stream-name requires a value"
            STREAM_NAME="$2"
            shift 2
            ;;
        --key-file)
            [[ $# -ge 2 ]] || die "--key-file requires a value"
            KEY_FILE="$2"
            shift 2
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

# Validate profile
case "$PROFILE" in
    lan|tailscale-e2e|tailscale-vban) ;;
    "") die "--profile is required (lan | tailscale-e2e | tailscale-vban)" ;;
    *)  die "Invalid --profile '${PROFILE}': expected lan, tailscale-e2e, or tailscale-vban" ;;
esac

# Validate IPs
[[ -n "$BIND_IP" ]] || die "--bind-ip is required"
if [[ "$PROFILE" == "tailscale-e2e" || "$PROFILE" == "tailscale-vban" ]]; then
    validate_tailscale_ip "$BIND_IP" "--bind-ip"
    [[ -n "$PEER_IP" ]] || die "--peer-ip is required for profile '${PROFILE}'"
    validate_tailscale_ip "$PEER_IP" "--peer-ip"
else
    validate_ipv4 "$BIND_IP" "--bind-ip"
    if [[ -n "$PEER_IP" ]]; then
        validate_ipv4 "$PEER_IP" "--peer-ip"
    fi
fi

# Defaults & validation for ports
if [[ -z "$PORT" ]]; then
    if [[ "$PROFILE" == "tailscale-vban" ]]; then
        PORT="6980"
    else
        PORT="6981"
    fi
fi
validate_port "$PORT" "--port"
validate_port "$LOOPBACK_PORT" "--loopback-port"

# Stream name validation
validate_stream_name "$STREAM_NAME"

# Auto-detect sink if omitted
if [[ -z "$SINK" ]]; then
    if command -v pactl >/dev/null 2>&1; then
        SINK="$(pactl get-default-sink 2>/dev/null || true)"
    fi
    if [[ -z "$SINK" ]]; then
        if (( DRY_RUN == 1 )); then
            SINK="auto-detected-default-sink"
        else
            die "Could not auto-detect default PipeWire sink via pactl; pass --sink <name>"
        fi
    fi
fi
validate_sink "$SINK"
if [[ -z "$EXPOSE_SINKS_RAW" ]]; then
    EXPOSE_SINKS_RAW="$SINK"
fi
validate_expose_sinks "$EXPOSE_SINKS_RAW"
validate_contention_policy "$CONTENTION_POLICY"

# Key file & binary path
CONFIG_DIR="${HOME}/.config/audiobridge"
PW_CONF_DIR="${HOME}/.config/pipewire/pipewire.conf.d"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"

if [[ "$PROFILE" != "tailscale-vban" ]]; then
    if [[ -z "$KEY_FILE" ]]; then
        KEY_FILE="${CONFIG_DIR}/peer.key"
    fi
    validate_safe_path "$KEY_FILE" "--key-file"
fi

if [[ -z "$AUDIOBRIDGE_BIN" ]]; then
    if command -v audiobridge >/dev/null 2>&1; then
        AUDIOBRIDGE_BIN="$(command -v audiobridge)"
    else
        AUDIOBRIDGE_BIN="${HOME}/.local/bin/audiobridge"
    fi
fi
validate_safe_path "$AUDIOBRIDGE_BIN" "--audiobridge-bin"

if (( DRY_RUN == 1 )); then
    printf '[dry-run] AudioBridge Linux Receiver Install Plan\n'
    printf '  Profile:       %s\n' "$PROFILE"
    printf '  Bind IP:       %s:%s\n' "$BIND_IP" "$PORT"
    printf '  Peer IP:       %s\n' "${PEER_IP:-<any authenticated peer>}"
    printf '  Target Sink:   %s\n' "$SINK"
    printf '  Expose Sinks:  %s\n' "$EXPOSE_SINKS_TOML"
    printf '  Contention:    %s\n' "$CONTENTION_POLICY"
    printf '  Stream Name:   %s\n' "$STREAM_NAME"
    if [[ "$PROFILE" == "tailscale-vban" ]]; then
        printf '  Mode:          Native PipeWire VBAN (zero receiver daemon)\n'
        printf '  Would write:   %s/90-audiobridge-vban-tailscale.conf (0600)\n\n' "$PW_CONF_DIR"
        printf -- '--- %s/90-audiobridge-vban-tailscale.conf ---\n' "$PW_CONF_DIR"
        render_template "${TEMPLATE_DIR}/pipewire-vban-recv-tailscale.conf.tmpl"
    else
        printf '  Mode:          AB01 AEAD receiver daemon + 127.0.0.1:%s PipeWire handoff\n' "$LOOPBACK_PORT"
        printf '  Key File:      %s (0600; secret never printed)\n' "$KEY_FILE"
        printf '  Binary:        %s\n' "$AUDIOBRIDGE_BIN"
        printf '  Would write:   %s/receiver.toml (0600)\n' "$CONFIG_DIR"
        printf '  Would write:   %s/90-audiobridge-vban-loopback.conf (0600)\n' "$PW_CONF_DIR"
        printf '  Would write:   %s/audiobridge-recv.service (0600)\n\n' "$SYSTEMD_USER_DIR"
        printf -- '--- %s/receiver.toml ---\n' "$CONFIG_DIR"
        render_receiver_toml
        printf '\n--- %s/90-audiobridge-vban-loopback.conf ---\n' "$PW_CONF_DIR"
        render_template "${TEMPLATE_DIR}/pipewire-vban-recv-loopback.conf.tmpl"
        printf '\n--- %s/audiobridge-recv.service ---\n' "$SYSTEMD_USER_DIR"
        render_template "${TEMPLATE_DIR}/audiobridge-recv.service.tmpl"
    fi
    exit 0
fi

# Create directories with restrictive permissions
mkdir -p "$CONFIG_DIR" "$PW_CONF_DIR" "$SYSTEMD_USER_DIR"
chmod 700 "$CONFIG_DIR"

if [[ "$PROFILE" == "tailscale-vban" ]]; then
    PW_TARGET="${PW_CONF_DIR}/90-audiobridge-vban-tailscale.conf"
    render_template "${TEMPLATE_DIR}/pipewire-vban-recv-tailscale.conf.tmpl" > "$PW_TARGET"
    chmod 600 "$PW_TARGET"
    printf 'Installed PipeWire Tailscale VBAN receiver config: %s\n' "$PW_TARGET"
    if command -v systemctl >/dev/null 2>&1 && systemctl --user status pipewire.service >/dev/null 2>&1; then
        systemctl --user restart pipewire.service
        printf 'Restarted PipeWire user service.\n'
    else
        printf 'Next step: run `systemctl --user restart pipewire.service`\n'
    fi
else
    # Ensure PSK exists with strict 0600 permissions (never print secret)
    if [[ ! -f "$KEY_FILE" ]]; then
        mkdir -p "$(dirname "$KEY_FILE")"
        if [[ -x "$AUDIOBRIDGE_BIN" ]]; then
            "$AUDIOBRIDGE_BIN" keygen --output "$KEY_FILE" >/dev/null
        else
            head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > "$KEY_FILE"
        fi
        chmod 600 "$KEY_FILE"
        printf 'Generated new 256-bit PSK at %s (mode 0600). Transfer it out-of-band to your sender.\n' "$KEY_FILE"
    else
        chmod 600 "$KEY_FILE"
        printf 'Using existing PSK at %s (verified mode 0600).\n' "$KEY_FILE"
    fi

    TOML_TARGET="${CONFIG_DIR}/receiver.toml"
    PW_TARGET="${PW_CONF_DIR}/90-audiobridge-vban-loopback.conf"
    UNIT_TARGET="${SYSTEMD_USER_DIR}/audiobridge-recv.service"

    render_receiver_toml > "$TOML_TARGET"
    chmod 600 "$TOML_TARGET"

    render_template "${TEMPLATE_DIR}/pipewire-vban-recv-loopback.conf.tmpl" > "$PW_TARGET"
    chmod 600 "$PW_TARGET"

    render_template "${TEMPLATE_DIR}/audiobridge-recv.service.tmpl" > "$UNIT_TARGET"
    chmod 600 "$UNIT_TARGET"

    printf 'Installed receiver config:  %s\n' "$TOML_TARGET"
    printf 'Installed PipeWire config:  %s\n' "$PW_TARGET"
    printf 'Installed systemd service:  %s\n' "$UNIT_TARGET"

    if command -v systemctl >/dev/null 2>&1 && systemctl --user status pipewire.service >/dev/null 2>&1; then
        systemctl --user daemon-reload
        systemctl --user restart pipewire.service
        systemctl --user enable --now audiobridge-recv.service
        printf 'Enabled and started audiobridge-recv.service.\n'
    else
        printf 'Next steps:\n'
        printf '  systemctl --user daemon-reload\n'
        printf '  systemctl --user restart pipewire.service\n'
        printf '  systemctl --user enable --now audiobridge-recv.service\n'
    fi
fi
