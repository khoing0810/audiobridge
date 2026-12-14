//! `audiobridge` — Hardened cross-platform CLI for AudioBridge (`AB01` AEAD & `tailscale-vban`),
//! multi-device pool management, live sink discovery, and persistent daemon IPC.

mod audio_playback;
mod daemon;
mod net;
mod service;

use audiobridge_core::config::{
    AdvancedConfig, BridgeConfig, BridgeRole, ContentionPolicy, DriftMode, KeyMode, NodeConfig,
    PeerEntry, PoolConfig,
};
use audiobridge_core::crypto::{Psk, DEFAULT_MAX_CLOCK_SKEW_SEC};
use audiobridge_core::pipewire::{
    render_vban_recv_conf, render_virtual_sink_conf, VbanRecvBindMode, VbanRecvConfig,
    VirtualSinkConfig,
};
use audiobridge_core::protocol::{
    PacketType, SampleFormat, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE, DEFAULT_UDP_PORT,
    HEADER_BYTES, MAX_PACKET_BYTES, RECOMMENDED_AUDIO_FRAMES, TAG_BYTES,
};
use audiobridge_core::transport::{validate_transport_policy, TransportProfile, WireFormat};
use audiobridge_core::vban::VBAN_HEADER_BYTES;
use audiobridge_engine::pool::{
    discover_tailscale_peers, ping_peer, query_peer_sinks, resolve_peer_ipv4_for_profile,
};
use clap::{Parser, Subcommand, ValueEnum};
use daemon::{default_control_socket_path, run_daemon, send_daemon_command, DaemonCommand};
use net::{
    enumerate_local_sinks, run_receiver, run_sender, ReceiveOutput, RecvParams, SendParams,
    SendSource,
};
use serde::{Deserialize, Serialize};
use service::{render_launchd_plist, render_systemd_unit, write_file_atomic_0600, ServiceRole};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const DEFAULT_AB01_PORT: u16 = 6981;
const DEFAULT_VBAN_PORT: u16 = 6980;
const DEFAULT_LOOPBACK_PORT: u16 = 16980;

#[derive(Parser, Debug)]
#[command(
    name = "audiobridge",
    version,
    about = "Zero-sudo, low-latency, end-to-end encrypted bidirectional system-audio streaming"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProfileArg {
    Lan,
    #[value(name = "tailscale-e2e")]
    TailscaleE2e,
    #[value(name = "tailscale-vban")]
    TailscaleVban,
}

impl From<ProfileArg> for TransportProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Lan => Self::DirectLan,
            ProfileArg::TailscaleE2e => Self::TailscaleE2e,
            ProfileArg::TailscaleVban => Self::TailscaleVban,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum WireFormatArg {
    Ab01,
    Vban,
}

impl From<WireFormatArg> for WireFormat {
    fn from(value: WireFormatArg) -> Self {
        match value {
            WireFormatArg::Ab01 => Self::Ab01,
            WireFormatArg::Vban => Self::Vban,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RoleArg {
    Sender,
    Receiver,
    Bidirectional,
}

impl From<RoleArg> for BridgeRole {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Sender => Self::Sender,
            RoleArg::Receiver => Self::Receiver,
            RoleArg::Bidirectional => Self::Bidirectional,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputArg {
    Pipewire,
    #[value(name = "vban-loopback")]
    VbanLoopback,
    Coreaudio,
    Stdout,
    #[value(name = "capture-json")]
    CaptureJson,
}

impl From<OutputArg> for ReceiveOutput {
    fn from(value: OutputArg) -> Self {
        match value {
            OutputArg::Pipewire => Self::PipeWire,
            OutputArg::VbanLoopback => Self::VbanLoopback,
            OutputArg::Coreaudio => Self::CoreAudio,
            OutputArg::Stdout => Self::Stdout,
            OutputArg::CaptureJson => Self::CaptureJson,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum PipeWireModeArg {
    #[value(name = "tailscale-vban")]
    TailscaleVban,
    Loopback,
    #[value(name = "virtual-sink")]
    VirtualSink,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ServiceRoleArg {
    Recv,
    Send,
    Daemon,
    Tray,
}

impl From<ServiceRoleArg> for ServiceRole {
    fn from(value: ServiceRoleArg) -> Self {
        match value {
            ServiceRoleArg::Recv => Self::Recv,
            ServiceRoleArg::Send => Self::Send,
            ServiceRoleArg::Daemon => Self::Daemon,
            ServiceRoleArg::Tray => Self::Tray,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ContentionPolicyArg {
    Mix,
    #[value(name = "reject-busy")]
    RejectBusy,
    #[value(name = "last-sender-wins")]
    LastSenderWins,
}

impl From<ContentionPolicyArg> for ContentionPolicy {
    fn from(value: ContentionPolicyArg) -> Self {
        match value {
            ContentionPolicyArg::Mix => Self::Mix,
            ContentionPolicyArg::RejectBusy => Self::RejectBusy,
            ContentionPolicyArg::LastSenderWins => Self::LastSenderWins,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DriftModeArg {
    Auto,
    Off,
}

impl From<DriftModeArg> for DriftMode {
    fn from(value: DriftModeArg) -> Self {
        match value {
            DriftModeArg::Auto => Self::Auto,
            DriftModeArg::Off => Self::Off,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KeyModeArg {
    Pairwise,
    #[value(name = "shared-pool")]
    SharedPool,
}

impl From<KeyModeArg> for KeyMode {
    fn from(value: KeyModeArg) -> Self {
        match value {
            KeyModeArg::Pairwise => Self::Pairwise,
            KeyModeArg::SharedPool => Self::SharedPool,
        }
    }
}

#[derive(Subcommand, Debug)]
enum PoolCommands {
    /// Initialize a hardened 0600 multi-device pool configuration (`pool.toml`)
    Init {
        /// Destination `pool.toml` path
        #[arg(long)]
        output: PathBuf,
        /// Human-readable display name for this local node
        #[arg(long)]
        name: String,
        /// Optional local IPv4 address to listen on
        #[arg(long)]
        listen_ip: Option<Ipv4Addr>,
        /// Local UDP listen port
        #[arg(long, default_value_t = DEFAULT_UDP_PORT)]
        listen_port: u16,
        /// Comma-separated exposed sink allowlist (e.g. `"*"` or `"Desk Speakers,HDMI Monitor"`)
        #[arg(long)]
        expose_sinks: Option<String>,
        /// Default transport profile for this node
        #[arg(long, value_enum, default_value_t = ProfileArg::TailscaleE2e)]
        profile: ProfileArg,
        /// Multi-sender contention policy
        #[arg(long, value_enum, default_value_t = ContentionPolicyArg::Mix)]
        contention_policy: ContentionPolicyArg,
    },

    /// Add a remote peer entry to `pool.toml`
    Add {
        /// Path to `pool.toml`
        #[arg(long)]
        config: PathBuf,
        /// Unique peer identifier (`^[A-Za-z0-9_-]{1,32}$`)
        #[arg(long)]
        id: String,
        /// Human-readable display name
        #[arg(long)]
        name: String,
        /// Transport security profile
        #[arg(long, value_enum)]
        profile: ProfileArg,
        /// Peer IPv4 address or `.ts.net` hostname
        #[arg(long)]
        host: String,
        /// Peer UDP port
        #[arg(long, default_value_t = DEFAULT_UDP_PORT)]
        port: u16,
        /// Path to 0600 PSK file (required for `lan` and `tailscale-e2e`)
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Keying mode (`pairwise` or `shared-pool`)
        #[arg(long, value_enum, default_value_t = KeyModeArg::Pairwise)]
        key_mode: KeyModeArg,
        /// Optional HKDF pool domain (required when `--key-mode shared-pool`)
        #[arg(long)]
        pool_domain: Option<String>,
        /// Stream name (`^[A-Za-z0-9_-]{1,16}$`)
        #[arg(long, default_value = "AudioBridge")]
        stream_name: String,
        /// Optional static sink slot (`1..=255`)
        #[arg(long)]
        static_sink_slot: Option<u8>,
    },

    /// Remove a remote peer entry by ID from `pool.toml`
    Remove {
        /// Path to `pool.toml`
        #[arg(long)]
        config: PathBuf,
        /// Peer identifier to remove
        #[arg(long)]
        id: String,
    },

    /// List configured peers in `pool.toml`
    List {
        /// Path to `pool.toml`
        #[arg(long)]
        config: PathBuf,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Discover peers on the local Tailscale tailnet (`tailscale status --json`)
    Discover {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate a 256-bit pre-shared key atomically with mode 0600 (never prints key bytes)
    Keygen {
        /// Destination key file path
        #[arg(long)]
        output: PathBuf,
        /// Overwrite existing key file
        #[arg(long)]
        force: bool,
    },

    /// Validate and write a hardened 0600 single-link TOML configuration file
    Init {
        /// Destination TOML configuration file path
        #[arg(long)]
        output: PathBuf,
        /// Transport security profile
        #[arg(long, value_enum)]
        profile: ProfileArg,
        /// Bridge role
        #[arg(long, value_enum)]
        role: RoleArg,
        /// Optional explicit wire format (plaintext VBAN is refused on `lan`)
        #[arg(long, value_enum)]
        wire_format: Option<WireFormatArg>,
        /// Local IPv4 address to bind
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// Remote peer IPv4 address
        #[arg(long)]
        peer_ip: Option<Ipv4Addr>,
        /// UDP port (defaults to 6981 for AB01, 6980 for tailscale-vban)
        #[arg(long)]
        port: Option<u16>,
        /// Override local bind UDP port
        #[arg(long)]
        bind_port: Option<u16>,
        /// Override remote peer UDP port
        #[arg(long)]
        peer_port: Option<u16>,
        /// Path to 0600 PSK file (required for `lan` and `tailscale-e2e`)
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Stream name (`^[A-Za-z0-9_-]{1,16}$`)
        #[arg(long, default_value = "AudioBridge")]
        stream_name: String,
        /// Target PipeWire sink identifier
        #[arg(long)]
        target_sink: Option<String>,
        /// Sample rate in Hz (44100, 48000, or 96000)
        #[arg(long, default_value_t = DEFAULT_SAMPLE_RATE)]
        sample_rate: u32,
        /// Channel count (1 or 2)
        #[arg(long, default_value_t = DEFAULT_CHANNELS)]
        channels: u8,
        /// Target jitter buffer latency in milliseconds (1..=2000)
        #[arg(long, default_value_t = 20)]
        latency_ms: u32,
        /// Maximum allowed UTC clock skew in seconds (1..=300)
        #[arg(long, default_value_t = DEFAULT_MAX_CLOCK_SKEW_SEC)]
        max_clock_skew: u64,
        /// Explicitly allow wildcard 0.0.0.0 bind on `lan` only (never allowed on Tailscale)
        #[arg(long)]
        allow_wildcard_bind: bool,
    },

    /// Stream audio over UDP using AB01 AEAD (or VBAN on `tailscale-vban`)
    Send {
        /// Path to TOML configuration file
        #[arg(long)]
        config: Option<PathBuf>,
        /// Transport security profile
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        /// Optional explicit wire format (plaintext VBAN is refused on `lan`)
        #[arg(long, value_enum)]
        wire_format: Option<WireFormatArg>,
        /// Remote peer IPv4 address
        #[arg(long)]
        peer_ip: Option<Ipv4Addr>,
        /// Remote peer UDP port
        #[arg(long)]
        port: Option<u16>,
        /// Optional local source IPv4 address to bind
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// Path to 0600 PSK file
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional shared-pool HKDF domain string
        #[arg(long)]
        pool_domain: Option<String>,
        /// Target receiver sink slot (`0` = receiver default, `1..=255` = specific exposed sink)
        #[arg(long, default_value_t = 0)]
        sink_slot: u8,
        /// Stream name (`^[A-Za-z0-9_-]{1,16}$`)
        #[arg(long)]
        stream_name: Option<String>,
        /// Audio source: `stdin`, `test-tone`, `pipewire`, or a PipeWire target source name
        #[arg(long)]
        source: Option<String>,
        /// Sample rate in Hz (44100, 48000, or 96000)
        #[arg(long)]
        sample_rate: Option<u32>,
        /// Channel count (1 or 2)
        #[arg(long)]
        channels: Option<u8>,
        /// Frames per UDP packet (default 256)
        #[arg(long)]
        frame_count: Option<u16>,
        /// Stop after transmitting N packets (useful for automated tests)
        #[arg(long)]
        packets: Option<u64>,
        /// Optional inter-packet pacing delay in milliseconds
        #[arg(long)]
        pace_ms: Option<u64>,
    },

    /// Receive authenticated UDP audio and play to PipeWire, VBAN loopback, CoreAudio, stdout, or capture-json
    Recv {
        /// Path to TOML configuration file
        #[arg(long)]
        config: Option<PathBuf>,
        /// Transport security profile
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        /// Optional explicit wire format (plaintext VBAN is refused on `lan`)
        #[arg(long, value_enum)]
        wire_format: Option<WireFormatArg>,
        /// Local IPv4 address to bind
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// Local UDP port to listen on
        #[arg(long)]
        port: Option<u16>,
        /// Allowed sender IPv4 address (mandatory on `tailscale-vban`)
        #[arg(long)]
        peer_ip: Option<Ipv4Addr>,
        /// Path to 0600 PSK file
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional shared-pool HKDF domain string
        #[arg(long)]
        pool_domain: Option<String>,
        /// Comma-separated exposed output sink allowlist (e.g. `"*"` or `"Desk Speakers,HDMI"`)
        #[arg(long)]
        expose_sinks: Option<String>,
        /// Multi-sender contention policy
        #[arg(long, value_enum, default_value_t = ContentionPolicyArg::Mix)]
        contention_policy: ContentionPolicyArg,
        /// Adaptive clock-drift compensation mode
        #[arg(long, value_enum, default_value_t = DriftModeArg::Auto)]
        drift_mode: DriftModeArg,
        /// Explicitly allow wildcard 0.0.0.0 bind on `lan` only
        #[arg(long)]
        allow_wildcard_bind: bool,
        /// Output backend
        #[arg(long, value_enum)]
        output: Option<OutputArg>,
        /// Local 127.0.0.1 VBAN loopback UDP port (for `--output vban-loopback`)
        #[arg(long)]
        vban_loopback_port: Option<u16>,
        /// Stream name (`^[A-Za-z0-9_-]{1,16}$`)
        #[arg(long)]
        stream_name: Option<String>,
        /// Target PipeWire sink identifier (for `--output pipewire`)
        #[arg(long)]
        target_sink: Option<String>,
        /// Sample rate in Hz
        #[arg(long)]
        sample_rate: Option<u32>,
        /// Channel count
        #[arg(long)]
        channels: Option<u8>,
        /// Target jitter buffer latency in milliseconds
        #[arg(long)]
        latency_ms: Option<u32>,
        /// Stop after accepting N authenticated packets (used with `--output capture-json`)
        #[arg(long)]
        expect: Option<u64>,
        /// Stop after N seconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Maximum allowed UTC clock skew in seconds
        #[arg(long)]
        max_clock_skew: Option<u64>,
    },

    /// Send a short authenticated A-major verification chime
    TestTone {
        /// Path to single-link `BridgeConfig` or multi-device `PoolConfig` TOML file
        #[arg(long)]
        config: Option<PathBuf>,
        /// Peer ID when `--config` is a `PoolConfig`
        #[arg(long)]
        peer: Option<String>,
        /// Transport security profile
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        /// Remote peer IPv4 address
        #[arg(long)]
        peer_ip: Option<Ipv4Addr>,
        /// Optional local source IPv4 address
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// Remote peer UDP port
        #[arg(long)]
        port: Option<u16>,
        /// Path to 0600 PSK file
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional shared-pool HKDF domain string
        #[arg(long)]
        pool_domain: Option<String>,
        /// Target receiver sink slot (`0` = default, `1..=255` = specific exposed sink)
        #[arg(long, default_value_t = 0)]
        sink_slot: u8,
        /// Stream name
        #[arg(long)]
        stream_name: Option<String>,
        /// Sample rate in Hz
        #[arg(long)]
        sample_rate: Option<u32>,
        /// Channel count
        #[arg(long)]
        channels: Option<u8>,
        /// Chime duration in milliseconds
        #[arg(long, default_value_t = 600)]
        duration_ms: u32,
        /// Exact packet count to transmit (overrides duration-based packet count)
        #[arg(long)]
        packets: Option<u64>,
        /// Peak amplitude in (0.0, 1.0]
        #[arg(long, default_value_t = 0.25)]
        amplitude: f32,
    },

    /// Multi-device pool management (`init`, `add`, `remove`, `list`, `discover`)
    Pool {
        #[command(subcommand)]
        command: PoolCommands,
    },

    /// Enumerate local audio sinks, or query an authenticated remote peer's exposed sinks (`LIST_SINKS`)
    Sinks {
        /// Path to `pool.toml` (required when `--peer` is provided)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Remote peer ID to query via authenticated `LIST_SINKS`
        #[arg(long)]
        peer: Option<String>,
        /// Optional local bind IPv4 address for the UDP query socket
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// Query timeout in milliseconds
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Measure authenticated round-trip latency (RTT in microseconds) to a pool peer
    Ping {
        /// Path to `pool.toml`
        #[arg(long)]
        config: PathBuf,
        /// Remote peer ID to ping
        #[arg(long)]
        peer: String,
        /// Optional local bind IPv4 address for the UDP ping socket
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// Ping timeout in milliseconds
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Run persistent pool daemon (receiver + on-demand sender + 0600 Unix domain socket IPC)
    Daemon {
        /// Path to `pool.toml`
        #[arg(long)]
        config: PathBuf,
        /// Path to local 0600 Unix domain control socket
        #[arg(long)]
        control_socket: Option<PathBuf>,
    },

    /// Live-switch the running daemon's active output route to `(peer, sink_slot)`
    Switch {
        /// Target peer ID in the daemon's `pool.toml`
        #[arg(long)]
        peer: String,
        /// Target sink slot (`0` = receiver default, `1..=255` = specific exposed sink)
        #[arg(long, default_value_t = 0)]
        sink_slot: u8,
        /// Path to daemon's Unix domain control socket
        #[arg(long)]
        control_socket: Option<PathBuf>,
    },

    /// Query the running daemon's live status over its Unix domain control socket
    Status {
        /// Path to daemon's Unix domain control socket
        #[arg(long)]
        control_socket: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate a hardened PipeWire drop-in configuration
    PipewireConfig {
        /// PipeWire configuration mode
        #[arg(long, value_enum)]
        mode: PipeWireModeArg,
        /// Bind IPv4 address (`127.0.0.1` for loopback; `100.64.0.0/10` for tailscale-vban)
        #[arg(long)]
        bind_ip: Option<Ipv4Addr>,
        /// UDP port (defaults to 16980 for loopback, 6980 for tailscale-vban)
        #[arg(long)]
        port: Option<u16>,
        /// Stream name (`^[A-Za-z0-9_-]{1,16}$`)
        #[arg(long, default_value = "AudioBridge")]
        stream_name: String,
        /// PipeWire node.name identifier
        #[arg(long)]
        node_name: Option<String>,
        /// PipeWire node.description string
        #[arg(long)]
        node_description: Option<String>,
        /// Optional target PipeWire sink (`target.object`)
        #[arg(long)]
        target_sink: Option<String>,
        /// Sample rate in Hz
        #[arg(long, default_value_t = DEFAULT_SAMPLE_RATE)]
        sample_rate: u32,
        /// Channel count
        #[arg(long, default_value_t = DEFAULT_CHANNELS)]
        channels: u8,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Generate a hardened `systemd --user` service unit
    SystemdUnit {
        /// Service role (`recv`, `send`, `daemon`, or `tray`)
        #[arg(long, value_enum)]
        role: ServiceRoleArg,
        /// Path to TOML configuration file
        #[arg(long)]
        config: String,
        /// Path to `audiobridge` (or `audiobridge-tray`) binary
        #[arg(long)]
        bin: Option<String>,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Generate a hardened macOS `launchd` LaunchAgent plist
    LaunchdPlist {
        /// Service role (`recv`, `send`, `daemon`, or `tray`)
        #[arg(long, value_enum)]
        role: ServiceRoleArg,
        /// Path to TOML configuration file
        #[arg(long)]
        config: String,
        /// Path to `audiobridge` binary
        #[arg(long, default_value = "/usr/local/bin/audiobridge")]
        bin: String,
        /// Optional reverse-DNS LaunchAgent label
        #[arg(long)]
        label: Option<String>,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Inspect config (`BridgeConfig` or `PoolConfig`), keyfile 0600 permissions, transport policy, MTU safety, and local audio tooling
    Doctor {
        /// Optional TOML configuration file to inspect
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional PSK key file to inspect
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
}

/// Flexible TOML config loader supporting both `BridgeConfig` (from `audiobridge init`)
/// and the simplified `receiver.toml` / `sender.toml` emitted by `linux/install-*.sh`.
#[derive(Debug, Default, Deserialize)]
struct FlexibleConfigFile {
    role: Option<BridgeRole>,
    profile: Option<TransportProfile>,
    wire_format: Option<WireFormat>,
    bind_ip: Option<Ipv4Addr>,
    bind_port: Option<u16>,
    peer_ip: Option<Ipv4Addr>,
    peer_port: Option<u16>,
    port: Option<u16>,
    #[serde(default)]
    allow_wildcard_bind: bool,
    key_file: Option<PathBuf>,
    pool_domain: Option<String>,
    stream_name: Option<String>,
    #[serde(alias = "sink")]
    target_sink: Option<String>,
    capture_source: Option<String>,
    loopback_port: Option<u16>,
    sample_rate: Option<u32>,
    channels: Option<u8>,
    frame_count: Option<u16>,
    latency_ms: Option<u32>,
    max_clock_skew_sec: Option<u64>,
}

impl FlexibleConfigFile {
    fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        toml::from_str(&text)
            .map_err(|e| format!("failed to parse TOML config {}: {e}", path.display()))
    }
}

fn default_port_for_profile(profile: TransportProfile) -> u16 {
    if profile == TransportProfile::TailscaleVban {
        DEFAULT_VBAN_PORT
    } else {
        DEFAULT_AB01_PORT
    }
}

fn default_recv_output(cfg: Option<&FlexibleConfigFile>) -> ReceiveOutput {
    if cfg.and_then(|c| c.loopback_port).is_some() {
        return ReceiveOutput::VbanLoopback;
    }
    #[cfg(target_os = "macos")]
    {
        ReceiveOutput::CoreAudio
    }
    #[cfg(not(target_os = "macos"))]
    {
        ReceiveOutput::PipeWire
    }
}

fn parse_csv_list(csv: Option<String>) -> Vec<String> {
    csv.map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn cmd_keygen(output: PathBuf, force: bool) -> Result<(), String> {
    if output.exists() && !force {
        return Err(format!(
            "refusing to overwrite existing key file {} (pass --force to overwrite)",
            output.display()
        ));
    }
    let psk = Psk::generate();
    psk.write_file_atomic(&output)
        .map_err(|e| format!("failed to write key file: {e}"))?;
    // SECURITY: NEVER print raw key bytes or base64 to stdout/stderr.
    println!(
        "Generated 256-bit PSK at {} (mode 0600; secret not displayed).",
        output.display()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_init(
    output: PathBuf,
    profile: ProfileArg,
    role: RoleArg,
    wire_format: Option<WireFormatArg>,
    bind_ip: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
    port: Option<u16>,
    bind_port: Option<u16>,
    peer_port: Option<u16>,
    key_file: Option<PathBuf>,
    stream_name: String,
    target_sink: Option<String>,
    sample_rate: u32,
    channels: u8,
    latency_ms: u32,
    max_clock_skew: u64,
    allow_wildcard_bind: bool,
) -> Result<(), String> {
    let profile: TransportProfile = profile.into();
    let default_port = port.unwrap_or_else(|| default_port_for_profile(profile));
    let cfg = BridgeConfig {
        role: role.into(),
        profile,
        wire_format: wire_format.map(Into::into),
        bind_ip,
        bind_port: bind_port.unwrap_or(default_port),
        peer_ip,
        peer_port: peer_port.unwrap_or(default_port),
        allow_wildcard_bind,
        key_file,
        stream_name,
        target_sink,
        sample_rate,
        channels,
        latency_ms,
        max_clock_skew_sec: max_clock_skew,
    };

    cfg.validate()
        .map_err(|e| format!("configuration validation failed: {e}"))?;
    cfg.save_atomic(&output)
        .map_err(|e| format!("failed to save config {}: {e}", output.display()))?;
    println!(
        "Wrote validated AudioBridge config to {} (mode 0600, profile: {}).",
        output.display(),
        profile
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_send(
    config: Option<PathBuf>,
    profile: Option<ProfileArg>,
    wire_format: Option<WireFormatArg>,
    peer_ip: Option<Ipv4Addr>,
    port: Option<u16>,
    bind_ip: Option<Ipv4Addr>,
    key_file: Option<PathBuf>,
    pool_domain: Option<String>,
    sink_slot: u8,
    stream_name: Option<String>,
    source: Option<String>,
    sample_rate: Option<u32>,
    channels: Option<u8>,
    frame_count: Option<u16>,
    packets: Option<u64>,
    pace_ms: Option<u64>,
) -> Result<(), String> {
    let file_cfg = match &config {
        Some(path) => Some(FlexibleConfigFile::load(path)?),
        None => None,
    };

    let profile: TransportProfile = profile
        .map(Into::into)
        .or_else(|| file_cfg.as_ref().and_then(|c| c.profile))
        .ok_or_else(|| "missing --profile (or profile in --config)".to_string())?;

    let wire_format = wire_format
        .map(Into::into)
        .or_else(|| file_cfg.as_ref().and_then(|c| c.wire_format));

    let peer_ip = peer_ip
        .or_else(|| file_cfg.as_ref().and_then(|c| c.peer_ip))
        .ok_or_else(|| "missing --peer-ip (or peer_ip in --config)".to_string())?;

    let port = port
        .or_else(|| file_cfg.as_ref().and_then(|c| c.peer_port.or(c.port)))
        .unwrap_or_else(|| default_port_for_profile(profile));

    let bind_ip = bind_ip.or_else(|| file_cfg.as_ref().and_then(|c| c.bind_ip));
    let key_file = key_file.or_else(|| file_cfg.as_ref().and_then(|c| c.key_file.clone()));
    let pool_domain = pool_domain.or_else(|| file_cfg.as_ref().and_then(|c| c.pool_domain.clone()));
    let stream_name = stream_name
        .or_else(|| file_cfg.as_ref().and_then(|c| c.stream_name.clone()))
        .unwrap_or_else(|| "AudioBridge".to_string());
    let sample_rate = sample_rate
        .or_else(|| file_cfg.as_ref().and_then(|c| c.sample_rate))
        .unwrap_or(DEFAULT_SAMPLE_RATE);
    let channels = channels
        .or_else(|| file_cfg.as_ref().and_then(|c| c.channels))
        .unwrap_or(DEFAULT_CHANNELS);
    let frame_count = frame_count
        .or_else(|| file_cfg.as_ref().and_then(|c| c.frame_count))
        .unwrap_or(RECOMMENDED_AUDIO_FRAMES);

    let source_str = source
        .or_else(|| file_cfg.as_ref().and_then(|c| c.capture_source.clone()))
        .unwrap_or_else(|| "pipewire".to_string());

    let (send_source, packet_type) = match source_str.as_str() {
        "stdin" => (SendSource::Stdin, PacketType::Audio),
        "test-tone" => (
            SendSource::TestTone {
                duration_ms: 600,
                amplitude: 0.25,
            },
            PacketType::TestTone,
        ),
        "pipewire" | "pipewire-source" => (SendSource::PipeWire(None), PacketType::Audio),
        target => (
            SendSource::PipeWire(Some(target.to_string())),
            PacketType::Audio,
        ),
    };

    let sent = run_sender(SendParams {
        profile,
        wire_format,
        bind_ip,
        peer_ip,
        port,
        key_file,
        pool_domain,
        sink_slot,
        stream_name,
        source: send_source,
        packet_type,
        sample_rate,
        channels,
        frame_count,
        packets,
        pace_ms,
    })
    .map_err(|e| format!("send failed: {e}"))?;

    eprintln!("Transmitted {sent} packets to {peer_ip}:{port} (profile: {profile}).");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_recv(
    config: Option<PathBuf>,
    profile: Option<ProfileArg>,
    wire_format: Option<WireFormatArg>,
    bind_ip: Option<Ipv4Addr>,
    port: Option<u16>,
    peer_ip: Option<Ipv4Addr>,
    key_file: Option<PathBuf>,
    pool_domain: Option<String>,
    expose_sinks: Option<String>,
    contention_policy: ContentionPolicyArg,
    drift_mode: DriftModeArg,
    allow_wildcard_bind: bool,
    output: Option<OutputArg>,
    vban_loopback_port: Option<u16>,
    stream_name: Option<String>,
    target_sink: Option<String>,
    sample_rate: Option<u32>,
    channels: Option<u8>,
    latency_ms: Option<u32>,
    expect: Option<u64>,
    timeout: Option<u64>,
    max_clock_skew: Option<u64>,
) -> Result<ExitCode, String> {
    let file_cfg = match &config {
        Some(path) => Some(FlexibleConfigFile::load(path)?),
        None => None,
    };

    let profile: TransportProfile = profile
        .map(Into::into)
        .or_else(|| file_cfg.as_ref().and_then(|c| c.profile))
        .ok_or_else(|| "missing --profile (or profile in --config)".to_string())?;

    let wire_format = wire_format
        .map(Into::into)
        .or_else(|| file_cfg.as_ref().and_then(|c| c.wire_format));

    let bind_ip = bind_ip
        .or_else(|| file_cfg.as_ref().and_then(|c| c.bind_ip))
        .ok_or_else(|| "missing --bind-ip (or bind_ip in --config)".to_string())?;

    let port = port
        .or_else(|| file_cfg.as_ref().and_then(|c| c.bind_port.or(c.port)))
        .unwrap_or_else(|| default_port_for_profile(profile));

    let peer_ip = peer_ip.or_else(|| file_cfg.as_ref().and_then(|c| c.peer_ip));
    let allow_wildcard_bind =
        allow_wildcard_bind || file_cfg.as_ref().is_some_and(|c| c.allow_wildcard_bind);
    let key_file = key_file.or_else(|| file_cfg.as_ref().and_then(|c| c.key_file.clone()));
    let pool_domain = pool_domain.or_else(|| file_cfg.as_ref().and_then(|c| c.pool_domain.clone()));
    let recv_output = output
        .map(Into::into)
        .unwrap_or_else(|| default_recv_output(file_cfg.as_ref()));
    let vban_loopback_port = vban_loopback_port
        .or_else(|| file_cfg.as_ref().and_then(|c| c.loopback_port))
        .unwrap_or(DEFAULT_LOOPBACK_PORT);
    let stream_name = stream_name
        .or_else(|| file_cfg.as_ref().and_then(|c| c.stream_name.clone()))
        .unwrap_or_else(|| "AudioBridge".to_string());
    let target_sink = target_sink.or_else(|| file_cfg.as_ref().and_then(|c| c.target_sink.clone()));
    let sample_rate = sample_rate
        .or_else(|| file_cfg.as_ref().and_then(|c| c.sample_rate))
        .unwrap_or(DEFAULT_SAMPLE_RATE);
    let channels = channels
        .or_else(|| file_cfg.as_ref().and_then(|c| c.channels))
        .unwrap_or(DEFAULT_CHANNELS);
    let latency_ms = latency_ms
        .or_else(|| file_cfg.as_ref().and_then(|c| c.latency_ms))
        .unwrap_or(25);
    let max_clock_skew_sec = max_clock_skew
        .or_else(|| file_cfg.as_ref().and_then(|c| c.max_clock_skew_sec))
        .unwrap_or(DEFAULT_MAX_CLOCK_SKEW_SEC);

    let report = run_receiver(RecvParams {
        profile,
        wire_format,
        bind_ip,
        port,
        peer_ip,
        allow_wildcard_bind,
        key_file,
        pool_domain,
        expose_sinks: parse_csv_list(expose_sinks),
        contention_policy: contention_policy.into(),
        drift_mode: drift_mode.into(),
        output: recv_output,
        vban_loopback_port,
        stream_name,
        target_sink,
        sample_rate,
        channels,
        latency_ms,
        expect,
        timeout_sec: timeout,
        max_clock_skew_sec,
    })
    .map_err(|e| format!("recv failed: {e}"))?;

    if recv_output == ReceiveOutput::CaptureJson {
        let json = serde_json::to_string(&report)
            .map_err(|e| format!("failed to serialize capture report: {e}"))?;
        println!("{json}");
        let met = match expect {
            Some(exp) => report.accepted >= exp,
            None => report.accepted > 0 || report.control_responses > 0,
        };
        return Ok(if met {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_test_tone(
    config: Option<PathBuf>,
    peer: Option<String>,
    profile: Option<ProfileArg>,
    peer_ip: Option<Ipv4Addr>,
    bind_ip: Option<Ipv4Addr>,
    port: Option<u16>,
    key_file: Option<PathBuf>,
    pool_domain: Option<String>,
    sink_slot: u8,
    stream_name: Option<String>,
    sample_rate: Option<u32>,
    channels: Option<u8>,
    duration_ms: u32,
    packets: Option<u64>,
    amplitude: f32,
) -> Result<(), String> {
    if let (Some(cfg_path), Some(peer_id)) = (&config, &peer) {
        let pool_cfg = PoolConfig::load(cfg_path)
            .map_err(|e| format!("failed to load pool config {}: {e}", cfg_path.display()))?;
        let entry = pool_cfg
            .peers
            .iter()
            .find(|p| p.id == *peer_id)
            .ok_or_else(|| format!("peer {peer_id:?} not found in {}", cfg_path.display()))?;
        let resolved_ip = resolve_peer_ipv4_for_profile(&entry.host, entry.profile)
            .map_err(|e| format!("failed to resolve peer {peer_id:?}: {e}"))?;
        let eff_slot = if sink_slot != 0 {
            sink_slot
        } else {
            entry.static_sink_slot.unwrap_or(0)
        };

        let sent = run_sender(SendParams {
            profile: entry.profile,
            wire_format: None,
            bind_ip: bind_ip.or(pool_cfg.node.listen_ip),
            peer_ip: resolved_ip,
            port: port.unwrap_or(entry.port),
            key_file: key_file.or_else(|| entry.key_file.clone()),
            pool_domain: pool_domain.or_else(|| entry.pool_domain.clone()),
            sink_slot: eff_slot,
            stream_name: stream_name.unwrap_or_else(|| entry.stream_name.clone()),
            source: SendSource::TestTone {
                duration_ms,
                amplitude,
            },
            packet_type: PacketType::TestTone,
            sample_rate: sample_rate.unwrap_or(DEFAULT_SAMPLE_RATE),
            channels: channels.unwrap_or(DEFAULT_CHANNELS),
            frame_count: pool_cfg.advanced.frame_count,
            packets,
            pace_ms: None,
        })
        .map_err(|e| format!("test-tone failed: {e}"))?;

        println!(
            "Sent {sent} test-tone packets to {} ({resolved_ip}:{}, slot {eff_slot}, profile: {}).",
            entry.id, entry.port, entry.profile
        );
        return Ok(());
    }

    let file_cfg = match &config {
        Some(path) => Some(FlexibleConfigFile::load(path)?),
        None => None,
    };

    let profile: TransportProfile = profile
        .map(Into::into)
        .or_else(|| file_cfg.as_ref().and_then(|c| c.profile))
        .ok_or_else(|| "missing --profile (or profile in --config)".to_string())?;
    let peer_ip = peer_ip
        .or_else(|| file_cfg.as_ref().and_then(|c| c.peer_ip))
        .ok_or_else(|| "missing --peer-ip (or peer_ip in --config)".to_string())?;
    let port = port
        .or_else(|| file_cfg.as_ref().and_then(|c| c.peer_port.or(c.port)))
        .unwrap_or_else(|| default_port_for_profile(profile));
    let bind_ip = bind_ip.or_else(|| file_cfg.as_ref().and_then(|c| c.bind_ip));
    let key_file = key_file.or_else(|| file_cfg.as_ref().and_then(|c| c.key_file.clone()));
    let pool_domain = pool_domain.or_else(|| file_cfg.as_ref().and_then(|c| c.pool_domain.clone()));
    let stream_name = stream_name
        .or_else(|| file_cfg.as_ref().and_then(|c| c.stream_name.clone()))
        .unwrap_or_else(|| "AudioBridge".to_string());
    let sample_rate = sample_rate
        .or_else(|| file_cfg.as_ref().and_then(|c| c.sample_rate))
        .unwrap_or(DEFAULT_SAMPLE_RATE);
    let channels = channels
        .or_else(|| file_cfg.as_ref().and_then(|c| c.channels))
        .unwrap_or(DEFAULT_CHANNELS);

    let sent = run_sender(SendParams {
        profile,
        wire_format: None,
        bind_ip,
        peer_ip,
        port,
        key_file,
        pool_domain,
        sink_slot,
        stream_name,
        source: SendSource::TestTone {
            duration_ms,
            amplitude,
        },
        packet_type: PacketType::TestTone,
        sample_rate,
        channels,
        frame_count: RECOMMENDED_AUDIO_FRAMES,
        packets,
        pace_ms: None,
    })
    .map_err(|e| format!("test-tone failed: {e}"))?;

    println!("Sent {sent} test-tone packets to {peer_ip}:{port} (profile: {profile}).");
    Ok(())
}

fn cmd_pool(subcmd: PoolCommands) -> Result<(), String> {
    match subcmd {
        PoolCommands::Init {
            output,
            name,
            listen_ip,
            listen_port,
            expose_sinks,
            profile,
            contention_policy,
        } => {
            let pool = PoolConfig {
                node: NodeConfig {
                    name,
                    listen_ip,
                    listen_port,
                    expose_sinks: parse_csv_list(expose_sinks),
                    default_profile: profile.into(),
                },
                advanced: AdvancedConfig {
                    contention_policy: contention_policy.into(),
                    ..AdvancedConfig::default()
                },
                peers: Vec::new(),
            };
            pool.save_atomic(&output)
                .map_err(|e| format!("failed to write pool config {}: {e}", output.display()))?;
            println!(
                "Initialized AudioBridge pool config at {} (mode 0600, node: {:?}).",
                output.display(),
                pool.node.name
            );
            Ok(())
        }
        PoolCommands::Add {
            config,
            id,
            name,
            profile,
            host,
            port,
            key_file,
            key_mode,
            pool_domain,
            stream_name,
            static_sink_slot,
        } => {
            let mut pool = PoolConfig::load(&config)
                .map_err(|e| format!("failed to load pool config {}: {e}", config.display()))?;
            let entry = PeerEntry {
                id: id.clone(),
                name,
                profile: profile.into(),
                host,
                port,
                key_file,
                key_mode: key_mode.into(),
                pool_domain,
                stream_name,
                static_sink_slot,
            };
            entry
                .validate()
                .map_err(|e| format!("invalid peer entry: {e}"))?;
            pool.peers.push(entry);
            pool.save_atomic(&config)
                .map_err(|e| format!("failed to save pool config {}: {e}", config.display()))?;
            println!("Added peer {id:?} to {}.", config.display());
            Ok(())
        }
        PoolCommands::Remove { config, id } => {
            let mut pool = PoolConfig::load(&config)
                .map_err(|e| format!("failed to load pool config {}: {e}", config.display()))?;
            let before = pool.peers.len();
            pool.peers.retain(|p| p.id != id);
            if pool.peers.len() == before {
                return Err(format!("peer {id:?} not found in {}", config.display()));
            }
            pool.save_atomic(&config)
                .map_err(|e| format!("failed to save pool config {}: {e}", config.display()))?;
            println!("Removed peer {id:?} from {}.", config.display());
            Ok(())
        }
        PoolCommands::List { config, json } => {
            let pool = PoolConfig::load(&config)
                .map_err(|e| format!("failed to load pool config {}: {e}", config.display()))?;
            if json {
                let text = serde_json::to_string_pretty(&pool.peers)
                    .map_err(|e| format!("JSON serialization error: {e}"))?;
                println!("{text}");
            } else if pool.peers.is_empty() {
                println!(
                    "No peers configured in {} (node: {}).",
                    config.display(),
                    pool.node.name
                );
            } else {
                println!(
                    "Pool node: {} ({} peer(s))",
                    pool.node.name,
                    pool.peers.len()
                );
                for peer in &pool.peers {
                    println!(
                        "  - {} ({}) -> {}:{} [{}]",
                        peer.id, peer.name, peer.host, peer.port, peer.profile
                    );
                }
            }
            Ok(())
        }
        PoolCommands::Discover { json } => {
            let peers = discover_tailscale_peers()
                .map_err(|e| format!("tailscale peer discovery failed: {e}"))?;
            if json {
                let text = serde_json::to_string_pretty(&peers)
                    .map_err(|e| format!("JSON serialization error: {e}"))?;
                println!("{text}");
            } else if peers.is_empty() {
                println!("No Tailscale peers discovered.");
            } else {
                for p in &peers {
                    let state = if p.online { "online" } else { "offline" };
                    println!("  - {} ({}) [{}] ({})", p.hostname, p.ip, p.os, state);
                }
            }
            Ok(())
        }
    }
}

fn cmd_sinks(
    config: Option<PathBuf>,
    peer: Option<String>,
    bind_ip: Option<Ipv4Addr>,
    timeout_ms: u64,
    json: bool,
) -> Result<(), String> {
    if let Some(peer_id) = peer {
        let cfg_path = config
            .ok_or_else(|| "--config <pool.toml> is required when querying --peer".to_string())?;
        let pool = PoolConfig::load(&cfg_path)
            .map_err(|e| format!("failed to load pool config {}: {e}", cfg_path.display()))?;
        let entry = pool
            .peers
            .iter()
            .find(|p| p.id == peer_id)
            .ok_or_else(|| format!("peer {peer_id:?} not found in {}", cfg_path.display()))?;
        let sinks = query_peer_sinks(entry, bind_ip, timeout_ms)
            .map_err(|e| format!("remote LIST_SINKS failed for {peer_id:?}: {e}"))?;

        if json {
            let text = serde_json::to_string(&sinks)
                .map_err(|e| format!("JSON serialization error: {e}"))?;
            println!("{text}");
        } else if sinks.is_empty() {
            println!("Peer {peer_id:?} exposes no output sinks.");
        } else {
            for s in &sinks {
                let def = if s.default { " [default]" } else { "" };
                println!("  slot {}: {} ({} Hz){def}", s.slot, s.name, s.rate);
            }
        }
        return Ok(());
    }

    let local =
        enumerate_local_sinks().map_err(|e| format!("local sink enumeration failed: {e}"))?;
    if json {
        let text =
            serde_json::to_string(&local).map_err(|e| format!("JSON serialization error: {e}"))?;
        println!("{text}");
    } else if local.is_empty() {
        println!("No local output sinks detected.");
    } else {
        for s in &local {
            let def = if s.is_default { " [default]" } else { "" };
            println!(
                "  slot {}: {} ({} Hz, id={}){def}",
                s.slot, s.name, s.sample_rate, s.os_id
            );
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct PingReport {
    peer_id: String,
    rtt_us: u64,
}

fn cmd_ping(
    config: PathBuf,
    peer_id: String,
    bind_ip: Option<Ipv4Addr>,
    timeout_ms: u64,
    json: bool,
) -> Result<(), String> {
    let pool = PoolConfig::load(&config)
        .map_err(|e| format!("failed to load pool config {}: {e}", config.display()))?;
    let entry = pool
        .peers
        .iter()
        .find(|p| p.id == peer_id)
        .ok_or_else(|| format!("peer {peer_id:?} not found in {}", config.display()))?;
    let rtt_us = ping_peer(entry, bind_ip, timeout_ms)
        .map_err(|e| format!("ping failed for {peer_id:?}: {e}"))?;

    if json {
        let report = PingReport { peer_id, rtt_us };
        let text =
            serde_json::to_string(&report).map_err(|e| format!("JSON serialization error: {e}"))?;
        println!("{text}");
    } else {
        let rtt_ms = (rtt_us as f64) / 1000.0;
        println!("PONG from {peer_id} in {rtt_us} us ({rtt_ms:.2} ms).");
    }
    Ok(())
}

fn cmd_daemon(config: PathBuf, control_socket: Option<PathBuf>) -> Result<(), String> {
    let sock = control_socket.unwrap_or_else(default_control_socket_path);
    run_daemon(&config, &sock)
}

fn cmd_switch(peer: String, sink_slot: u8, control_socket: Option<PathBuf>) -> Result<(), String> {
    let sock = control_socket.unwrap_or_else(default_control_socket_path);
    let resp = send_daemon_command(
        &sock,
        &DaemonCommand::Switch {
            peer_id: peer.clone(),
            sink_slot,
        },
    )?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "daemon rejected switch command".to_string()));
    }
    println!("Switched active route to peer {peer:?} (sink slot {sink_slot}).");
    Ok(())
}

fn cmd_status(control_socket: Option<PathBuf>, json: bool) -> Result<(), String> {
    let sock = control_socket.unwrap_or_else(default_control_socket_path);
    let resp = send_daemon_command(&sock, &DaemonCommand::Status)?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "daemon status query failed".to_string()));
    }
    if json {
        let text =
            serde_json::to_string(&resp).map_err(|e| format!("JSON serialization error: {e}"))?;
        println!("{text}");
    } else {
        let node = resp.node_name.as_deref().unwrap_or("unknown");
        let route = match &resp.active_route {
            Some(r) => format!("{} (slot {})", r.peer_id, r.sink_slot),
            None => "none".to_string(),
        };
        println!(
            "Node: {node} | Sending: {} | Receiving: {} | Active route: {route}",
            resp.sending.unwrap_or(false),
            resp.receiving.unwrap_or(false)
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_pipewire_config(
    mode: PipeWireModeArg,
    bind_ip: Option<Ipv4Addr>,
    port: Option<u16>,
    stream_name: String,
    node_name: Option<String>,
    node_description: Option<String>,
    target_sink: Option<String>,
    sample_rate: u32,
    channels: u8,
    output: Option<PathBuf>,
) -> Result<(), String> {
    let rendered = match mode {
        PipeWireModeArg::Loopback => {
            let ip = bind_ip.unwrap_or(Ipv4Addr::LOCALHOST);
            render_vban_recv_conf(&VbanRecvConfig {
                bind_mode: VbanRecvBindMode::Loopback,
                bind_ip: ip,
                port: port.unwrap_or(DEFAULT_LOOPBACK_PORT),
                stream_name,
                node_name: node_name.unwrap_or_else(|| "audiobridge-vban-recv".to_string()),
                node_description,
                target_sink,
                sample_rate,
                channels,
            })
            .map_err(|e| format!("PipeWire config validation failed: {e}"))?
        }
        PipeWireModeArg::TailscaleVban => {
            let ip = bind_ip.ok_or_else(|| {
                "--bind-ip (100.64.0.0/10) is required for --mode tailscale-vban".to_string()
            })?;
            render_vban_recv_conf(&VbanRecvConfig {
                bind_mode: VbanRecvBindMode::Tailscale,
                bind_ip: ip,
                port: port.unwrap_or(DEFAULT_VBAN_PORT),
                stream_name,
                node_name: node_name.unwrap_or_else(|| "audiobridge-vban-recv".to_string()),
                node_description,
                target_sink,
                sample_rate,
                channels,
            })
            .map_err(|e| format!("PipeWire config validation failed: {e}"))?
        }
        PipeWireModeArg::VirtualSink => {
            let defaults = VirtualSinkConfig::default();
            render_virtual_sink_conf(&VirtualSinkConfig {
                node_name: node_name.unwrap_or(defaults.node_name),
                node_description: node_description.unwrap_or(defaults.node_description),
                sample_rate,
                channels,
            })
            .map_err(|e| format!("PipeWire config validation failed: {e}"))?
        }
    };

    if let Some(path) = output {
        write_file_atomic_0600(&path, &rendered)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        println!("Wrote PipeWire config to {} (mode 0600).", path.display());
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn cmd_systemd_unit(
    role: ServiceRoleArg,
    config: String,
    bin: Option<String>,
    output: Option<PathBuf>,
) -> Result<(), String> {
    let service_role: ServiceRole = role.into();
    let effective_bin = bin.unwrap_or_else(|| match service_role {
        ServiceRole::Tray => "%h/.local/bin/audiobridge-tray".to_string(),
        _ => "%h/.local/bin/audiobridge".to_string(),
    });
    let rendered = render_systemd_unit(service_role, &effective_bin, &config)
        .map_err(|e| format!("systemd unit generation failed: {e}"))?;
    if let Some(path) = output {
        write_file_atomic_0600(&path, &rendered)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        println!("Wrote systemd unit to {} (mode 0600).", path.display());
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn cmd_launchd_plist(
    role: ServiceRoleArg,
    config: String,
    bin: String,
    label: Option<String>,
    output: Option<PathBuf>,
) -> Result<(), String> {
    let rendered = render_launchd_plist(role.into(), &bin, &config, label.as_deref())
        .map_err(|e| format!("launchd plist generation failed: {e}"))?;
    if let Some(path) = output {
        write_file_atomic_0600(&path, &rendered)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        println!("Wrote launchd plist to {} (mode 0600).", path.display());
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn check_unix_mode_0600(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let mode = fs::metadata(path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "insecure permissions on {} (mode 0o{mode:04o}; expected 0600)",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(target_os = "linux")]
fn command_in_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(name).is_file())
}

fn cmd_doctor(config: Option<PathBuf>, key_file: Option<PathBuf>) -> Result<ExitCode, String> {
    let mut all_ok = true;
    let mut effective_key_file = key_file;

    if let Some(cfg_path) = &config {
        if let Err(err) = check_unix_mode_0600(cfg_path) {
            eprintln!("[FAIL] {err}");
            all_ok = false;
        } else {
            println!("[OK] Config permissions: 0600");
        }

        // Try PoolConfig first (presence of `[node]`), otherwise fall back to FlexibleConfigFile.
        let raw_text = fs::read_to_string(cfg_path)
            .map_err(|e| format!("failed to read config {}: {e}", cfg_path.display()))?;

        if let Ok(pool) = toml::from_str::<PoolConfig>(&raw_text) {
            println!(
                "[OK] PoolConfig parsed: {} (node: {:?}, {} peer(s))",
                cfg_path.display(),
                pool.node.name,
                pool.peers.len()
            );
            match pool.validate() {
                Ok(()) => println!("[OK] PoolConfig invariants & [advanced] bounds valid"),
                Err(err) => {
                    eprintln!("[FAIL] PoolConfig validation: {err}");
                    all_ok = false;
                }
            }
            let payload = usize::from(pool.advanced.frame_count)
                * usize::from(DEFAULT_CHANNELS)
                * SampleFormat::S16Le.bytes_per_sample();
            let wire_bytes = HEADER_BYTES + payload + TAG_BYTES;
            if wire_bytes <= MAX_PACKET_BYTES {
                println!(
                    "[OK] MTU safety: {wire_bytes} B <= {MAX_PACKET_BYTES} B ({} frames stereo S16LE)",
                    pool.advanced.frame_count
                );
            } else {
                eprintln!("[FAIL] MTU exceeded: {wire_bytes} B > {MAX_PACKET_BYTES} B");
                all_ok = false;
            }
            for peer in &pool.peers {
                if let Some(ref kf) = peer.key_file {
                    match Psk::read_file_strict(kf) {
                        Ok(_psk) => println!(
                            "[OK] Peer {:?} key file valid & 0600: {}",
                            peer.id,
                            kf.display()
                        ),
                        Err(err) => {
                            eprintln!("[FAIL] Peer {:?} key file failed: {err}", peer.id);
                            all_ok = false;
                        }
                    }
                }
            }
        } else {
            match FlexibleConfigFile::load(cfg_path) {
                Ok(cfg) => {
                    if let Some(role) = cfg.role {
                        println!(
                            "[OK] Config parsed: {} (role: {role:?})",
                            cfg_path.display()
                        );
                    } else {
                        println!("[OK] Config parsed: {}", cfg_path.display());
                    }

                    if let Some(profile) = cfg.profile {
                        let has_key = cfg
                            .key_file
                            .as_ref()
                            .or(effective_key_file.as_ref())
                            .is_some_and(|p| !p.as_os_str().is_empty());

                        match validate_transport_policy(
                            profile,
                            cfg.wire_format,
                            cfg.bind_ip,
                            cfg.peer_ip,
                            cfg.allow_wildcard_bind,
                            has_key,
                        ) {
                            Ok(()) => println!("[OK] Transport policy valid (profile: {profile})"),
                            Err(err) => {
                                eprintln!("[FAIL] Transport policy: {err}");
                                all_ok = false;
                            }
                        }

                        let channels = cfg.channels.unwrap_or(DEFAULT_CHANNELS);
                        let frames = cfg.frame_count.unwrap_or(RECOMMENDED_AUDIO_FRAMES);
                        let payload = usize::from(frames)
                            * usize::from(channels)
                            * SampleFormat::S16Le.bytes_per_sample();
                        let wire_bytes = match cfg
                            .wire_format
                            .unwrap_or_else(|| profile.default_wire_format())
                        {
                            WireFormat::Ab01 => HEADER_BYTES + payload + TAG_BYTES,
                            WireFormat::Vban => VBAN_HEADER_BYTES + payload,
                        };
                        if wire_bytes <= MAX_PACKET_BYTES {
                            println!(
                                "[OK] MTU safety: {wire_bytes} B <= {MAX_PACKET_BYTES} B ({frames} frames, {channels} ch S16LE)"
                            );
                        } else {
                            eprintln!("[FAIL] MTU exceeded: {wire_bytes} B > {MAX_PACKET_BYTES} B");
                            all_ok = false;
                        }
                    } else {
                        eprintln!("[FAIL] Config missing required `profile` field");
                        all_ok = false;
                    }

                    if effective_key_file.is_none() {
                        effective_key_file = cfg.key_file;
                    }
                }
                Err(err) => {
                    eprintln!("[FAIL] {err}");
                    all_ok = false;
                }
            }
        }
    }

    if let Some(kf) = &effective_key_file {
        match Psk::read_file_strict(kf) {
            Ok(_psk) => {
                // SECURITY: never print PSK contents!
                println!("[OK] Key file valid & strictly 0600: {}", kf.display());
            }
            Err(err) => {
                eprintln!("[FAIL] Key file check failed: {err}");
                all_ok = false;
            }
        }
    }

    // Platform audio tooling check (informational)
    #[cfg(target_os = "macos")]
    {
        match audio_playback::list_output_devices() {
            Ok(devs) => println!(
                "[OK] CoreAudio output devices detected: {} ({})",
                devs.len(),
                if devs.is_empty() {
                    "none".to_string()
                } else {
                    devs.join(", ")
                }
            ),
            Err(err) => println!("[WARN] CoreAudio probe: {err}"),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let pw_cat = command_in_path("pw-cat");
        let pactl = command_in_path("pactl");
        println!(
            "[INFO] Linux audio tooling: pw-cat={}, pactl={}",
            if pw_cat { "found" } else { "missing" },
            if pactl { "found" } else { "missing" }
        );
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        println!("[INFO] Platform audio probe not implemented for this OS");
    }

    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Keygen { output, force } => cmd_keygen(output, force).map(|()| ExitCode::SUCCESS),
        Commands::Init {
            output,
            profile,
            role,
            wire_format,
            bind_ip,
            peer_ip,
            port,
            bind_port,
            peer_port,
            key_file,
            stream_name,
            target_sink,
            sample_rate,
            channels,
            latency_ms,
            max_clock_skew,
            allow_wildcard_bind,
        } => cmd_init(
            output,
            profile,
            role,
            wire_format,
            bind_ip,
            peer_ip,
            port,
            bind_port,
            peer_port,
            key_file,
            stream_name,
            target_sink,
            sample_rate,
            channels,
            latency_ms,
            max_clock_skew,
            allow_wildcard_bind,
        )
        .map(|()| ExitCode::SUCCESS),
        Commands::Send {
            config,
            profile,
            wire_format,
            peer_ip,
            port,
            bind_ip,
            key_file,
            pool_domain,
            sink_slot,
            stream_name,
            source,
            sample_rate,
            channels,
            frame_count,
            packets,
            pace_ms,
        } => cmd_send(
            config,
            profile,
            wire_format,
            peer_ip,
            port,
            bind_ip,
            key_file,
            pool_domain,
            sink_slot,
            stream_name,
            source,
            sample_rate,
            channels,
            frame_count,
            packets,
            pace_ms,
        )
        .map(|()| ExitCode::SUCCESS),
        Commands::Recv {
            config,
            profile,
            wire_format,
            bind_ip,
            port,
            peer_ip,
            key_file,
            pool_domain,
            expose_sinks,
            contention_policy,
            drift_mode,
            allow_wildcard_bind,
            output,
            vban_loopback_port,
            stream_name,
            target_sink,
            sample_rate,
            channels,
            latency_ms,
            expect,
            timeout,
            max_clock_skew,
        } => cmd_recv(
            config,
            profile,
            wire_format,
            bind_ip,
            port,
            peer_ip,
            key_file,
            pool_domain,
            expose_sinks,
            contention_policy,
            drift_mode,
            allow_wildcard_bind,
            output,
            vban_loopback_port,
            stream_name,
            target_sink,
            sample_rate,
            channels,
            latency_ms,
            expect,
            timeout,
            max_clock_skew,
        ),
        Commands::TestTone {
            config,
            peer,
            profile,
            peer_ip,
            bind_ip,
            port,
            key_file,
            pool_domain,
            sink_slot,
            stream_name,
            sample_rate,
            channels,
            duration_ms,
            packets,
            amplitude,
        } => cmd_test_tone(
            config,
            peer,
            profile,
            peer_ip,
            bind_ip,
            port,
            key_file,
            pool_domain,
            sink_slot,
            stream_name,
            sample_rate,
            channels,
            duration_ms,
            packets,
            amplitude,
        )
        .map(|()| ExitCode::SUCCESS),
        Commands::Pool { command } => cmd_pool(command).map(|()| ExitCode::SUCCESS),
        Commands::Sinks {
            config,
            peer,
            bind_ip,
            timeout_ms,
            json,
        } => cmd_sinks(config, peer, bind_ip, timeout_ms, json).map(|()| ExitCode::SUCCESS),
        Commands::Ping {
            config,
            peer,
            bind_ip,
            timeout_ms,
            json,
        } => cmd_ping(config, peer, bind_ip, timeout_ms, json).map(|()| ExitCode::SUCCESS),
        Commands::Daemon {
            config,
            control_socket,
        } => cmd_daemon(config, control_socket).map(|()| ExitCode::SUCCESS),
        Commands::Switch {
            peer,
            sink_slot,
            control_socket,
        } => cmd_switch(peer, sink_slot, control_socket).map(|()| ExitCode::SUCCESS),
        Commands::Status {
            control_socket,
            json,
        } => cmd_status(control_socket, json).map(|()| ExitCode::SUCCESS),
        Commands::PipewireConfig {
            mode,
            bind_ip,
            port,
            stream_name,
            node_name,
            node_description,
            target_sink,
            sample_rate,
            channels,
            output,
        } => cmd_pipewire_config(
            mode,
            bind_ip,
            port,
            stream_name,
            node_name,
            node_description,
            target_sink,
            sample_rate,
            channels,
            output,
        )
        .map(|()| ExitCode::SUCCESS),
        Commands::SystemdUnit {
            role,
            config,
            bin,
            output,
        } => cmd_systemd_unit(role, config, bin, output).map(|()| ExitCode::SUCCESS),
        Commands::LaunchdPlist {
            role,
            config,
            bin,
            label,
            output,
        } => cmd_launchd_plist(role, config, bin, label, output).map(|()| ExitCode::SUCCESS),
        Commands::Doctor { config, key_file } => cmd_doctor(config, key_file),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}
