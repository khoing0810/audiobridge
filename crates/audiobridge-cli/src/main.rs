//! `audiobridge` — Hardened cross-platform CLI for AudioBridge (`AB01` AEAD & `tailscale-vban`).

mod audio_linux;
mod audio_playback;
mod net;
mod service;

use audiobridge_core::config::{BridgeConfig, BridgeRole};
use audiobridge_core::crypto::{Psk, DEFAULT_MAX_CLOCK_SKEW_SEC};
use audiobridge_core::pipewire::{
    render_vban_recv_conf, render_virtual_sink_conf, VbanRecvBindMode, VbanRecvConfig,
    VirtualSinkConfig,
};
use audiobridge_core::protocol::{
    PacketType, SampleFormat, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE, HEADER_BYTES,
    MAX_PACKET_BYTES, RECOMMENDED_AUDIO_FRAMES, TAG_BYTES,
};
use audiobridge_core::transport::{validate_transport_policy, TransportProfile, WireFormat};
use audiobridge_core::vban::VBAN_HEADER_BYTES;
use clap::{Parser, Subcommand, ValueEnum};
use net::{run_receiver, run_sender, ReceiveOutput, RecvParams, SendParams, SendSource};
use serde::Deserialize;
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
}

impl From<ServiceRoleArg> for ServiceRole {
    fn from(value: ServiceRoleArg) -> Self {
        match value {
            ServiceRoleArg::Recv => Self::Recv,
            ServiceRoleArg::Send => Self::Send,
        }
    }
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

    /// Validate and write a hardened 0600 TOML configuration file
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
        /// Path to TOML configuration file
        #[arg(long)]
        config: Option<PathBuf>,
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
        /// Service role (`recv` or `send`)
        #[arg(long, value_enum)]
        role: ServiceRoleArg,
        /// Path to TOML configuration file
        #[arg(long)]
        config: String,
        /// Path to `audiobridge` binary
        #[arg(long, default_value = "%h/.local/bin/audiobridge")]
        bin: String,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Generate a hardened macOS `launchd` LaunchAgent plist
    LaunchdPlist {
        /// Service role (`recv` or `send`)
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

    /// Inspect config, keyfile 0600 permissions, transport policy, MTU safety, and local audio tooling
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
        .unwrap_or(20);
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
            None => report.accepted > 0,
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
    profile: Option<ProfileArg>,
    peer_ip: Option<Ipv4Addr>,
    bind_ip: Option<Ipv4Addr>,
    port: Option<u16>,
    key_file: Option<PathBuf>,
    stream_name: Option<String>,
    sample_rate: Option<u32>,
    channels: Option<u8>,
    duration_ms: u32,
    packets: Option<u64>,
    amplitude: f32,
) -> Result<(), String> {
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
    bin: String,
    output: Option<PathBuf>,
) -> Result<(), String> {
    let rendered = render_systemd_unit(role.into(), &bin, &config)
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

                if let Err(err) = check_unix_mode_0600(cfg_path) {
                    eprintln!("[FAIL] {err}");
                    all_ok = false;
                } else {
                    println!("[OK] Config permissions: 0600");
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

                    // MTU safety check for configured quantum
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
            profile,
            peer_ip,
            bind_ip,
            port,
            key_file,
            stream_name,
            sample_rate,
            channels,
            duration_ms,
            packets,
            amplitude,
        } => cmd_test_tone(
            config,
            profile,
            peer_ip,
            bind_ip,
            port,
            key_file,
            stream_name,
            sample_rate,
            channels,
            duration_ms,
            packets,
            amplitude,
        )
        .map(|()| ExitCode::SUCCESS),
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
