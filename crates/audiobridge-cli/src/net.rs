//! CLI adapter over `audiobridge-engine` for bounded/streaming UDP send,
//! fail-closed UDP receive, and local audio sink enumeration.

use crate::audio_playback::CoreAudioPlaybackSink;
use audiobridge_core::config::{AdvancedConfig, ContentionPolicy, DriftMode};
use audiobridge_core::crypto::Psk;
use audiobridge_core::protocol::{PacketType, DEFAULT_SAMPLE_RATE, MAX_SINK_NAME_LEN};
use audiobridge_core::transport::{TransportProfile, WireFormat};
use audiobridge_engine::linux_audio::{
    PipeWireCaptureSource, PipeWirePlaybackSink, VbanLoopbackSink,
};
use audiobridge_engine::receiver::{
    run_receiver_on_socket, CaptureReport, ReceiverStartConfig, RunSinkOptions,
};
use audiobridge_engine::sender::{send_pcm_packets, send_test_tone, PcmSendOptions, RouteTarget};
use audiobridge_engine::traits::{
    filter_exposed_sinks, AudioSource, ExposedSink, NullSink, StdoutSink,
};
use audiobridge_engine::EngineError;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

/// Output backend for `audiobridge recv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveOutput {
    VbanLoopback,
    PipeWire,
    CoreAudio,
    Stdout,
    CaptureJson,
}

/// Parameters for the hardened UDP receiver loop.
#[derive(Clone, Debug)]
pub struct RecvParams {
    pub profile: TransportProfile,
    pub wire_format: Option<WireFormat>,
    pub bind_ip: Ipv4Addr,
    pub port: u16,
    pub peer_ip: Option<Ipv4Addr>,
    pub allow_wildcard_bind: bool,
    pub key_file: Option<PathBuf>,
    pub pool_domain: Option<String>,
    pub expose_sinks: Vec<String>,
    pub contention_policy: ContentionPolicy,
    pub drift_mode: DriftMode,
    pub output: ReceiveOutput,
    pub vban_loopback_port: u16,
    pub stream_name: String,
    pub target_sink: Option<String>,
    pub sample_rate: u32,
    pub channels: u8,
    pub latency_ms: u32,
    pub expect: Option<u64>,
    pub timeout_sec: Option<u64>,
    pub max_clock_skew_sec: u64,
}

/// Audio input source for `audiobridge send` / `audiobridge test-tone`.
#[derive(Clone, Debug)]
pub enum SendSource {
    PipeWire(Option<String>),
    Stdin,
    TestTone { duration_ms: u32, amplitude: f32 },
}

/// Parameters for the hardened UDP sender loop.
#[derive(Clone, Debug)]
pub struct SendParams {
    pub profile: TransportProfile,
    pub wire_format: Option<WireFormat>,
    pub bind_ip: Option<Ipv4Addr>,
    pub peer_ip: Ipv4Addr,
    pub port: u16,
    pub key_file: Option<PathBuf>,
    pub pool_domain: Option<String>,
    pub sink_slot: u8,
    pub stream_name: String,
    pub source: SendSource,
    pub packet_type: PacketType,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_count: u16,
    pub packets: Option<u64>,
    pub pace_ms: Option<u64>,
}

struct StdinSource {
    stdin: io::Stdin,
}

impl StdinSource {
    fn new() -> Self {
        Self { stdin: io::stdin() }
    }
}

impl AudioSource for StdinSource {
    fn read_pcm(&mut self, out: &mut [u8]) -> Result<usize, EngineError> {
        let mut handle = self.stdin.lock();
        Ok(handle.read(out)?)
    }
}

/// Enumerates local OS output sinks (PipeWire via `pactl` on Linux, CoreAudio via `cpal` on macOS).
pub fn enumerate_local_sinks() -> Result<Vec<ExposedSink>, EngineError> {
    #[cfg(target_os = "linux")]
    {
        use audiobridge_engine::linux_audio::LinuxSinkEnumerator;
        use audiobridge_engine::traits::SinkEnumerator;
        LinuxSinkEnumerator.enumerate_sinks()
    }
    #[cfg(target_os = "macos")]
    {
        crate::audio_playback::enumerate_coreaudio_sinks()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(Vec::new())
    }
}

/// Resolves `--expose-sinks` / `[node].expose_sinks` allowlist rules against locally enumerated
/// sinks, falling back to deterministic descriptors for explicit non-wildcard names when running
/// headless or in `capture-json` test mode.
pub fn resolve_exposed_sinks_for_rules(
    rules: &[String],
    sample_rate: u32,
    fallback_synthetic: bool,
) -> Vec<ExposedSink> {
    if rules.is_empty() {
        return Vec::new();
    }

    let local = enumerate_local_sinks().unwrap_or_default();
    let matched = filter_exposed_sinks(&local, rules);
    if !matched.is_empty() {
        return matched;
    }

    if !fallback_synthetic && rules.iter().all(|r| r == "*") {
        return Vec::new();
    }

    let mut synthetic = Vec::new();
    for rule in rules {
        if synthetic.len() >= usize::from(u8::MAX) {
            break;
        }
        let trimmed = rule.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (os_id, name) = if trimmed == "*" {
            ("default".to_string(), "Default Output".to_string())
        } else {
            let clean: String = trimmed
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_SINK_NAME_LEN)
                .collect();
            (trimmed.to_string(), clean)
        };
        let slot = (synthetic.len() + 1) as u8;
        synthetic.push(ExposedSink {
            slot,
            os_id,
            name,
            sample_rate: if matches!(sample_rate, 44_100 | 48_000 | 96_000) {
                sample_rate
            } else {
                DEFAULT_SAMPLE_RATE
            },
            is_default: slot == 1,
        });
    }
    synthetic
}

/// Runs the fail-closed UDP receiver loop via `audiobridge-engine`.
pub fn run_receiver(params: RecvParams) -> Result<CaptureReport, EngineError> {
    if params.port == 0 {
        return Err(EngineError::InvalidPort(params.port));
    }

    let effective_wire = params
        .wire_format
        .unwrap_or_else(|| params.profile.default_wire_format());

    let psk = if effective_wire == WireFormat::Ab01 {
        let key_path = params.key_file.as_ref().ok_or(EngineError::MissingKey)?;
        Some(Psk::read_file_strict(key_path)?)
    } else {
        None
    };

    let advanced = AdvancedConfig {
        target_latency_ms: params.latency_ms.clamp(10, 100),
        drift_compensation: params.drift_mode,
        max_clock_skew_sec: params.max_clock_skew_sec.clamp(5, 120),
        contention_policy: params.contention_policy,
        ..AdvancedConfig::default()
    };

    let exposed_sinks = resolve_exposed_sinks_for_rules(
        &params.expose_sinks,
        params.sample_rate,
        params.output == ReceiveOutput::CaptureJson || !params.expose_sinks.is_empty(),
    );

    let cfg = ReceiverStartConfig {
        profile: params.profile,
        wire_format: effective_wire,
        bind_ip: params.bind_ip,
        port: params.port,
        allowed_peer_ip: params.peer_ip,
        allow_wildcard_bind: params.allow_wildcard_bind,
        psk,
        pool_domain: params.pool_domain,
        stream_name: params.stream_name.clone(),
        sample_rate: params.sample_rate,
        channels: params.channels,
        advanced,
        exposed_sinks,
    };

    let opts = RunSinkOptions {
        expect_packets: params.expect,
        timeout: params.timeout_sec.map(Duration::from_secs),
        stop_flag: None,
    };

    let socket = UdpSocket::bind(SocketAddrV4::new(params.bind_ip, params.port))?;
    eprintln!(
        "Listening on {}:{} (profile: {})",
        params.bind_ip, params.port, params.profile
    );

    match params.output {
        ReceiveOutput::VbanLoopback => {
            let mut sink = VbanLoopbackSink::new(params.vban_loopback_port, params.stream_name)?;
            run_receiver_on_socket(cfg, socket, &mut sink, opts)
        }
        ReceiveOutput::PipeWire => {
            let mut sink = PipeWirePlaybackSink::spawn(
                params.sample_rate,
                params.channels,
                params.target_sink.as_deref(),
            )?;
            run_receiver_on_socket(cfg, socket, &mut sink, opts)
        }
        ReceiveOutput::CoreAudio => {
            let mut sink = CoreAudioPlaybackSink::start(
                params.sample_rate,
                params.channels,
                params.latency_ms,
            )?;
            run_receiver_on_socket(cfg, socket, &mut sink, opts)
        }
        ReceiveOutput::Stdout => {
            let mut sink = StdoutSink::new();
            run_receiver_on_socket(cfg, socket, &mut sink, opts)
        }
        ReceiveOutput::CaptureJson => {
            let mut sink = NullSink;
            run_receiver_on_socket(cfg, socket, &mut sink, opts)
        }
    }
}

/// Runs the hardened UDP sender loop via `audiobridge-engine` and returns packets transmitted.
pub fn run_sender(params: SendParams) -> Result<u64, EngineError> {
    let effective_wire = params
        .wire_format
        .unwrap_or_else(|| params.profile.default_wire_format());

    let psk = if effective_wire == WireFormat::Ab01 {
        let key_path = params.key_file.as_ref().ok_or(EngineError::MissingKey)?;
        Some(Psk::read_file_strict(key_path)?)
    } else {
        None
    };

    let target = RouteTarget {
        profile: params.profile,
        wire_format: effective_wire,
        peer_ip: params.peer_ip,
        port: params.port,
        bind_ip: params.bind_ip,
        psk,
        pool_domain: params.pool_domain,
        stream_name: params.stream_name,
        sink_slot: params.sink_slot,
    };

    let opts = PcmSendOptions {
        target,
        packet_type: params.packet_type,
        sample_rate: params.sample_rate,
        channels: params.channels,
        frame_count: params.frame_count,
        max_packets: params.packets,
        pace_ms: params.pace_ms,
    };

    match params.source {
        SendSource::TestTone {
            duration_ms,
            amplitude,
        } => send_test_tone(&opts, duration_ms, amplitude),
        SendSource::Stdin => {
            let mut src = StdinSource::new();
            send_pcm_packets(&mut src, &opts)
        }
        SendSource::PipeWire(target_source) => {
            let mut capture = PipeWireCaptureSource::spawn(
                params.sample_rate,
                params.channels,
                target_source.as_deref(),
            )?;
            send_pcm_packets(&mut capture, &opts)
        }
    }
}
