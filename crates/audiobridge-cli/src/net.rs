//! Hardened fail-closed UDP sender and receiver loops, monotonic/Unix clock helpers,
//! and `capture-json` SHA-256 verification accumulator.

use crate::audio_linux::{
    LinuxAudioError, PipeWireCaptureSource, PipeWirePlaybackSink, VbanLoopbackSink,
};
use crate::audio_playback::{CoreAudioPlaybackSink, PlaybackError};
use audiobridge_core::crypto::{Ab01Receiver, Ab01Sender, CryptoError, Psk, ReceiverConfig};
use audiobridge_core::dsp::{generate_test_tone_s16le, sanitize_f32_bytes_le};
use audiobridge_core::pipewire::validate_stream_name;
use audiobridge_core::protocol::{
    is_allowed_channels, is_allowed_sample_rate, PacketType, SampleFormat, MAX_AUDIO_FRAMES,
    MAX_PAYLOAD_BYTES,
};
use audiobridge_core::transport::{
    validate_transport_policy, TransportError, TransportProfile, WireFormat,
};
use audiobridge_core::vban::{
    VbanHeader, VbanSampleFormat, VBAN_MAX_FRAMES, VBAN_MAX_PAYLOAD_BYTES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors produced by network send/receive operations.
#[derive(Debug, Error)]
pub enum NetError {
    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    LinuxAudio(#[from] LinuxAudioError),

    #[error(transparent)]
    Playback(#[from] PlaybackError),

    #[error("VBAN error: {0}")]
    Vban(#[from] audiobridge_core::vban::VbanError),

    #[error("invalid stream name: {0}")]
    InvalidStreamName(String),

    #[error("tailscale-vban requires --peer-ip allowlist")]
    MissingPeerAllowlist,

    #[error("invalid port {0} (must be non-zero)")]
    InvalidPort(u16),

    #[error("unsupported sample rate {0} Hz (allowed: 44100, 48000, 96000)")]
    UnsupportedSampleRate(u32),

    #[error("unsupported channel count {0} (allowed: 1 or 2)")]
    UnsupportedChannels(u8),

    #[error("invalid frame_count {0} for wire format (must fit within MTU)")]
    InvalidFrameCount(u16),

    #[error("network/I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Output backend for `audiobridge recv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveOutput {
    VbanLoopback,
    PipeWire,
    CoreAudio,
    Stdout,
    CaptureJson,
}

/// JSON summary emitted by `audiobridge recv --output capture-json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureReport {
    pub accepted: u64,
    pub rejected: u64,
    pub frames: u64,
    pub sha256_pcm: String,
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
    pub stream_name: String,
    pub source: SendSource,
    pub packet_type: PacketType,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_count: u16,
    pub packets: Option<u64>,
    pub pace_ms: Option<u64>,
}

/// Returns current Unix epoch seconds (UTC).
pub fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Monotonic millisecond clock anchored at receiver startup.
struct MonotonicClock {
    start: Instant,
}

impl MonotonicClock {
    fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

enum ActiveSink {
    VbanLoopback(VbanLoopbackSink),
    PipeWire(PipeWirePlaybackSink),
    CoreAudio(CoreAudioPlaybackSink),
    Stdout(io::Stdout),
    CaptureOnly,
}

impl ActiveSink {
    fn write_pcm(
        &mut self,
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), NetError> {
        match self {
            Self::VbanLoopback(sink) => {
                sink.write_pcm(sample_rate, channels, format, pcm)?;
            }
            Self::PipeWire(sink) => {
                sink.write_pcm(format, pcm)?;
            }
            Self::CoreAudio(sink) => {
                sink.write_pcm(format, pcm)?;
            }
            Self::Stdout(out) => {
                out.write_all(pcm)?;
            }
            Self::CaptureOnly => {}
        }
        Ok(())
    }
}

/// Runs the fail-closed UDP receiver loop.
///
/// Security invariant: NEVER calls `send_to` on the receive socket — all invalid,
/// replayed, unauthenticated, or disallowed-peer packets are silently dropped.
pub fn run_receiver(params: RecvParams) -> Result<CaptureReport, NetError> {
    if params.port == 0 {
        return Err(NetError::InvalidPort(params.port));
    }
    if !is_allowed_sample_rate(params.sample_rate) {
        return Err(NetError::UnsupportedSampleRate(params.sample_rate));
    }
    if !is_allowed_channels(params.channels) {
        return Err(NetError::UnsupportedChannels(params.channels));
    }
    validate_stream_name(&params.stream_name)
        .map_err(|e| NetError::InvalidStreamName(e.to_string()))?;

    if params.profile == TransportProfile::TailscaleVban && params.peer_ip.is_none() {
        return Err(NetError::MissingPeerAllowlist);
    }

    let has_key = params
        .key_file
        .as_ref()
        .is_some_and(|p| !p.as_os_str().is_empty());

    validate_transport_policy(
        params.profile,
        params.wire_format,
        Some(params.bind_ip),
        params.peer_ip,
        params.allow_wildcard_bind,
        has_key,
    )?;

    let effective_wire = params
        .wire_format
        .unwrap_or_else(|| params.profile.default_wire_format());

    let mut ab01_receiver = if effective_wire == WireFormat::Ab01 {
        let key_path = params
            .key_file
            .as_ref()
            .ok_or(TransportError::MissingKeyForAeadProfile(params.profile))?;
        let psk = Psk::read_file_strict(key_path)?;
        let rx_cfg = ReceiverConfig {
            max_clock_skew_sec: params.max_clock_skew_sec,
            allowed_peer_ip: params.peer_ip.map(IpAddr::V4),
            ..ReceiverConfig::default()
        };
        Some(Ab01Receiver::new(psk, rx_cfg))
    } else {
        None
    };

    let mut sink = match params.output {
        ReceiveOutput::VbanLoopback => ActiveSink::VbanLoopback(VbanLoopbackSink::new(
            params.vban_loopback_port,
            params.stream_name.clone(),
        )?),
        ReceiveOutput::PipeWire => ActiveSink::PipeWire(PipeWirePlaybackSink::spawn(
            params.sample_rate,
            params.channels,
            params.target_sink.as_deref(),
        )?),
        ReceiveOutput::CoreAudio => ActiveSink::CoreAudio(CoreAudioPlaybackSink::start(
            params.sample_rate,
            params.channels,
            params.latency_ms,
        )?),
        ReceiveOutput::Stdout => ActiveSink::Stdout(io::stdout()),
        ReceiveOutput::CaptureJson => ActiveSink::CaptureOnly,
    };

    let socket = UdpSocket::bind(SocketAddrV4::new(params.bind_ip, params.port))?;
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    eprintln!(
        "Listening on {}:{} (profile: {})",
        params.bind_ip, params.port, params.profile
    );

    let clock = MonotonicClock::new();
    let deadline = params
        .timeout_sec
        .map(|sec| Instant::now() + Duration::from_secs(sec));

    let mut recv_buf = [0u8; 2048];
    let mut pcm_buf = Vec::with_capacity(MAX_PAYLOAD_BYTES);
    let mut hasher = Sha256::new();
    let mut accepted: u64 = 0;
    let mut rejected: u64 = 0;
    let mut frames: u64 = 0;

    loop {
        if let Some(exp) = params.expect {
            if accepted >= exp {
                break;
            }
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        let (len, src) = match socket.recv_from(&mut recv_buf) {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => return Err(NetError::Io(err)),
        };

        let pkt = &recv_buf[..len];

        match effective_wire {
            WireFormat::Ab01 => {
                let rx = ab01_receiver
                    .as_mut()
                    .expect("AB01 receiver initialized for Ab01 wire format");
                match rx.open_packet(
                    pkt,
                    Some(src.ip()),
                    unix_now_sec(),
                    clock.elapsed_ms(),
                    &mut pcm_buf,
                ) {
                    Ok(header) => {
                        accepted += 1;
                        frames += u64::from(header.frame_count);
                        if !pcm_buf.is_empty() {
                            hasher.update(&pcm_buf);
                            sink.write_pcm(
                                header.sample_rate,
                                header.channels,
                                header.sample_format,
                                &pcm_buf,
                            )?;
                        }
                    }
                    Err(_) => {
                        // STRICTLY SILENT: never send any UDP response on failure.
                        rejected += 1;
                    }
                }
            }
            WireFormat::Vban => {
                // Only reachable on tailscale-vban after strict CGNAT + peer allowlist validation.
                let allowed_ip = params.peer_ip.map(IpAddr::V4);
                if allowed_ip != Some(src.ip()) {
                    rejected += 1;
                    continue;
                }
                match VbanHeader::decode_packet(pkt) {
                    Ok((hdr, payload)) if hdr.stream_name == params.stream_name => {
                        pcm_buf.clear();
                        pcm_buf.extend_from_slice(payload);
                        let fmt = match hdr.sample_format {
                            VbanSampleFormat::S16Le => SampleFormat::S16Le,
                            VbanSampleFormat::F32Le => {
                                sanitize_f32_bytes_le(&mut pcm_buf);
                                SampleFormat::F32Le
                            }
                        };
                        accepted += 1;
                        frames += u64::from(hdr.frame_count);
                        if !pcm_buf.is_empty() {
                            hasher.update(&pcm_buf);
                            sink.write_pcm(hdr.sample_rate, hdr.channels, fmt, &pcm_buf)?;
                        }
                    }
                    _ => {
                        rejected += 1;
                    }
                }
            }
        }
    }

    Ok(CaptureReport {
        accepted,
        rejected,
        frames,
        sha256_pcm: hex::encode(hasher.finalize()),
    })
}

/// Runs the hardened UDP sender loop and returns the number of packets transmitted.
pub fn run_sender(params: SendParams) -> Result<u64, NetError> {
    if params.port == 0 {
        return Err(NetError::InvalidPort(params.port));
    }
    if !is_allowed_sample_rate(params.sample_rate) {
        return Err(NetError::UnsupportedSampleRate(params.sample_rate));
    }
    if !is_allowed_channels(params.channels) {
        return Err(NetError::UnsupportedChannels(params.channels));
    }
    validate_stream_name(&params.stream_name)
        .map_err(|e| NetError::InvalidStreamName(e.to_string()))?;

    let has_key = params
        .key_file
        .as_ref()
        .is_some_and(|p| !p.as_os_str().is_empty());

    validate_transport_policy(
        params.profile,
        params.wire_format,
        params.bind_ip,
        Some(params.peer_ip),
        false,
        has_key,
    )?;

    let effective_wire = params
        .wire_format
        .unwrap_or_else(|| params.profile.default_wire_format());

    let frame_bytes = usize::from(params.channels) * SampleFormat::S16Le.bytes_per_sample();
    let max_frames = match effective_wire {
        WireFormat::Ab01 => MAX_AUDIO_FRAMES.min((MAX_PAYLOAD_BYTES / frame_bytes) as u16),
        WireFormat::Vban => VBAN_MAX_FRAMES.min((VBAN_MAX_PAYLOAD_BYTES / frame_bytes) as u16),
    };
    if params.frame_count == 0 || params.frame_count > max_frames {
        return Err(NetError::InvalidFrameCount(params.frame_count));
    }

    let mut ab01_sender = if effective_wire == WireFormat::Ab01 {
        let key_path = params
            .key_file
            .as_ref()
            .ok_or(TransportError::MissingKeyForAeadProfile(params.profile))?;
        let psk = Psk::read_file_strict(key_path)?;
        Some(Ab01Sender::new(&psk))
    } else {
        None
    };

    let bind_addr = SocketAddrV4::new(params.bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), 0);
    let socket = UdpSocket::bind(bind_addr)?;
    let dest = SocketAddrV4::new(params.peer_ip, params.port);

    let chunk_bytes = usize::from(params.frame_count) * frame_bytes;
    let mut wire_buf = Vec::with_capacity(1232);
    let mut vban_nu_frame: u32 = 0;
    let mut sent: u64 = 0;

    let mut send_chunk = |pcm_chunk: &[u8]| -> Result<(), NetError> {
        match effective_wire {
            WireFormat::Ab01 => {
                let sender = ab01_sender
                    .as_mut()
                    .expect("AB01 sender initialized for Ab01 wire format");
                sender.seal_packet(
                    params.packet_type,
                    SampleFormat::S16Le,
                    params.channels,
                    params.sample_rate,
                    params.frame_count,
                    0,
                    unix_now_sec(),
                    pcm_chunk,
                    &mut wire_buf,
                )?;
            }
            WireFormat::Vban => {
                let hdr = VbanHeader {
                    sample_rate: params.sample_rate,
                    frame_count: params.frame_count,
                    channels: params.channels,
                    sample_format: VbanSampleFormat::S16Le,
                    stream_name: params.stream_name.clone(),
                    nu_frame: vban_nu_frame,
                };
                hdr.encode_packet(pcm_chunk, &mut wire_buf)?;
                vban_nu_frame = vban_nu_frame.wrapping_add(1);
            }
        }
        socket.send_to(&wire_buf, dest)?;
        Ok(())
    };

    match params.source {
        SendSource::TestTone {
            duration_ms,
            amplitude,
        } => {
            let target_packets = params.packets.unwrap_or_else(|| {
                let total_frames = (u64::from(params.sample_rate) * u64::from(duration_ms)) / 1000;
                total_frames.div_ceil(u64::from(params.frame_count)).max(1)
            });
            let needed_frames = target_packets.saturating_mul(u64::from(params.frame_count));
            let needed_ms = ((needed_frames * 1000) / u64::from(params.sample_rate)).max(1) as u32;
            let gen_ms = duration_ms.max(needed_ms.saturating_add(20));
            let tone =
                generate_test_tone_s16le(params.sample_rate, params.channels, gen_ms, amplitude);

            let pace = match params.pace_ms {
                Some(ms) => Duration::from_millis(ms),
                None if params.packets.is_some() => Duration::from_millis(1),
                None => Duration::from_micros(
                    (u64::from(params.frame_count) * 1_000_000) / u64::from(params.sample_rate),
                ),
            };

            let mut offset = 0usize;
            for idx in 0..target_packets {
                if offset + chunk_bytes <= tone.len() {
                    send_chunk(&tone[offset..offset + chunk_bytes])?;
                    offset += chunk_bytes;
                } else {
                    // Wrap cleanly if tone is shorter than requested packet count.
                    let mut padded = vec![0u8; chunk_bytes];
                    if !tone.is_empty() {
                        for (i, b) in padded.iter_mut().enumerate() {
                            *b = tone[(offset + i) % tone.len()];
                        }
                        offset = (offset + chunk_bytes) % tone.len();
                    }
                    send_chunk(&padded)?;
                }
                sent += 1;
                if idx + 1 < target_packets && !pace.is_zero() {
                    thread::sleep(pace);
                }
            }
        }
        SendSource::Stdin => {
            let stdin = io::stdin();
            let mut handle = stdin.lock();
            let mut pcm_buf = vec![0u8; chunk_bytes];
            loop {
                if let Some(limit) = params.packets {
                    if sent >= limit {
                        break;
                    }
                }
                let mut filled = 0;
                while filled < chunk_bytes {
                    let n = handle.read(&mut pcm_buf[filled..])?;
                    if n == 0 {
                        return Ok(sent);
                    }
                    filled += n;
                }
                send_chunk(&pcm_buf)?;
                sent += 1;
                if let Some(ms) = params.pace_ms {
                    if ms > 0 {
                        thread::sleep(Duration::from_millis(ms));
                    }
                }
            }
        }
        SendSource::PipeWire(target_source) => {
            let mut capture = PipeWireCaptureSource::spawn(
                params.sample_rate,
                params.channels,
                target_source.as_deref(),
            )?;
            let mut pcm_buf = vec![0u8; chunk_bytes];
            loop {
                if let Some(limit) = params.packets {
                    if sent >= limit {
                        break;
                    }
                }
                if !capture.read_exact_chunk(&mut pcm_buf)? {
                    break;
                }
                send_chunk(&pcm_buf)?;
                sent += 1;
            }
        }
    }

    Ok(sent)
}
