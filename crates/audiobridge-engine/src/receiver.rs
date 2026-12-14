//! Fail-closed UDP audio & authenticated control receiver supporting both push-sink
//! mode (`run_receiver_with_sink`) and lock-free SPSC pull-ring mode with adaptive
//! clock-drift resampling (`LiveReceiver` + `ReceiverPullHandle`).

use crate::error::EngineError;
use crate::spsc::{spsc_audio_ring, SpscAudioConsumer, SpscAudioProducer};
use crate::traits::{AudioSink, ExposedSink};
use crate::unix_now_sec;
use audiobridge_core::config::{AdvancedConfig, ContentionPolicy, DriftMode};
use audiobridge_core::crypto::{Ab01Receiver, Ab01Sender, Psk, ReceiverConfig};
use audiobridge_core::dsp::{
    s16le_to_f32_interleaved, sanitize_f32_bytes_le, sanitize_f32_sample, AdaptiveDriftResampler,
    DriftConfig,
};
use audiobridge_core::pipewire::validate_stream_name;
use audiobridge_core::protocol::{
    is_allowed_channels, is_allowed_sample_rate, PacketType, SampleFormat, SinkDescriptor,
    MAX_PAYLOAD_BYTES,
};
use audiobridge_core::transport::{validate_transport_policy, TransportProfile, WireFormat};
use audiobridge_core::vban::{VbanHeader, VbanSampleFormat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SENDER_INACTIVITY_TIMEOUT_MS: u64 = 2_000;
const CONTROL_RESP_RATE_LIMIT_PER_SEC: u32 = 4;

/// Configuration for starting either push-sink or pull-ring receiver loops.
#[derive(Clone, Debug)]
pub struct ReceiverStartConfig {
    pub profile: TransportProfile,
    pub wire_format: WireFormat,
    pub bind_ip: Ipv4Addr,
    pub port: u16,
    pub allowed_peer_ip: Option<Ipv4Addr>,
    pub allow_wildcard_bind: bool,
    pub psk: Option<Psk>,
    pub pool_domain: Option<String>,
    pub stream_name: String,
    pub sample_rate: u32,
    pub channels: u8,
    pub advanced: AdvancedConfig,
    pub exposed_sinks: Vec<ExposedSink>,
}

impl ReceiverStartConfig {
    fn validate(&self, allow_ephemeral_port: bool) -> Result<(), EngineError> {
        if !allow_ephemeral_port && self.port == 0 {
            return Err(EngineError::InvalidPort(self.port));
        }
        if !is_allowed_sample_rate(self.sample_rate) {
            return Err(EngineError::UnsupportedSampleRate(self.sample_rate));
        }
        if !is_allowed_channels(self.channels) {
            return Err(EngineError::UnsupportedChannels(self.channels));
        }
        validate_stream_name(&self.stream_name)
            .map_err(|e| EngineError::InvalidStreamName(e.to_string()))?;
        self.advanced.validate()?;

        if self.profile == TransportProfile::TailscaleVban && self.allowed_peer_ip.is_none() {
            return Err(EngineError::MissingPeerAllowlist);
        }

        validate_transport_policy(
            self.profile,
            Some(self.wire_format),
            Some(self.bind_ip),
            self.allowed_peer_ip,
            self.allow_wildcard_bind,
            self.psk.is_some(),
        )?;

        if self.wire_format == WireFormat::Ab01 && self.psk.is_none() {
            return Err(EngineError::MissingKey);
        }

        Ok(())
    }
}

/// Options for bounded or stop-controlled push-sink execution ([`run_receiver_with_sink`]).
#[derive(Clone, Debug, Default)]
pub struct RunSinkOptions {
    pub expect_packets: Option<u64>,
    pub timeout: Option<Duration>,
    pub stop_flag: Option<Arc<AtomicBool>>,
}

/// Summary report returned by [`run_receiver_with_sink`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureReport {
    pub accepted: u64,
    pub rejected: u64,
    pub contention_dropped: u64,
    pub control_responses: u64,
    pub frames: u64,
    pub sha256_pcm: String,
}

/// Live telemetry snapshot for [`LiveReceiver`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverStats {
    pub accepted_packets: u64,
    pub rejected_packets: u64,
    pub contention_dropped: u64,
    pub control_responses: u64,
    pub received_frames: u64,
    pub active_sink_slot: u8,
    pub active_senders: u32,
    pub underruns: u64,
    pub overruns: u64,
    pub drift_ppm_x100: i32,
    pub is_running: bool,
}

/// Integer millitoken bucket rate limiter.
struct TokenBucket {
    rate_per_sec: u32,
    burst: u32,
    tokens_milli: u64,
    last_refill_ms: Option<u64>,
}

impl TokenBucket {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        let rate = rate_per_sec.max(1);
        let b = burst.max(1);
        Self {
            rate_per_sec: rate,
            burst: b,
            tokens_milli: u64::from(b).saturating_mul(1000),
            last_refill_ms: None,
        }
    }

    fn allow(&mut self, now_ms: u64) -> bool {
        let max_milli = u64::from(self.burst).saturating_mul(1000);
        if let Some(last) = self.last_refill_ms {
            let elapsed_ms = now_ms.saturating_sub(last);
            let added = elapsed_ms.saturating_mul(u64::from(self.rate_per_sec));
            self.tokens_milli = self.tokens_milli.saturating_add(added).min(max_milli);
        }
        self.last_refill_ms = Some(now_ms);
        if self.tokens_milli >= 1000 {
            self.tokens_milli -= 1000;
            true
        } else {
            false
        }
    }
}

type SenderKey = (IpAddr, [u8; 16]);

struct ContentionTracker {
    policy: ContentionPolicy,
    max_concurrent: usize,
    active: Vec<(SenderKey, u64)>,
    exclusive_owner: Option<SenderKey>,
}

impl ContentionTracker {
    fn new(policy: ContentionPolicy, max_concurrent: u8) -> Self {
        Self {
            policy,
            max_concurrent: usize::from(max_concurrent.max(1)),
            active: Vec::with_capacity(usize::from(max_concurrent.max(1))),
            exclusive_owner: None,
        }
    }

    fn prune(&mut self, now_ms: u64) {
        self.active.retain(|&(_, last_seen)| {
            now_ms.saturating_sub(last_seen) < SENDER_INACTIVITY_TIMEOUT_MS
        });
        if let Some(owner) = self.exclusive_owner {
            if !self.active.iter().any(|&(k, _)| k == owner) {
                self.exclusive_owner = None;
            }
        }
    }

    fn evaluate(&mut self, sender: SenderKey, now_ms: u64) -> bool {
        self.prune(now_ms);
        match self.policy {
            ContentionPolicy::Mix => {
                if let Some(entry) = self.active.iter_mut().find(|(k, _)| *k == sender) {
                    entry.1 = now_ms;
                    true
                } else if self.active.len() < self.max_concurrent {
                    self.active.push((sender, now_ms));
                    true
                } else {
                    false
                }
            }
            ContentionPolicy::RejectBusy => {
                if self.exclusive_owner == Some(sender) {
                    if let Some(entry) = self.active.iter_mut().find(|(k, _)| *k == sender) {
                        entry.1 = now_ms;
                    } else {
                        self.active.push((sender, now_ms));
                    }
                    true
                } else if self.exclusive_owner.is_none() {
                    self.exclusive_owner = Some(sender);
                    self.active.clear();
                    self.active.push((sender, now_ms));
                    true
                } else {
                    false
                }
            }
            ContentionPolicy::LastSenderWins => {
                self.exclusive_owner = Some(sender);
                self.active.clear();
                self.active.push((sender, now_ms));
                true
            }
        }
    }

    fn active_count(&mut self, now_ms: u64) -> u32 {
        self.prune(now_ms);
        self.active.len() as u32
    }
}

fn resolve_exposed_sink(exposed_sinks: &[ExposedSink], requested_slot: u8) -> Option<&ExposedSink> {
    if exposed_sinks.is_empty() {
        return None;
    }
    if requested_slot == 0 {
        exposed_sinks
            .iter()
            .find(|s| s.is_default)
            .or_else(|| exposed_sinks.first())
    } else {
        exposed_sinks.iter().find(|s| s.slot == requested_slot)
    }
}

fn default_sink_slot(exposed_sinks: &[ExposedSink]) -> u8 {
    resolve_exposed_sink(exposed_sinks, 0)
        .map(|s| s.slot)
        .unwrap_or(0)
}

struct ReceiverCoreState {
    wire_format: WireFormat,
    allowed_peer_ip: Option<Ipv4Addr>,
    stream_name: String,
    ab01_rx: Option<Ab01Receiver>,
    ab01_ctrl_tx: Option<Ab01Sender>,
    exposed_sinks: Vec<ExposedSink>,
    sink_descriptors: Vec<SinkDescriptor>,
    contention: ContentionTracker,
    control_limiter: TokenBucket,
    sink_switch_limiter: TokenBucket,
    active_sink_slot: u8,
    ctrl_resp_buf: Vec<u8>,
}

enum PacketOutcome {
    Audio {
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        frame_count: u16,
        switched_to_os_id: Option<String>,
    },
    ControlResponded,
    IgnoredAccepted,
    ContentionDropped,
    Rejected,
}

impl ReceiverCoreState {
    fn new(config: &ReceiverStartConfig) -> Result<Self, EngineError> {
        let (ab01_rx, ab01_ctrl_tx) = if config.wire_format == WireFormat::Ab01 {
            let psk = config.psk.clone().ok_or(EngineError::MissingKey)?;
            let rx_cfg = ReceiverConfig {
                max_clock_skew_sec: config.advanced.max_clock_skew_sec,
                max_sessions: usize::from(config.advanced.max_concurrent_senders).max(4),
                hkdf_rate_limit_per_sec: config.advanced.hkdf_rate_limit_per_sec,
                hkdf_burst: config.advanced.hkdf_rate_limit_per_sec,
                allowed_peer_ip: config.allowed_peer_ip.map(IpAddr::V4),
                pool_domain: config.pool_domain.clone(),
            };
            let ctrl_tx = Ab01Sender::new_with_domain(&psk, config.pool_domain.as_deref())?;
            let rx = Ab01Receiver::try_new(psk, rx_cfg)?;
            (Some(rx), Some(ctrl_tx))
        } else {
            (None, None)
        };

        let sink_descriptors: Vec<SinkDescriptor> = config
            .exposed_sinks
            .iter()
            .map(ExposedSink::to_descriptor)
            .collect();
        let initial_slot = default_sink_slot(&config.exposed_sinks);
        let switch_rate = config.advanced.sink_switch_rate_limit_per_sec;

        Ok(Self {
            wire_format: config.wire_format,
            allowed_peer_ip: config.allowed_peer_ip,
            stream_name: config.stream_name.clone(),
            ab01_rx,
            ab01_ctrl_tx,
            exposed_sinks: config.exposed_sinks.clone(),
            sink_descriptors,
            contention: ContentionTracker::new(
                config.advanced.contention_policy,
                config.advanced.max_concurrent_senders,
            ),
            control_limiter: TokenBucket::new(
                CONTROL_RESP_RATE_LIMIT_PER_SEC,
                CONTROL_RESP_RATE_LIMIT_PER_SEC,
            ),
            sink_switch_limiter: TokenBucket::new(switch_rate, switch_rate),
            active_sink_slot: initial_slot,
            ctrl_resp_buf: Vec::with_capacity(MAX_PAYLOAD_BYTES + 64),
        })
    }

    fn process_packet(
        &mut self,
        socket: &UdpSocket,
        pkt: &[u8],
        src: SocketAddr,
        now_unix_sec: u64,
        now_ms: u64,
        pcm_buf: &mut Vec<u8>,
    ) -> PacketOutcome {
        match self.wire_format {
            WireFormat::Ab01 => {
                let Some(rx) = self.ab01_rx.as_mut() else {
                    return PacketOutcome::Rejected;
                };
                let header =
                    match rx.open_packet(pkt, Some(src.ip()), now_unix_sec, now_ms, pcm_buf) {
                        Ok(h) => h,
                        Err(_) => {
                            // STRICTLY SILENT on any authentication/replay/framing/allowlist failure.
                            return PacketOutcome::Rejected;
                        }
                    };

                match header.packet_type {
                    PacketType::ListSinksReq => {
                        if self.control_limiter.allow(now_ms) {
                            if let Some(ctrl_tx) = self.ab01_ctrl_tx.as_mut() {
                                if ctrl_tx
                                    .seal_sink_list_resp(
                                        &self.sink_descriptors,
                                        now_unix_sec,
                                        &mut self.ctrl_resp_buf,
                                    )
                                    .is_ok()
                                {
                                    let _ = socket.send_to(&self.ctrl_resp_buf, src);
                                    return PacketOutcome::ControlResponded;
                                }
                            }
                        }
                        PacketOutcome::IgnoredAccepted
                    }
                    PacketType::PingReq => {
                        if self.control_limiter.allow(now_ms) {
                            if let Some(ctrl_tx) = self.ab01_ctrl_tx.as_mut() {
                                if ctrl_tx
                                    .seal_pong_resp(now_unix_sec, &mut self.ctrl_resp_buf)
                                    .is_ok()
                                {
                                    let _ = socket.send_to(&self.ctrl_resp_buf, src);
                                    return PacketOutcome::ControlResponded;
                                }
                            }
                        }
                        PacketOutcome::IgnoredAccepted
                    }
                    PacketType::Keepalive | PacketType::SinkListResp | PacketType::PongResp => {
                        PacketOutcome::IgnoredAccepted
                    }
                    PacketType::Audio | PacketType::TestTone => {
                        let sender_key = (src.ip(), header.session_id);
                        if !self.contention.evaluate(sender_key, now_ms) {
                            return PacketOutcome::ContentionDropped;
                        }

                        let mut switched_to_os_id = None;
                        if let Some(target_sink) =
                            resolve_exposed_sink(&self.exposed_sinks, header.sink_slot)
                        {
                            if target_sink.slot != self.active_sink_slot
                                && self.sink_switch_limiter.allow(now_ms)
                            {
                                self.active_sink_slot = target_sink.slot;
                                switched_to_os_id = Some(target_sink.os_id.clone());
                            }
                        }

                        PacketOutcome::Audio {
                            sample_rate: header.sample_rate,
                            channels: header.channels,
                            format: header.sample_format,
                            frame_count: header.frame_count,
                            switched_to_os_id,
                        }
                    }
                }
            }
            WireFormat::Vban => {
                if self.allowed_peer_ip.map(IpAddr::V4) != Some(src.ip()) {
                    return PacketOutcome::Rejected;
                }
                match VbanHeader::decode_packet(pkt) {
                    Ok((hdr, payload)) if hdr.stream_name == self.stream_name => {
                        let sender_key = (src.ip(), [0u8; 16]);
                        if !self.contention.evaluate(sender_key, now_ms) {
                            return PacketOutcome::ContentionDropped;
                        }
                        pcm_buf.clear();
                        pcm_buf.extend_from_slice(payload);
                        let format = match hdr.sample_format {
                            VbanSampleFormat::S16Le => SampleFormat::S16Le,
                            VbanSampleFormat::F32Le => {
                                sanitize_f32_bytes_le(pcm_buf);
                                SampleFormat::F32Le
                            }
                        };
                        PacketOutcome::Audio {
                            sample_rate: hdr.sample_rate,
                            channels: hdr.channels,
                            format,
                            frame_count: hdr.frame_count,
                            switched_to_os_id: None,
                        }
                    }
                    _ => PacketOutcome::Rejected,
                }
            }
        }
    }
}

/// Runs the fail-closed UDP receiver loop in push-sink mode (`VbanLoopbackSink`,
/// `PipeWirePlaybackSink`, `StdoutSink`, `NullSink`, or custom `AudioSink`).
pub fn run_receiver_with_sink<S: AudioSink>(
    config: ReceiverStartConfig,
    sink: &mut S,
    opts: RunSinkOptions,
) -> Result<CaptureReport, EngineError> {
    config.validate(false)?;
    let socket = UdpSocket::bind(SocketAddrV4::new(config.bind_ip, config.port))?;
    run_receiver_on_socket(config, socket, sink, opts)
}

/// Same as [`run_receiver_with_sink`] on a caller-bound `UdpSocket` (useful for
/// ephemeral-port integration tests).
pub fn run_receiver_on_socket<S: AudioSink>(
    config: ReceiverStartConfig,
    socket: UdpSocket,
    sink: &mut S,
    opts: RunSinkOptions,
) -> Result<CaptureReport, EngineError> {
    config.validate(true)?;
    socket.set_read_timeout(Some(Duration::from_millis(25)))?;

    let mut core = ReceiverCoreState::new(&config)?;
    let start = Instant::now();
    let deadline = opts.timeout.map(|d| start + d);

    let mut recv_buf = [0u8; 2048];
    let mut pcm_buf = Vec::with_capacity(MAX_PAYLOAD_BYTES);
    let mut hasher = Sha256::new();

    let mut accepted: u64 = 0;
    let mut rejected: u64 = 0;
    let mut contention_dropped: u64 = 0;
    let mut control_responses: u64 = 0;
    let mut frames: u64 = 0;

    loop {
        if let Some(exp) = opts.expect_packets {
            if accepted >= exp {
                break;
            }
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }
        if let Some(ref stop) = opts.stop_flag {
            if stop.load(Ordering::Acquire) {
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
            Err(err) => return Err(EngineError::Io(err)),
        };

        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        match core.process_packet(
            &socket,
            &recv_buf[..len],
            src,
            unix_now_sec(),
            now_ms,
            &mut pcm_buf,
        ) {
            PacketOutcome::Audio {
                sample_rate,
                channels,
                format,
                frame_count,
                switched_to_os_id,
            } => {
                if let Some(os_id) = switched_to_os_id {
                    sink.select_sink(&os_id)?;
                }
                accepted += 1;
                frames += u64::from(frame_count);
                if !pcm_buf.is_empty() {
                    hasher.update(&pcm_buf);
                    sink.write_pcm(sample_rate, channels, format, &pcm_buf)?;
                }
            }
            PacketOutcome::ControlResponded => {
                control_responses += 1;
            }
            PacketOutcome::IgnoredAccepted => {}
            PacketOutcome::ContentionDropped => {
                contention_dropped += 1;
            }
            PacketOutcome::Rejected => {
                rejected += 1;
            }
        }
    }

    Ok(CaptureReport {
        accepted,
        rejected,
        contention_dropped,
        control_responses,
        frames,
        sha256_pcm: hex::encode(hasher.finalize()),
    })
}

struct ReceiverSharedState {
    stop: AtomicBool,
    running: AtomicBool,
    accepted_packets: AtomicU64,
    rejected_packets: AtomicU64,
    contention_dropped: AtomicU64,
    control_responses: AtomicU64,
    received_frames: AtomicU64,
    active_sink_slot: AtomicU8,
    active_senders: AtomicU32,
    underruns: AtomicU64,
    overruns: AtomicU64,
    drift_ppm_x100: AtomicI32,
}

/// Real-time-safe audio pull handle paired with [`LiveReceiver`].
///
/// Pulls sanitized `f32` audio from the lock-free `rtrb` SPSC ring through
/// [`AdaptiveDriftResampler`] with **zero heap allocations**.
pub struct ReceiverPullHandle {
    consumer: SpscAudioConsumer,
    resampler: AdaptiveDriftResampler,
    channels: usize,
    shared: Arc<ReceiverSharedState>,
}

impl ReceiverPullHandle {
    /// Pulls interleaved `f32` frames into `out` through [`AdaptiveDriftResampler`]
    /// with zero heap allocations.
    ///
    /// On underrun, zero-fills remaining samples in `out`, increments the underrun counter,
    /// and returns the number of valid frames produced.
    pub fn pull_interleaved(&mut self, out: &mut [f32]) -> usize {
        let requested_frames = out.len() / self.channels;
        if requested_frames == 0 {
            return 0;
        }
        let fill = self.consumer.available_frames();
        self.resampler.update_control(fill);
        let ppm_x100 = (self.resampler.trim_ppm() * 100.0).round() as i32;
        self.shared
            .drift_ppm_x100
            .store(ppm_x100, Ordering::Relaxed);

        let produced = self
            .resampler
            .process_from_source(out, self.channels, |frame| {
                self.consumer.pop_single_frame(frame)
            });

        if produced < requested_frames {
            self.shared.underruns.fetch_add(1, Ordering::Relaxed);
        }
        produced
    }

    /// Number of complete frames currently buffered in the SPSC ring.
    pub fn available_frames(&self) -> usize {
        self.consumer.available_frames()
    }

    /// Active receiver sink slot (`0` if none configured, otherwise `1..=255`).
    pub fn active_sink_slot(&self) -> u8 {
        self.shared.active_sink_slot.load(Ordering::Acquire)
    }

    /// Current adaptive PI clock-drift trim in parts per million.
    pub fn drift_ppm(&self) -> f64 {
        self.resampler.trim_ppm()
    }

    /// Resets the adaptive drift resampler phase and integrator without allocating.
    pub fn reset_resampler(&mut self) {
        self.resampler.reset();
    }
}

/// Live background UDP receiver writing authenticated sanitized `f32` audio into a
/// lock-free SPSC ring (consumed via [`ReceiverPullHandle`]).
pub struct LiveReceiver {
    local_addr: SocketAddrV4,
    shared: Arc<ReceiverSharedState>,
    handle: Option<JoinHandle<()>>,
}

impl LiveReceiver {
    /// Validates `config`, binds the UDP socket, and spawns the background receiver thread.
    ///
    /// `config.port == 0` binds an OS-assigned ephemeral port (retrievable via [`Self::local_addr`]).
    pub fn start(config: ReceiverStartConfig) -> Result<(Self, ReceiverPullHandle), EngineError> {
        config.validate(true)?;
        let socket = UdpSocket::bind(SocketAddrV4::new(config.bind_ip, config.port))?;
        socket.set_read_timeout(Some(Duration::from_millis(20)))?;
        let local_addr = match socket.local_addr()? {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => {
                return Err(EngineError::AudioBackend(
                    "unexpected IPv6 socket on IPv4 bind".to_string(),
                ))
            }
        };

        let core = ReceiverCoreState::new(&config)?;
        let initial_slot = core.active_sink_slot;
        let (producer, consumer) = spsc_audio_ring(
            config.advanced.ring_capacity_frames,
            usize::from(config.channels),
        );

        let target_fill = ((u64::from(config.sample_rate)
            * u64::from(config.advanced.target_latency_ms))
            / 1000) as usize;
        let clamped_target = target_fill.clamp(
            usize::from(config.advanced.frame_count),
            (producer.capacity_frames() / 2).max(1),
        );
        let drift_cfg = DriftConfig {
            enabled: config.advanced.drift_compensation == DriftMode::Auto,
            target_fill_frames: clamped_target,
            max_trim_ppm: f64::from(config.advanced.max_drift_ppm),
            ..DriftConfig::default()
        };
        let resampler = AdaptiveDriftResampler::new(drift_cfg);

        let shared = Arc::new(ReceiverSharedState {
            stop: AtomicBool::new(false),
            running: AtomicBool::new(true),
            accepted_packets: AtomicU64::new(0),
            rejected_packets: AtomicU64::new(0),
            contention_dropped: AtomicU64::new(0),
            control_responses: AtomicU64::new(0),
            received_frames: AtomicU64::new(0),
            active_sink_slot: AtomicU8::new(initial_slot),
            active_senders: AtomicU32::new(0),
            underruns: AtomicU64::new(0),
            overruns: AtomicU64::new(0),
            drift_ppm_x100: AtomicI32::new(0),
        });

        let thread_shared = Arc::clone(&shared);
        let expected_channels = usize::from(config.channels);
        let handle = thread::Builder::new()
            .name("audiobridge-receiver".to_string())
            .spawn(move || {
                receiver_thread_loop(socket, core, producer, thread_shared, expected_channels);
            })?;

        let pull_handle = ReceiverPullHandle {
            consumer,
            resampler,
            channels: usize::from(config.channels),
            shared: Arc::clone(&shared),
        };

        Ok((
            Self {
                local_addr,
                shared,
                handle: Some(handle),
            },
            pull_handle,
        ))
    }

    /// Returns the bound local IPv4 address and UDP port.
    pub const fn local_addr(&self) -> SocketAddrV4 {
        self.local_addr
    }

    /// Returns a snapshot of live receiver telemetry.
    pub fn stats(&self) -> ReceiverStats {
        ReceiverStats {
            accepted_packets: self.shared.accepted_packets.load(Ordering::Relaxed),
            rejected_packets: self.shared.rejected_packets.load(Ordering::Relaxed),
            contention_dropped: self.shared.contention_dropped.load(Ordering::Relaxed),
            control_responses: self.shared.control_responses.load(Ordering::Relaxed),
            received_frames: self.shared.received_frames.load(Ordering::Relaxed),
            active_sink_slot: self.shared.active_sink_slot.load(Ordering::Acquire),
            active_senders: self.shared.active_senders.load(Ordering::Relaxed),
            underruns: self.shared.underruns.load(Ordering::Relaxed),
            overruns: self.shared.overruns.load(Ordering::Relaxed),
            drift_ppm_x100: self.shared.drift_ppm_x100.load(Ordering::Relaxed),
            is_running: self.shared.running.load(Ordering::Acquire),
        }
    }

    /// Cleanly stops and joins the receiver network thread.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LiveReceiver {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn receiver_thread_loop(
    socket: UdpSocket,
    mut core: ReceiverCoreState,
    mut producer: SpscAudioProducer,
    shared: Arc<ReceiverSharedState>,
    expected_channels: usize,
) {
    let start = Instant::now();
    let mut recv_buf = [0u8; 2048];
    let mut pcm_buf = Vec::with_capacity(MAX_PAYLOAD_BYTES);
    let mut f32_scratch = Vec::with_capacity(MAX_PAYLOAD_BYTES / 2);
    let mut last_dropped_frames = 0u64;

    while !shared.stop.load(Ordering::Acquire) {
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
                let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                shared
                    .active_senders
                    .store(core.contention.active_count(now_ms), Ordering::Relaxed);
                continue;
            }
            Err(_) => break,
        };

        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        match core.process_packet(
            &socket,
            &recv_buf[..len],
            src,
            unix_now_sec(),
            now_ms,
            &mut pcm_buf,
        ) {
            PacketOutcome::Audio {
                channels,
                format,
                frame_count,
                ..
            } => {
                shared.accepted_packets.fetch_add(1, Ordering::Relaxed);
                shared
                    .received_frames
                    .fetch_add(u64::from(frame_count), Ordering::Relaxed);
                shared
                    .active_sink_slot
                    .store(core.active_sink_slot, Ordering::Release);
                shared
                    .active_senders
                    .store(core.contention.active_count(now_ms), Ordering::Relaxed);

                if usize::from(channels) == expected_channels && !pcm_buf.is_empty() {
                    let converted = match format {
                        SampleFormat::S16Le => {
                            s16le_to_f32_interleaved(&pcm_buf, &mut f32_scratch).is_ok()
                        }
                        SampleFormat::F32Le => {
                            f32_scratch.clear();
                            for &chunk in pcm_buf.as_chunks::<4>().0 {
                                let raw = f32::from_le_bytes(chunk);
                                f32_scratch.push(sanitize_f32_sample(raw));
                            }
                            true
                        }
                        SampleFormat::Control => false,
                    };
                    if converted {
                        producer.push_interleaved(&f32_scratch);
                        let now_dropped = producer.dropped_frames();
                        if now_dropped > last_dropped_frames {
                            shared.overruns.fetch_add(1, Ordering::Relaxed);
                            last_dropped_frames = now_dropped;
                        }
                    }
                }
            }
            PacketOutcome::ControlResponded => {
                shared.control_responses.fetch_add(1, Ordering::Relaxed);
            }
            PacketOutcome::IgnoredAccepted => {}
            PacketOutcome::ContentionDropped => {
                shared.contention_dropped.fetch_add(1, Ordering::Relaxed);
                shared
                    .active_senders
                    .store(core.contention.active_count(now_ms), Ordering::Relaxed);
            }
            PacketOutcome::Rejected => {
                shared.rejected_packets.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    shared.running.store(false, Ordering::Release);
}
