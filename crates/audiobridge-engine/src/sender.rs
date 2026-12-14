//! Live lock-free, zero-allocation UDP audio sender with live target hot-switching,
//! atomic gain/mute slewing, and CLI bounded send / test-tone helpers.

use crate::error::EngineError;
use crate::spsc::{spsc_audio_ring, SpscAudioConsumer, SpscAudioProducer};
use crate::traits::AudioSource;
use crate::unix_now_sec;
use audiobridge_core::crypto::{validate_pool_domain, Ab01Sender, Psk};
use audiobridge_core::dsp::{
    f32_to_s16le_interleaved, generate_test_tone_s16le, sanitize_f32_sample, GainSlewer,
};
use audiobridge_core::pipewire::validate_stream_name;
use audiobridge_core::protocol::{
    is_allowed_channels, is_allowed_sample_rate, PacketType, SampleFormat, FLAG_MUTED,
    MAX_AUDIO_FRAMES, MAX_PACKET_BYTES, MAX_PAYLOAD_BYTES,
};
use audiobridge_core::transport::{validate_transport_policy, TransportProfile, WireFormat};
use audiobridge_core::vban::{
    sample_rate_to_vban_index, VbanSampleFormat, VBAN_HEADER_BYTES, VBAN_MAGIC, VBAN_MAX_FRAMES,
    VBAN_MAX_PAYLOAD_BYTES,
};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Validated destination and transport policy for a live or bounded sender.
#[derive(Clone, Debug)]
pub struct RouteTarget {
    pub profile: TransportProfile,
    pub wire_format: WireFormat,
    pub peer_ip: Ipv4Addr,
    pub port: u16,
    pub bind_ip: Option<Ipv4Addr>,
    pub psk: Option<Psk>,
    pub pool_domain: Option<String>,
    pub stream_name: String,
    pub sink_slot: u8,
}

impl RouteTarget {
    /// Validates transport security policy, port, stream name, and optional pool domain.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.port == 0 {
            return Err(EngineError::InvalidPort(self.port));
        }
        validate_stream_name(&self.stream_name)
            .map_err(|e| EngineError::InvalidStreamName(e.to_string()))?;
        if let Some(ref domain) = self.pool_domain {
            validate_pool_domain(domain)?;
        }
        validate_transport_policy(
            self.profile,
            Some(self.wire_format),
            self.bind_ip,
            Some(self.peer_ip),
            false,
            self.psk.is_some(),
        )?;
        if self.wire_format == WireFormat::Ab01 && self.psk.is_none() {
            return Err(EngineError::MissingKey);
        }
        Ok(())
    }
}

/// Configuration for [`LiveSender::start`].
#[derive(Clone, Debug)]
pub struct SenderConfig {
    pub target: RouteTarget,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_count: u16,
    pub ring_capacity_frames: usize,
}

/// Runtime telemetry snapshot for [`LiveSender`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderStats {
    pub packets_sent: u64,
    pub send_errors: u64,
    pub dropped_frames: u64,
    pub active_sink_slot: u8,
    pub is_running: bool,
}

struct SenderSharedState {
    stop: AtomicBool,
    running: AtomicBool,
    gain_bits: AtomicU32,
    muted: AtomicBool,
    active_sink_slot: AtomicU8,
    packets_sent: AtomicU64,
    send_errors: AtomicU64,
    dropped_frames: Arc<AtomicU64>,
    has_pending_target: AtomicBool,
    pending_target: Mutex<Option<RouteTarget>>,
}

/// Real-time-safe audio push handle paired with [`LiveSender`].
///
/// Designed to be owned by the audio capture callback (CoreAudio / PipeWire / cpal).
pub struct SenderPushHandle {
    producer: SpscAudioProducer,
}

impl SenderPushHandle {
    /// Pushes interleaved `f32` frames into the lock-free SPSC ring and wakes the sender
    /// thread when a full packet quantum is queued.
    #[inline]
    pub fn push_interleaved(&mut self, samples: &[f32]) -> usize {
        self.producer.push_interleaved(samples)
    }

    /// Interleaves planar stereo `left`/`right` buffers directly into the lock-free SPSC ring
    /// with zero heap allocations.
    #[inline]
    pub fn push_planar_stereo(&mut self, left: &[f32], right: &[f32]) -> usize {
        self.producer.push_planar_stereo(left, right)
    }

    /// Total frames dropped due to ring overrun.
    pub fn dropped_frames(&self) -> u64 {
        self.producer.dropped_frames()
    }

    /// Approximate frames currently queued in the ring.
    pub fn available_frames(&self) -> usize {
        self.producer.available_frames()
    }

    /// Ring capacity in whole frames.
    pub const fn capacity_frames(&self) -> usize {
        self.producer.capacity_frames()
    }
}

/// Live UDP sender running on a dedicated network thread with lock-free SPSC audio input,
/// zero-allocation `AeadInPlace` sealing, smooth gain slewing, and instant target hot-switching.
pub struct LiveSender {
    shared: Arc<SenderSharedState>,
    handle: Option<JoinHandle<()>>,
    sample_rate: u32,
    channels: u8,
    frame_count: u16,
}

fn validate_audio_params(
    wire_format: WireFormat,
    sample_rate: u32,
    channels: u8,
    frame_count: u16,
) -> Result<(), EngineError> {
    if !is_allowed_sample_rate(sample_rate) {
        return Err(EngineError::UnsupportedSampleRate(sample_rate));
    }
    if !is_allowed_channels(channels) {
        return Err(EngineError::UnsupportedChannels(channels));
    }
    let frame_bytes = usize::from(channels) * SampleFormat::S16Le.bytes_per_sample();
    let max_frames = match wire_format {
        WireFormat::Ab01 => MAX_AUDIO_FRAMES.min((MAX_PAYLOAD_BYTES / frame_bytes) as u16),
        WireFormat::Vban => VBAN_MAX_FRAMES.min((VBAN_MAX_PAYLOAD_BYTES / frame_bytes) as u16),
    };
    if frame_count == 0 || frame_count > max_frames {
        return Err(EngineError::InvalidFrameCount(frame_count));
    }
    Ok(())
}

fn encode_vban_into_array(
    sample_rate: u32,
    channels: u8,
    frame_count: u16,
    stream_name_padded: &[u8; 16],
    nu_frame: u32,
    pcm: &[u8],
    out: &mut [u8; MAX_PACKET_BYTES],
) -> Result<usize, EngineError> {
    let sr_idx = sample_rate_to_vban_index(sample_rate)?;
    let total_len = VBAN_HEADER_BYTES + pcm.len();
    if total_len > MAX_PACKET_BYTES || frame_count == 0 || frame_count > VBAN_MAX_FRAMES {
        return Err(EngineError::InvalidFrameCount(frame_count));
    }
    out[0..4].copy_from_slice(&VBAN_MAGIC);
    out[4] = sr_idx;
    out[5] = (frame_count - 1) as u8;
    out[6] = channels - 1;
    out[7] = VbanSampleFormat::S16Le as u8;
    out[8..24].copy_from_slice(stream_name_padded);
    out[24..28].copy_from_slice(&nu_frame.to_le_bytes());
    out[VBAN_HEADER_BYTES..total_len].copy_from_slice(pcm);
    Ok(total_len)
}

fn pad_stream_name(name: &str) -> [u8; 16] {
    let mut padded = [0u8; 16];
    let bytes = name.as_bytes();
    let len = bytes.len().min(16);
    padded[..len].copy_from_slice(&bytes[..len]);
    padded
}

struct ActiveSenderTransport {
    wire_format: WireFormat,
    socket: UdpSocket,
    bind_ip: Option<Ipv4Addr>,
    dest: SocketAddrV4,
    ab01: Option<Ab01Sender>,
    stream_name_padded: [u8; 16],
    vban_nu_frame: u32,
}

impl ActiveSenderTransport {
    fn from_target(target: &RouteTarget) -> Result<Self, EngineError> {
        let bind_addr = SocketAddrV4::new(target.bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), 0);
        let socket = UdpSocket::bind(bind_addr)?;
        let ab01 = if target.wire_format == WireFormat::Ab01 {
            let psk = target.psk.as_ref().ok_or(EngineError::MissingKey)?;
            Some(Ab01Sender::new_with_domain(
                psk,
                target.pool_domain.as_deref(),
            )?)
        } else {
            None
        };
        Ok(Self {
            wire_format: target.wire_format,
            socket,
            bind_ip: target.bind_ip,
            dest: SocketAddrV4::new(target.peer_ip, target.port),
            ab01,
            stream_name_padded: pad_stream_name(&target.stream_name),
            vban_nu_frame: 0,
        })
    }

    fn apply_hot_switch(&mut self, target: &RouteTarget) -> Result<(), EngineError> {
        if target.bind_ip != self.bind_ip {
            let bind_addr = SocketAddrV4::new(target.bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED), 0);
            self.socket = UdpSocket::bind(bind_addr)?;
            self.bind_ip = target.bind_ip;
        }
        self.dest = SocketAddrV4::new(target.peer_ip, target.port);
        self.wire_format = target.wire_format;
        self.stream_name_padded = pad_stream_name(&target.stream_name);
        self.ab01 = if target.wire_format == WireFormat::Ab01 {
            let psk = target.psk.as_ref().ok_or(EngineError::MissingKey)?;
            Some(Ab01Sender::new_with_domain(
                psk,
                target.pool_domain.as_deref(),
            )?)
        } else {
            None
        };
        Ok(())
    }
}

impl LiveSender {
    /// Validates `config`, binds the UDP socket, and starts the live sender thread.
    pub fn start(config: SenderConfig) -> Result<(Self, SenderPushHandle), EngineError> {
        config.target.validate()?;
        validate_audio_params(
            config.target.wire_format,
            config.sample_rate,
            config.channels,
            config.frame_count,
        )?;

        let transport = ActiveSenderTransport::from_target(&config.target)?;
        let (mut producer, consumer) =
            spsc_audio_ring(config.ring_capacity_frames, usize::from(config.channels));
        producer.set_wake_quantum_frames(usize::from(config.frame_count));

        let shared = Arc::new(SenderSharedState {
            stop: AtomicBool::new(false),
            running: AtomicBool::new(true),
            gain_bits: AtomicU32::new(1.0_f32.to_bits()),
            muted: AtomicBool::new(false),
            active_sink_slot: AtomicU8::new(config.target.sink_slot),
            packets_sent: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            dropped_frames: producer.dropped_frames_counter(),
            has_pending_target: AtomicBool::new(false),
            pending_target: Mutex::new(None),
        });

        let thread_shared = Arc::clone(&shared);
        let sample_rate = config.sample_rate;
        let channels = config.channels;
        let frame_count = config.frame_count;

        let handle = thread::Builder::new()
            .name("audiobridge-sender".to_string())
            .spawn(move || {
                sender_thread_loop(
                    consumer,
                    transport,
                    thread_shared,
                    sample_rate,
                    channels,
                    frame_count,
                );
            })?;

        producer.set_consumer_thread(handle.thread().clone());

        Ok((
            Self {
                shared,
                handle: Some(handle),
                sample_rate,
                channels,
                frame_count,
            },
            SenderPushHandle { producer },
        ))
    }

    /// Validates `new_target` and atomically schedules it for the very next packet
    /// (< 10 ms hot-switch with zero CoreAudio/PipeWire restart).
    pub fn switch_target(&self, new_target: RouteTarget) -> Result<(), EngineError> {
        new_target.validate()?;
        validate_audio_params(
            new_target.wire_format,
            self.sample_rate,
            self.channels,
            self.frame_count,
        )?;

        let new_slot = new_target.sink_slot;
        {
            let mut slot = self
                .shared
                .pending_target
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *slot = Some(new_target);
        }
        self.shared
            .active_sink_slot
            .store(new_slot, Ordering::Release);
        self.shared
            .has_pending_target
            .store(true, Ordering::Release);
        if let Some(ref handle) = self.handle {
            handle.thread().unpark();
        }
        Ok(())
    }

    /// Instantly updates the target `sink_slot` in outgoing `AB01` headers (lock-free).
    #[inline]
    pub fn set_sink_slot(&self, sink_slot: u8) {
        self.shared
            .active_sink_slot
            .store(sink_slot, Ordering::Release);
    }

    /// Sets smooth linear gain target in `[0.0, 1.0]` (sanitized, lock-free).
    #[inline]
    pub fn set_gain(&self, gain: f32) {
        let clean = sanitize_f32_sample(gain).max(0.0);
        self.shared
            .gain_bits
            .store(clean.to_bits(), Ordering::Release);
    }

    /// Enables or disables smooth mute (lock-free).
    #[inline]
    pub fn set_muted(&self, muted: bool) {
        self.shared.muted.store(muted, Ordering::Release);
    }

    /// Returns a consistent snapshot of sender telemetry.
    pub fn stats(&self) -> SenderStats {
        SenderStats {
            packets_sent: self.shared.packets_sent.load(Ordering::Relaxed),
            send_errors: self.shared.send_errors.load(Ordering::Relaxed),
            dropped_frames: self.shared.dropped_frames.load(Ordering::Relaxed),
            active_sink_slot: self.shared.active_sink_slot.load(Ordering::Acquire),
            is_running: self.shared.running.load(Ordering::Acquire),
        }
    }

    /// Cleanly stops, unparks, and joins the sender network thread.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

impl Drop for LiveSender {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn sender_thread_loop(
    mut consumer: SpscAudioConsumer,
    mut transport: ActiveSenderTransport,
    shared: Arc<SenderSharedState>,
    sample_rate: u32,
    channels: u8,
    frame_count: u16,
) {
    let ch = usize::from(channels);
    let quantum_frames = usize::from(frame_count);
    let mut f32_buf = vec![0.0_f32; quantum_frames * ch];
    let mut s16_buf = Vec::with_capacity(quantum_frames * ch * 2);
    let mut wire_array = [0u8; MAX_PACKET_BYTES];
    let mut slewer = GainSlewer::new(1.0, sample_rate, 10.0);

    while !shared.stop.load(Ordering::Acquire) {
        if shared.has_pending_target.swap(false, Ordering::AcqRel) {
            let next_target = shared
                .pending_target
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(target) = next_target {
                if transport.apply_hot_switch(&target).is_err() {
                    shared.send_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        if consumer.available_frames() < quantum_frames {
            thread::park_timeout(Duration::from_millis(2));
            continue;
        }

        let popped = consumer.pop_interleaved(&mut f32_buf);
        if popped < quantum_frames {
            continue;
        }

        let muted = shared.muted.load(Ordering::Relaxed);
        let gain = f32::from_bits(shared.gain_bits.load(Ordering::Relaxed));
        slewer.set_target(if muted { 0.0 } else { gain });
        slewer.apply_interleaved(&mut f32_buf, ch);
        f32_to_s16le_interleaved(&f32_buf, &mut s16_buf);

        let sink_slot = shared.active_sink_slot.load(Ordering::Acquire);
        let flags = if muted && slewer.current() == 0.0 {
            FLAG_MUTED
        } else {
            0
        };

        let pkt_len_result = match transport.wire_format {
            WireFormat::Ab01 => {
                if let Some(ref mut ab01) = transport.ab01 {
                    ab01.seal_into_array(
                        PacketType::Audio,
                        SampleFormat::S16Le,
                        channels,
                        sample_rate,
                        frame_count,
                        flags,
                        sink_slot,
                        unix_now_sec(),
                        &s16_buf,
                        &mut wire_array,
                    )
                    .map(|(_, len)| len)
                    .map_err(EngineError::from)
                } else {
                    Err(EngineError::MissingKey)
                }
            }
            WireFormat::Vban => {
                let res = encode_vban_into_array(
                    sample_rate,
                    channels,
                    frame_count,
                    &transport.stream_name_padded,
                    transport.vban_nu_frame,
                    &s16_buf,
                    &mut wire_array,
                );
                transport.vban_nu_frame = transport.vban_nu_frame.wrapping_add(1);
                res
            }
        };

        match pkt_len_result {
            Ok(pkt_len) => {
                if transport
                    .socket
                    .send_to(&wire_array[..pkt_len], transport.dest)
                    .is_ok()
                {
                    shared.packets_sent.fetch_add(1, Ordering::Relaxed);
                } else {
                    shared.send_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {
                shared.send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    shared.running.store(false, Ordering::Release);
}

/// Parameters for bounded/CLI packet transmission via [`send_pcm_packets`] and [`send_test_tone`].
#[derive(Clone, Debug)]
pub struct PcmSendOptions {
    pub target: RouteTarget,
    pub packet_type: PacketType,
    pub sample_rate: u32,
    pub channels: u8,
    pub frame_count: u16,
    pub max_packets: Option<u64>,
    pub pace_ms: Option<u64>,
}

/// Reads S16LE PCM chunks from `source`, encrypts/frames them, and sends over UDP.
/// Returns the total number of packets transmitted.
pub fn send_pcm_packets<S: AudioSource>(
    source: &mut S,
    opts: &PcmSendOptions,
) -> Result<u64, EngineError> {
    opts.target.validate()?;
    validate_audio_params(
        opts.target.wire_format,
        opts.sample_rate,
        opts.channels,
        opts.frame_count,
    )?;

    let mut transport = ActiveSenderTransport::from_target(&opts.target)?;
    let frame_bytes = usize::from(opts.channels) * SampleFormat::S16Le.bytes_per_sample();
    let chunk_bytes = usize::from(opts.frame_count) * frame_bytes;
    let mut pcm_buf = vec![0u8; chunk_bytes];
    let mut wire_array = [0u8; MAX_PACKET_BYTES];
    let mut sent: u64 = 0;

    loop {
        if let Some(limit) = opts.max_packets {
            if sent >= limit {
                break;
            }
        }

        let mut filled = 0;
        while filled < chunk_bytes {
            let n = source.read_pcm(&mut pcm_buf[filled..])?;
            if n == 0 {
                return Ok(sent);
            }
            filled += n;
        }

        let pkt_len = match transport.wire_format {
            WireFormat::Ab01 => {
                let ab01 = transport.ab01.as_mut().ok_or(EngineError::MissingKey)?;
                let (_, len) = ab01.seal_into_array(
                    opts.packet_type,
                    SampleFormat::S16Le,
                    opts.channels,
                    opts.sample_rate,
                    opts.frame_count,
                    0,
                    opts.target.sink_slot,
                    unix_now_sec(),
                    &pcm_buf,
                    &mut wire_array,
                )?;
                len
            }
            WireFormat::Vban => {
                let len = encode_vban_into_array(
                    opts.sample_rate,
                    opts.channels,
                    opts.frame_count,
                    &transport.stream_name_padded,
                    transport.vban_nu_frame,
                    &pcm_buf,
                    &mut wire_array,
                )?;
                transport.vban_nu_frame = transport.vban_nu_frame.wrapping_add(1);
                len
            }
        };

        transport
            .socket
            .send_to(&wire_array[..pkt_len], transport.dest)?;
        sent += 1;

        if let Some(ms) = opts.pace_ms {
            if ms > 0 {
                thread::sleep(Duration::from_millis(ms));
            }
        }
    }

    Ok(sent)
}

/// Generates a gentle A-major triad test tone and transmits it with pacing.
/// Returns the total number of packets transmitted.
pub fn send_test_tone(
    opts: &PcmSendOptions,
    duration_ms: u32,
    amplitude: f32,
) -> Result<u64, EngineError> {
    opts.target.validate()?;
    validate_audio_params(
        opts.target.wire_format,
        opts.sample_rate,
        opts.channels,
        opts.frame_count,
    )?;

    let mut transport = ActiveSenderTransport::from_target(&opts.target)?;
    let frame_bytes = usize::from(opts.channels) * SampleFormat::S16Le.bytes_per_sample();
    let chunk_bytes = usize::from(opts.frame_count) * frame_bytes;

    let target_packets = opts.max_packets.unwrap_or_else(|| {
        let total_frames = (u64::from(opts.sample_rate) * u64::from(duration_ms)) / 1000;
        total_frames.div_ceil(u64::from(opts.frame_count)).max(1)
    });
    let needed_frames = target_packets.saturating_mul(u64::from(opts.frame_count));
    let needed_ms = ((needed_frames * 1000) / u64::from(opts.sample_rate)).max(1) as u32;
    let gen_ms = duration_ms.max(needed_ms.saturating_add(20));
    let tone = generate_test_tone_s16le(opts.sample_rate, opts.channels, gen_ms, amplitude);

    let pace = match opts.pace_ms {
        Some(ms) => Duration::from_millis(ms),
        None if opts.max_packets.is_some() => Duration::from_millis(1),
        None => Duration::from_micros(
            (u64::from(opts.frame_count) * 1_000_000) / u64::from(opts.sample_rate),
        ),
    };

    let mut wire_array = [0u8; MAX_PACKET_BYTES];
    let mut padded = vec![0u8; chunk_bytes];
    let mut offset = 0usize;
    let mut sent: u64 = 0;

    for idx in 0..target_packets {
        let chunk: &[u8] = if offset + chunk_bytes <= tone.len() {
            let slice = &tone[offset..offset + chunk_bytes];
            offset += chunk_bytes;
            slice
        } else {
            if !tone.is_empty() {
                for (i, b) in padded.iter_mut().enumerate() {
                    *b = tone[(offset + i) % tone.len()];
                }
                offset = (offset + chunk_bytes) % tone.len();
            } else {
                padded.fill(0);
            }
            &padded
        };

        let pkt_len = match transport.wire_format {
            WireFormat::Ab01 => {
                let ab01 = transport.ab01.as_mut().ok_or(EngineError::MissingKey)?;
                let (_, len) = ab01.seal_into_array(
                    opts.packet_type,
                    SampleFormat::S16Le,
                    opts.channels,
                    opts.sample_rate,
                    opts.frame_count,
                    0,
                    opts.target.sink_slot,
                    unix_now_sec(),
                    chunk,
                    &mut wire_array,
                )?;
                len
            }
            WireFormat::Vban => {
                let len = encode_vban_into_array(
                    opts.sample_rate,
                    opts.channels,
                    opts.frame_count,
                    &transport.stream_name_padded,
                    transport.vban_nu_frame,
                    chunk,
                    &mut wire_array,
                )?;
                transport.vban_nu_frame = transport.vban_nu_frame.wrapping_add(1);
                len
            }
        };

        transport
            .socket
            .send_to(&wire_array[..pkt_len], transport.dest)?;
        sent += 1;

        if idx + 1 < target_packets && !pace.is_zero() {
            thread::sleep(pace);
        }
    }

    Ok(sent)
}
