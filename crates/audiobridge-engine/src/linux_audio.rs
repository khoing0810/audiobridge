//! Zero-C-dependency Linux PipeWire backends (`pactl` sink enumeration, `pw-cat`
//! playback/capture with hot-retargeting, and `127.0.0.1`-only VBAN loopback bridge).

use crate::error::EngineError;
use crate::traits::{AudioSink, AudioSource, ExposedSink, SinkEnumerator};
use audiobridge_core::dsp::f32_to_s16le_interleaved;
use audiobridge_core::pipewire::{validate_pipewire_ident, validate_stream_name};
use audiobridge_core::protocol::{
    is_allowed_sample_rate, SampleFormat, DEFAULT_SAMPLE_RATE, MAX_SINK_NAME_LEN,
};
use audiobridge_core::vban::{
    sample_rate_to_vban_index, VbanSampleFormat, VBAN_HEADER_BYTES, VBAN_MAGIC, VBAN_MAX_FRAMES,
    VBAN_MAX_PACKET_BYTES, VBAN_MAX_PAYLOAD_BYTES,
};
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[derive(Debug, Deserialize)]
struct PactlSinkRecord {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    sample_specification: Option<String>,
    #[serde(default)]
    sample_rate: Option<u32>,
}

fn parse_sample_rate_from_spec(spec: Option<&str>, explicit_rate: Option<u32>) -> u32 {
    if let Some(rate) = explicit_rate {
        if is_allowed_sample_rate(rate) {
            return rate;
        }
    }
    if let Some(spec_str) = spec {
        for token in spec_str.split_whitespace() {
            if let Some(prefix) = token
                .strip_suffix("Hz")
                .or_else(|| token.strip_suffix("hz"))
                .or_else(|| token.strip_suffix("HZ"))
            {
                if let Ok(rate) = prefix.parse::<u32>() {
                    if is_allowed_sample_rate(rate) {
                        return rate;
                    }
                }
            }
        }
    }
    DEFAULT_SAMPLE_RATE
}

/// Pure parser for `pactl -f json list sinks` output + optional `pactl get-default-sink` ID.
///
/// Unit-testable on both macOS and Linux.
pub fn parse_pactl_sinks_json(
    json: &str,
    default_os_id: Option<&str>,
) -> Result<Vec<ExposedSink>, EngineError> {
    let records: Vec<PactlSinkRecord> = serde_json::from_str(json)?;
    let default_trimmed = default_os_id.map(str::trim).filter(|s| !s.is_empty());

    let mut sinks = Vec::with_capacity(records.len().min(usize::from(u8::MAX)));
    for record in records {
        if sinks.len() >= usize::from(u8::MAX) {
            break;
        }
        let os_id = record.name.trim().to_string();
        if os_id.is_empty() {
            continue;
        }
        let raw_name = record
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&os_id);
        let clean_name: String = raw_name
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_SINK_NAME_LEN)
            .collect();
        let name = if clean_name.trim().is_empty() {
            os_id.chars().take(MAX_SINK_NAME_LEN).collect()
        } else {
            clean_name
        };

        let sample_rate =
            parse_sample_rate_from_spec(record.sample_specification.as_deref(), record.sample_rate);
        let is_default = default_trimmed.is_some_and(|d| d == os_id);
        let slot = (sinks.len() + 1) as u8;

        sinks.push(ExposedSink {
            slot,
            os_id,
            name,
            sample_rate,
            is_default,
        });
    }

    if !sinks.is_empty() && !sinks.iter().any(|s| s.is_default) {
        sinks[0].is_default = true;
    }

    Ok(sinks)
}

/// Linux PipeWire/PulseAudio sink enumerator backed by `pactl -f json list sinks`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxSinkEnumerator;

impl SinkEnumerator for LinuxSinkEnumerator {
    fn enumerate_sinks(&self) -> Result<Vec<ExposedSink>, EngineError> {
        let output = Command::new("pactl")
            .args(["-f", "json", "list", "sinks"])
            .output()?;
        if !output.status.success() {
            return Err(EngineError::CommandFailed {
                command: "pactl -f json list sinks".to_string(),
                details: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let json = String::from_utf8_lossy(&output.stdout);

        let default_os_id = Command::new("pactl")
            .arg("get-default-sink")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

        parse_pactl_sinks_json(&json, default_os_id.as_deref())
    }
}

/// Forwards decrypted PCM as 28-byte VBAN packets strictly over `127.0.0.1:<port>`
/// into PipeWire's `libpipewire-module-vban-recv` loopback module.
///
/// Zero heap allocations per packet after initialization.
pub struct VbanLoopbackSink {
    socket: UdpSocket,
    dest: SocketAddrV4,
    stream_name_padded: [u8; 16],
    nu_frame: u32,
    pkt_buf: [u8; VBAN_MAX_PACKET_BYTES],
}

impl VbanLoopbackSink {
    /// Creates a loopback-only VBAN forwarder bound to `127.0.0.1:0` targeting `127.0.0.1:<port>`.
    pub fn new(port: u16, stream_name: String) -> Result<Self, EngineError> {
        if port == 0 {
            return Err(EngineError::InvalidPort(port));
        }
        validate_stream_name(&stream_name)
            .map_err(|e| EngineError::InvalidStreamName(e.to_string()))?;

        let mut stream_name_padded = [0u8; 16];
        let name_bytes = stream_name.as_bytes();
        stream_name_padded[..name_bytes.len()].copy_from_slice(name_bytes);

        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let dest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        Ok(Self {
            socket,
            dest,
            stream_name_padded,
            nu_frame: 0,
            pkt_buf: [0u8; VBAN_MAX_PACKET_BYTES],
        })
    }

    /// Returns the loopback destination address (`127.0.0.1:<port>`).
    pub const fn dest(&self) -> SocketAddrV4 {
        self.dest
    }
}

impl AudioSink for VbanLoopbackSink {
    fn write_pcm(
        &mut self,
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), EngineError> {
        if pcm.is_empty() {
            return Ok(());
        }
        let vban_fmt = match format {
            SampleFormat::S16Le => VbanSampleFormat::S16Le,
            SampleFormat::F32Le => VbanSampleFormat::F32Le,
            SampleFormat::Control => return Ok(()),
        };
        if channels == 0 || channels > 2 {
            return Err(EngineError::UnsupportedChannels(channels));
        }
        let sr_idx = sample_rate_to_vban_index(sample_rate)?;
        let frame_bytes = usize::from(channels) * vban_fmt.bytes_per_sample();

        let max_frames_by_mtu = VBAN_MAX_PAYLOAD_BYTES / frame_bytes;
        let max_frames_per_pkt = usize::from(VBAN_MAX_FRAMES).min(max_frames_by_mtu).max(1);
        let chunk_bytes = max_frames_per_pkt * frame_bytes;

        for chunk in pcm.chunks(chunk_bytes) {
            let frames = chunk.len() / frame_bytes;
            if frames == 0 {
                continue;
            }
            let exact_len = frames * frame_bytes;
            let total_len = VBAN_HEADER_BYTES + exact_len;
            self.pkt_buf[0..4].copy_from_slice(&VBAN_MAGIC);
            self.pkt_buf[4] = sr_idx;
            self.pkt_buf[5] = (frames - 1) as u8;
            self.pkt_buf[6] = channels - 1;
            self.pkt_buf[7] = vban_fmt as u8;
            self.pkt_buf[8..24].copy_from_slice(&self.stream_name_padded);
            self.pkt_buf[24..28].copy_from_slice(&self.nu_frame.to_le_bytes());
            self.pkt_buf[VBAN_HEADER_BYTES..total_len].copy_from_slice(&chunk[..exact_len]);
            self.socket.send_to(&self.pkt_buf[..total_len], self.dest)?;
            self.nu_frame = self.nu_frame.wrapping_add(1);
        }

        Ok(())
    }
}

/// PipeWire playback sink backed by `pw-cat --playback --format s16 --raw -`.
///
/// Supports hot-retargeting via [`AudioSink::select_sink`] by validating `os_id`
/// and cleanly respawning `pw-cat --target <os_id>`.
pub struct PipeWirePlaybackSink {
    sample_rate: u32,
    channels: u8,
    latency_ms: u32,
    current_target: Option<String>,
    child: Child,
    stdin: Option<ChildStdin>,
    scratch_f32: Vec<f32>,
    scratch_s16: Vec<u8>,
}

impl PipeWirePlaybackSink {
    fn spawn_child(
        sample_rate: u32,
        channels: u8,
        target_sink: Option<&str>,
        latency_ms: u32,
    ) -> Result<(Child, Option<ChildStdin>), EngineError> {
        let clamped_latency = latency_ms.clamp(10, 200);
        let mut cmd = Command::new("pw-cat");
        cmd.arg("--playback")
            .arg("--format")
            .arg("s16")
            .arg("--rate")
            .arg(sample_rate.to_string())
            .arg("--channels")
            .arg(channels.to_string())
            .arg("--latency")
            .arg(format!("{clamped_latency}ms"))
            .arg("--properties")
            .arg("media.name=AudioBridge")
            .arg("--raw");

        if let Some(sink) = target_sink {
            validate_pipewire_ident(sink)
                .map_err(|e| EngineError::InvalidIdentifier(e.to_string()))?;
            cmd.arg("--target").arg(sink);
        }
        cmd.arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        Ok((child, stdin))
    }

    /// Spawns `pw-cat --playback` for raw interleaved S16LE playback at 25 ms target latency.
    pub fn spawn(
        sample_rate: u32,
        channels: u8,
        target_sink: Option<&str>,
    ) -> Result<Self, EngineError> {
        Self::spawn_with_latency(sample_rate, channels, target_sink, 25)
    }

    /// Spawns `pw-cat --playback` with an explicit PipeWire target latency in milliseconds.
    pub fn spawn_with_latency(
        sample_rate: u32,
        channels: u8,
        target_sink: Option<&str>,
        latency_ms: u32,
    ) -> Result<Self, EngineError> {
        let clamped = latency_ms.clamp(10, 200);
        let (child, stdin) = Self::spawn_child(sample_rate, channels, target_sink, clamped)?;
        Ok(Self {
            sample_rate,
            channels,
            latency_ms: clamped,
            current_target: target_sink.map(ToOwned::to_owned),
            child,
            stdin,
            scratch_f32: Vec::with_capacity(512),
            scratch_s16: Vec::with_capacity(1024),
        })
    }

    /// Returns the currently targeted PipeWire sink identifier, if any.
    pub fn current_target(&self) -> Option<&str> {
        self.current_target.as_deref()
    }
}

impl AudioSink for PipeWirePlaybackSink {
    fn write_pcm(
        &mut self,
        _sample_rate: u32,
        _channels: u8,
        format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), EngineError> {
        if pcm.is_empty() {
            return Ok(());
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pw-cat stdin closed",
            )));
        };

        match format {
            SampleFormat::S16Le => {
                stdin.write_all(pcm)?;
            }
            SampleFormat::F32Le => {
                self.scratch_f32.clear();
                for &chunk in pcm.as_chunks::<4>().0 {
                    let s = f32::from_le_bytes(chunk);
                    self.scratch_f32.push(s);
                }
                f32_to_s16le_interleaved(&self.scratch_f32, &mut self.scratch_s16);
                stdin.write_all(&self.scratch_s16)?;
            }
            SampleFormat::Control => {}
        }
        Ok(())
    }

    fn select_sink(&mut self, os_id: &str) -> Result<(), EngineError> {
        validate_pipewire_ident(os_id)
            .map_err(|e| EngineError::InvalidIdentifier(e.to_string()))?;
        if self.current_target.as_deref() == Some(os_id) {
            return Ok(());
        }

        // Spawn the replacement first so a spawn failure does not break current audio.
        let (new_child, new_stdin) = Self::spawn_child(
            self.sample_rate,
            self.channels,
            Some(os_id),
            self.latency_ms,
        )?;

        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();

        self.child = new_child;
        self.stdin = new_stdin;
        self.current_target = Some(os_id.to_string());
        Ok(())
    }
}

impl Drop for PipeWirePlaybackSink {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }
}

/// PipeWire capture source backed by `pw-cat --record --format s16 --raw -`.
pub struct PipeWireCaptureSource {
    child: Child,
    stdout: ChildStdout,
}

impl PipeWireCaptureSource {
    /// Spawns `pw-cat --record` capturing raw S16LE from the default or targeted PipeWire source/monitor.
    pub fn spawn(
        sample_rate: u32,
        channels: u8,
        target_source: Option<&str>,
    ) -> Result<Self, EngineError> {
        let mut cmd = Command::new("pw-cat");
        cmd.arg("--record")
            .arg("--format")
            .arg("s16")
            .arg("--rate")
            .arg(sample_rate.to_string())
            .arg("--channels")
            .arg(channels.to_string())
            .arg("--raw");

        if let Some(src) = target_source {
            validate_pipewire_ident(src)
                .map_err(|e| EngineError::InvalidIdentifier(e.to_string()))?;
            cmd.arg("--target").arg(src);
        }
        cmd.arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| EngineError::AudioBackend("pw-cat stdout unavailable".to_string()))?;
        Ok(Self { child, stdout })
    }

    /// Reads an exact PCM buffer (`buf.len()` bytes). Returns `Ok(false)` cleanly on EOF.
    pub fn read_exact_chunk(&mut self, buf: &mut [u8]) -> Result<bool, EngineError> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self.stdout.read(&mut buf[filled..])?;
            if n == 0 {
                return Ok(false);
            }
            filled += n;
        }
        Ok(true)
    }
}

impl AudioSource for PipeWireCaptureSource {
    fn read_pcm(&mut self, out: &mut [u8]) -> Result<usize, EngineError> {
        let mut filled = 0;
        while filled < out.len() {
            let n = self.stdout.read(&mut out[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(filled)
    }
}

impl Drop for PipeWireCaptureSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
