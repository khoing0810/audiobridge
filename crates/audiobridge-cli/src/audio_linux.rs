//! Linux PipeWire audio I/O (`pw-cat` capture/playback) and `127.0.0.1` VBAN loopback bridge.

use audiobridge_core::dsp::f32_to_s16le_interleaved;
use audiobridge_core::pipewire::{validate_pipewire_ident, validate_stream_name};
use audiobridge_core::protocol::SampleFormat;
use audiobridge_core::vban::{VbanHeader, VbanSampleFormat, VBAN_MAX_FRAMES};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use thiserror::Error;

/// Errors returned by Linux PipeWire / VBAN loopback audio backends.
#[derive(Debug, Error)]
pub enum LinuxAudioError {
    #[error("invalid PipeWire identifier: {0}")]
    InvalidIdentifier(String),

    #[error("invalid VBAN stream name: {0}")]
    InvalidStreamName(String),

    #[error("invalid VBAN loopback port: {0} (must be non-zero)")]
    InvalidLoopbackPort(u16),

    #[error("failed to encode VBAN loopback packet: {0}")]
    Vban(#[from] audiobridge_core::vban::VbanError),

    #[error("audio backend I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Forwards decrypted PCM as 28-byte VBAN packets strictly over `127.0.0.1:<port>`
/// into PipeWire's `libpipewire-module-vban-recv` loopback module.
pub struct VbanLoopbackSink {
    socket: UdpSocket,
    dest: SocketAddrV4,
    stream_name: String,
    nu_frame: u32,
    pkt_buf: Vec<u8>,
}

impl VbanLoopbackSink {
    /// Creates a loopback-only VBAN forwarder bound to `127.0.0.1:0` targeting `127.0.0.1:<port>`.
    pub fn new(port: u16, stream_name: String) -> Result<Self, LinuxAudioError> {
        if port == 0 {
            return Err(LinuxAudioError::InvalidLoopbackPort(port));
        }
        validate_stream_name(&stream_name)
            .map_err(|e| LinuxAudioError::InvalidStreamName(e.to_string()))?;

        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let dest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        Ok(Self {
            socket,
            dest,
            stream_name,
            nu_frame: 0,
            pkt_buf: Vec::with_capacity(1232),
        })
    }

    /// Sends decrypted PCM bytes as one or more VBAN packets (each `<= 256` frames) to `127.0.0.1`.
    pub fn write_pcm(
        &mut self,
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), LinuxAudioError> {
        if pcm.is_empty() {
            return Ok(());
        }
        let vban_fmt = match format {
            SampleFormat::S16Le => VbanSampleFormat::S16Le,
            SampleFormat::F32Le => VbanSampleFormat::F32Le,
        };
        let frame_bytes = usize::from(channels) * vban_fmt.bytes_per_sample();
        if frame_bytes == 0 {
            return Ok(());
        }

        // Respect both VBAN_MAX_FRAMES (256) and MTU payload limit (1204 bytes).
        let max_frames_by_mtu = 1204 / frame_bytes;
        let max_frames_per_pkt = usize::from(VBAN_MAX_FRAMES).min(max_frames_by_mtu).max(1);
        let chunk_bytes = max_frames_per_pkt * frame_bytes;

        for chunk in pcm.chunks(chunk_bytes) {
            let frames = chunk.len() / frame_bytes;
            if frames == 0 {
                continue;
            }
            let exact_len = frames * frame_bytes;
            let header = VbanHeader {
                sample_rate,
                frame_count: frames as u16,
                channels,
                sample_format: vban_fmt,
                stream_name: self.stream_name.clone(),
                nu_frame: self.nu_frame,
            };
            header.encode_packet(&chunk[..exact_len], &mut self.pkt_buf)?;
            self.socket.send_to(&self.pkt_buf, self.dest)?;
            self.nu_frame = self.nu_frame.wrapping_add(1);
        }

        Ok(())
    }
}

/// PipeWire playback sink backed by `pw-cat --playback --format s16 --raw -`.
pub struct PipeWirePlaybackSink {
    child: Child,
    stdin: Option<ChildStdin>,
    scratch_f32: Vec<f32>,
    scratch_s16: Vec<u8>,
}

impl PipeWirePlaybackSink {
    /// Spawns `pw-cat --playback` for raw interleaved S16LE playback.
    pub fn spawn(
        sample_rate: u32,
        channels: u8,
        target_sink: Option<&str>,
    ) -> Result<Self, LinuxAudioError> {
        let mut cmd = Command::new("pw-cat");
        cmd.arg("--playback")
            .arg("--format")
            .arg("s16")
            .arg("--rate")
            .arg(sample_rate.to_string())
            .arg("--channels")
            .arg(channels.to_string())
            .arg("--raw");

        if let Some(sink) = target_sink {
            validate_pipewire_ident(sink)
                .map_err(|e| LinuxAudioError::InvalidIdentifier(e.to_string()))?;
            cmd.arg("--target").arg(sink);
        }
        cmd.arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        Ok(Self {
            child,
            stdin,
            scratch_f32: Vec::with_capacity(512),
            scratch_s16: Vec::with_capacity(1024),
        })
    }

    /// Writes sanitized PCM frames into `pw-cat`. Converts `F32Le` to `S16Le` if needed.
    pub fn write_pcm(&mut self, format: SampleFormat, pcm: &[u8]) -> Result<(), LinuxAudioError> {
        if pcm.is_empty() {
            return Ok(());
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(LinuxAudioError::Io(std::io::Error::new(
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
        }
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
    ) -> Result<Self, LinuxAudioError> {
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
                .map_err(|e| LinuxAudioError::InvalidIdentifier(e.to_string()))?;
            cmd.arg("--target").arg(src);
        }
        cmd.arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn()?;
        let stdout = child.stdout.take().ok_or_else(|| {
            LinuxAudioError::Io(std::io::Error::other("pw-cat stdout unavailable"))
        })?;
        Ok(Self { child, stdout })
    }

    /// Reads an exact PCM buffer (`buf.len()` bytes). Returns `Ok(false)` cleanly on EOF.
    pub fn read_exact_chunk(&mut self, buf: &mut [u8]) -> Result<bool, LinuxAudioError> {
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

impl Drop for PipeWireCaptureSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
