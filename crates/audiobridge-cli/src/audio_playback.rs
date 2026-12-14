//! Real-time CoreAudio playback sink on macOS backed by `cpal` and
//! `audiobridge_core::dsp::JitterRingBuffer`.
//!
//! On Linux, `cpal` is not linked so builds require zero ALSA `-devel` C headers;
//! Linux natively uses PipeWire (`pw-cat` or `127.0.0.1` VBAN loopback).

use audiobridge_core::protocol::SampleFormat;
use audiobridge_engine::traits::AudioSink;
use audiobridge_engine::EngineError;
use thiserror::Error;

/// Errors returned by the CoreAudio playback backend.
#[derive(Debug, Error)]
pub enum PlaybackError {
    #[cfg(not(target_os = "macos"))]
    #[error("CoreAudio playback is only available on macOS; on Linux use --output pipewire or --output vban-loopback")]
    UnsupportedPlatform,

    #[cfg(target_os = "macos")]
    #[error("no default CoreAudio output device available")]
    NoOutputDevice,

    #[cfg(target_os = "macos")]
    #[error("CoreAudio stream error: {0}")]
    Audio(String),

    #[cfg(target_os = "macos")]
    #[error("PCM conversion error: {0}")]
    Dsp(#[from] audiobridge_core::dsp::DspError),
}

impl From<PlaybackError> for EngineError {
    fn from(value: PlaybackError) -> Self {
        Self::AudioBackend(value.to_string())
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::PlaybackError;
    use audiobridge_core::dsp::{s16le_to_f32_interleaved, sanitize_f32_slice, JitterRingBuffer};
    use audiobridge_core::protocol::{
        is_allowed_sample_rate, SampleFormat, DEFAULT_SAMPLE_RATE, MAX_SINK_NAME_LEN,
    };
    use audiobridge_engine::traits::ExposedSink;
    use audiobridge_engine::EngineError;
    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
    use cpal::{SampleFormat as CpalSampleFormat, Stream, StreamConfig};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    /// Real-time `cpal` CoreAudio output sink fed by a bounded [`JitterRingBuffer`].
    ///
    /// Owns the `!Send` `cpal::Stream` on a dedicated keeper thread so `CoreAudioPlaybackSink`
    /// is safely `Send` with zero `unsafe` code.
    pub struct CoreAudioPlaybackSink {
        ring: Arc<Mutex<JitterRingBuffer>>,
        scratch_f32: Vec<f32>,
        stop: Arc<AtomicBool>,
        keeper: Option<JoinHandle<()>>,
    }

    impl CoreAudioPlaybackSink {
        /// Opens the default CoreAudio output device at `(sample_rate, channels)` with a bounded
        /// jitter ring buffer sized for `latency_ms` (minimum 40 ms capacity).
        pub fn start(
            sample_rate: u32,
            channels: u8,
            latency_ms: u32,
        ) -> Result<Self, PlaybackError> {
            let capacity_ms = latency_ms.saturating_mul(4).max(40);
            let capacity_frames =
                ((u64::from(sample_rate) * u64::from(capacity_ms)) / 1000) as usize;
            let ring = Arc::new(Mutex::new(JitterRingBuffer::new(
                capacity_frames,
                usize::from(channels),
            )));
            let callback_ring = Arc::clone(&ring);
            let stop = Arc::new(AtomicBool::new(false));
            let keeper_stop = Arc::clone(&stop);

            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), PlaybackError>>(1);
            let keeper = thread::Builder::new()
                .name("audiobridge-coreaudio".to_string())
                .spawn(move || {
                    let init_stream = (|| -> Result<Stream, PlaybackError> {
                        let host = cpal::default_host();
                        let device = host
                            .default_output_device()
                            .ok_or(PlaybackError::NoOutputDevice)?;

                        let supported = device
                            .supported_output_configs()
                            .map_err(|e| PlaybackError::Audio(e.to_string()))?;

                        let mut matched = None;
                        for range in supported {
                            if range.channels() == u16::from(channels)
                                && range.sample_format() == CpalSampleFormat::F32
                                && range.min_sample_rate().0 <= sample_rate
                                && range.max_sample_rate().0 >= sample_rate
                            {
                                matched =
                                    Some(range.with_sample_rate(cpal::SampleRate(sample_rate)));
                                break;
                            }
                        }

                        let config: StreamConfig = match matched {
                            Some(cfg) => cfg.into(),
                            None => device
                                .default_output_config()
                                .map_err(|e| PlaybackError::Audio(e.to_string()))?
                                .into(),
                        };

                        let stream = device
                            .build_output_stream(
                                &config,
                                move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                                    // Zero-allocation, non-blocking real-time callback:
                                    // on lock contention or underrun, emit clean silence.
                                    if let Ok(mut rb) = callback_ring.try_lock() {
                                        rb.pop_frames(data);
                                    } else {
                                        data.fill(0.0);
                                    }
                                },
                                |err| {
                                    eprintln!("CoreAudio output stream error: {err}");
                                },
                                None,
                            )
                            .map_err(|e| PlaybackError::Audio(e.to_string()))?;

                        stream
                            .play()
                            .map_err(|e| PlaybackError::Audio(e.to_string()))?;
                        Ok(stream)
                    })();

                    match init_stream {
                        Ok(_stream) => {
                            let _ = ready_tx.send(Ok(()));
                            while !keeper_stop.load(Ordering::Acquire) {
                                thread::park_timeout(Duration::from_millis(50));
                            }
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                        }
                    }
                })
                .map_err(|e| PlaybackError::Audio(e.to_string()))?;

            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    ring,
                    scratch_f32: Vec::with_capacity(512),
                    stop,
                    keeper: Some(keeper),
                }),
                Ok(Err(err)) => {
                    let _ = keeper.join();
                    Err(err)
                }
                Err(_) => {
                    let _ = keeper.join();
                    Err(PlaybackError::Audio(
                        "CoreAudio keeper thread exited unexpectedly".to_string(),
                    ))
                }
            }
        }

        /// Converts and pushes sanitized PCM bytes into the jitter ring buffer.
        pub fn write_pcm(&mut self, format: SampleFormat, pcm: &[u8]) -> Result<(), PlaybackError> {
            if pcm.is_empty() {
                return Ok(());
            }
            match format {
                SampleFormat::S16Le => {
                    s16le_to_f32_interleaved(pcm, &mut self.scratch_f32)?;
                }
                SampleFormat::F32Le => {
                    self.scratch_f32.clear();
                    for &chunk in pcm.as_chunks::<4>().0 {
                        self.scratch_f32.push(f32::from_le_bytes(chunk));
                    }
                    sanitize_f32_slice(&mut self.scratch_f32);
                }
                SampleFormat::Control => return Ok(()),
            }

            if let Ok(mut rb) = self.ring.lock() {
                rb.push_frames(&self.scratch_f32);
            }
            Ok(())
        }
    }

    impl Drop for CoreAudioPlaybackSink {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.keeper.take() {
                handle.thread().unpark();
                let _ = handle.join();
            }
        }
    }

    /// Lists CoreAudio output device names for `audiobridge doctor`.
    pub fn list_output_devices() -> Result<Vec<String>, String> {
        let host = cpal::default_host();
        let devices = host.output_devices().map_err(|e| e.to_string())?;
        let mut names = Vec::new();
        for dev in devices {
            if let Ok(name) = dev.name() {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// Enumerates local CoreAudio output sinks as [`ExposedSink`] descriptors.
    pub fn enumerate_coreaudio_sinks() -> Result<Vec<ExposedSink>, EngineError> {
        let host = cpal::default_host();
        let default_name = host.default_output_device().and_then(|d| d.name().ok());
        let devices = host
            .output_devices()
            .map_err(|e| EngineError::AudioBackend(e.to_string()))?;

        let mut sinks = Vec::new();
        for dev in devices {
            if sinks.len() >= usize::from(u8::MAX) {
                break;
            }
            let Ok(raw_name) = dev.name() else {
                continue;
            };
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let clean_name: String = trimmed
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_SINK_NAME_LEN)
                .collect();
            let sample_rate = dev
                .default_output_config()
                .ok()
                .map(|c| c.sample_rate().0)
                .filter(|&r| is_allowed_sample_rate(r))
                .unwrap_or(DEFAULT_SAMPLE_RATE);
            let is_default = default_name.as_deref() == Some(raw_name.as_str());
            let slot = (sinks.len() + 1) as u8;
            sinks.push(ExposedSink {
                slot,
                os_id: raw_name,
                name: clean_name,
                sample_rate,
                is_default,
            });
        }
        if !sinks.is_empty() && !sinks.iter().any(|s| s.is_default) {
            sinks[0].is_default = true;
        }
        Ok(sinks)
    }
}

#[cfg(not(target_os = "macos"))]
mod stub_impl {
    use super::PlaybackError;
    use audiobridge_core::protocol::SampleFormat;

    /// Non-macOS stub returning [`PlaybackError::UnsupportedPlatform`].
    pub struct CoreAudioPlaybackSink;

    impl CoreAudioPlaybackSink {
        pub fn start(
            _sample_rate: u32,
            _channels: u8,
            _latency_ms: u32,
        ) -> Result<Self, PlaybackError> {
            Err(PlaybackError::UnsupportedPlatform)
        }

        pub fn write_pcm(
            &mut self,
            _format: SampleFormat,
            _pcm: &[u8],
        ) -> Result<(), PlaybackError> {
            Err(PlaybackError::UnsupportedPlatform)
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::{enumerate_coreaudio_sinks, list_output_devices, CoreAudioPlaybackSink};

#[cfg(not(target_os = "macos"))]
pub use stub_impl::CoreAudioPlaybackSink;

impl AudioSink for CoreAudioPlaybackSink {
    fn write_pcm(
        &mut self,
        _sample_rate: u32,
        _channels: u8,
        format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), EngineError> {
        CoreAudioPlaybackSink::write_pcm(self, format, pcm).map_err(EngineError::from)
    }
}
