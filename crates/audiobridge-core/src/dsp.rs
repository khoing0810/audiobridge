//! Acoustic safety DSP helpers, PCM conversions, bounded jitter ring buffer,
//! gain slewing, adaptive PI clock-drift resampler, and gentle test-tone generation.

use std::f32::consts::PI;
use thiserror::Error;

/// Default maximum adaptive clock-drift trim in parts per million (±500 ppm).
pub const DEFAULT_MAX_DRIFT_PPM: f64 = 500.0;

/// Hard upper bound for adaptive clock-drift trim in parts per million (±1000 ppm).
pub const MAX_ALLOWED_DRIFT_PPM: f64 = 1000.0;

/// Errors returned by DSP utilities.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DspError {
    #[error("S16LE byte slice length {0} is not a multiple of 2")]
    OddS16ByteLength(usize),
}

/// Sanitizes a single `f32` PCM sample:
/// - zeroes `NaN`, `±Inf`, and subnormals
/// - clamps to `[-1.0, 1.0]`
/// - normalizes `-0.0` to `+0.0`
#[inline]
pub fn sanitize_f32_sample(x: f32) -> f32 {
    if !x.is_finite() || x.is_subnormal() || x == 0.0 {
        0.0
    } else {
        x.clamp(-1.0, 1.0)
    }
}

/// Sanitizes every `f32` sample in-place.
pub fn sanitize_f32_slice(samples: &mut [f32]) {
    for sample in samples {
        *sample = sanitize_f32_sample(*sample);
    }
}

/// Sanitizes raw little-endian `f32` PCM bytes in-place.
/// Any trailing incomplete bytes (< 4) are zeroed.
pub fn sanitize_f32_bytes_le(bytes: &mut [u8]) {
    let mut chunks = bytes.chunks_exact_mut(4);
    for chunk in &mut chunks {
        let raw = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let clean = sanitize_f32_sample(raw);
        chunk.copy_from_slice(&clean.to_le_bytes());
    }
    for rem in chunks.into_remainder() {
        *rem = 0;
    }
}

/// Computes perceptual quadratic volume gain (`v^2`), returning `0.0` when muted or non-finite.
#[inline]
pub fn perceptual_gain(volume_scalar: f32, muted: bool) -> f32 {
    if muted || !volume_scalar.is_finite() {
        return 0.0;
    }
    let clamped = volume_scalar.clamp(0.0, 1.0);
    clamped * clamped
}

/// Smooth per-frame linear gain slewer to prevent audible clicks on mute/volume transitions.
#[derive(Clone, Copy, Debug)]
pub struct GainSlewer {
    current: f32,
    target: f32,
    step_per_frame: f32,
}

impl GainSlewer {
    /// Creates a new [`GainSlewer`] with a full-scale ramp duration of `ramp_ms` milliseconds.
    pub fn new(initial_gain: f32, sample_rate: u32, ramp_ms: f32) -> Self {
        let init = sanitize_f32_sample(initial_gain).max(0.0);
        let sr = sample_rate.max(1) as f32;
        let ramp_frames = if ramp_ms.is_finite() && ramp_ms > 0.0 {
            (sr * (ramp_ms / 1000.0)).max(1.0)
        } else {
            1.0
        };
        Self {
            current: init,
            target: init,
            step_per_frame: 1.0 / ramp_frames,
        }
    }

    /// Sets the target gain (sanitized and clamped to `[0.0, 1.0]`).
    pub fn set_target(&mut self, target: f32) {
        self.target = sanitize_f32_sample(target).max(0.0);
    }

    /// Returns the current gain value.
    pub const fn current(&self) -> f32 {
        self.current
    }

    /// Returns the target gain value.
    pub const fn target(&self) -> f32 {
        self.target
    }

    /// Advances the slewer by one frame and returns the new gain.
    #[inline]
    pub fn next_gain(&mut self) -> f32 {
        let diff = self.target - self.current;
        if diff.abs() <= self.step_per_frame {
            self.current = self.target;
        } else if diff > 0.0 {
            self.current += self.step_per_frame;
        } else {
            self.current -= self.step_per_frame;
        }
        self.current
    }

    /// Applies slewed gain to interleaved PCM frames in-place, stepping once per frame
    /// so all channels in a frame receive the exact same gain.
    pub fn apply_interleaved(&mut self, samples: &mut [f32], channels: usize) {
        let ch = channels.max(1);
        for frame in samples.chunks_mut(ch) {
            let g = self.next_gain();
            for s in frame {
                *s = sanitize_f32_sample(*s) * g;
            }
        }
    }
}

/// Converts interleaved `f32` samples to `S16LE` bytes, sanitizing `NaN`/`±Inf`/subnormals and clamping.
pub fn f32_to_s16le_interleaved(samples: &[f32], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(samples.len() * 2);
    for &sample in samples {
        let clean = sanitize_f32_sample(sample);
        let scaled = (clean * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
        out.extend_from_slice(&scaled.to_le_bytes());
    }
}

/// Converts interleaved `S16LE` bytes to `f32` samples in `[-1.0, 1.0]`.
pub fn s16le_to_f32_interleaved(bytes: &[u8], out: &mut Vec<f32>) -> Result<(), DspError> {
    if bytes.len() % 2 != 0 {
        return Err(DspError::OddS16ByteLength(bytes.len()));
    }
    out.clear();
    out.reserve(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let raw = i16::from_le_bytes([chunk[0], chunk[1]]);
        let sample = (f32::from(raw) / 32768.0).clamp(-1.0, 1.0);
        out.push(sample);
    }
    Ok(())
}

/// Fixed-capacity bounded interleaved PCM jitter ring buffer.
///
/// Allocates its backing storage once in [`Self::new`] and performs zero heap allocations
/// during `push_frames` / `pop_frames`.
#[derive(Debug)]
pub struct JitterRingBuffer {
    buf: Vec<f32>,
    capacity_frames: usize,
    channels: usize,
    read_frame: usize,
    write_frame: usize,
    len_frames: usize,
    underruns: u64,
    overruns: u64,
}

impl JitterRingBuffer {
    /// Creates a new bounded ring buffer holding at most `capacity_frames` interleaved frames.
    pub fn new(capacity_frames: usize, channels: usize) -> Self {
        let cap = capacity_frames.max(1);
        let ch = channels.max(1);
        Self {
            buf: vec![0.0; cap * ch],
            capacity_frames: cap,
            channels: ch,
            read_frame: 0,
            write_frame: 0,
            len_frames: 0,
            underruns: 0,
            overruns: 0,
        }
    }

    /// Maximum number of frames this buffer can hold.
    pub const fn capacity_frames(&self) -> usize {
        self.capacity_frames
    }

    /// Channel count per frame.
    pub const fn channels(&self) -> usize {
        self.channels
    }

    /// Number of buffered frames currently ready to read.
    pub const fn fill_frames(&self) -> usize {
        self.len_frames
    }

    /// Total number of underrun events (pop requested more frames than available).
    pub const fn underruns(&self) -> u64 {
        self.underruns
    }

    /// Total number of overrun events (push dropped oldest frames to stay bounded).
    pub const fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Clears all buffered audio without reallocating.
    pub fn clear(&mut self) {
        self.read_frame = 0;
        self.write_frame = 0;
        self.len_frames = 0;
    }

    /// Pushes interleaved `f32` frames into the ring buffer, sanitizing each sample.
    /// If the incoming frames exceed free space, oldest buffered frames are dropped and
    /// `overruns` is incremented. Returns the number of frames pushed.
    pub fn push_frames(&mut self, interleaved: &[f32]) -> usize {
        let total_frames = interleaved.len() / self.channels;
        if total_frames == 0 {
            return 0;
        }

        // If incoming batch alone exceeds capacity, keep only the newest `capacity_frames`.
        let (slice, frames_to_write) = if total_frames > self.capacity_frames {
            let skip = total_frames - self.capacity_frames;
            self.overruns = self.overruns.saturating_add(1);
            (&interleaved[skip * self.channels..], self.capacity_frames)
        } else {
            (interleaved, total_frames)
        };

        let free = self.capacity_frames - self.len_frames;
        if frames_to_write > free {
            let drop_frames = frames_to_write - free;
            self.read_frame = (self.read_frame + drop_frames) % self.capacity_frames;
            self.len_frames -= drop_frames;
            if total_frames <= self.capacity_frames {
                self.overruns = self.overruns.saturating_add(1);
            }
        }

        for frame_idx in 0..frames_to_write {
            let src_base = frame_idx * self.channels;
            let dst_base = self.write_frame * self.channels;
            for c in 0..self.channels {
                self.buf[dst_base + c] = sanitize_f32_sample(slice[src_base + c]);
            }
            self.write_frame = (self.write_frame + 1) % self.capacity_frames;
        }
        self.len_frames += frames_to_write;
        frames_to_write
    }

    /// Pops a single interleaved frame into `out_frame` (`out_frame.len() >= channels`).
    /// Returns `true` if a frame was popped, or `false` on underrun (incrementing `underruns`).
    #[inline]
    pub fn pop_single_frame(&mut self, out_frame: &mut [f32]) -> bool {
        if self.len_frames == 0 || out_frame.len() < self.channels {
            self.underruns = self.underruns.saturating_add(1);
            return false;
        }
        let src_base = self.read_frame * self.channels;
        out_frame[..self.channels].copy_from_slice(&self.buf[src_base..(src_base + self.channels)]);
        self.read_frame = (self.read_frame + 1) % self.capacity_frames;
        self.len_frames -= 1;
        true
    }

    /// Pops interleaved `f32` frames into `out`.
    /// On underrun, fills any remaining samples in `out` with `0.0` and increments `underruns`.
    /// Returns the number of real frames popped from the buffer.
    pub fn pop_frames(&mut self, out: &mut [f32]) -> usize {
        let requested_frames = out.len() / self.channels;
        let available = self.len_frames.min(requested_frames);

        for frame_idx in 0..available {
            let src_base = self.read_frame * self.channels;
            let dst_base = frame_idx * self.channels;
            out[dst_base..(dst_base + self.channels)]
                .copy_from_slice(&self.buf[src_base..(src_base + self.channels)]);
            self.read_frame = (self.read_frame + 1) % self.capacity_frames;
        }
        self.len_frames -= available;

        if available < requested_frames {
            self.underruns = self.underruns.saturating_add(1);
            let filled_samples = available * self.channels;
            out[filled_samples..].fill(0.0);
        }

        available
    }
}

/// Configuration for [`AdaptiveDriftResampler`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DriftConfig {
    /// When `false`, resampler passes frames through at exact 1.0 ratio without PI trimming.
    pub enabled: bool,
    /// Target jitter-buffer fill level in frames (e.g. `1200` for 25 ms @ 48 kHz).
    pub target_fill_frames: usize,
    /// Maximum absolute rate trim in parts per million (default `500.0`, clamped to `<= 1000.0`).
    pub max_trim_ppm: f64,
    /// Proportional controller gain (ppm per frame of fill error).
    pub kp: f64,
    /// Integral controller gain (ppm per frame of fill error per control update).
    pub ki: f64,
}

impl Default for DriftConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            target_fill_frames: 1200,
            max_trim_ppm: DEFAULT_MAX_DRIFT_PPM,
            kp: 1.0,
            ki: 1e-4,
        }
    }
}

/// Zero-allocation, real-time-safe PI-controlled fractional clock-drift resampler.
///
/// Tracks the jitter buffer fill level and applies imperceptible micro-resampling
/// (`1.0 + trim_ppm * 1e-6`, clamped to `±max_trim_ppm`) with continuous cross-chunk
/// linear interpolation to eliminate long-run crystal clock drift underruns and overruns.
#[derive(Clone, Debug)]
pub struct AdaptiveDriftResampler {
    config: DriftConfig,
    phase: f64,
    integral: f64,
    trim_ppm: f64,
    prev_frame: [f32; 2],
    curr_frame: [f32; 2],
    primed: bool,
}

impl AdaptiveDriftResampler {
    /// Creates a new [`AdaptiveDriftResampler`] with sanitized bounds.
    pub fn new(mut config: DriftConfig) -> Self {
        config.max_trim_ppm = if config.max_trim_ppm.is_finite() && config.max_trim_ppm >= 0.0 {
            config.max_trim_ppm.min(MAX_ALLOWED_DRIFT_PPM)
        } else {
            DEFAULT_MAX_DRIFT_PPM
        };
        if !config.kp.is_finite() || config.kp < 0.0 {
            config.kp = 1.0;
        }
        if !config.ki.is_finite() || config.ki < 0.0 {
            config.ki = 1e-4;
        }
        Self {
            config,
            phase: 0.0,
            integral: 0.0,
            trim_ppm: 0.0,
            prev_frame: [0.0; 2],
            curr_frame: [0.0; 2],
            primed: false,
        }
    }

    /// Returns the active [`DriftConfig`].
    pub const fn config(&self) -> DriftConfig {
        self.config
    }

    /// Returns the current PI trim in parts per million.
    pub const fn trim_ppm(&self) -> f64 {
        self.trim_ppm
    }

    /// Returns the current input-frames-per-output-frame resampling ratio (`1.0 + trim_ppm * 1e-6`).
    pub fn current_ratio(&self) -> f64 {
        if self.config.enabled {
            1.0 + self.trim_ppm * 1e-6
        } else {
            1.0
        }
    }

    /// Resets phase, interpolation history, and PI integrator without reallocating.
    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.integral = 0.0;
        self.trim_ppm = 0.0;
        self.prev_frame = [0.0; 2];
        self.curr_frame = [0.0; 2];
        self.primed = false;
    }

    /// Updates the PI controller from the latest jitter-buffer fill level and returns the new ratio.
    ///
    /// Positive error (`current_fill > target_fill`) increases `ratio > 1.0` so the receiver
    /// consumes input frames slightly faster; negative error slows consumption (`ratio < 1.0`).
    pub fn update_control(&mut self, current_fill_frames: usize) -> f64 {
        if !self.config.enabled {
            self.trim_ppm = 0.0;
            return 1.0;
        }
        let error = (current_fill_frames as f64) - (self.config.target_fill_frames as f64);
        let max_ppm = self.config.max_trim_ppm;
        self.integral = (self.integral + self.config.ki * error).clamp(-max_ppm, max_ppm);
        self.trim_ppm = (self.config.kp * error + self.integral).clamp(-max_ppm, max_ppm);
        self.current_ratio()
    }

    /// Produces interleaved output frames into `out_frames` by pulling input frames from `pop_frame`.
    ///
    /// Zero heap allocations; real-time safe. On source underrun, zero-fills remaining samples
    /// in `out_frames` and returns the number of valid output frames produced.
    pub fn process_from_source(
        &mut self,
        out_frames: &mut [f32],
        channels: usize,
        mut pop_frame: impl FnMut(&mut [f32]) -> bool,
    ) -> usize {
        let ch = channels.clamp(1, 2);
        let total_out_frames = out_frames.len() / ch;
        if total_out_frames == 0 {
            return 0;
        }

        if !self.config.enabled {
            let mut produced = 0;
            for i in 0..total_out_frames {
                let dst = &mut out_frames[i * ch..(i + 1) * ch];
                if pop_frame(dst) {
                    for s in dst {
                        *s = sanitize_f32_sample(*s);
                    }
                    produced += 1;
                } else {
                    out_frames[i * ch..].fill(0.0);
                    return produced;
                }
            }
            return produced;
        }

        if !self.primed {
            let mut first = [0.0_f32; 2];
            if !pop_frame(&mut first[..ch]) {
                out_frames.fill(0.0);
                return 0;
            }
            let mut second = [0.0_f32; 2];
            if !pop_frame(&mut second[..ch]) {
                second = first;
            }
            self.prev_frame = first;
            self.curr_frame = second;
            self.phase = 0.0;
            self.primed = true;
        }

        let ratio = self.current_ratio();
        for i in 0..total_out_frames {
            while self.phase >= 1.0 {
                self.prev_frame = self.curr_frame;
                let mut next = [0.0_f32; 2];
                if pop_frame(&mut next[..ch]) {
                    self.curr_frame = next;
                    self.phase -= 1.0;
                } else {
                    out_frames[i * ch..].fill(0.0);
                    return i;
                }
            }

            let t = self.phase as f32;
            let base = i * ch;
            for c in 0..ch {
                let interp = self.prev_frame[c] + (self.curr_frame[c] - self.prev_frame[c]) * t;
                out_frames[base + c] = sanitize_f32_sample(interp);
            }
            self.phase += ratio;
        }

        total_out_frames
    }
}

/// Generates a gentle A-major triad chime (`440`, `554.37`, `659.25` Hz) with smooth
/// raised-cosine fade-in and fade-out, encoded as interleaved `S16LE` bytes.
pub fn generate_test_tone_s16le(
    sample_rate: u32,
    channels: u8,
    duration_ms: u32,
    amplitude: f32,
) -> Vec<u8> {
    let sr = sample_rate.max(1) as f32;
    let ch = usize::from(channels.clamp(1, 2));
    let amp = sanitize_f32_sample(amplitude).max(0.0);
    let total_frames = ((u64::from(sample_rate) * u64::from(duration_ms)) / 1000) as usize;
    if total_frames == 0 {
        return Vec::new();
    }

    let fade_frames = ((sr * 0.020) as usize).min(total_frames / 2).max(1);
    let freqs = [440.0_f32, 554.37_f32, 659.25_f32];
    let mut pcm = Vec::with_capacity(total_frames * ch * 2);

    for i in 0..total_frames {
        let t = (i as f32) / sr;
        let mut sum = 0.0_f32;
        for &f in &freqs {
            sum += (2.0 * PI * f * t).sin();
        }
        let mut env = 1.0_f32;
        if i < fade_frames {
            let phase = (i as f32) / (fade_frames as f32);
            env = 0.5 * (1.0 - (PI * phase).cos());
        } else if i >= total_frames - fade_frames {
            let rem = (total_frames - 1 - i) as f32;
            let phase = rem / (fade_frames as f32);
            env = 0.5 * (1.0 - (PI * phase).cos());
        }

        let sample = sanitize_f32_sample((sum / 3.0) * amp * env);
        let q = (sample * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
        let bytes = q.to_le_bytes();
        for _ in 0..ch {
            pcm.extend_from_slice(&bytes);
        }
    }

    pcm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_handles_nan_inf_subnormal_and_bounds() {
        assert_eq!(sanitize_f32_sample(f32::NAN), 0.0);
        assert_eq!(sanitize_f32_sample(f32::INFINITY), 0.0);
        assert_eq!(sanitize_f32_sample(f32::NEG_INFINITY), 0.0);
        assert_eq!(sanitize_f32_sample(1e-40_f32), 0.0);
        assert_eq!(sanitize_f32_sample(1e9_f32), 1.0);
        assert_eq!(sanitize_f32_sample(-42.0_f32), -1.0);
        assert_eq!(sanitize_f32_sample(0.25_f32), 0.25);
    }

    #[test]
    fn perceptual_gain_quadratic_and_muted() {
        assert_eq!(perceptual_gain(0.5, false), 0.25);
        assert_eq!(perceptual_gain(0.5, true), 0.0);
        assert_eq!(perceptual_gain(f32::NAN, false), 0.0);
        assert_eq!(perceptual_gain(2.0, false), 1.0);
    }

    #[test]
    fn gain_slewer_ramps_smoothly() {
        let mut slewer = GainSlewer::new(0.0, 48_000, 1.0); // 48 frames
        slewer.set_target(1.0);
        let mut prev = 0.0;
        for _ in 0..48 {
            let g = slewer.next_gain();
            assert!(g >= prev && g <= 1.0);
            prev = g;
        }
        assert!((slewer.current() - 1.0).abs() < 1e-5);
    }

    #[test]
    fn jitter_ring_buffer_handles_overrun_and_underrun() {
        let mut rb = JitterRingBuffer::new(4, 2);
        let input = [0.1, 0.1, 0.2, 0.2, 0.3, 0.3, 0.4, 0.4, 0.5, 0.5];
        rb.push_frames(&input);
        assert_eq!(rb.fill_frames(), 4);
        assert_eq!(rb.overruns(), 1);

        let mut out = [0.0_f32; 12]; // 6 frames requested, only 4 available
        let popped = rb.pop_frames(&mut out);
        assert_eq!(popped, 4);
        assert_eq!(rb.underruns(), 1);
        assert_eq!(out[0], 0.2); // oldest (0.1) dropped
        assert_eq!(out[6], 0.5);
        assert_eq!(out[8], 0.0); // underrun zero-filled
        assert_eq!(out[11], 0.0);
    }

    #[test]
    fn test_tone_s16le_length_and_non_silent() {
        let pcm = generate_test_tone_s16le(48_000, 2, 100, 0.25);
        assert_eq!(pcm.len(), 4800 * 2 * 2);
        assert!(pcm.iter().any(|&b| b != 0));
    }

    struct DriftSimResult {
        min_fill: usize,
        max_fill: usize,
        final_fill: usize,
        final_trim_ppm: f64,
        overruns: u64,
        underruns: u64,
    }

    /// Runs a 10-minute (28,800,000 frames @ 48 kHz) crystal clock mismatch simulation.
    fn simulate_10min_clock_drift(ppm_mismatch: f64, enabled: bool) -> DriftSimResult {
        const CHANNELS: usize = 2;
        const CHUNK_FRAMES: usize = 256;
        const TOTAL_FRAMES: usize = 28_800_000; // 10 minutes @ 48,000 Hz
        const TICKS: usize = TOTAL_FRAMES / CHUNK_FRAMES; // 112,500 chunks
        const RING_CAP: usize = 2048;
        const TARGET_FILL: usize = 1024;

        let mut rb = JitterRingBuffer::new(RING_CAP, CHANNELS);
        let prefill = vec![0.25_f32; (TARGET_FILL - CHUNK_FRAMES) * CHANNELS];
        rb.push_frames(&prefill);

        let mut resampler = AdaptiveDriftResampler::new(DriftConfig {
            enabled,
            target_fill_frames: TARGET_FILL,
            ..DriftConfig::default()
        });

        let mut sender_accum = 0.0_f64;
        let frames_per_tick = (CHUNK_FRAMES as f64) * (1.0 + ppm_mismatch * 1e-6);
        let sender_buf = [0.25_f32; (CHUNK_FRAMES + 4) * CHANNELS];
        let mut out_buf = [0.0_f32; CHUNK_FRAMES * CHANNELS];

        let mut min_fill = usize::MAX;
        let mut max_fill = 0usize;

        for _ in 0..TICKS {
            sender_accum += frames_per_tick;
            let produce = sender_accum.floor() as usize;
            sender_accum -= produce as f64;
            rb.push_frames(&sender_buf[..produce * CHANNELS]);

            let fill = rb.fill_frames();
            min_fill = min_fill.min(fill);
            max_fill = max_fill.max(fill);

            resampler.update_control(fill);
            let _ = resampler
                .process_from_source(&mut out_buf, CHANNELS, |frame| rb.pop_single_frame(frame));
        }

        DriftSimResult {
            min_fill,
            max_fill,
            final_fill: rb.fill_frames() + CHUNK_FRAMES,
            final_trim_ppm: resampler.trim_ppm(),
            overruns: rb.overruns(),
            underruns: rb.underruns(),
        }
    }

    #[test]
    fn adaptive_drift_resampler_10min_plus_and_minus_50ppm() {
        // +50 ppm (sender faster): ZERO overruns/underruns, tightly bounded near 1024
        let plus = simulate_10min_clock_drift(50.0, true);
        println!(
            "+50ppm enabled: min_fill={}, max_fill={}, final_fill={}, trim_ppm={:.2}, overruns={}, underruns={}",
            plus.min_fill, plus.max_fill, plus.final_fill, plus.final_trim_ppm, plus.overruns, plus.underruns
        );
        assert_eq!(plus.overruns, 0, "+50 ppm hit overruns");
        assert_eq!(plus.underruns, 0, "+50 ppm hit underruns");
        assert!(
            plus.min_fill >= 900 && plus.max_fill <= 1150,
            "+50 ppm fill drifted outside [900, 1150]: min={}, max={}, final={}",
            plus.min_fill,
            plus.max_fill,
            plus.final_fill
        );
        assert!(
            (plus.final_trim_ppm - 50.0).abs() < 2.0,
            "+50 ppm trim did not converge near +50: {}",
            plus.final_trim_ppm
        );

        // -50 ppm (sender slower): ZERO overruns/underruns, tightly bounded near 1024
        let minus = simulate_10min_clock_drift(-50.0, true);
        println!(
            "-50ppm enabled: min_fill={}, max_fill={}, final_fill={}, trim_ppm={:.2}, overruns={}, underruns={}",
            minus.min_fill, minus.max_fill, minus.final_fill, minus.final_trim_ppm, minus.overruns, minus.underruns
        );
        assert_eq!(minus.overruns, 0, "-50 ppm hit overruns");
        assert_eq!(minus.underruns, 0, "-50 ppm hit underruns");
        assert!(
            minus.min_fill >= 900 && minus.max_fill <= 1150,
            "-50 ppm fill drifted outside [900, 1150]: min={}, max={}, final={}",
            minus.min_fill,
            minus.max_fill,
            minus.final_fill
        );
        assert!(
            (minus.final_trim_ppm + 50.0).abs() < 2.0,
            "-50 ppm trim did not converge near -50: {}",
            minus.final_trim_ppm
        );

        // Control experiment: with enabled=false, +50 ppm MUST hit overruns and -50 ppm MUST hit underruns!
        let disabled_plus = simulate_10min_clock_drift(50.0, false);
        println!(
            "+50ppm disabled: min_fill={}, max_fill={}, final_fill={}, overruns={}, underruns={}",
            disabled_plus.min_fill,
            disabled_plus.max_fill,
            disabled_plus.final_fill,
            disabled_plus.overruns,
            disabled_plus.underruns
        );
        assert!(
            disabled_plus.overruns > 0,
            "expected disabled +50 ppm to overrun"
        );
        let disabled_minus = simulate_10min_clock_drift(-50.0, false);
        println!(
            "-50ppm disabled: min_fill={}, max_fill={}, final_fill={}, overruns={}, underruns={}",
            disabled_minus.min_fill,
            disabled_minus.max_fill,
            disabled_minus.final_fill,
            disabled_minus.overruns,
            disabled_minus.underruns
        );
        assert!(
            disabled_minus.underruns > 0,
            "expected disabled -50 ppm to underrun"
        );
    }
}
