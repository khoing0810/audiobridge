//! Lock-free Single-Producer Single-Consumer (SPSC) audio ring buffer backed by `rtrb`.
//!
//! Designed for real-time audio callbacks: zero heap allocations and zero mutexes on
//! all push/pop operations.

use audiobridge_core::dsp::sanitize_f32_sample;
use audiobridge_core::protocol::RECOMMENDED_AUDIO_FRAMES;
use rtrb::{Consumer, Producer, RingBuffer};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::Thread;

/// Creates a lock-free SPSC audio ring buffer with power-of-two sample capacity
/// (`capacity_frames.next_power_of_two() * channels`).
///
/// `channels` is clamped to `1..=2`.
pub fn spsc_audio_ring(
    capacity_frames: usize,
    channels: usize,
) -> (SpscAudioProducer, SpscAudioConsumer) {
    let ch = channels.clamp(1, 2);
    let cap_frames = capacity_frames.max(1).next_power_of_two();
    let sample_cap = cap_frames * ch;
    let (producer, consumer) = RingBuffer::<f32>::new(sample_cap);
    let dropped_frames = Arc::new(AtomicU64::new(0));
    let default_quantum = usize::from(RECOMMENDED_AUDIO_FRAMES).min(cap_frames).max(1);

    (
        SpscAudioProducer {
            producer,
            channels: ch,
            capacity_frames: cap_frames,
            capacity_samples: sample_cap,
            dropped_frames: Arc::clone(&dropped_frames),
            consumer_thread: None,
            wake_quantum_frames: default_quantum,
        },
        SpscAudioConsumer {
            consumer,
            channels: ch,
            capacity_frames: cap_frames,
            dropped_frames,
        },
    )
}

/// Real-time-safe SPSC audio producer (zero allocations, zero mutexes).
pub struct SpscAudioProducer {
    producer: Producer<f32>,
    channels: usize,
    capacity_frames: usize,
    capacity_samples: usize,
    dropped_frames: Arc<AtomicU64>,
    consumer_thread: Option<Thread>,
    wake_quantum_frames: usize,
}

impl SpscAudioProducer {
    /// Registers the consumer OS thread to wake via `Thread::unpark` when a full
    /// packet quantum is queued.
    pub fn set_consumer_thread(&mut self, thread: Thread) {
        self.consumer_thread = Some(thread);
    }

    /// Sets the frame threshold at which [`Self::notify_consumer`] calls `thread.unpark()`.
    pub fn set_wake_quantum_frames(&mut self, quantum_frames: usize) {
        self.wake_quantum_frames = quantum_frames.clamp(1, self.capacity_frames);
    }

    /// Returns the number of channels per frame (`1` or `2`).
    pub const fn channels(&self) -> usize {
        self.channels
    }

    /// Returns the ring capacity in whole frames (power of two).
    pub const fn capacity_frames(&self) -> usize {
        self.capacity_frames
    }

    /// Approximate number of frames currently queued in the ring.
    pub fn available_frames(&self) -> usize {
        self.capacity_samples.saturating_sub(self.producer.slots()) / self.channels
    }

    /// Total frames dropped due to ring overrun (newest frames dropped).
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Shared handle to the atomic overrun drop counter.
    pub fn dropped_frames_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped_frames)
    }

    /// Lock-free consumer wake: calls `thread.unpark()` ONLY when at least
    /// `wake_quantum_frames` are queued in the ring.
    #[inline]
    pub fn notify_consumer(&self) {
        if let Some(ref thread) = self.consumer_thread {
            if self.available_frames() >= self.wake_quantum_frames {
                thread.unpark();
            }
        }
    }

    /// Unconditionally wakes the consumer thread (for shutdown/flush).
    #[inline]
    pub fn force_notify_consumer(&self) {
        if let Some(ref thread) = self.consumer_thread {
            thread.unpark();
        }
    }

    /// Pushes interleaved `f32` frames into the ring buffer, sanitizing each sample.
    ///
    /// Never touches the consumer read index: if the ring is full, newest overflow
    /// frames are dropped and `dropped_frames` is incremented. Returns the number
    /// of whole frames pushed.
    pub fn push_interleaved(&mut self, samples: &[f32]) -> usize {
        let total_frames = samples.len() / self.channels;
        if total_frames == 0 {
            return 0;
        }

        let free_frames = self.producer.slots() / self.channels;
        let to_write = total_frames.min(free_frames);
        let dropped = total_frames - to_write;
        if dropped > 0 {
            self.dropped_frames
                .fetch_add(dropped as u64, Ordering::Relaxed);
        }

        if to_write == 0 {
            self.notify_consumer();
            return 0;
        }

        let sample_count = to_write * self.channels;
        let wrote = match self.producer.write_chunk(sample_count) {
            Ok(mut chunk) => {
                let (first, second) = chunk.as_mut_slices();
                let first_len = first.len();
                for (dst, &src) in first.iter_mut().zip(&samples[..first_len]) {
                    *dst = sanitize_f32_sample(src);
                }
                for (dst, &src) in second.iter_mut().zip(&samples[first_len..sample_count]) {
                    *dst = sanitize_f32_sample(src);
                }
                chunk.commit_all();
                true
            }
            Err(_) => false,
        };
        if wrote {
            self.notify_consumer();
            to_write
        } else {
            self.dropped_frames
                .fetch_add(to_write as u64, Ordering::Relaxed);
            0
        }
    }

    /// Interleaves planar stereo `left` and `right` buffers directly into `rtrb`
    /// write chunks with zero heap allocations.
    ///
    /// Returns `0` if the ring was not configured for 2 channels. Drops newest frames
    /// on overrun and increments `dropped_frames`.
    pub fn push_planar_stereo(&mut self, left: &[f32], right: &[f32]) -> usize {
        if self.channels != 2 {
            return 0;
        }
        let total_frames = left.len().min(right.len());
        if total_frames == 0 {
            return 0;
        }

        let free_frames = self.producer.slots() / 2;
        let to_write = total_frames.min(free_frames);
        let dropped = total_frames - to_write;
        if dropped > 0 {
            self.dropped_frames
                .fetch_add(dropped as u64, Ordering::Relaxed);
        }

        if to_write == 0 {
            self.notify_consumer();
            return 0;
        }

        let wrote = match self.producer.write_chunk(to_write * 2) {
            Ok(mut chunk) => {
                let (first, second) = chunk.as_mut_slices();
                let first_len = first.len();
                let mut idx = 0usize;
                for i in 0..to_write {
                    let l = sanitize_f32_sample(left[i]);
                    let r = sanitize_f32_sample(right[i]);

                    if idx < first_len {
                        first[idx] = l;
                    } else {
                        second[idx - first_len] = l;
                    }
                    idx += 1;

                    if idx < first_len {
                        first[idx] = r;
                    } else {
                        second[idx - first_len] = r;
                    }
                    idx += 1;
                }
                chunk.commit_all();
                true
            }
            Err(_) => false,
        };
        if wrote {
            self.notify_consumer();
            to_write
        } else {
            self.dropped_frames
                .fetch_add(to_write as u64, Ordering::Relaxed);
            0
        }
    }
}

/// Real-time-safe SPSC audio consumer (zero allocations, zero mutexes).
pub struct SpscAudioConsumer {
    consumer: Consumer<f32>,
    channels: usize,
    capacity_frames: usize,
    dropped_frames: Arc<AtomicU64>,
}

impl SpscAudioConsumer {
    /// Returns the number of channels per frame (`1` or `2`).
    pub const fn channels(&self) -> usize {
        self.channels
    }

    /// Returns the ring capacity in whole frames.
    pub const fn capacity_frames(&self) -> usize {
        self.capacity_frames
    }

    /// Number of complete frames currently available to pop.
    pub fn available_frames(&self) -> usize {
        self.consumer.slots() / self.channels
    }

    /// Total frames dropped by the producer due to overrun.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Pops whole interleaved frames into `out`, returning the number of frames popped.
    pub fn pop_interleaved(&mut self, out: &mut [f32]) -> usize {
        let requested_frames = out.len() / self.channels;
        if requested_frames == 0 {
            return 0;
        }
        let avail_frames = self.consumer.slots() / self.channels;
        let to_read = requested_frames.min(avail_frames);
        if to_read == 0 {
            return 0;
        }

        let sample_count = to_read * self.channels;
        if let Ok(chunk) = self.consumer.read_chunk(sample_count) {
            let (first, second) = chunk.as_slices();
            let first_len = first.len();
            out[..first_len].copy_from_slice(first);
            out[first_len..sample_count].copy_from_slice(second);
            chunk.commit_all();
            to_read
        } else {
            0
        }
    }

    /// Pops a single interleaved frame into `frame` (`frame.len() >= channels`).
    /// Returns `true` if a complete frame was popped, or `false` if fewer than `channels` samples are ready.
    #[inline]
    pub fn pop_single_frame(&mut self, frame: &mut [f32]) -> bool {
        if frame.len() < self.channels || self.consumer.slots() < self.channels {
            return false;
        }
        for sample in &mut frame[..self.channels] {
            match self.consumer.pop() {
                Ok(val) => *sample = val,
                Err(_) => return false,
            }
        }
        true
    }
}
