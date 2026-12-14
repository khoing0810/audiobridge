//! Platform-neutral audio sink/source traits and exposed sink allowlist filtering.

use crate::error::EngineError;
use audiobridge_core::protocol::{
    is_allowed_sample_rate, SampleFormat, SinkDescriptor, DEFAULT_SAMPLE_RATE, MAX_SINK_NAME_LEN,
};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};

/// Local output sink exposed by a receiver node.
///
/// `os_id` is strictly local (e.g., PipeWire node name or CoreAudio UID) and is
/// NEVER serialized onto the wire in [`SinkDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposedSink {
    pub slot: u8,
    pub os_id: String,
    pub name: String,
    pub sample_rate: u32,
    pub is_default: bool,
}

impl ExposedSink {
    /// Converts this local sink into a wire-safe [`SinkDescriptor`] (never exposes `os_id`).
    pub fn to_descriptor(&self) -> SinkDescriptor {
        let mut clean_name: String = self
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_SINK_NAME_LEN)
            .collect();
        if clean_name.trim().is_empty() {
            clean_name = format!("Sink {}", self.slot.max(1));
        }
        let rate = if is_allowed_sample_rate(self.sample_rate) {
            self.sample_rate
        } else {
            DEFAULT_SAMPLE_RATE
        };
        SinkDescriptor {
            slot: self.slot.max(1),
            name: clean_name,
            rate,
            default: self.is_default,
        }
    }
}

/// Filters locally discovered sinks against `[node].expose_sinks` allowlist rules
/// and deterministically assigns wire slots `1..=255`.
///
/// Rules:
/// - `[]` -> empty (send-only node)
/// - `["*"]` -> all sinks
/// - explicit list -> exact match on `os_id` OR case-insensitive match on `name`
///
/// Preserves `is_default` (keeping only the first if multiple are marked default,
/// or marking the first sink as default if none are).
pub fn filter_exposed_sinks(all: &[ExposedSink], expose_rules: &[String]) -> Vec<ExposedSink> {
    if expose_rules.is_empty() {
        return Vec::new();
    }

    let allow_all = expose_rules.iter().any(|r| r == "*");
    let mut filtered = Vec::new();

    for sink in all {
        if filtered.len() >= usize::from(u8::MAX) {
            break;
        }
        let matched = allow_all
            || expose_rules
                .iter()
                .any(|rule| sink.os_id == *rule || sink.name.eq_ignore_ascii_case(rule));
        if matched {
            let mut entry = sink.clone();
            entry.slot = (filtered.len() + 1) as u8;
            filtered.push(entry);
        }
    }

    // Ensure at most one default, and at least one if non-empty.
    let mut saw_default = false;
    for entry in &mut filtered {
        if entry.is_default {
            if saw_default {
                entry.is_default = false;
            } else {
                saw_default = true;
            }
        }
    }
    if !saw_default {
        if let Some(first) = filtered.first_mut() {
            first.is_default = true;
        }
    }

    filtered
}

/// Platform-neutral enumerator for local audio output sinks.
pub trait SinkEnumerator: Send {
    fn enumerate_sinks(&self) -> Result<Vec<ExposedSink>, EngineError>;
}

/// Platform-neutral audio output sink for push-mode receivers.
pub trait AudioSink: Send {
    fn write_pcm(
        &mut self,
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), EngineError>;

    /// Optional hot-retargeting hook when an authenticated sender switches `sink_slot`.
    fn select_sink(&mut self, _os_id: &str) -> Result<(), EngineError> {
        Ok(())
    }
}

/// Platform-neutral audio input source for bounded/streaming senders.
pub trait AudioSource: Send {
    /// Reads PCM bytes into `out`, returning the number of bytes read (`0` on EOF).
    fn read_pcm(&mut self, out: &mut [u8]) -> Result<usize, EngineError>;
}

/// No-op sink for `capture-json` verification mode and benchmarks.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl AudioSink for NullSink {
    fn write_pcm(
        &mut self,
        _sample_rate: u32,
        _channels: u8,
        _format: SampleFormat,
        _pcm: &[u8],
    ) -> Result<(), EngineError> {
        Ok(())
    }
}

/// Raw PCM writer targeting process stdout.
#[derive(Debug)]
pub struct StdoutSink {
    stdout: io::Stdout,
}

impl StdoutSink {
    pub fn new() -> Self {
        Self {
            stdout: io::stdout(),
        }
    }
}

impl Default for StdoutSink {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioSink for StdoutSink {
    fn write_pcm(
        &mut self,
        _sample_rate: u32,
        _channels: u8,
        _format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), EngineError> {
        self.stdout.write_all(pcm)?;
        Ok(())
    }
}
