#![forbid(unsafe_code)]

//! Shared pure-Rust AudioBridge runtime engine (`#![forbid(unsafe_code)]`, zero C deps).
//!
//! Provides lock-free `rtrb` SPSC audio rings, zero-allocation `AB01` AEAD & `VBAN`
//! live sender/receiver engines, authenticated `LIST_SINKS`/`PING` control handling,
//! multi-sink hot-switching, contention policies, adaptive clock-drift pull handles,
//! zero-C-dep Linux PipeWire backends, and multi-device pool management.

pub mod error;
pub mod linux_audio;
pub mod pool;
pub mod receiver;
pub mod sender;
pub mod spsc;
pub mod traits;

pub use error::EngineError;

use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UTC Unix timestamp in seconds.
pub fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
