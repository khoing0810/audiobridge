//! Unified error type for `audiobridge-engine`.

use audiobridge_core::config::ConfigError;
use audiobridge_core::crypto::CryptoError;
use audiobridge_core::dsp::DspError;
use audiobridge_core::pipewire::PipeWireError;
use audiobridge_core::protocol::ProtocolError;
use audiobridge_core::transport::TransportError;
use audiobridge_core::vban::VbanError;
use thiserror::Error;

/// Errors produced by `audiobridge-engine` components.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Vban(#[from] VbanError),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    PipeWire(#[from] PipeWireError),

    #[error(transparent)]
    Dsp(#[from] DspError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid UDP port {0} (must be non-zero)")]
    InvalidPort(u16),

    #[error("unsupported sample rate {0} Hz (allowed: 44100, 48000, 96000)")]
    UnsupportedSampleRate(u32),

    #[error("unsupported channel count {0} (allowed: 1 or 2)")]
    UnsupportedChannels(u8),

    #[error("invalid frame count {0} for wire format (must fit within MTU)")]
    InvalidFrameCount(u16),

    #[error("invalid stream name: {0}")]
    InvalidStreamName(String),

    #[error("invalid audio identifier: {0}")]
    InvalidIdentifier(String),

    #[error("tailscale-vban requires an explicit peer IP allowlist")]
    MissingPeerAllowlist,

    #[error("missing pre-shared key for AB01 transport")]
    MissingKey,

    #[error("peer {0:?} not found in pool configuration")]
    PeerNotFound(String),

    #[error("failed to resolve peer host {host:?}: {reason}")]
    HostResolutionFailed { host: String, reason: String },

    #[error("external command `{command}` failed: {details}")]
    CommandFailed { command: String, details: String },

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("protocol mismatch: {0}")]
    ProtocolMismatch(String),

    #[error("audio backend error: {0}")]
    AudioBackend(String),
}
