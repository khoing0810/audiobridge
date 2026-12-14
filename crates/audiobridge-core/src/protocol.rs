//! `AB01` 48-byte wire header codec and strict protocol validation.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact 4-byte ASCII magic for AudioBridge v1 packets.
pub const AB01_MAGIC: [u8; 4] = *b"AB01";

/// Protocol version byte.
pub const AB01_VERSION: u8 = 0x01;

/// Exact `AB01` header / AAD size in bytes.
pub const HEADER_BYTES: usize = 48;

/// Poly1305 authentication tag size in bytes.
pub const TAG_BYTES: usize = 16;

/// Minimum valid `AB01` wire packet size (`48` header + `16` tag).
pub const MIN_PACKET_BYTES: usize = HEADER_BYTES + TAG_BYTES;

/// Maximum UDP payload size (`1280` IPv6/Tailscale TUN MTU - `40` IPv6 - `8` UDP).
pub const MAX_PACKET_BYTES: usize = 1232;

/// Maximum plaintext/ciphertext payload bytes inside an `AB01` packet (`1168`).
pub const MAX_PAYLOAD_BYTES: usize = MAX_PACKET_BYTES - MIN_PACKET_BYTES;

/// Maximum audio frame count allowed in a single `AB01` packet.
pub const MAX_AUDIO_FRAMES: u16 = 288;

/// Recommended audio quantum (256 frames @ 48 kHz = 5.33 ms).
pub const RECOMMENDED_AUDIO_FRAMES: u16 = 256;

/// Header flag bit 0: stream is muted; receiver MUST zero output samples.
pub const FLAG_MUTED: u16 = 0x0001;

/// Bitmask of all currently defined header flags. Any other bit MUST be zero.
pub const ALLOWED_FLAGS_MASK: u16 = FLAG_MUTED;

/// Whitelisted audio sample rates in Hz.
pub const ALLOWED_SAMPLE_RATES: [u32; 3] = [44_100, 48_000, 96_000];

/// Whitelisted channel counts.
pub const ALLOWED_CHANNELS: [u8; 2] = [1, 2];

/// Default AudioBridge UDP port.
pub const DEFAULT_UDP_PORT: u16 = 6980;

/// Default sample rate in Hz.
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;

/// Default channel count (stereo).
pub const DEFAULT_CHANNELS: u8 = 2;

/// `AB01` packet type discriminant.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PacketType {
    Audio = 1,
    TestTone = 2,
    Keepalive = 3,
}

impl PacketType {
    /// Parse a wire `u8` into a [`PacketType`].
    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::Audio),
            2 => Ok(Self::TestTone),
            3 => Ok(Self::Keepalive),
            other => Err(ProtocolError::InvalidPacketType(other)),
        }
    }
}

/// `AB01` PCM sample format discriminant.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SampleFormat {
    S16Le = 1,
    F32Le = 2,
}

impl SampleFormat {
    /// Parse a wire `u8` into a [`SampleFormat`].
    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::S16Le),
            2 => Ok(Self::F32Le),
            other => Err(ProtocolError::InvalidSampleFormat(other)),
        }
    }

    /// Size of a single mono sample in bytes.
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::S16Le => 2,
            Self::F32Le => 4,
        }
    }
}

/// Errors produced while parsing or validating `AB01` protocol headers/packets.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("packet too short: {actual} bytes (minimum {min})")]
    PacketTooShort { actual: usize, min: usize },

    #[error("packet too large: {actual} bytes (maximum {max})")]
    PacketTooLarge { actual: usize, max: usize },

    #[error("invalid AB01 magic bytes: {0:?}")]
    InvalidMagic([u8; 4]),

    #[error("unsupported AB01 version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid packet type: {0}")]
    InvalidPacketType(u8),

    #[error("invalid sample format: {0}")]
    InvalidSampleFormat(u8),

    #[error("unsupported channel count: {0} (allowed: 1 or 2)")]
    UnsupportedChannels(u8),

    #[error("unsupported sample rate: {0} Hz (allowed: 44100, 48000, 96000)")]
    UnsupportedSampleRate(u32),

    #[error("invalid frame count {frame_count} for packet type {packet_type:?}")]
    InvalidFrameCount {
        packet_type: PacketType,
        frame_count: u16,
    },

    #[error("reserved header flags set: 0x{0:04x}")]
    ReservedFlagsSet(u16),

    #[error("sequence number 0 is invalid")]
    ZeroSequence,

    #[error("payload size {payload_bytes} bytes exceeds AB01 maximum {max} bytes")]
    PayloadTooLarge { payload_bytes: usize, max: usize },

    #[error("payload length mismatch: header expects {expected} bytes, packet has {actual} bytes")]
    PayloadLengthMismatch { expected: usize, actual: usize },
}

/// Returns `true` if `sample_rate` is in the protocol whitelist (`44100`, `48000`, `96000`).
pub const fn is_allowed_sample_rate(sample_rate: u32) -> bool {
    matches!(sample_rate, 44_100 | 48_000 | 96_000)
}

/// Returns `true` if `channels` is in the protocol whitelist (`1`, `2`).
pub const fn is_allowed_channels(channels: u8) -> bool {
    matches!(channels, 1 | 2)
}

/// Parsed 48-byte `AB01` packet header (also used verbatim as ChaCha20-Poly1305 AAD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ab01Header {
    pub packet_type: PacketType,
    pub sample_format: SampleFormat,
    pub channels: u8,
    pub sample_rate: u32,
    pub frame_count: u16,
    pub flags: u16,
    pub session_id: [u8; 16],
    pub sequence: u64,
    pub timestamp_sec: u64,
}

impl Ab01Header {
    /// Returns `true` if `FLAG_MUTED` is set.
    pub const fn is_muted(&self) -> bool {
        (self.flags & FLAG_MUTED) != 0
    }

    /// Validates all header fields and returns the exact expected plaintext/ciphertext payload size in bytes.
    pub fn validate(&self) -> Result<usize, ProtocolError> {
        if !is_allowed_channels(self.channels) {
            return Err(ProtocolError::UnsupportedChannels(self.channels));
        }
        if !is_allowed_sample_rate(self.sample_rate) {
            return Err(ProtocolError::UnsupportedSampleRate(self.sample_rate));
        }
        if (self.flags & !ALLOWED_FLAGS_MASK) != 0 {
            return Err(ProtocolError::ReservedFlagsSet(self.flags));
        }
        if self.sequence == 0 {
            return Err(ProtocolError::ZeroSequence);
        }

        match self.packet_type {
            PacketType::Keepalive => {
                if self.frame_count != 0 {
                    return Err(ProtocolError::InvalidFrameCount {
                        packet_type: self.packet_type,
                        frame_count: self.frame_count,
                    });
                }
            }
            PacketType::Audio | PacketType::TestTone => {
                if self.frame_count == 0 || self.frame_count > MAX_AUDIO_FRAMES {
                    return Err(ProtocolError::InvalidFrameCount {
                        packet_type: self.packet_type,
                        frame_count: self.frame_count,
                    });
                }
            }
        }

        let payload_bytes = usize::from(self.frame_count)
            * usize::from(self.channels)
            * self.sample_format.bytes_per_sample();

        if payload_bytes > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge {
                payload_bytes,
                max: MAX_PAYLOAD_BYTES,
            });
        }

        Ok(payload_bytes)
    }

    /// Alias for [`Self::validate`] returning the expected payload length in bytes.
    pub fn expected_payload_bytes(&self) -> Result<usize, ProtocolError> {
        self.validate()
    }

    /// Encodes the header into its canonical 48-byte little-endian wire representation.
    pub fn encode(&self) -> Result<[u8; HEADER_BYTES], ProtocolError> {
        self.validate()?;
        let mut out = [0u8; HEADER_BYTES];
        out[0..4].copy_from_slice(&AB01_MAGIC);
        out[4] = AB01_VERSION;
        out[5] = self.packet_type as u8;
        out[6] = self.sample_format as u8;
        out[7] = self.channels;
        out[8..12].copy_from_slice(&self.sample_rate.to_le_bytes());
        out[12..14].copy_from_slice(&self.frame_count.to_le_bytes());
        out[14..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..32].copy_from_slice(&self.session_id);
        out[32..40].copy_from_slice(&self.sequence.to_le_bytes());
        out[40..48].copy_from_slice(&self.timestamp_sec.to_le_bytes());
        Ok(out)
    }

    /// Decodes and strictly validates a 48-byte `AB01` header slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_BYTES {
            return Err(ProtocolError::PacketTooShort {
                actual: bytes.len(),
                min: HEADER_BYTES,
            });
        }

        let magic: [u8; 4] = bytes[0..4].try_into().expect("slice length checked");
        if magic != AB01_MAGIC {
            return Err(ProtocolError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != AB01_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let packet_type = PacketType::from_u8(bytes[5])?;
        let sample_format = SampleFormat::from_u8(bytes[6])?;
        let channels = bytes[7];
        let sample_rate = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
        let frame_count = u16::from_le_bytes(bytes[12..14].try_into().expect("2 bytes"));
        let flags = u16::from_le_bytes(bytes[14..16].try_into().expect("2 bytes"));
        let session_id: [u8; 16] = bytes[16..32].try_into().expect("16 bytes");
        let sequence = u64::from_le_bytes(bytes[32..40].try_into().expect("8 bytes"));
        let timestamp_sec = u64::from_le_bytes(bytes[40..48].try_into().expect("8 bytes"));

        let header = Self {
            packet_type,
            sample_format,
            channels,
            sample_rate,
            frame_count,
            flags,
            session_id,
            sequence,
            timestamp_sec,
        };
        header.validate()?;
        Ok(header)
    }

    /// Validates full packet framing (`64 <= len <= 1232`), decodes the header,
    /// and verifies exact payload length match (`packet.len() - 64 == expected_payload_bytes`).
    pub fn decode_packet_header(packet: &[u8]) -> Result<(Self, usize), ProtocolError> {
        if packet.len() < MIN_PACKET_BYTES {
            return Err(ProtocolError::PacketTooShort {
                actual: packet.len(),
                min: MIN_PACKET_BYTES,
            });
        }
        if packet.len() > MAX_PACKET_BYTES {
            return Err(ProtocolError::PacketTooLarge {
                actual: packet.len(),
                max: MAX_PACKET_BYTES,
            });
        }

        let header = Self::decode(&packet[..HEADER_BYTES])?;
        let expected = header.validate()?;
        let actual = packet.len() - MIN_PACKET_BYTES;
        if actual != expected {
            return Err(ProtocolError::PayloadLengthMismatch { expected, actual });
        }
        Ok((header, expected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> Ab01Header {
        Ab01Header {
            packet_type: PacketType::Audio,
            sample_format: SampleFormat::S16Le,
            channels: 2,
            sample_rate: 48_000,
            frame_count: 256,
            flags: 0,
            session_id: [0x11; 16],
            sequence: 1,
            timestamp_sec: 1_765_680_000,
        }
    }

    #[test]
    fn header_roundtrip() {
        let hdr = sample_header();
        let encoded = hdr.encode().expect("encode");
        assert_eq!(encoded.len(), HEADER_BYTES);
        let decoded = Ab01Header::decode(&encoded).expect("decode");
        assert_eq!(hdr, decoded);
    }

    #[test]
    fn rejects_f32_stereo_exceeding_mtu() {
        let mut hdr = sample_header();
        hdr.sample_format = SampleFormat::F32Le;
        hdr.frame_count = 200; // 200 * 2 * 4 = 1600 > 1168
        assert!(matches!(
            hdr.validate(),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn keepalive_requires_zero_frames() {
        let mut hdr = sample_header();
        hdr.packet_type = PacketType::Keepalive;
        hdr.frame_count = 1;
        assert!(matches!(
            hdr.validate(),
            Err(ProtocolError::InvalidFrameCount { .. })
        ));
        hdr.frame_count = 0;
        assert_eq!(hdr.validate().unwrap(), 0);
    }
}
