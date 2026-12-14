//! `VBAN` 28-byte wire format codec for `tailscale-vban` and local `127.0.0.1` PipeWire loopback.

use crate::protocol::{is_allowed_channels, is_allowed_sample_rate, MAX_PACKET_BYTES};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact 4-byte ASCII magic for VBAN packets.
pub const VBAN_MAGIC: [u8; 4] = *b"VBAN";

/// Exact VBAN header size in bytes.
pub const VBAN_HEADER_BYTES: usize = 28;

/// Maximum VBAN UDP packet size (matches `AB01` MTU cap of 1232 bytes).
pub const VBAN_MAX_PACKET_BYTES: usize = MAX_PACKET_BYTES;

/// Maximum VBAN PCM payload bytes (`1232 - 28 = 1204`).
pub const VBAN_MAX_PAYLOAD_BYTES: usize = VBAN_MAX_PACKET_BYTES - VBAN_HEADER_BYTES;

/// Maximum frame count representable in VBAN (`format_nbs` is `frame_count - 1` in `0..=255`).
pub const VBAN_MAX_FRAMES: u16 = 256;

/// Standard VBAN sample rate lookup table (index `3` = 48000, `4` = 96000, `16` = 44100).
pub const VBAN_SR_TABLE: [u32; 21] = [
    6_000, 12_000, 24_000, 48_000, 96_000, 192_000, 384_000, 8_000, 16_000, 32_000, 64_000,
    128_000, 256_000, 512_000, 11_025, 22_050, 44_100, 88_200, 176_400, 352_800, 705_600,
];

/// VBAN PCM sample format (lower 3 bits of `format_bit`; upper 5 bits must be `0x00` for PCM).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VbanSampleFormat {
    S16Le = 0x01,
    F32Le = 0x04,
}

impl VbanSampleFormat {
    /// Parses the `format_bit` wire byte (enforcing PCM codec `0x00` in upper 5 bits).
    pub fn from_format_bit(byte: u8) -> Result<Self, VbanError> {
        match byte {
            0x01 => Ok(Self::S16Le),
            0x04 => Ok(Self::F32Le),
            other => Err(VbanError::UnsupportedSampleFormat(other)),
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

/// Errors produced by VBAN validation or codec operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VbanError {
    #[error("VBAN packet too short: {actual} bytes (minimum {min})")]
    PacketTooShort { actual: usize, min: usize },

    #[error("VBAN packet too large: {actual} bytes (maximum {max})")]
    PacketTooLarge { actual: usize, max: usize },

    #[error("invalid VBAN magic bytes: {0:?}")]
    InvalidMagic([u8; 4]),

    #[error("unsupported VBAN subprotocol in format_sr byte: 0x{0:02x}")]
    UnsupportedSubProtocol(u8),

    #[error("unsupported VBAN sample rate index: {0}")]
    UnsupportedSampleRateIndex(u8),

    #[error("unsupported sample rate: {0} Hz (allowed: 44100, 48000, 96000)")]
    UnsupportedSampleRate(u32),

    #[error("unsupported channel count: {0} (allowed: 1 or 2)")]
    UnsupportedChannels(u8),

    #[error("invalid VBAN frame count: {0} (allowed: 1..=256)")]
    InvalidFrameCount(u16),

    #[error("unsupported VBAN format_bit: 0x{0:02x} (allowed: 0x01 S16LE, 0x04 F32LE)")]
    UnsupportedSampleFormat(u8),

    #[error("invalid VBAN stream name {0:?} (must match ^[A-Za-z0-9_-]{{1,16}}$)")]
    InvalidStreamName(String),

    #[error("VBAN stream name field contains invalid bytes or non-zero padding after NUL")]
    MalformedStreamNameField,

    #[error("VBAN payload size {payload_bytes} bytes exceeds MTU limit {max} bytes")]
    PayloadTooLarge { payload_bytes: usize, max: usize },

    #[error(
        "VBAN payload length mismatch: header expects {expected} bytes, packet has {actual} bytes"
    )]
    PayloadLengthMismatch { expected: usize, actual: usize },
}

/// Maps an AudioBridge-whitelisted sample rate (`44100`, `48000`, `96000`) to its VBAN SR table index.
pub const fn sample_rate_to_vban_index(sample_rate: u32) -> Result<u8, VbanError> {
    match sample_rate {
        48_000 => Ok(3),
        96_000 => Ok(4),
        44_100 => Ok(16),
        other => Err(VbanError::UnsupportedSampleRate(other)),
    }
}

/// Validates a VBAN stream name against `^[A-Za-z0-9_-]{1,16}$`.
pub fn validate_vban_stream_name(name: &str) -> Result<(), VbanError> {
    if name.is_empty() || name.len() > 16 {
        return Err(VbanError::InvalidStreamName(name.to_string()));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(VbanError::InvalidStreamName(name.to_string()));
    }
    Ok(())
}

/// Parsed 28-byte VBAN audio packet header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VbanHeader {
    pub sample_rate: u32,
    pub frame_count: u16,
    pub channels: u8,
    pub sample_format: VbanSampleFormat,
    pub stream_name: String,
    pub nu_frame: u32,
}

impl VbanHeader {
    /// Validates all fields and returns the exact expected PCM payload length in bytes.
    pub fn validate(&self) -> Result<usize, VbanError> {
        if !is_allowed_sample_rate(self.sample_rate) {
            return Err(VbanError::UnsupportedSampleRate(self.sample_rate));
        }
        if !is_allowed_channels(self.channels) {
            return Err(VbanError::UnsupportedChannels(self.channels));
        }
        if self.frame_count == 0 || self.frame_count > VBAN_MAX_FRAMES {
            return Err(VbanError::InvalidFrameCount(self.frame_count));
        }
        validate_vban_stream_name(&self.stream_name)?;

        let payload_bytes = usize::from(self.frame_count)
            * usize::from(self.channels)
            * self.sample_format.bytes_per_sample();

        if payload_bytes > VBAN_MAX_PAYLOAD_BYTES {
            return Err(VbanError::PayloadTooLarge {
                payload_bytes,
                max: VBAN_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(payload_bytes)
    }

    /// Encodes the 28-byte VBAN header.
    pub fn encode(&self) -> Result<[u8; VBAN_HEADER_BYTES], VbanError> {
        self.validate()?;
        let sr_idx = sample_rate_to_vban_index(self.sample_rate)?;
        let mut out = [0u8; VBAN_HEADER_BYTES];
        out[0..4].copy_from_slice(&VBAN_MAGIC);
        out[4] = sr_idx; // upper 3 bits = 0x00 (Audio subprotocol)
        out[5] = (self.frame_count - 1) as u8;
        out[6] = self.channels - 1;
        out[7] = self.sample_format as u8;
        let name_bytes = self.stream_name.as_bytes();
        out[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
        out[24..28].copy_from_slice(&self.nu_frame.to_le_bytes());
        Ok(out)
    }

    /// Decodes and strictly validates a 28-byte VBAN header slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, VbanError> {
        if bytes.len() < VBAN_HEADER_BYTES {
            return Err(VbanError::PacketTooShort {
                actual: bytes.len(),
                min: VBAN_HEADER_BYTES,
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().expect("4 bytes");
        if magic != VBAN_MAGIC {
            return Err(VbanError::InvalidMagic(magic));
        }

        let format_sr = bytes[4];
        if (format_sr & 0xE0) != 0 {
            return Err(VbanError::UnsupportedSubProtocol(format_sr));
        }
        let sr_idx = format_sr & 0x1F;
        let sample_rate = *VBAN_SR_TABLE
            .get(usize::from(sr_idx))
            .ok_or(VbanError::UnsupportedSampleRateIndex(sr_idx))?;
        if !is_allowed_sample_rate(sample_rate) {
            return Err(VbanError::UnsupportedSampleRate(sample_rate));
        }

        let frame_count = u16::from(bytes[5]) + 1;
        let channels = bytes[6]
            .checked_add(1)
            .ok_or(VbanError::UnsupportedChannels(bytes[6]))?;
        let sample_format = VbanSampleFormat::from_format_bit(bytes[7])?;

        let raw_name = &bytes[8..24];
        let nul_pos = raw_name.iter().position(|&b| b == 0).unwrap_or(16);
        if raw_name[nul_pos..].iter().any(|&b| b != 0) {
            return Err(VbanError::MalformedStreamNameField);
        }
        let stream_name = std::str::from_utf8(&raw_name[..nul_pos])
            .map_err(|_| VbanError::MalformedStreamNameField)?
            .to_string();
        let nu_frame = u32::from_le_bytes(bytes[24..28].try_into().expect("4 bytes"));

        let header = Self {
            sample_rate,
            frame_count,
            channels,
            sample_format,
            stream_name,
            nu_frame,
        };
        header.validate()?;
        Ok(header)
    }

    /// Encodes a complete VBAN packet (`28-byte header || pcm_payload`) into `out`.
    pub fn encode_packet(&self, pcm_payload: &[u8], out: &mut Vec<u8>) -> Result<(), VbanError> {
        let expected = self.validate()?;
        if pcm_payload.len() != expected {
            return Err(VbanError::PayloadLengthMismatch {
                expected,
                actual: pcm_payload.len(),
            });
        }
        let header_bytes = self.encode()?;
        out.clear();
        out.reserve(VBAN_HEADER_BYTES + pcm_payload.len());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(pcm_payload);
        Ok(())
    }

    /// Decodes a complete VBAN wire packet, enforcing the `<= 1232` MTU cap and exact payload size.
    pub fn decode_packet(packet: &[u8]) -> Result<(Self, &[u8]), VbanError> {
        if packet.len() < VBAN_HEADER_BYTES {
            return Err(VbanError::PacketTooShort {
                actual: packet.len(),
                min: VBAN_HEADER_BYTES,
            });
        }
        if packet.len() > VBAN_MAX_PACKET_BYTES {
            return Err(VbanError::PacketTooLarge {
                actual: packet.len(),
                max: VBAN_MAX_PACKET_BYTES,
            });
        }
        let header = Self::decode(&packet[..VBAN_HEADER_BYTES])?;
        let expected = header.validate()?;
        let payload = &packet[VBAN_HEADER_BYTES..];
        if payload.len() != expected {
            return Err(VbanError::PayloadLengthMismatch {
                expected,
                actual: payload.len(),
            });
        }
        Ok((header, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vban_sr_indices_match_spec() {
        assert_eq!(VBAN_SR_TABLE[3], 48_000);
        assert_eq!(VBAN_SR_TABLE[4], 96_000);
        assert_eq!(VBAN_SR_TABLE[16], 44_100);
        assert_eq!(sample_rate_to_vban_index(48_000).unwrap(), 3);
        assert_eq!(sample_rate_to_vban_index(96_000).unwrap(), 4);
        assert_eq!(sample_rate_to_vban_index(44_100).unwrap(), 16);
    }

    #[test]
    fn vban_roundtrip() {
        let hdr = VbanHeader {
            sample_rate: 48_000,
            frame_count: 256,
            channels: 2,
            sample_format: VbanSampleFormat::S16Le,
            stream_name: "AudioBridge".to_string(),
            nu_frame: 42,
        };
        let payload = vec![0x55u8; 256 * 2 * 2];
        let mut pkt = Vec::new();
        hdr.encode_packet(&payload, &mut pkt).unwrap();
        assert_eq!(pkt.len(), 28 + 1024);

        let (decoded, decoded_payload) = VbanHeader::decode_packet(&pkt).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(decoded_payload, payload.as_slice());
    }
}
