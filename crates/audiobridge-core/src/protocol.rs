//! `AB01` 48-byte wire header codec, authenticated control payloads, and strict protocol validation.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
pub const FLAG_MUTED: u8 = 0x01;

/// Bitmask of all currently defined header flags. Bits `1..7` MUST be zero.
pub const ALLOWED_FLAGS_MASK: u8 = FLAG_MUTED;

/// Sink slot `0` selects the receiver's default exposed output sink.
pub const DEFAULT_SINK_SLOT: u8 = 0;

/// Maximum allowed length (in Unicode scalar values / characters) of a sink display name.
pub const MAX_SINK_NAME_LEN: usize = 64;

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
    ListSinksReq = 4,
    SinkListResp = 5,
    PingReq = 6,
    PongResp = 7,
}

impl PacketType {
    /// Parse a wire `u8` into a [`PacketType`].
    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::Audio),
            2 => Ok(Self::TestTone),
            3 => Ok(Self::Keepalive),
            4 => Ok(Self::ListSinksReq),
            5 => Ok(Self::SinkListResp),
            6 => Ok(Self::PingReq),
            7 => Ok(Self::PongResp),
            other => Err(ProtocolError::InvalidPacketType(other)),
        }
    }

    /// Returns `true` for authenticated control packet types (`4..=7`).
    pub const fn is_control(self) -> bool {
        matches!(
            self,
            Self::ListSinksReq | Self::SinkListResp | Self::PingReq | Self::PongResp
        )
    }
}

/// `AB01` sample format discriminant (`0` is strictly reserved for control packets `4..=7`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SampleFormat {
    Control = 0,
    S16Le = 1,
    F32Le = 2,
}

impl SampleFormat {
    /// Parse a wire `u8` into a [`SampleFormat`].
    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0 => Ok(Self::Control),
            1 => Ok(Self::S16Le),
            2 => Ok(Self::F32Le),
            other => Err(ProtocolError::InvalidSampleFormat(other)),
        }
    }

    /// Size of a single mono sample in bytes (`0` for `Control`).
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::Control => 0,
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

    #[error("unsupported channel count: {0} (allowed: 1 or 2 for audio, 0 for control)")]
    UnsupportedChannels(u8),

    #[error(
        "unsupported sample rate: {0} Hz (allowed: 44100, 48000, 96000 for audio, 0 for control)"
    )]
    UnsupportedSampleRate(u32),

    #[error("invalid frame count {frame_count} for packet type {packet_type:?}")]
    InvalidFrameCount {
        packet_type: PacketType,
        frame_count: u16,
    },

    #[error("reserved header flags set: 0x{0:02x}")]
    ReservedFlagsSet(u8),

    #[error("sequence number 0 is invalid")]
    ZeroSequence,

    #[error("payload size {payload_bytes} bytes exceeds AB01 maximum {max} bytes")]
    PayloadTooLarge { payload_bytes: usize, max: usize },

    #[error("payload length mismatch: header expects {expected} bytes, packet has {actual} bytes")]
    PayloadLengthMismatch { expected: usize, actual: usize },

    #[error("invalid sink slot {0} in sink list (must be in 1..=255)")]
    InvalidSinkSlot(u8),

    #[error("duplicate sink slot {0} in sink list")]
    DuplicateSinkSlot(u8),

    #[error("invalid sink name {0:?} (must be non-empty, <= 64 chars, no control characters)")]
    InvalidSinkName(String),

    #[error("invalid sink list JSON payload: {0}")]
    InvalidSinkListJson(String),
}

/// Returns `true` if `sample_rate` is in the protocol whitelist (`44100`, `48000`, `96000`).
pub const fn is_allowed_sample_rate(sample_rate: u32) -> bool {
    matches!(sample_rate, 44_100 | 48_000 | 96_000)
}

/// Returns `true` if `channels` is in the protocol whitelist (`1`, `2`).
pub const fn is_allowed_channels(channels: u8) -> bool {
    matches!(channels, 1 | 2)
}

/// Descriptor for an exposed output sink returned in a `SinkListResp (5)` control packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkDescriptor {
    pub slot: u8,
    pub name: String,
    pub rate: u32,
    #[serde(rename = "default")]
    pub default: bool,
}

fn validate_sink_descriptors(sinks: &[SinkDescriptor]) -> Result<(), ProtocolError> {
    let mut seen_slots = HashSet::with_capacity(sinks.len());
    for sink in sinks {
        if sink.slot == 0 {
            return Err(ProtocolError::InvalidSinkSlot(sink.slot));
        }
        if !seen_slots.insert(sink.slot) {
            return Err(ProtocolError::DuplicateSinkSlot(sink.slot));
        }
        let trimmed = sink.name.trim();
        if trimmed.is_empty()
            || sink.name.chars().count() > MAX_SINK_NAME_LEN
            || sink.name.chars().any(char::is_control)
        {
            return Err(ProtocolError::InvalidSinkName(sink.name.clone()));
        }
        if !is_allowed_sample_rate(sink.rate) {
            return Err(ProtocolError::UnsupportedSampleRate(sink.rate));
        }
    }
    Ok(())
}

/// Validates and encodes a list of [`SinkDescriptor`]s into compact UTF-8 JSON (`<= MAX_PAYLOAD_BYTES`).
pub fn encode_sink_list(sinks: &[SinkDescriptor]) -> Result<Vec<u8>, ProtocolError> {
    validate_sink_descriptors(sinks)?;
    let bytes =
        serde_json::to_vec(sinks).map_err(|e| ProtocolError::InvalidSinkListJson(e.to_string()))?;
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge {
            payload_bytes: bytes.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    Ok(bytes)
}

/// Decodes and strictly validates a UTF-8 JSON [`SinkDescriptor`] list from a `SinkListResp` payload.
pub fn decode_sink_list(bytes: &[u8]) -> Result<Vec<SinkDescriptor>, ProtocolError> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge {
            payload_bytes: bytes.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    let sinks: Vec<SinkDescriptor> = serde_json::from_slice(bytes)
        .map_err(|e| ProtocolError::InvalidSinkListJson(e.to_string()))?;
    validate_sink_descriptors(&sinks)?;
    Ok(sinks)
}

/// Parsed 48-byte `AB01` packet header (also used verbatim as ChaCha20-Poly1305 AAD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ab01Header {
    pub packet_type: PacketType,
    pub sample_format: SampleFormat,
    pub channels: u8,
    pub sample_rate: u32,
    pub frame_count: u16,
    pub flags: u8,
    pub sink_slot: u8,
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
        if (self.flags & !ALLOWED_FLAGS_MASK) != 0 {
            return Err(ProtocolError::ReservedFlagsSet(self.flags));
        }
        if self.sequence == 0 {
            return Err(ProtocolError::ZeroSequence);
        }

        if self.packet_type.is_control() {
            if self.sample_format != SampleFormat::Control {
                return Err(ProtocolError::InvalidSampleFormat(self.sample_format as u8));
            }
            if self.channels != 0 {
                return Err(ProtocolError::UnsupportedChannels(self.channels));
            }
            if self.sample_rate != 0 {
                return Err(ProtocolError::UnsupportedSampleRate(self.sample_rate));
            }
            match self.packet_type {
                PacketType::ListSinksReq | PacketType::PingReq | PacketType::PongResp => {
                    if self.frame_count != 0 {
                        return Err(ProtocolError::InvalidFrameCount {
                            packet_type: self.packet_type,
                            frame_count: self.frame_count,
                        });
                    }
                    Ok(0)
                }
                PacketType::SinkListResp => {
                    let payload_bytes = usize::from(self.frame_count);
                    if payload_bytes > MAX_PAYLOAD_BYTES {
                        return Err(ProtocolError::PayloadTooLarge {
                            payload_bytes,
                            max: MAX_PAYLOAD_BYTES,
                        });
                    }
                    Ok(payload_bytes)
                }
                PacketType::Audio | PacketType::TestTone | PacketType::Keepalive => {
                    unreachable!("checked is_control()")
                }
            }
        } else {
            if self.sample_format == SampleFormat::Control {
                return Err(ProtocolError::InvalidSampleFormat(0));
            }
            if !is_allowed_channels(self.channels) {
                return Err(ProtocolError::UnsupportedChannels(self.channels));
            }
            if !is_allowed_sample_rate(self.sample_rate) {
                return Err(ProtocolError::UnsupportedSampleRate(self.sample_rate));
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
                PacketType::ListSinksReq
                | PacketType::SinkListResp
                | PacketType::PingReq
                | PacketType::PongResp => unreachable!("checked !is_control()"),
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
        out[14] = self.flags;
        out[15] = self.sink_slot;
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
        let flags = bytes[14];
        let sink_slot = bytes[15];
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
            sink_slot,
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
            sink_slot: 2,
            session_id: [0x11; 16],
            sequence: 1,
            timestamp_sec: 1_765_680_000,
        }
    }

    #[test]
    fn header_roundtrip_with_sink_slot() {
        let hdr = sample_header();
        let encoded = hdr.encode().expect("encode");
        assert_eq!(encoded.len(), HEADER_BYTES);
        assert_eq!(encoded[14], 0);
        assert_eq!(encoded[15], 2);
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

    #[test]
    fn control_packets_enforce_zero_audio_fields() {
        let mut hdr = Ab01Header {
            packet_type: PacketType::ListSinksReq,
            sample_format: SampleFormat::Control,
            channels: 0,
            sample_rate: 0,
            frame_count: 0,
            flags: 0,
            sink_slot: 0,
            session_id: [0x22; 16],
            sequence: 1,
            timestamp_sec: 1_765_680_000,
        };
        assert_eq!(hdr.validate().unwrap(), 0);
        let encoded = hdr.encode().unwrap();
        assert_eq!(Ab01Header::decode(&encoded).unwrap(), hdr);

        // Non-zero sample_format rejected on control packet
        hdr.sample_format = SampleFormat::S16Le;
        assert_eq!(hdr.validate(), Err(ProtocolError::InvalidSampleFormat(1)));
        hdr.sample_format = SampleFormat::Control;

        // Non-zero channels rejected
        hdr.channels = 2;
        assert_eq!(hdr.validate(), Err(ProtocolError::UnsupportedChannels(2)));
        hdr.channels = 0;

        // Non-zero sample_rate rejected
        hdr.sample_rate = 48_000;
        assert_eq!(
            hdr.validate(),
            Err(ProtocolError::UnsupportedSampleRate(48_000))
        );
        hdr.sample_rate = 0;

        // Non-zero frame_count rejected on ListSinksReq/PingReq/PongResp
        hdr.frame_count = 4;
        assert!(matches!(
            hdr.validate(),
            Err(ProtocolError::InvalidFrameCount { .. })
        ));

        // SinkListResp allows frame_count up to MAX_PAYLOAD_BYTES
        hdr.packet_type = PacketType::SinkListResp;
        hdr.frame_count = MAX_PAYLOAD_BYTES as u16;
        assert_eq!(hdr.validate().unwrap(), MAX_PAYLOAD_BYTES);

        hdr.frame_count = (MAX_PAYLOAD_BYTES + 1) as u16;
        assert!(matches!(
            hdr.validate(),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn audio_packets_reject_control_sample_format() {
        let mut hdr = sample_header();
        hdr.sample_format = SampleFormat::Control;
        assert_eq!(hdr.validate(), Err(ProtocolError::InvalidSampleFormat(0)));
    }

    #[test]
    fn sink_list_encode_decode_and_validation() {
        let sinks = vec![
            SinkDescriptor {
                slot: 1,
                name: "Desk Speakers".to_string(),
                rate: 48_000,
                default: true,
            },
            SinkDescriptor {
                slot: 2,
                name: "HDMI Monitor".to_string(),
                rate: 48_000,
                default: false,
            },
        ];
        let encoded = encode_sink_list(&sinks).unwrap();
        assert_eq!(
            std::str::from_utf8(&encoded).unwrap(),
            r#"[{"slot":1,"name":"Desk Speakers","rate":48000,"default":true},{"slot":2,"name":"HDMI Monitor","rate":48000,"default":false}]"#
        );
        let decoded = decode_sink_list(&encoded).unwrap();
        assert_eq!(decoded, sinks);

        // Slot 0 rejected
        let mut bad_slot = sinks.clone();
        bad_slot[0].slot = 0;
        assert_eq!(
            encode_sink_list(&bad_slot),
            Err(ProtocolError::InvalidSinkSlot(0))
        );

        // Duplicate slot rejected
        let mut dup_slot = sinks.clone();
        dup_slot[1].slot = 1;
        assert_eq!(
            encode_sink_list(&dup_slot),
            Err(ProtocolError::DuplicateSinkSlot(1))
        );

        // Control char in name rejected
        let mut bad_name = sinks.clone();
        bad_name[0].name = "Desk\nSpeakers".to_string();
        assert!(matches!(
            encode_sink_list(&bad_name),
            Err(ProtocolError::InvalidSinkName(_))
        ));

        // Overlong name (> 64 chars) rejected
        let mut long_name = sinks;
        long_name[0].name = "A".repeat(65);
        assert!(matches!(
            encode_sink_list(&long_name),
            Err(ProtocolError::InvalidSinkName(_))
        ));
    }
}
