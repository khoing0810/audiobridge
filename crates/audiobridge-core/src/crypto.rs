//! `AB01` cryptography: PSK key management, HKDF-SHA256 per-session subkeys
//! (pairwise and optional domain-separated shared pool keys), zero-allocation
//! ChaCha20-Poly1305 `AeadInPlace` sealing/opening, 64-packet anti-replay window,
//! and rate-limited LRU session cache.

use crate::dsp::sanitize_f32_bytes_le;
use crate::protocol::{
    encode_sink_list, Ab01Header, PacketType, ProtocolError, SampleFormat, SinkDescriptor,
    DEFAULT_SINK_SLOT, HEADER_BYTES, MAX_PACKET_BYTES, MAX_PAYLOAD_BYTES, TAG_BYTES,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Pre-shared key length in bytes (256 bits).
pub const PSK_BYTES: usize = 32;

/// Per-session random salt length in bytes (128 bits).
pub const SESSION_ID_BYTES: usize = 16;

/// Derived ChaCha20-Poly1305 session subkey length in bytes (256 bits).
pub const SESSION_KEY_BYTES: usize = 32;

/// ChaCha20-Poly1305 nonce length in bytes (96 bits).
pub const NONCE_BYTES: usize = 12;

/// Pairwise domain-separated HKDF-SHA256 `info` label (exact 31 ASCII bytes).
pub const HKDF_INFO: &[u8] = b"audiobridge-ab01-session-key-v1";

/// Shared pool key HKDF-SHA256 `info` prefix (`b"audiobridge-ab01-pool-v1:" || pool_domain`).
pub const HKDF_POOL_INFO_PREFIX: &[u8] = b"audiobridge-ab01-pool-v1:";

/// Maximum allowed length for a shared pool domain identifier.
pub const MAX_POOL_DOMAIN_LEN: usize = 32;

/// Default receiver maximum allowed UTC clock skew in seconds (±30 s).
pub const DEFAULT_MAX_CLOCK_SKEW_SEC: u64 = 30;

/// Default maximum number of authenticated sessions cached by a receiver.
pub const DEFAULT_MAX_SESSIONS: usize = 4;

/// Default unknown-session HKDF rate limit (derivations per second).
pub const DEFAULT_HKDF_RATE_LIMIT_PER_SEC: u32 = 8;

/// Default unknown-session HKDF token bucket burst capacity.
pub const DEFAULT_HKDF_BURST: u32 = 8;

/// Width of the sliding anti-replay bitmap in packets.
pub const ANTI_REPLAY_WINDOW_SIZE: u64 = 64;

/// Cryptographic, key-file, and receiver verification errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("invalid base64url PSK encoding: {0}")]
    InvalidBase64(String),

    #[error("invalid PSK length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid pool domain {0:?} (allowed: ^[A-Za-z0-9._-]{{1,32}}$)")]
    InvalidPoolDomain(String),

    #[error("key file I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error(
        "insecure key file permissions on {path} (mode 0o{mode:04o}; group/other bits must be 0)"
    )]
    InsecureKeyPermissions { path: PathBuf, mode: u32 },

    #[error("packet sequence counter exhausted (refusing to wrap u64::MAX)")]
    SequenceExhausted,

    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD authentication failed")]
    AuthenticationFailed,

    #[error("source IP {0} is not in the configured peer allowlist")]
    PeerNotAllowed(IpAddr),

    #[error(
        "packet timestamp {packet_ts} outside ±{max_skew}s window around receiver time {now_ts}"
    )]
    TimestampOutOfWindow {
        packet_ts: u64,
        now_ts: u64,
        max_skew: u64,
    },

    #[error("replay or stale sequence number detected: {sequence}")]
    ReplayDetected { sequence: u64 },

    #[error("unknown-session HKDF rate limit exceeded")]
    HkdfRateLimited,

    #[error("payload length mismatch: expected {expected} bytes, got {actual} bytes")]
    PayloadSizeMismatch { expected: usize, actual: usize },
}

/// Validates a shared pool domain identifier against `^[A-Za-z0-9._-]{1,32}$`.
pub fn validate_pool_domain(domain: &str) -> Result<(), CryptoError> {
    if domain.is_empty() || domain.len() > MAX_POOL_DOMAIN_LEN {
        return Err(CryptoError::InvalidPoolDomain(domain.to_string()));
    }
    let valid = domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(CryptoError::InvalidPoolDomain(domain.to_string()));
    }
    Ok(())
}

/// 256-bit Pre-Shared Key with automatic zeroization on drop and redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Psk([u8; PSK_BYTES]);

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Psk([REDACTED])")
    }
}

impl PartialEq for Psk {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for Psk {}

impl Psk {
    /// Generates a fresh 256-bit key using the operating system CSPRNG (`OsRng`).
    pub fn generate() -> Self {
        let mut bytes = [0u8; PSK_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Constructs a [`Psk`] from raw 32-byte key material.
    pub const fn from_bytes(bytes: [u8; PSK_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the raw 32-byte key material.
    pub const fn as_bytes(&self) -> &[u8; PSK_BYTES] {
        &self.0
    }

    /// Encodes the PSK as unpadded URL-safe Base64 (exact 43 ASCII characters).
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Decodes a PSK from unpadded URL-safe Base64 (trimming surrounding whitespace).
    pub fn from_base64url(encoded: &str) -> Result<Self, CryptoError> {
        let trimmed = encoded.trim();
        let mut decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;

        if decoded.len() != PSK_BYTES {
            let actual = decoded.len();
            decoded.zeroize();
            return Err(CryptoError::InvalidKeyLength {
                expected: PSK_BYTES,
                actual,
            });
        }

        let mut bytes = [0u8; PSK_BYTES];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self(bytes))
    }

    /// Atomically writes the PSK to `path` with strict `0o600` permissions on Unix.
    ///
    /// Uses a unique temporary file in the same directory created with `mode(0o600)`
    /// and `create_new(true)`, flushes to disk, enforces `0o600`, and renames into place.
    pub fn write_file_atomic(&self, path: impl AsRef<Path>) -> Result<(), CryptoError> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut rand_suffix = [0u8; 8];
        OsRng.fill_bytes(&mut rand_suffix);
        let mut suffix_hex = String::with_capacity(16);
        for b in rand_suffix {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix_hex, "{b:02x}");
        }

        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("audiobridge.key");
        let tmp_path = parent.join(format!(".{base_name}.{suffix_hex}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let mut encoded = self.to_base64url();
        encoded.push('\n');

        let write_result = (|| -> std::io::Result<()> {
            let mut file = opts.open(&tmp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            #[cfg(unix)]
            {
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            }
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        encoded.zeroize();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(CryptoError::Io(err));
        }

        Ok(())
    }

    /// Loads a PSK from `path`, refusing files with any group/other permission bits (`mode & 0o077 != 0`) on Unix.
    pub fn read_file_strict(path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            let mode = fs::metadata(path)?.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(CryptoError::InsecureKeyPermissions {
                    path: path.to_path_buf(),
                    mode,
                });
            }
        }

        let mut contents = fs::read_to_string(path)?;
        let result = Self::from_base64url(&contents);
        contents.zeroize();
        result
    }
}

/// 256-bit per-session ChaCha20-Poly1305 subkey with `ZeroizeOnDrop` and redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey([u8; SESSION_KEY_BYTES]);

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey([REDACTED])")
    }
}

impl PartialEq for SessionKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for SessionKey {}

impl SessionKey {
    /// Returns a reference to the raw 32-byte derived session key.
    pub const fn as_bytes(&self) -> &[u8; SESSION_KEY_BYTES] {
        &self.0
    }
}

/// Derives a 32-byte per-session subkey via pairwise
/// `HKDF-SHA256(salt = session_id, IKM = psk, info = "audiobridge-ab01-session-key-v1")`.
pub fn derive_session_key(psk: &Psk, session_id: &[u8; SESSION_ID_BYTES]) -> SessionKey {
    let hk = Hkdf::<Sha256>::new(Some(session_id), psk.as_bytes());
    let mut okm = [0u8; SESSION_KEY_BYTES];
    hk.expand(HKDF_INFO, &mut okm)
        .expect("32-byte HKDF-SHA256 output is always valid");
    SessionKey(okm)
}

/// Derives a 32-byte per-session subkey with optional shared pool domain separation.
///
/// - When `pool_domain` is `None`, uses pairwise `HKDF_INFO` (`"audiobridge-ab01-session-key-v1"`).
/// - When `pool_domain` is `Some(domain)`, validates `domain` against `^[A-Za-z0-9._-]{1,32}$`
///   and uses `b"audiobridge-ab01-pool-v1:" || domain.as_bytes()` with zero heap allocations.
pub fn derive_session_key_with_domain(
    psk: &Psk,
    session_id: &[u8; SESSION_ID_BYTES],
    pool_domain: Option<&str>,
) -> Result<SessionKey, CryptoError> {
    match pool_domain {
        None => Ok(derive_session_key(psk, session_id)),
        Some(domain) => {
            validate_pool_domain(domain)?;
            let prefix_len = HKDF_POOL_INFO_PREFIX.len();
            let domain_bytes = domain.as_bytes();
            let total_len = prefix_len + domain_bytes.len();
            let mut info_buf = [0u8; 64]; // 25 + 32 = 57 <= 64
            info_buf[..prefix_len].copy_from_slice(HKDF_POOL_INFO_PREFIX);
            info_buf[prefix_len..total_len].copy_from_slice(domain_bytes);

            let hk = Hkdf::<Sha256>::new(Some(session_id), psk.as_bytes());
            let mut okm = [0u8; SESSION_KEY_BYTES];
            hk.expand(&info_buf[..total_len], &mut okm)
                .expect("32-byte HKDF-SHA256 output is always valid");
            Ok(SessionKey(okm))
        }
    }
}

/// Constructs the 12-byte ChaCha20-Poly1305 nonce: `[0, 0, 0, 0] || sequence.to_le_bytes()`.
pub fn build_nonce(sequence: u64) -> [u8; NONCE_BYTES] {
    let mut nonce = [0u8; NONCE_BYTES];
    nonce[4..12].copy_from_slice(&sequence.to_le_bytes());
    nonce
}

/// Stateful `AB01` AEAD packet sender with fresh CSPRNG `session_id` and strictly monotonic `sequence`.
pub struct Ab01Sender {
    session_id: [u8; SESSION_ID_BYTES],
    session_key: SessionKey,
    next_sequence: u64,
}

impl fmt::Debug for Ab01Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ab01Sender")
            .field("session_id", &self.session_id)
            .field("session_key", &self.session_key)
            .field("next_sequence", &self.next_sequence)
            .finish()
    }
}

impl Ab01Sender {
    /// Creates a new pairwise sender with a fresh 128-bit CSPRNG `session_id` and `sequence = 1`.
    pub fn new(psk: &Psk) -> Self {
        let mut session_id = [0u8; SESSION_ID_BYTES];
        OsRng.fill_bytes(&mut session_id);
        Self::with_session_id(psk, session_id)
    }

    /// Creates a new sender with a fresh CSPRNG `session_id` and optional shared pool domain separation.
    pub fn new_with_domain(psk: &Psk, pool_domain: Option<&str>) -> Result<Self, CryptoError> {
        let mut session_id = [0u8; SESSION_ID_BYTES];
        OsRng.fill_bytes(&mut session_id);
        Self::with_session_id_and_domain(psk, session_id, 1, pool_domain)
    }

    /// Creates a deterministic pairwise sender with a caller-supplied `session_id` (primarily for golden tests).
    pub fn with_session_id(psk: &Psk, session_id: [u8; SESSION_ID_BYTES]) -> Self {
        let session_key = derive_session_key(psk, &session_id);
        Self {
            session_id,
            session_key,
            next_sequence: 1,
        }
    }

    /// Creates a pairwise sender with an explicit `session_id` and starting `next_sequence` (`>= 1`).
    /// Setting `next_sequence == u64::MAX` produces an immediately exhausted sender for testing.
    pub fn with_session_id_and_sequence(
        psk: &Psk,
        session_id: [u8; SESSION_ID_BYTES],
        next_sequence: u64,
    ) -> Result<Self, CryptoError> {
        Self::with_session_id_and_domain(psk, session_id, next_sequence, None)
    }

    /// Creates a sender with explicit `session_id`, starting `next_sequence`, and optional shared pool domain.
    pub fn with_session_id_and_domain(
        psk: &Psk,
        session_id: [u8; SESSION_ID_BYTES],
        next_sequence: u64,
        pool_domain: Option<&str>,
    ) -> Result<Self, CryptoError> {
        if next_sequence == 0 {
            return Err(CryptoError::Protocol(ProtocolError::ZeroSequence));
        }
        let session_key = derive_session_key_with_domain(psk, &session_id, pool_domain)?;
        Ok(Self {
            session_id,
            session_key,
            next_sequence,
        })
    }

    /// Returns this sender's 16-byte session ID.
    pub const fn session_id(&self) -> &[u8; SESSION_ID_BYTES] {
        &self.session_id
    }

    /// Returns a reference to this sender's derived session subkey.
    pub const fn session_key(&self) -> &SessionKey {
        &self.session_key
    }

    /// Returns the next sequence number that will be assigned.
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Zero-allocation hot path: seals an `AB01` packet directly into a fixed `[u8; MAX_PACKET_BYTES]`
    /// buffer using `ChaCha20Poly1305::encrypt_in_place_detached`, returning `(header, packet_len)`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_into_array(
        &mut self,
        packet_type: PacketType,
        sample_format: SampleFormat,
        channels: u8,
        sample_rate: u32,
        frame_count: u16,
        flags: u8,
        sink_slot: u8,
        timestamp_sec: u64,
        payload: &[u8],
        out: &mut [u8; MAX_PACKET_BYTES],
    ) -> Result<(Ab01Header, usize), CryptoError> {
        if self.next_sequence == u64::MAX {
            return Err(CryptoError::SequenceExhausted);
        }

        let header = Ab01Header {
            packet_type,
            sample_format,
            channels,
            sample_rate,
            frame_count,
            flags,
            sink_slot,
            session_id: self.session_id,
            sequence: self.next_sequence,
            timestamp_sec,
        };

        let expected = header.validate()?;
        if payload.len() != expected {
            return Err(CryptoError::PayloadSizeMismatch {
                expected,
                actual: payload.len(),
            });
        }

        let header_bytes = header.encode()?;
        let nonce_bytes = build_nonce(header.sequence);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let cipher = ChaCha20Poly1305::new(self.session_key.as_bytes().into());

        let payload_end = HEADER_BYTES + payload.len();
        let total_len = payload_end + TAG_BYTES;

        out[..HEADER_BYTES].copy_from_slice(&header_bytes);
        out[HEADER_BYTES..payload_end].copy_from_slice(payload);

        let tag = cipher
            .encrypt_in_place_detached(nonce, &header_bytes, &mut out[HEADER_BYTES..payload_end])
            .map_err(|_| CryptoError::EncryptionFailed)?;
        out[payload_end..total_len].copy_from_slice(tag.as_slice());

        self.next_sequence += 1;
        Ok((header, total_len))
    }

    /// Seals an `AB01` packet directly into `out` via `encrypt_in_place_detached`
    /// (zero intermediate heap allocations; reuses `out`'s existing capacity).
    ///
    /// Fails closed before `u64::MAX` (`CryptoError::SequenceExhausted`).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_packet(
        &mut self,
        packet_type: PacketType,
        sample_format: SampleFormat,
        channels: u8,
        sample_rate: u32,
        frame_count: u16,
        flags: u8,
        sink_slot: u8,
        timestamp_sec: u64,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        if self.next_sequence == u64::MAX {
            return Err(CryptoError::SequenceExhausted);
        }

        let header = Ab01Header {
            packet_type,
            sample_format,
            channels,
            sample_rate,
            frame_count,
            flags,
            sink_slot,
            session_id: self.session_id,
            sequence: self.next_sequence,
            timestamp_sec,
        };

        let expected = header.validate()?;
        if payload.len() != expected {
            return Err(CryptoError::PayloadSizeMismatch {
                expected,
                actual: payload.len(),
            });
        }

        let header_bytes = header.encode()?;
        let nonce_bytes = build_nonce(header.sequence);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let cipher = ChaCha20Poly1305::new(self.session_key.as_bytes().into());

        out.clear();
        out.reserve(HEADER_BYTES + payload.len() + TAG_BYTES);
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(payload);

        let tag = cipher
            .encrypt_in_place_detached(nonce, &header_bytes, &mut out[HEADER_BYTES..])
            .map_err(|_| CryptoError::EncryptionFailed)?;
        out.extend_from_slice(tag.as_slice());

        self.next_sequence += 1;
        Ok(header)
    }

    /// Convenience wrapper that seals an `Audio` packet into `out`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_audio_packet(
        &mut self,
        sample_format: SampleFormat,
        channels: u8,
        sample_rate: u32,
        frame_count: u16,
        flags: u8,
        sink_slot: u8,
        timestamp_sec: u64,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        self.seal_packet(
            PacketType::Audio,
            sample_format,
            channels,
            sample_rate,
            frame_count,
            flags,
            sink_slot,
            timestamp_sec,
            payload,
            out,
        )
    }

    /// Convenience wrapper that seals a 0-frame `Keepalive` packet into `out`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_keepalive(
        &mut self,
        sample_format: SampleFormat,
        channels: u8,
        sample_rate: u32,
        flags: u8,
        sink_slot: u8,
        timestamp_sec: u64,
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        self.seal_packet(
            PacketType::Keepalive,
            sample_format,
            channels,
            sample_rate,
            0,
            flags,
            sink_slot,
            timestamp_sec,
            &[],
            out,
        )
    }

    /// Seals an authenticated control packet (`ListSinksReq`, `SinkListResp`, `PingReq`, `PongResp`).
    pub fn seal_control_packet(
        &mut self,
        packet_type: PacketType,
        flags: u8,
        sink_slot: u8,
        timestamp_sec: u64,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        if !packet_type.is_control() {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPacketType(
                packet_type as u8,
            )));
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(CryptoError::Protocol(ProtocolError::PayloadTooLarge {
                payload_bytes: payload.len(),
                max: MAX_PAYLOAD_BYTES,
            }));
        }
        self.seal_packet(
            packet_type,
            SampleFormat::Control,
            0,
            0,
            payload.len() as u16,
            flags,
            sink_slot,
            timestamp_sec,
            payload,
            out,
        )
    }

    /// Seals an authenticated `ListSinksReq (4)` packet (64 wire bytes).
    pub fn seal_list_sinks_req(
        &mut self,
        timestamp_sec: u64,
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        self.seal_control_packet(
            PacketType::ListSinksReq,
            0,
            DEFAULT_SINK_SLOT,
            timestamp_sec,
            &[],
            out,
        )
    }

    /// Encodes and seals an authenticated `SinkListResp (5)` packet containing the JSON sink list.
    pub fn seal_sink_list_resp(
        &mut self,
        sinks: &[SinkDescriptor],
        timestamp_sec: u64,
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        let json_payload = encode_sink_list(sinks)?;
        self.seal_control_packet(
            PacketType::SinkListResp,
            0,
            DEFAULT_SINK_SLOT,
            timestamp_sec,
            &json_payload,
            out,
        )
    }

    /// Seals an authenticated `PingReq (6)` packet (64 wire bytes).
    pub fn seal_ping_req(
        &mut self,
        timestamp_sec: u64,
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        self.seal_control_packet(
            PacketType::PingReq,
            0,
            DEFAULT_SINK_SLOT,
            timestamp_sec,
            &[],
            out,
        )
    }

    /// Seals an authenticated `PongResp (7)` packet (64 wire bytes).
    pub fn seal_pong_resp(
        &mut self,
        timestamp_sec: u64,
        out: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        self.seal_control_packet(
            PacketType::PongResp,
            0,
            DEFAULT_SINK_SLOT,
            timestamp_sec,
            &[],
            out,
        )
    }
}

/// 64-packet sliding anti-replay window with separated non-mutating `check` and mutating `commit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AntiReplayWindow {
    highest_seq: u64,
    bitmap: u64,
}

impl AntiReplayWindow {
    /// Creates an empty anti-replay window.
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
        }
    }

    /// Returns the highest committed sequence number (`0` if none committed yet).
    pub const fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    /// Non-mutating check: returns `Ok(())` if `seq` is fresh and acceptable, or `Err` if duplicate/too old.
    pub fn check(&self, seq: u64) -> Result<(), CryptoError> {
        if seq == 0 {
            return Err(CryptoError::Protocol(ProtocolError::ZeroSequence));
        }
        if self.highest_seq == 0 || seq > self.highest_seq {
            return Ok(());
        }
        let delta = self.highest_seq - seq;
        if delta >= ANTI_REPLAY_WINDOW_SIZE {
            return Err(CryptoError::ReplayDetected { sequence: seq });
        }
        if (self.bitmap & (1u64 << delta)) != 0 {
            return Err(CryptoError::ReplayDetected { sequence: seq });
        }
        Ok(())
    }

    /// Commits a verified sequence number into the sliding window.
    /// MUST ONLY be called after AEAD verification succeeds.
    pub fn commit(&mut self, seq: u64) {
        if seq == 0 {
            return;
        }
        if self.highest_seq == 0 {
            self.highest_seq = seq;
            self.bitmap = 1;
        } else if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= ANTI_REPLAY_WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
        } else {
            let delta = self.highest_seq - seq;
            if delta < ANTI_REPLAY_WINDOW_SIZE {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

/// Deterministic integer-millitoken bucket rate limiter for unknown-session HKDF derivations.
#[derive(Clone, Debug)]
struct HkdfRateLimiter {
    rate_per_sec: u32,
    burst: u32,
    tokens_milli: u64,
    last_refill_ms: Option<u64>,
}

impl HkdfRateLimiter {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        Self {
            rate_per_sec,
            burst,
            tokens_milli: u64::from(burst).saturating_mul(1000),
            last_refill_ms: None,
        }
    }

    fn allow(&mut self, now_monotonic_ms: u64) -> bool {
        let max_milli = u64::from(self.burst).saturating_mul(1000);
        if let Some(last) = self.last_refill_ms {
            let elapsed_ms = now_monotonic_ms.saturating_sub(last);
            // rate_per_sec tokens/sec == rate_per_sec millitokens/ms
            let added = elapsed_ms.saturating_mul(u64::from(self.rate_per_sec));
            self.tokens_milli = self.tokens_milli.saturating_add(added).min(max_milli);
        }
        self.last_refill_ms = Some(now_monotonic_ms);

        if self.tokens_milli >= 1000 {
            self.tokens_milli -= 1000;
            true
        } else {
            false
        }
    }
}

/// Configuration knobs for [`Ab01Receiver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiverConfig {
    pub max_clock_skew_sec: u64,
    pub max_sessions: usize,
    pub hkdf_rate_limit_per_sec: u32,
    pub hkdf_burst: u32,
    pub allowed_peer_ip: Option<IpAddr>,
    pub pool_domain: Option<String>,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SEC,
            max_sessions: DEFAULT_MAX_SESSIONS,
            hkdf_rate_limit_per_sec: DEFAULT_HKDF_RATE_LIMIT_PER_SEC,
            hkdf_burst: DEFAULT_HKDF_BURST,
            allowed_peer_ip: None,
            pool_domain: None,
        }
    }
}

struct SessionEntry {
    session_id: [u8; SESSION_ID_BYTES],
    session_key: SessionKey,
    replay: AntiReplayWindow,
}

/// Fail-closed `AB01` AEAD receiver implementing the exact verification order from `docs/PROTOCOL.md §3.5`.
pub struct Ab01Receiver {
    psk: Psk,
    config: ReceiverConfig,
    /// Authenticated LRU session cache (index `0` is MRU, last is LRU).
    sessions: Vec<SessionEntry>,
    hkdf_limiter: HkdfRateLimiter,
}

impl fmt::Debug for Ab01Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ab01Receiver")
            .field("psk", &self.psk)
            .field("config", &self.config)
            .field("active_sessions", &self.sessions.len())
            .finish()
    }
}

impl Ab01Receiver {
    /// Creates a new [`Ab01Receiver`] with the given PSK and configuration.
    pub fn new(psk: Psk, config: ReceiverConfig) -> Self {
        let cap = config.max_sessions.max(1);
        let hkdf_limiter = HkdfRateLimiter::new(config.hkdf_rate_limit_per_sec, config.hkdf_burst);
        Self {
            psk,
            config,
            sessions: Vec::with_capacity(cap),
            hkdf_limiter,
        }
    }

    /// Creates a new [`Ab01Receiver`], eagerly validating `config.pool_domain` if set.
    pub fn try_new(psk: Psk, config: ReceiverConfig) -> Result<Self, CryptoError> {
        if let Some(ref domain) = config.pool_domain {
            validate_pool_domain(domain)?;
        }
        Ok(Self::new(psk, config))
    }

    /// Returns the number of authenticated sessions currently in the LRU cache.
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if `session_id` is currently present in the authenticated LRU cache.
    pub fn has_session(&self, session_id: &[u8; SESSION_ID_BYTES]) -> bool {
        self.sessions.iter().any(|s| &s.session_id == session_id)
    }

    /// Verifies and decrypts an `AB01` wire packet directly into `out_payload` using
    /// `ChaCha20Poly1305::decrypt_in_place_detached` (zero intermediate heap allocations).
    ///
    /// Enforces the exact fail-closed order from `docs/PROTOCOL.md §3.5`:
    /// 1. Framing (`64..=1232`) + strict 48-byte header + exact payload length match
    /// 2. Optional peer IP allowlist
    /// 3. Timestamp freshness (`abs_diff(now_unix_sec, header.timestamp_sec) <= max_clock_skew_sec`)
    /// 4. Cached session non-mutating anti-replay pre-check OR rate-limited HKDF derivation (without cache eviction)
    /// 5. ChaCha20-Poly1305 AEAD verification (`aad = header[0..48]`, `nonce = [0;4] || seq_le`)
    /// 6. ONLY on AEAD success: insert/promote in LRU cache, commit sequence to replay window
    /// 7. For audio packets (`!header.packet_type.is_control()`): apply `FLAG_MUTED` zeroing / `F32Le` sanitization.
    pub fn open_packet(
        &mut self,
        packet: &[u8],
        source_ip: Option<IpAddr>,
        now_unix_sec: u64,
        now_monotonic_ms: u64,
        out_payload: &mut Vec<u8>,
    ) -> Result<Ab01Header, CryptoError> {
        // 1. Length + strict header + exact payload length match
        let (header, expected_payload_len) = Ab01Header::decode_packet_header(packet)?;

        // 2. Peer IP allowlist (when configured)
        if let Some(allowed) = self.config.allowed_peer_ip {
            match source_ip {
                Some(ip) if ip == allowed => {}
                Some(ip) => return Err(CryptoError::PeerNotAllowed(ip)),
                None => {
                    return Err(CryptoError::PeerNotAllowed(IpAddr::V4(
                        Ipv4Addr::UNSPECIFIED,
                    )))
                }
            }
        }

        // 3. Timestamp freshness
        if now_unix_sec.abs_diff(header.timestamp_sec) > self.config.max_clock_skew_sec {
            return Err(CryptoError::TimestampOutOfWindow {
                packet_ts: header.timestamp_sec,
                now_ts: now_unix_sec,
                max_skew: self.config.max_clock_skew_sec,
            });
        }

        // 4. Cached session pre-check OR rate-limited candidate HKDF derivation (no mutation!)
        let cached_idx = self
            .sessions
            .iter()
            .position(|entry| entry.session_id == header.session_id);

        let candidate_key: Option<SessionKey> = match cached_idx {
            Some(idx) => {
                // Non-mutating anti-replay pre-check
                self.sessions[idx].replay.check(header.sequence)?;
                None
            }
            None => {
                if !self.hkdf_limiter.allow(now_monotonic_ms) {
                    return Err(CryptoError::HkdfRateLimited);
                }
                Some(derive_session_key_with_domain(
                    &self.psk,
                    &header.session_id,
                    self.config.pool_domain.as_deref(),
                )?)
            }
        };

        let key_ref: &SessionKey = match (cached_idx, &candidate_key) {
            (Some(idx), None) => &self.sessions[idx].session_key,
            (None, Some(k)) => k,
            _ => unreachable!(),
        };

        // 5. ChaCha20-Poly1305 AEAD open (zero-alloc in-place into caller's out_payload)
        let aad = &packet[..HEADER_BYTES];
        let ciphertext_end = packet.len() - TAG_BYTES;
        let ciphertext = &packet[HEADER_BYTES..ciphertext_end];
        let tag = Tag::from_slice(&packet[ciphertext_end..]);
        let nonce_bytes = build_nonce(header.sequence);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let cipher = ChaCha20Poly1305::new(key_ref.as_bytes().into());

        out_payload.clear();
        out_payload.reserve(expected_payload_len);
        out_payload.extend_from_slice(ciphertext);

        if cipher
            .decrypt_in_place_detached(nonce, aad, out_payload, tag)
            .is_err()
        {
            out_payload.zeroize();
            out_payload.clear();
            return Err(CryptoError::AuthenticationFailed);
        }

        // 6. ONLY AFTER AEAD SUCCEEDS: mutate LRU cache and commit replay window
        match cached_idx {
            Some(idx) => {
                self.sessions[idx].replay.commit(header.sequence);
                if idx > 0 {
                    self.sessions[..=idx].rotate_right(1);
                }
            }
            None => {
                let mut replay = AntiReplayWindow::new();
                replay.commit(header.sequence);
                if self.config.max_sessions > 0 {
                    if self.sessions.len() >= self.config.max_sessions {
                        self.sessions.pop();
                    }
                    self.sessions.insert(
                        0,
                        SessionEntry {
                            session_id: header.session_id,
                            session_key: candidate_key.expect("candidate key present"),
                            replay,
                        },
                    );
                }
            }
        }

        // 7. Post-AEAD acoustic safety for audio packets only (control payloads are untouched)
        if !header.packet_type.is_control() {
            if header.is_muted() {
                out_payload.fill(0);
            } else if header.sample_format == SampleFormat::F32Le {
                sanitize_f32_bytes_le(out_payload);
            }
        }

        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::decode_sink_list;

    #[test]
    fn psk_debug_is_redacted() {
        let psk = Psk::generate();
        assert_eq!(format!("{psk:?}"), "Psk([REDACTED])");
        let sk = derive_session_key(&psk, &[1u8; 16]);
        assert_eq!(format!("{sk:?}"), "SessionKey([REDACTED])");
    }

    #[test]
    fn psk_base64url_roundtrip() {
        let psk = Psk::generate();
        let encoded = psk.to_base64url();
        assert_eq!(encoded.len(), 43);
        let decoded = Psk::from_base64url(&encoded).unwrap();
        assert_eq!(psk, decoded);
    }

    #[test]
    fn anti_replay_window_check_is_non_mutating() {
        let mut w = AntiReplayWindow::new();
        w.commit(10);
        assert!(w.check(10).is_err());
        assert!(w.check(999_999).is_ok());
        // Still 10 because check() did not mutate state!
        assert_eq!(w.highest_seq(), 10);
        assert!(w.check(9).is_ok());
    }

    #[test]
    fn pool_domain_separation_isolates_keys() {
        let psk = Psk::generate();
        let sid = [0x42u8; 16];
        let k_pair = derive_session_key_with_domain(&psk, &sid, None).unwrap();
        let k_pool_a = derive_session_key_with_domain(&psk, &sid, Some("studio-a")).unwrap();
        let k_pool_b = derive_session_key_with_domain(&psk, &sid, Some("studio-b")).unwrap();
        assert_ne!(k_pair, k_pool_a);
        assert_ne!(k_pool_a, k_pool_b);
        assert!(derive_session_key_with_domain(&psk, &sid, Some("")).is_err());
        assert!(derive_session_key_with_domain(&psk, &sid, Some("bad domain!")).is_err());
    }

    #[test]
    fn control_packets_and_seal_into_array_roundtrip() {
        let psk = Psk::generate();
        let mut sender = Ab01Sender::new_with_domain(&psk, Some("home-pool")).unwrap();
        let mut receiver = Ab01Receiver::try_new(
            psk,
            ReceiverConfig {
                pool_domain: Some("home-pool".to_string()),
                ..ReceiverConfig::default()
            },
        )
        .unwrap();

        let sinks = vec![SinkDescriptor {
            slot: 1,
            name: "Desk Speakers".to_string(),
            rate: 48_000,
            default: true,
        }];
        let mut pkt = Vec::new();
        let hdr = sender
            .seal_sink_list_resp(&sinks, 1_765_680_000, &mut pkt)
            .unwrap();
        assert_eq!(hdr.packet_type, PacketType::SinkListResp);

        let mut opened = Vec::new();
        let rx_hdr = receiver
            .open_packet(&pkt, None, 1_765_680_000, 1_000, &mut opened)
            .unwrap();
        assert_eq!(rx_hdr.packet_type, PacketType::SinkListResp);
        assert_eq!(decode_sink_list(&opened).unwrap(), sinks);

        // Zero-alloc fixed array seal
        let mut arr = [0u8; MAX_PACKET_BYTES];
        let payload = [0x12u8; 16];
        let (arr_hdr, arr_len) = sender
            .seal_into_array(
                PacketType::Audio,
                SampleFormat::S16Le,
                2,
                48_000,
                4,
                0,
                3,
                1_765_680_001,
                &payload,
                &mut arr,
            )
            .unwrap();
        assert_eq!(arr_len, HEADER_BYTES + 16 + TAG_BYTES);
        assert_eq!(arr_hdr.sink_slot, 3);

        let rx_arr_hdr = receiver
            .open_packet(&arr[..arr_len], None, 1_765_680_001, 1_010, &mut opened)
            .unwrap();
        assert_eq!(rx_arr_hdr.sink_slot, 3);
        assert_eq!(opened, payload);
    }
}
