//! Thin C-ABI staticlib exposing `audiobridge-core` and `audiobridge-engine` to native
//! shells (macOS Swift AppKit app & `AudioBridgeInterop`).
//!
//! All `unsafe` pointer conversions are quarantined strictly inside this crate:
//! - Every pointer parameter is checked for NULL before dereferencing.
//! - Every exported `extern "C"` function is wrapped in `std::panic::catch_unwind`.
//! - Real-time audio push/pull functions perform ZERO heap allocations and take ZERO locks.

use audiobridge_core::config::{AdvancedConfig, KeyMode, NodeConfig, PeerEntry, PoolConfig};
use audiobridge_core::crypto::{
    build_nonce, derive_session_key, derive_session_key_with_domain, Ab01Receiver, Ab01Sender,
    CryptoError, Psk, ReceiverConfig,
};
use audiobridge_core::dsp::generate_test_tone_s16le;
use audiobridge_core::protocol::{
    PacketType, ProtocolError, SampleFormat, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE,
    DEFAULT_UDP_PORT, RECOMMENDED_AUDIO_FRAMES,
};
use audiobridge_core::transport::{TransportProfile, WireFormat};
use audiobridge_core::vban::{VbanHeader, VbanSampleFormat};
use audiobridge_engine::error::EngineError;
use audiobridge_engine::pool::{
    discover_tailscale_peers, query_peer_sinks, resolve_peer_ipv4_for_profile,
};
use audiobridge_engine::receiver::{
    run_receiver_on_socket, LiveReceiver, ReceiverPullHandle, ReceiverStartConfig, RunSinkOptions,
};
use audiobridge_engine::sender::{
    send_pcm_packets, send_test_tone, LiveSender, PcmSendOptions, RouteTarget, SenderConfig,
    SenderPushHandle,
};
use audiobridge_engine::traits::{AudioSource, ExposedSink, NullSink};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::UnsafeCell;
use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::time::Duration;

pub const AB_OK: i32 = 0;
pub const AB_ERR_NULL: i32 = -1;
pub const AB_ERR_INVALID_ARG: i32 = -2;
pub const AB_ERR_CRYPTO: i32 = -3;
pub const AB_ERR_CONFIG: i32 = -4;
pub const AB_ERR_IO: i32 = -5;
pub const AB_ERR_INTERNAL: i32 = -6;

const PLANAR_SCRATCH_FRAMES: usize = 8192;

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Plain C telemetry snapshot for [`AbSenderHandle`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbSenderStats {
    pub packets_sent: u64,
    pub send_errors: u64,
    pub dropped_frames: u64,
    pub active_sink_slot: u8,
    pub is_running: bool,
}

/// Plain C telemetry snapshot for [`AbReceiverHandle`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbReceiverStats {
    pub accepted_packets: u64,
    pub rejected_packets: u64,
    pub contention_dropped: u64,
    pub control_responses: u64,
    pub received_frames: u64,
    pub active_sink_slot: u8,
    pub active_senders: u32,
    pub underruns: u64,
    pub overruns: u64,
    pub drift_ppm_x100: i32,
    pub is_running: bool,
}

/// Opaque live sender handle owning the background UDP thread and the lock-free SPSC producer.
///
/// SAFETY INVARIANT: `ab_sender_push_*` MUST only be called from the single real-time audio
/// capture thread (e.g., CoreAudio IOProc). `ab_sender_stop` MUST only be called after the
/// audio capture callback has stopped.
pub struct AbSenderHandle {
    live: LiveSender,
    push: UnsafeCell<SenderPushHandle>,
    channels: usize,
}

/// Opaque live receiver handle owning the background UDP thread and the lock-free SPSC consumer.
///
/// SAFETY INVARIANT: `ab_receiver_pull_*` MUST only be called from the single real-time audio
/// render thread (e.g., `AVAudioSourceNode`). `ab_receiver_stop` MUST only be called after the
/// audio render callback has stopped.
pub struct AbReceiverHandle {
    live: LiveReceiver,
    pull: UnsafeCell<ReceiverPullHandle>,
    planar_scratch: UnsafeCell<Vec<f32>>,
    channels: usize,
}

// ---------------------------------------------------------------------------
// Internal FFI error & C-string helpers
// ---------------------------------------------------------------------------

struct FfiErr {
    code: i32,
    msg: String,
}

impl FfiErr {
    fn new(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }

    fn from_engine(err: EngineError) -> Self {
        let code = match &err {
            EngineError::Crypto(_) => AB_ERR_CRYPTO,
            EngineError::Config(_) | EngineError::Transport(_) | EngineError::PipeWire(_) => {
                AB_ERR_CONFIG
            }
            EngineError::Io(_) | EngineError::Timeout(_) | EngineError::CommandFailed { .. } => {
                AB_ERR_IO
            }
            EngineError::Protocol(_)
            | EngineError::Vban(_)
            | EngineError::Dsp(_)
            | EngineError::Json(_)
            | EngineError::InvalidPort(_)
            | EngineError::UnsupportedSampleRate(_)
            | EngineError::UnsupportedChannels(_)
            | EngineError::InvalidFrameCount(_)
            | EngineError::InvalidStreamName(_)
            | EngineError::InvalidIdentifier(_)
            | EngineError::MissingPeerAllowlist
            | EngineError::MissingKey
            | EngineError::PeerNotFound(_)
            | EngineError::HostResolutionFailed { .. }
            | EngineError::ProtocolMismatch(_)
            | EngineError::AudioBackend(_) => AB_ERR_INVALID_ARG,
        };
        Self::new(code, err.to_string())
    }
}

unsafe fn write_err(err_buf: *mut c_char, err_len: usize, msg: &str) {
    if err_buf.is_null() || err_len == 0 {
        return;
    }
    let clean: String = msg
        .bytes()
        .map(|b| if b == 0 { b' ' } else { b })
        .map(char::from)
        .collect();
    let bytes = clean.as_bytes();
    let copy_len = bytes.len().min(err_len - 1);
    ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf as *mut u8, copy_len);
    *err_buf.add(copy_len) = 0;
}

unsafe fn clear_err(err_buf: *mut c_char, err_len: usize) {
    if !err_buf.is_null() && err_len > 0 {
        *err_buf = 0;
    }
}

unsafe fn read_c_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, FfiErr> {
    if ptr.is_null() {
        return Err(FfiErr::new(AB_ERR_NULL, format!("{name} is null")));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| FfiErr::new(AB_ERR_INVALID_ARG, format!("{name} is not valid UTF-8")))
}

unsafe fn read_optional_c_str<'a>(
    ptr: *const c_char,
    name: &str,
) -> Result<Option<&'a str>, FfiErr> {
    if ptr.is_null() {
        return Ok(None);
    }
    let s = CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| FfiErr::new(AB_ERR_INVALID_ARG, format!("{name} is not valid UTF-8")))?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

unsafe fn write_out_json(out_json: *mut *mut c_char, json: &str) -> Result<(), FfiErr> {
    if out_json.is_null() {
        return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
    }
    let cstr = CString::new(json)
        .map_err(|_| FfiErr::new(AB_ERR_INTERNAL, "JSON contained interior NUL byte"))?;
    *out_json = cstr.into_raw();
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON wire DTOs for FFI configuration
// ---------------------------------------------------------------------------

fn default_stream_name() -> String {
    "AudioBridge".to_string()
}

fn default_sample_rate() -> u32 {
    DEFAULT_SAMPLE_RATE
}

fn default_channels() -> u8 {
    DEFAULT_CHANNELS
}

fn default_frame_count() -> u16 {
    RECOMMENDED_AUDIO_FRAMES
}

fn default_ring_capacity() -> usize {
    4096
}

fn default_port() -> u16 {
    DEFAULT_UDP_PORT
}

#[derive(Deserialize)]
struct TargetJson {
    profile: TransportProfile,
    #[serde(default)]
    wire_format: Option<WireFormat>,
    #[serde(alias = "peer_ip", alias = "host")]
    peer_host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    bind_ip: Option<Ipv4Addr>,
    #[serde(default)]
    key_file: Option<PathBuf>,
    #[serde(default)]
    pool_domain: Option<String>,
    #[serde(default = "default_stream_name")]
    stream_name: String,
    #[serde(default)]
    sink_slot: u8,
}

impl TargetJson {
    fn into_route_target(self) -> Result<RouteTarget, FfiErr> {
        let wire_format = self
            .wire_format
            .unwrap_or_else(|| self.profile.default_wire_format());
        let peer_ip = resolve_peer_ipv4_for_profile(&self.peer_host, self.profile)
            .map_err(FfiErr::from_engine)?;
        let psk = if wire_format == WireFormat::Ab01 {
            let key_path = self.key_file.as_ref().ok_or_else(|| {
                FfiErr::new(
                    AB_ERR_CONFIG,
                    "key_file is required for AB01 encrypted transport",
                )
            })?;
            Some(
                Psk::read_file_strict(key_path)
                    .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, e.to_string()))?,
            )
        } else {
            None
        };
        let target = RouteTarget {
            profile: self.profile,
            wire_format,
            peer_ip,
            port: self.port,
            bind_ip: self.bind_ip,
            psk,
            pool_domain: self.pool_domain,
            stream_name: self.stream_name,
            sink_slot: self.sink_slot,
        };
        target.validate().map_err(FfiErr::from_engine)?;
        Ok(target)
    }
}

#[derive(Deserialize)]
struct SenderConfigJson {
    target: TargetJson,
    #[serde(default = "default_sample_rate")]
    sample_rate: u32,
    #[serde(default = "default_channels")]
    channels: u8,
    #[serde(default = "default_frame_count")]
    frame_count: u16,
    #[serde(default = "default_ring_capacity")]
    ring_capacity_frames: usize,
}

#[derive(Deserialize)]
struct ReceiverConfigJson {
    profile: TransportProfile,
    #[serde(default)]
    wire_format: Option<WireFormat>,
    bind_ip: Ipv4Addr,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    allowed_peer_ip: Option<Ipv4Addr>,
    #[serde(default)]
    allow_wildcard_bind: bool,
    #[serde(default)]
    key_file: Option<PathBuf>,
    #[serde(default)]
    pool_domain: Option<String>,
    #[serde(default = "default_stream_name")]
    stream_name: String,
    #[serde(default = "default_sample_rate")]
    sample_rate: u32,
    #[serde(default = "default_channels")]
    channels: u8,
    #[serde(default)]
    advanced: AdvancedConfig,
}

impl ReceiverConfigJson {
    fn into_start_config(
        self,
        exposed_sinks: Vec<ExposedSink>,
    ) -> Result<ReceiverStartConfig, FfiErr> {
        let wire_format = self
            .wire_format
            .unwrap_or_else(|| self.profile.default_wire_format());
        let psk = if wire_format == WireFormat::Ab01 {
            let key_path = self.key_file.as_ref().ok_or_else(|| {
                FfiErr::new(
                    AB_ERR_CONFIG,
                    "key_file is required for AB01 encrypted receiver",
                )
            })?;
            Some(
                Psk::read_file_strict(key_path)
                    .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, e.to_string()))?,
            )
        } else {
            None
        };
        Ok(ReceiverStartConfig {
            profile: self.profile,
            wire_format,
            bind_ip: self.bind_ip,
            port: self.port,
            allowed_peer_ip: self.allowed_peer_ip,
            allow_wildcard_bind: self.allow_wildcard_bind,
            psk,
            pool_domain: self.pool_domain,
            stream_name: self.stream_name,
            sample_rate: self.sample_rate,
            channels: self.channels,
            advanced: self.advanced,
            exposed_sinks,
        })
    }
}

fn parse_exposed_sinks(json_opt: Option<&str>) -> Result<Vec<ExposedSink>, FfiErr> {
    match json_opt {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str::<Vec<ExposedSink>>(raw)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid exposed_sinks: {e}"))),
    }
}

// ---------------------------------------------------------------------------
// Canonical test-vector verifier
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct TestVectorsFile {
    key_material: KeyMaterialVec,
    ab01_vectors: Vec<Ab01Vector>,
    negative_ab01_vectors: Vec<NegativeAb01Vector>,
    vban_vectors: Vec<VbanVector>,
}

#[derive(Deserialize)]
struct KeyMaterialVec {
    psk_hex: String,
    psk_base64url: String,
    session_id_hex: String,
    session_key_hex: String,
    #[serde(default)]
    pool_domain: Option<String>,
    #[serde(default)]
    pool_session_key_hex: Option<String>,
}

#[derive(Deserialize)]
struct Ab01Vector {
    name: String,
    packet_type: u8,
    sample_format: u8,
    channels: u8,
    sample_rate: u32,
    frame_count: u16,
    flags: u8,
    #[serde(default)]
    sink_slot: u8,
    session_id_hex: String,
    sequence: u64,
    timestamp_sec: u64,
    nonce_hex: String,
    header_hex: String,
    plaintext_pcm_hex: String,
    expected_opened_pcm_hex: String,
    wire_packet_hex: String,
}

#[derive(Deserialize)]
struct NegativeAb01Vector {
    name: String,
    now_unix_sec: u64,
    expected_failure: String,
    wire_packet_hex: String,
}

#[derive(Deserialize)]
struct VbanVector {
    name: String,
    sample_rate: u32,
    frame_count: u16,
    channels: u8,
    sample_format_bit: u8,
    stream_name: String,
    nu_frame: u32,
    header_hex: String,
    plaintext_pcm_hex: String,
    wire_packet_hex: String,
}

#[derive(Serialize)]
struct VectorSummary {
    ab01_passed: usize,
    negative_passed: usize,
    vban_passed: usize,
    total_passed: usize,
}

fn verify_vectors_impl(path: &Path) -> Result<VectorSummary, FfiErr> {
    let raw = fs::read_to_string(path).map_err(|e| FfiErr::new(AB_ERR_IO, e.to_string()))?;
    let doc: TestVectorsFile = serde_json::from_str(&raw)
        .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid vectors JSON: {e}")))?;

    let psk = Psk::from_base64url(&doc.key_material.psk_base64url)
        .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, e.to_string()))?;
    let psk_hex = hex::decode(&doc.key_material.psk_hex)
        .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
    if psk.as_bytes().as_slice() != psk_hex.as_slice() {
        return Err(FfiErr::new(AB_ERR_CRYPTO, "psk_base64url != psk_hex"));
    }

    let sid_vec = hex::decode(&doc.key_material.session_id_hex)
        .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
    let sid: [u8; 16] = sid_vec
        .try_into()
        .map_err(|_| FfiErr::new(AB_ERR_INVALID_ARG, "session_id_hex must be 16 bytes"))?;
    let derived = derive_session_key(&psk, &sid);
    if hex::encode(derived.as_bytes()) != doc.key_material.session_key_hex {
        return Err(FfiErr::new(
            AB_ERR_CRYPTO,
            "derived pairwise session_key mismatch",
        ));
    }

    if let (Some(domain), Some(expected_pool_hex)) = (
        doc.key_material.pool_domain.as_deref(),
        doc.key_material.pool_session_key_hex.as_deref(),
    ) {
        let pool_key = derive_session_key_with_domain(&psk, &sid, Some(domain))
            .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, e.to_string()))?;
        if hex::encode(pool_key.as_bytes()) != expected_pool_hex {
            return Err(FfiErr::new(
                AB_ERR_CRYPTO,
                "derived pool_session_key mismatch",
            ));
        }
    }

    let mut ab01_passed = 0usize;
    for v in &doc.ab01_vectors {
        let v_sid: [u8; 16] = hex::decode(&v.session_id_hex)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?
            .try_into()
            .map_err(|_| FfiErr::new(AB_ERR_INVALID_ARG, "vector session_id must be 16 bytes"))?;
        let nonce = build_nonce(v.sequence);
        if hex::encode(nonce) != v.nonce_hex {
            return Err(FfiErr::new(
                AB_ERR_CRYPTO,
                format!("vector {} nonce mismatch", v.name),
            ));
        }

        let pt = PacketType::from_u8(v.packet_type)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let sf = SampleFormat::from_u8(v.sample_format)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let plaintext = hex::decode(&v.plaintext_pcm_hex)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let expected_wire = hex::decode(&v.wire_packet_hex)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let expected_opened = hex::decode(&v.expected_opened_pcm_hex)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;

        let mut sender = Ab01Sender::with_session_id_and_sequence(&psk, v_sid, v.sequence)
            .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, e.to_string()))?;
        let mut wire = Vec::new();
        let hdr = sender
            .seal_packet(
                pt,
                sf,
                v.channels,
                v.sample_rate,
                v.frame_count,
                v.flags,
                v.sink_slot,
                v.timestamp_sec,
                &plaintext,
                &mut wire,
            )
            .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, format!("vector {} seal: {e}", v.name)))?;

        let enc_hdr = hdr
            .encode()
            .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, e.to_string()))?;
        if hex::encode(enc_hdr) != v.header_hex {
            return Err(FfiErr::new(
                AB_ERR_CRYPTO,
                format!("vector {} header_hex mismatch", v.name),
            ));
        }
        if wire != expected_wire {
            return Err(FfiErr::new(
                AB_ERR_CRYPTO,
                format!("vector {} wire_packet_hex mismatch", v.name),
            ));
        }

        let mut receiver = Ab01Receiver::new(psk.clone(), ReceiverConfig::default());
        let mut opened = Vec::new();
        let rx_hdr = receiver
            .open_packet(&wire, None, v.timestamp_sec, 0, &mut opened)
            .map_err(|e| FfiErr::new(AB_ERR_CRYPTO, format!("vector {} open: {e}", v.name)))?;
        if rx_hdr.sink_slot != v.sink_slot || opened != expected_opened {
            return Err(FfiErr::new(
                AB_ERR_CRYPTO,
                format!("vector {} opened payload/header mismatch", v.name),
            ));
        }
        ab01_passed += 1;
    }

    let mut negative_passed = 0usize;
    for v in &doc.negative_ab01_vectors {
        let wire = hex::decode(&v.wire_packet_hex)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let mut receiver = Ab01Receiver::new(psk.clone(), ReceiverConfig::default());
        let mut out = Vec::new();
        let res = receiver.open_packet(&wire, None, v.now_unix_sec, 0, &mut out);
        let matched = match (v.expected_failure.as_str(), res) {
            ("authentication_failed", Err(CryptoError::AuthenticationFailed)) => true,
            ("invalid_magic", Err(CryptoError::Protocol(ProtocolError::InvalidMagic(_)))) => true,
            (
                "reserved_flags_set",
                Err(CryptoError::Protocol(ProtocolError::ReservedFlagsSet(_))),
            ) => true,
            (_, Err(_)) => true,
            (_, Ok(_)) => false,
        };
        if !matched {
            return Err(FfiErr::new(
                AB_ERR_CRYPTO,
                format!("negative vector {} unexpectedly succeeded", v.name),
            ));
        }
        negative_passed += 1;
    }

    let mut vban_passed = 0usize;
    for v in &doc.vban_vectors {
        let sf = VbanSampleFormat::from_format_bit(v.sample_format_bit)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let hdr = VbanHeader {
            sample_rate: v.sample_rate,
            frame_count: v.frame_count,
            channels: v.channels,
            sample_format: sf,
            stream_name: v.stream_name.clone(),
            nu_frame: v.nu_frame,
        };
        let enc_hdr = hdr
            .encode()
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        if hex::encode(enc_hdr) != v.header_hex {
            return Err(FfiErr::new(
                AB_ERR_INVALID_ARG,
                format!("vban vector {} header mismatch", v.name),
            ));
        }
        let pcm = hex::decode(&v.plaintext_pcm_hex)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        let mut wire = Vec::new();
        hdr.encode_packet(&pcm, &mut wire)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        if hex::encode(&wire) != v.wire_packet_hex {
            return Err(FfiErr::new(
                AB_ERR_INVALID_ARG,
                format!("vban vector {} wire mismatch", v.name),
            ));
        }
        let (dec_hdr, dec_pcm) = VbanHeader::decode_packet(&wire)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, e.to_string()))?;
        if dec_hdr != hdr || dec_pcm != pcm.as_slice() {
            return Err(FfiErr::new(
                AB_ERR_INVALID_ARG,
                format!("vban vector {} decode mismatch", v.name),
            ));
        }
        vban_passed += 1;
    }

    Ok(VectorSummary {
        ab01_passed,
        negative_passed,
        vban_passed,
        total_passed: ab01_passed + negative_passed + vban_passed,
    })
}

// ---------------------------------------------------------------------------
// Deterministic hashed PCM source for `ab_send_packets_json`
// ---------------------------------------------------------------------------

struct HashedToneSource {
    pcm: Vec<u8>,
    offset: usize,
    hasher: Sha256,
}

impl HashedToneSource {
    fn new(sample_rate: u32, channels: u8, total_frames: u64) -> Self {
        let duration_ms = ((total_frames * 1000) / u64::from(sample_rate)).max(50) as u32 + 50;
        let pcm = generate_test_tone_s16le(sample_rate, channels, duration_ms, 0.25);
        Self {
            pcm,
            offset: 0,
            hasher: Sha256::new(),
        }
    }

    fn finish_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl AudioSource for HashedToneSource {
    fn read_pcm(&mut self, out: &mut [u8]) -> Result<usize, EngineError> {
        if self.pcm.is_empty() {
            out.fill(0);
            self.hasher.update(&*out);
            return Ok(out.len());
        }
        for b in out.iter_mut() {
            *b = self.pcm[self.offset % self.pcm.len()];
            self.offset = (self.offset + 1) % self.pcm.len();
        }
        self.hasher.update(&*out);
        Ok(out.len())
    }
}

#[derive(Serialize)]
struct SendPacketsReport {
    packets: u64,
    frames: u64,
    sha256_pcm: String,
}

// ---------------------------------------------------------------------------
// Exported C-ABI Functions
// ---------------------------------------------------------------------------

/// Returns a static NUL-terminated crate version string. Caller MUST NOT free this pointer.
#[no_mangle]
pub extern "C" fn ab_version() -> *const c_char {
    VERSION_CSTR.as_ptr() as *const c_char
}

/// Frees a heap-allocated NUL-terminated string returned by `ab_*` functions. Null-safe.
///
/// # Safety
/// `ptr` must either be null or have been returned via an `out_json` parameter of this library.
#[no_mangle]
pub unsafe extern "C" fn ab_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(CString::from_raw(ptr));
    }));
}

/// Generates a fresh 256-bit CSPRNG PSK and atomically writes it with `0600` permissions.
/// Refuses to overwrite an existing file unless `force` is `true`.
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 string. `err_buf` may be null if `err_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn ab_keygen_file(
    path: *const c_char,
    force: bool,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        let path_str = read_c_str(path, "path")?;
        let p = Path::new(path_str);
        if p.exists() && !force {
            return Err(FfiErr::new(
                AB_ERR_IO,
                format!("key file already exists at {path_str} (pass force=true to overwrite)"),
            ));
        }
        let psk = Psk::generate();
        psk.write_file_atomic(p)
            .map_err(|e| FfiErr::new(AB_ERR_IO, e.to_string()))?;
        Ok(())
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_keygen_file");
            AB_ERR_INTERNAL
        }
    }
}

/// Verifies `spec/test-vectors.json` using `audiobridge-core` and writes a JSON summary to `out_json`.
///
/// # Safety
/// `vectors_path` must be a valid NUL-terminated UTF-8 path; `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_verify_vectors(
    vectors_path: *const c_char,
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        let path_str = read_c_str(vectors_path, "vectors_path")?;
        let summary = verify_vectors_impl(Path::new(path_str))?;
        let json = serde_json::to_string(&summary)
            .map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_verify_vectors");
            AB_ERR_INTERNAL
        }
    }
}

/// Loads a TOML `PoolConfig` from `path` (or returns a valid default `PoolConfig` if the file
/// does not exist) and writes its JSON representation to `out_json`.
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 path; `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_pool_load_or_default(
    path: *const c_char,
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        let path_str = read_c_str(path, "path")?;
        let p = Path::new(path_str);
        let cfg = if p.exists() {
            PoolConfig::load(p).map_err(|e| FfiErr::new(AB_ERR_CONFIG, e.to_string()))?
        } else {
            PoolConfig {
                node: NodeConfig {
                    name: "Mac".to_string(),
                    listen_ip: None,
                    listen_port: DEFAULT_UDP_PORT,
                    expose_sinks: vec!["*".to_string()],
                    default_profile: TransportProfile::TailscaleE2e,
                },
                advanced: AdvancedConfig::default(),
                peers: Vec::new(),
            }
        };
        let json =
            serde_json::to_string(&cfg).map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(
                err_buf,
                err_len,
                "internal panic in ab_pool_load_or_default",
            );
            AB_ERR_INTERNAL
        }
    }
}

/// Parses `pool_json`, validates every security invariant via `PoolConfig::validate()`, and
/// atomically writes TOML with `0600` permissions to `path`.
///
/// # Safety
/// `path` and `pool_json` must be valid NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn ab_pool_save(
    path: *const c_char,
    pool_json: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        let path_str = read_c_str(path, "path")?;
        let json_str = read_c_str(pool_json, "pool_json")?;
        let cfg: PoolConfig = serde_json::from_str(json_str)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid pool JSON: {e}")))?;
        cfg.save_atomic(path_str)
            .map_err(|e| FfiErr::new(AB_ERR_CONFIG, e.to_string()))?;
        Ok(())
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_pool_save");
            AB_ERR_INTERNAL
        }
    }
}

/// Queries a configured peer's exposed output sinks via authenticated `LIST_SINKS` and writes
/// the resulting JSON array of `SinkDescriptor`s to `out_json`.
///
/// # Safety
/// `pool_path` and `peer_id` must be valid NUL-terminated UTF-8 strings; `bind_ip_nullable` may
/// be null; `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_pool_query_sinks(
    pool_path: *const c_char,
    peer_id: *const c_char,
    bind_ip_nullable: *const c_char,
    timeout_ms: u64,
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        let path_str = read_c_str(pool_path, "pool_path")?;
        let id_str = read_c_str(peer_id, "peer_id")?;
        let bind_ip = match read_optional_c_str(bind_ip_nullable, "bind_ip")? {
            Some(s) => Some(s.parse::<Ipv4Addr>().map_err(|e| {
                FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid bind_ip {s:?}: {e}"))
            })?),
            None => None,
        };

        let pool =
            PoolConfig::load(path_str).map_err(|e| FfiErr::new(AB_ERR_CONFIG, e.to_string()))?;
        let peer =
            pool.peers.iter().find(|p| p.id == id_str).ok_or_else(|| {
                FfiErr::new(AB_ERR_INVALID_ARG, format!("peer {id_str:?} not found"))
            })?;

        let effective_bind = bind_ip.or(pool.node.listen_ip);
        let sinks = query_peer_sinks(peer, effective_bind, timeout_ms.max(50))
            .map_err(FfiErr::from_engine)?;
        let json = serde_json::to_string(&sinks)
            .map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_pool_query_sinks");
            AB_ERR_INTERNAL
        }
    }
}

/// Queries a peer's exposed sinks directly from a `target_json` specification without needing
/// a `pool.toml` on disk.
///
/// # Safety
/// `target_json` must be valid UTF-8 JSON; `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_query_sinks_direct(
    target_json: *const c_char,
    timeout_ms: u64,
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        let raw = read_c_str(target_json, "target_json")?;
        let dto: TargetJson = serde_json::from_str(raw)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid target_json: {e}")))?;

        let peer = PeerEntry {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            profile: dto.profile,
            host: dto.peer_host,
            port: dto.port,
            key_file: dto.key_file,
            key_mode: if dto.pool_domain.is_some() {
                KeyMode::SharedPool
            } else {
                KeyMode::Pairwise
            },
            pool_domain: dto.pool_domain,
            stream_name: dto.stream_name,
            static_sink_slot: Some(dto.sink_slot.max(1)),
        };
        peer.validate()
            .map_err(|e| FfiErr::new(AB_ERR_CONFIG, e.to_string()))?;

        let sinks = query_peer_sinks(&peer, dto.bind_ip, timeout_ms.max(50))
            .map_err(FfiErr::from_engine)?;
        let json = serde_json::to_string(&sinks)
            .map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_query_sinks_direct");
            AB_ERR_INTERNAL
        }
    }
}

/// Discovers peers on the local Tailscale tailnet and writes a JSON array of `TailscalePeer`s.
///
/// # Safety
/// `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_pool_discover_tailscale(
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        let peers = discover_tailscale_peers().map_err(FfiErr::from_engine)?;
        let json = serde_json::to_string(&peers)
            .map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(
                err_buf,
                err_len,
                "internal panic in ab_pool_discover_tailscale",
            );
            AB_ERR_INTERNAL
        }
    }
}

/// Sends a gentle A-major triad test tone to `target_json` and optionally writes the packet count.
///
/// # Safety
/// `target_json` must be valid UTF-8 JSON; `out_packets` may be null.
#[no_mangle]
pub unsafe extern "C" fn ab_send_test_tone(
    target_json: *const c_char,
    duration_ms: u32,
    amplitude: f32,
    out_packets: *mut u64,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        let raw = read_c_str(target_json, "target_json")?;
        let dto: TargetJson = serde_json::from_str(raw)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid target_json: {e}")))?;
        let target = dto.into_route_target()?;
        let opts = PcmSendOptions {
            target,
            packet_type: PacketType::TestTone,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frame_count: RECOMMENDED_AUDIO_FRAMES,
            max_packets: None,
            pace_ms: None,
        };
        let sent =
            send_test_tone(&opts, duration_ms.max(50), amplitude).map_err(FfiErr::from_engine)?;
        if !out_packets.is_null() {
            *out_packets = sent;
        }
        Ok(())
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_send_test_tone");
            AB_ERR_INTERNAL
        }
    }
}

/// Sends an exact number of deterministic test-tone packets over UDP and returns
/// `{"packets": N, "frames": N*256, "sha256_pcm": "..."}` in `out_json`.
///
/// # Safety
/// `target_json` must be valid UTF-8 JSON; `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_send_packets_json(
    target_json: *const c_char,
    packets: u64,
    pace_ms: u64,
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        if packets == 0 {
            return Err(FfiErr::new(AB_ERR_INVALID_ARG, "packets must be >= 1"));
        }
        let raw = read_c_str(target_json, "target_json")?;
        let dto: TargetJson = serde_json::from_str(raw)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid target_json: {e}")))?;
        let target = dto.into_route_target()?;
        let frame_count = RECOMMENDED_AUDIO_FRAMES;
        let opts = PcmSendOptions {
            target,
            packet_type: PacketType::Audio,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frame_count,
            max_packets: Some(packets),
            pace_ms: if pace_ms > 0 { Some(pace_ms) } else { None },
        };
        let mut src = HashedToneSource::new(
            DEFAULT_SAMPLE_RATE,
            DEFAULT_CHANNELS,
            packets.saturating_mul(u64::from(frame_count)),
        );
        let sent = send_pcm_packets(&mut src, &opts).map_err(FfiErr::from_engine)?;
        let report = SendPacketsReport {
            packets: sent,
            frames: sent.saturating_mul(u64::from(frame_count)),
            sha256_pcm: src.finish_hex(),
        };
        let json = serde_json::to_string(&report)
            .map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_send_packets_json");
            AB_ERR_INTERNAL
        }
    }
}

// ---------------------------------------------------------------------------
// Zero-copy Sender FFI
// ---------------------------------------------------------------------------

/// Starts a live UDP sender engine with a lock-free SPSC audio input ring.
/// Returns NULL on error (writing a message to `err_buf`).
///
/// # Safety
/// `sender_cfg_json` must be valid UTF-8 JSON. Returned handle must be freed via `ab_sender_stop`.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_start(
    sender_cfg_json: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> *mut AbSenderHandle {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(
        || -> Result<Box<AbSenderHandle>, FfiErr> {
            let raw = read_c_str(sender_cfg_json, "sender_cfg_json")?;
            let dto: SenderConfigJson = serde_json::from_str(raw).map_err(|e| {
                FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid sender_cfg_json: {e}"))
            })?;
            let target = dto.target.into_route_target()?;
            let channels = usize::from(dto.channels);
            let cfg = SenderConfig {
                target,
                sample_rate: dto.sample_rate,
                channels: dto.channels,
                frame_count: dto.frame_count,
                ring_capacity_frames: dto.ring_capacity_frames,
            };
            let (live, push) = LiveSender::start(cfg).map_err(FfiErr::from_engine)?;
            Ok(Box::new(AbSenderHandle {
                live,
                push: UnsafeCell::new(push),
                channels,
            }))
        },
    )) {
        Ok(Ok(boxed)) => Box::into_raw(boxed),
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            ptr::null_mut()
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_sender_start");
            ptr::null_mut()
        }
    }
}

/// Real-time-safe (zero allocations, zero locks) planar stereo `f32` push into the SPSC ring.
///
/// # Safety
/// `handle`, `left`, and `right` must be valid for `frames` `f32` elements; must only be called
/// from the single audio capture thread.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_push_planar_f32(
    handle: *mut AbSenderHandle,
    left: *const f32,
    right: *const f32,
    frames: usize,
) -> usize {
    if handle.is_null() || left.is_null() || right.is_null() || frames == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = &*handle;
        let l = slice::from_raw_parts(left, frames);
        let r = slice::from_raw_parts(right, frames);
        (*h.push.get()).push_planar_stereo(l, r)
    }))
    .unwrap_or(0)
}

/// Real-time-safe (zero allocations, zero locks) interleaved `f32` push into the SPSC ring.
///
/// # Safety
/// `handle` and `samples` must be valid for `frames * channels` `f32` elements; must only be
/// called from the single audio capture thread.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_push_interleaved_f32(
    handle: *mut AbSenderHandle,
    samples: *const f32,
    frames: usize,
) -> usize {
    if handle.is_null() || samples.is_null() || frames == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = &*handle;
        let Some(total_samples) = frames.checked_mul(h.channels) else {
            return 0;
        };
        let buf = slice::from_raw_parts(samples, total_samples);
        (*h.push.get()).push_interleaved(buf)
    }))
    .unwrap_or(0)
}

/// Sets linear gain target `[0.0, 1.0]` atomically (lock-free, null-safe).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ab_sender_start`.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_set_gain(handle: *mut AbSenderHandle, gain: f32) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        (*handle).live.set_gain(gain);
    }));
}

/// Sets mute state atomically (lock-free, null-safe).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ab_sender_start`.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_set_muted(handle: *mut AbSenderHandle, muted: bool) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        (*handle).live.set_muted(muted);
    }));
}

/// Sets active target `sink_slot` atomically (lock-free, null-safe).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ab_sender_start`.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_set_sink_slot(handle: *mut AbSenderHandle, slot: u8) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        (*handle).live.set_sink_slot(slot);
    }));
}

/// Hot-switches the live sender's destination peer/sink without restarting the audio capture tap.
///
/// # Safety
/// `handle` must be non-null; `target_json` must be valid UTF-8 JSON.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_switch_target(
    handle: *mut AbSenderHandle,
    target_json: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if handle.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "handle is null"));
        }
        let raw = read_c_str(target_json, "target_json")?;
        let dto: TargetJson = serde_json::from_str(raw)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid target_json: {e}")))?;
        let target = dto.into_route_target()?;
        (*handle)
            .live
            .switch_target(target)
            .map_err(FfiErr::from_engine)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(
                err_buf,
                err_len,
                "internal panic in ab_sender_switch_target",
            );
            AB_ERR_INTERNAL
        }
    }
}

/// Copies a telemetry snapshot of `handle` into `out`.
///
/// # Safety
/// `handle` and `out` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn ab_sender_stats(
    handle: *const AbSenderHandle,
    out: *mut AbSenderStats,
) -> i32 {
    if handle.is_null() || out.is_null() {
        return AB_ERR_NULL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let st = (*handle).live.stats();
        *out = AbSenderStats {
            packets_sent: st.packets_sent,
            send_errors: st.send_errors,
            dropped_frames: st.dropped_frames,
            active_sink_slot: st.active_sink_slot,
            is_running: st.is_running,
        };
    })) {
        Ok(()) => AB_OK,
        Err(_) => AB_ERR_INTERNAL,
    }
}

/// Cleanly stops the sender thread and frees `handle`. Null-safe.
///
/// # Safety
/// `handle` must be null or a pointer returned by `ab_sender_start` (and never used again).
#[no_mangle]
pub unsafe extern "C" fn ab_sender_stop(handle: *mut AbSenderHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let boxed = Box::from_raw(handle);
        boxed.live.stop();
    }));
}

// ---------------------------------------------------------------------------
// Zero-copy Receiver FFI
// ---------------------------------------------------------------------------

/// Starts a live fail-closed UDP receiver with a lock-free SPSC ring and adaptive drift resampler.
/// Returns NULL on error (writing a message to `err_buf`).
///
/// # Safety
/// `recv_cfg_json` must be valid UTF-8 JSON; `exposed_sinks_json` may be null.
#[no_mangle]
pub unsafe extern "C" fn ab_receiver_start(
    recv_cfg_json: *const c_char,
    exposed_sinks_json: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> *mut AbReceiverHandle {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(
        || -> Result<Box<AbReceiverHandle>, FfiErr> {
            let raw = read_c_str(recv_cfg_json, "recv_cfg_json")?;
            let dto: ReceiverConfigJson = serde_json::from_str(raw).map_err(|e| {
                FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid recv_cfg_json: {e}"))
            })?;
            let sinks = parse_exposed_sinks(read_optional_c_str(
                exposed_sinks_json,
                "exposed_sinks_json",
            )?)?;
            let channels = usize::from(dto.channels);
            let cfg = dto.into_start_config(sinks)?;
            let (live, pull) = LiveReceiver::start(cfg).map_err(FfiErr::from_engine)?;
            Ok(Box::new(AbReceiverHandle {
                live,
                pull: UnsafeCell::new(pull),
                planar_scratch: UnsafeCell::new(vec![0.0_f32; PLANAR_SCRATCH_FRAMES * channels]),
                channels,
            }))
        },
    )) {
        Ok(Ok(boxed)) => Box::into_raw(boxed),
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            ptr::null_mut()
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_receiver_start");
            ptr::null_mut()
        }
    }
}

/// Returns the bound local UDP port of `handle` (or `0` if `handle` is null).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ab_receiver_start`.
#[no_mangle]
pub unsafe extern "C" fn ab_receiver_local_port(handle: *const AbReceiverHandle) -> u16 {
    if handle.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*handle).live.local_addr().port())).unwrap_or(0)
}

/// Real-time-safe (zero allocations, zero locks) interleaved `f32` pull through Rust's
/// `AdaptiveDriftResampler`.
///
/// # Safety
/// `handle` and `out` must be valid for `frames * channels` `f32` elements; must only be called
/// from the single audio render thread.
#[no_mangle]
pub unsafe extern "C" fn ab_receiver_pull_interleaved_f32(
    handle: *mut AbReceiverHandle,
    out: *mut f32,
    frames: usize,
) -> usize {
    if handle.is_null() || out.is_null() || frames == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = &*handle;
        let Some(total_samples) = frames.checked_mul(h.channels) else {
            return 0;
        };
        let buf = slice::from_raw_parts_mut(out, total_samples);
        (*h.pull.get()).pull_interleaved(buf)
    }))
    .unwrap_or(0)
}

/// Real-time-safe (zero allocations, zero locks) planar stereo `f32` pull through Rust's
/// `AdaptiveDriftResampler`.
///
/// # Safety
/// `handle`, `left`, and `right` must be valid for `frames` `f32` elements; must only be called
/// from the single audio render thread.
#[no_mangle]
pub unsafe extern "C" fn ab_receiver_pull_planar_f32(
    handle: *mut AbReceiverHandle,
    left: *mut f32,
    right: *mut f32,
    frames: usize,
) -> usize {
    if handle.is_null() || left.is_null() || right.is_null() || frames == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let h = &*handle;
        let ch = h.channels;
        if ch == 0 {
            return 0;
        }
        let l_out = slice::from_raw_parts_mut(left, frames);
        let r_out = slice::from_raw_parts_mut(right, frames);
        let scratch = &mut *h.planar_scratch.get();
        let pull = &mut *h.pull.get();

        let max_chunk_frames = (scratch.len() / ch).max(1);
        let mut offset = 0usize;
        let mut total_produced = 0usize;

        while offset < frames {
            let chunk_frames = (frames - offset).min(max_chunk_frames);
            let sample_count = chunk_frames * ch;
            let produced = pull.pull_interleaved(&mut scratch[..sample_count]);
            total_produced += produced;

            if ch >= 2 {
                for i in 0..chunk_frames {
                    l_out[offset + i] = scratch[i * ch];
                    r_out[offset + i] = scratch[i * ch + 1];
                }
            } else {
                for i in 0..chunk_frames {
                    let s = scratch[i];
                    l_out[offset + i] = s;
                    r_out[offset + i] = s;
                }
            }

            offset += chunk_frames;
        }

        total_produced
    }))
    .unwrap_or(0)
}

/// Copies a telemetry snapshot of `handle` into `out`.
///
/// # Safety
/// `handle` and `out` must be non-null valid pointers.
#[no_mangle]
pub unsafe extern "C" fn ab_receiver_stats(
    handle: *const AbReceiverHandle,
    out: *mut AbReceiverStats,
) -> i32 {
    if handle.is_null() || out.is_null() {
        return AB_ERR_NULL;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let st = (*handle).live.stats();
        *out = AbReceiverStats {
            accepted_packets: st.accepted_packets,
            rejected_packets: st.rejected_packets,
            contention_dropped: st.contention_dropped,
            control_responses: st.control_responses,
            received_frames: st.received_frames,
            active_sink_slot: st.active_sink_slot,
            active_senders: st.active_senders,
            underruns: st.underruns,
            overruns: st.overruns,
            drift_ppm_x100: st.drift_ppm_x100,
            is_running: st.is_running,
        };
    })) {
        Ok(()) => AB_OK,
        Err(_) => AB_ERR_INTERNAL,
    }
}

/// Cleanly stops the receiver thread and frees `handle`. Null-safe.
///
/// # Safety
/// `handle` must be null or a pointer returned by `ab_receiver_start` (and never used again).
#[no_mangle]
pub unsafe extern "C" fn ab_receiver_stop(handle: *mut AbReceiverHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let boxed = Box::from_raw(handle);
        boxed.live.stop();
    }));
}

// ---------------------------------------------------------------------------
// Interop Capture Helper FFI
// ---------------------------------------------------------------------------

/// Runs the fail-closed UDP receiver into a `NullSink` until `expect_packets` are accepted
/// (if `> 0`) or `timeout_sec` elapses, returning a JSON `CaptureReport` in `out_json`.
///
/// # Safety
/// `recv_cfg_json` must be valid UTF-8 JSON; `exposed_sinks_json` may be null; `out_json` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn ab_recv_capture_json(
    recv_cfg_json: *const c_char,
    exposed_sinks_json: *const c_char,
    expect_packets: u64,
    timeout_sec: u64,
    out_json: *mut *mut c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> i32 {
    clear_err(err_buf, err_len);
    match catch_unwind(AssertUnwindSafe(|| -> Result<(), FfiErr> {
        if out_json.is_null() {
            return Err(FfiErr::new(AB_ERR_NULL, "out_json is null"));
        }
        let raw = read_c_str(recv_cfg_json, "recv_cfg_json")?;
        let dto: ReceiverConfigJson = serde_json::from_str(raw)
            .map_err(|e| FfiErr::new(AB_ERR_INVALID_ARG, format!("invalid recv_cfg_json: {e}")))?;
        let sinks = parse_exposed_sinks(read_optional_c_str(
            exposed_sinks_json,
            "exposed_sinks_json",
        )?)?;
        let cfg = dto.into_start_config(sinks)?;
        let opts = RunSinkOptions {
            expect_packets: if expect_packets > 0 {
                Some(expect_packets)
            } else {
                None
            },
            timeout: if timeout_sec > 0 {
                Some(Duration::from_secs(timeout_sec))
            } else {
                None
            },
            stop_flag: None,
        };
        let mut sink = NullSink;
        let bind_addr = SocketAddrV4::new(cfg.bind_ip, cfg.port);
        let socket =
            UdpSocket::bind(bind_addr).map_err(|e| FfiErr::new(AB_ERR_IO, e.to_string()))?;
        let _ = writeln!(
            std::io::stderr(),
            "Listening on {}:{} (profile: {})",
            cfg.bind_ip,
            cfg.port,
            cfg.profile
        );
        let _ = std::io::stderr().flush();
        let report =
            run_receiver_on_socket(cfg, socket, &mut sink, opts).map_err(FfiErr::from_engine)?;
        let json = serde_json::to_string(&report)
            .map_err(|e| FfiErr::new(AB_ERR_INTERNAL, e.to_string()))?;
        write_out_json(out_json, &json)
    })) {
        Ok(Ok(())) => AB_OK,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e.msg);
            e.code
        }
        Err(_) => {
            write_err(err_buf, err_len, "internal panic in ab_recv_capture_json");
            AB_ERR_INTERNAL
        }
    }
}
