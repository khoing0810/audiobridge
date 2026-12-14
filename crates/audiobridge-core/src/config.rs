//! TOML configuration models (`BridgeConfig` for single-link and `PoolConfig` for
//! multi-device/multi-sink pools + `[advanced]` tuning), strict security invariant validation,
//! and atomic `0600` persistence.

use crate::crypto::{
    validate_pool_domain, CryptoError, DEFAULT_HKDF_RATE_LIMIT_PER_SEC, DEFAULT_MAX_CLOCK_SKEW_SEC,
};
use crate::pipewire::{
    validate_pipewire_description, validate_pipewire_ident, validate_stream_name, PipeWireError,
};
use crate::protocol::{
    is_allowed_channels, is_allowed_sample_rate, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE,
    DEFAULT_UDP_PORT, MAX_PAYLOAD_BYTES, MAX_SINK_NAME_LEN, RECOMMENDED_AUDIO_FRAMES,
};
use crate::transport::{
    is_tailscale_cgnat, validate_transport_policy, TransportError, TransportProfile, WireFormat,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Role played by an AudioBridge instance in single-link mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BridgeRole {
    Sender,
    Receiver,
    Bidirectional,
}

/// Multi-sender contention policy when multiple authenticated peers stream to the same sink.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContentionPolicy {
    #[default]
    Mix,
    RejectBusy,
    LastSenderWins,
}

/// Adaptive clock-drift resampling mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriftMode {
    #[default]
    Auto,
    Off,
}

/// Keying strategy for an `AB01` peer entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyMode {
    #[default]
    Pairwise,
    SharedPool,
}

/// Errors produced while validating, loading, or saving AudioBridge configs.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    PipeWire(#[from] PipeWireError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("missing bind_ip for role {0:?}")]
    MissingBindIp(BridgeRole),

    #[error("missing peer_ip for role {0:?}")]
    MissingPeerIp(BridgeRole),

    #[error("tailscale-vban requires peer_ip allowlist to be configured")]
    MissingPeerAllowlistForTailscaleVban,

    #[error("invalid port {0} (must be non-zero)")]
    InvalidPort(u16),

    #[error("unsupported sample rate {0} Hz (allowed: 44100, 48000, 96000)")]
    UnsupportedSampleRate(u32),

    #[error("unsupported channel count {0} (allowed: 1 or 2)")]
    UnsupportedChannels(u8),

    #[error("invalid latency_ms {0} (allowed: 1..=2000)")]
    InvalidLatencyMs(u32),

    #[error("invalid max_clock_skew_sec {0}")]
    InvalidClockSkewSec(u64),

    #[error("invalid advanced.frame_count {0} (allowed: 128, 256, 288)")]
    InvalidFrameCount(u16),

    #[error("invalid advanced.target_latency_ms {0} (allowed: 10..=100)")]
    InvalidTargetLatencyMs(u32),

    #[error("invalid advanced.ring_capacity_frames {0} (must be a power of two in 1024..=32768)")]
    InvalidRingCapacityFrames(usize),

    #[error("invalid advanced.max_drift_ppm {0} (allowed: 50..=1000)")]
    InvalidMaxDriftPpm(u32),

    #[error("invalid advanced.hkdf_rate_limit_per_sec {0} (allowed: 1..=64)")]
    InvalidHkdfRateLimit(u32),

    #[error("invalid advanced.sink_switch_rate_limit_per_sec {0} (allowed: 1..=10)")]
    InvalidSinkSwitchRateLimit(u32),

    #[error("invalid advanced.max_concurrent_senders {0} (allowed: 1..=8)")]
    InvalidMaxConcurrentSenders(u8),

    #[error("invalid display name {0:?} (must be non-empty, <= 64 chars, no control chars)")]
    InvalidDisplayName(String),

    #[error("invalid peer id {0:?} (allowed: ^[A-Za-z0-9_-]{{1,32}}$)")]
    InvalidPeerId(String),

    #[error("duplicate peer id {0:?}")]
    DuplicatePeerId(String),

    #[error("invalid peer host {host:?} for profile `{profile}`")]
    InvalidPeerHost {
        profile: TransportProfile,
        host: String,
    },

    #[error("invalid exposed sink matcher {0:?}")]
    InvalidExposedSink(String),

    #[error("peer {peer_id:?} uses shared-pool key_mode but is missing pool_domain")]
    MissingPoolDomain { peer_id: String },

    #[error("config I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("config TOML parse error: {0}")]
    TomlDecode(#[from] toml::de::Error),

    #[error("config TOML encode error: {0}")]
    TomlEncode(#[from] toml::ser::Error),
}

fn default_port() -> u16 {
    DEFAULT_UDP_PORT
}

fn default_stream_name() -> String {
    "AudioBridge".to_string()
}

fn default_sample_rate() -> u32 {
    DEFAULT_SAMPLE_RATE
}

fn default_channels() -> u8 {
    DEFAULT_CHANNELS
}

fn default_latency_ms() -> u32 {
    20
}

fn default_clock_skew_sec() -> u64 {
    DEFAULT_MAX_CLOCK_SKEW_SEC
}

fn default_profile() -> TransportProfile {
    TransportProfile::TailscaleE2e
}

fn write_toml_atomic(toml_text: &str, path: &Path) -> Result<(), ConfigError> {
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
        .unwrap_or("config.toml");
    let tmp_path = parent.join(format!(".{base_name}.{suffix_hex}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(toml_text.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io(err));
    }

    Ok(())
}

fn validate_display_name(name: &str) -> Result<(), ConfigError> {
    if name.trim().is_empty()
        || name.chars().count() > MAX_SINK_NAME_LEN
        || name.chars().any(char::is_control)
    {
        return Err(ConfigError::InvalidDisplayName(name.to_string()));
    }
    Ok(())
}

/// Validates a peer identifier against `^[A-Za-z0-9_-]{1,32}$`.
pub fn validate_peer_id(id: &str) -> Result<(), ConfigError> {
    if id.is_empty() || id.len() > 32 {
        return Err(ConfigError::InvalidPeerId(id.to_string()));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ConfigError::InvalidPeerId(id.to_string()));
    }
    Ok(())
}

fn validate_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.contains("..") {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// TOML-serializable AudioBridge configuration supporting single-link sender, receiver, or bidirectional roles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeConfig {
    pub role: BridgeRole,
    pub profile: TransportProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_format: Option<WireFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ip: Option<Ipv4Addr>,
    #[serde(default = "default_port")]
    pub bind_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ip: Option<Ipv4Addr>,
    #[serde(default = "default_port")]
    pub peer_port: u16,
    #[serde(default)]
    pub allow_wildcard_bind: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    #[serde(default = "default_stream_name")]
    pub stream_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sink: Option<String>,
    #[serde(default = "default_sample_rate")]
    pub sample_rate: u32,
    #[serde(default = "default_channels")]
    pub channels: u8,
    #[serde(default = "default_latency_ms")]
    pub latency_ms: u32,
    #[serde(default = "default_clock_skew_sec")]
    pub max_clock_skew_sec: u64,
}

impl BridgeConfig {
    /// Returns the effective wire format for this config (either explicit or profile default).
    pub const fn effective_wire_format(&self) -> WireFormat {
        match self.wire_format {
            Some(wf) => wf,
            None => self.profile.default_wire_format(),
        }
    }

    /// Validates all audio, PipeWire, role, and transport security invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !is_allowed_sample_rate(self.sample_rate) {
            return Err(ConfigError::UnsupportedSampleRate(self.sample_rate));
        }
        if !is_allowed_channels(self.channels) {
            return Err(ConfigError::UnsupportedChannels(self.channels));
        }
        if self.latency_ms == 0 || self.latency_ms > 2000 {
            return Err(ConfigError::InvalidLatencyMs(self.latency_ms));
        }
        if self.max_clock_skew_sec == 0 || self.max_clock_skew_sec > 300 {
            return Err(ConfigError::InvalidClockSkewSec(self.max_clock_skew_sec));
        }

        validate_stream_name(&self.stream_name)?;
        if let Some(ref sink) = self.target_sink {
            validate_pipewire_ident(sink)?;
        }

        match self.role {
            BridgeRole::Sender => {
                if self.peer_ip.is_none() {
                    return Err(ConfigError::MissingPeerIp(self.role));
                }
                if self.peer_port == 0 {
                    return Err(ConfigError::InvalidPort(self.peer_port));
                }
            }
            BridgeRole::Receiver => {
                if self.bind_ip.is_none() {
                    return Err(ConfigError::MissingBindIp(self.role));
                }
                if self.bind_port == 0 {
                    return Err(ConfigError::InvalidPort(self.bind_port));
                }
            }
            BridgeRole::Bidirectional => {
                if self.bind_ip.is_none() {
                    return Err(ConfigError::MissingBindIp(self.role));
                }
                if self.peer_ip.is_none() {
                    return Err(ConfigError::MissingPeerIp(self.role));
                }
                if self.bind_port == 0 {
                    return Err(ConfigError::InvalidPort(self.bind_port));
                }
                if self.peer_port == 0 {
                    return Err(ConfigError::InvalidPort(self.peer_port));
                }
            }
        }

        if self.profile == TransportProfile::TailscaleVban && self.peer_ip.is_none() {
            return Err(ConfigError::MissingPeerAllowlistForTailscaleVban);
        }

        let has_key = self
            .key_file
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty());

        validate_transport_policy(
            self.profile,
            self.wire_format,
            self.bind_ip,
            self.peer_ip,
            self.allow_wildcard_bind,
            has_key,
        )?;

        Ok(())
    }

    /// Validates and atomically writes this config as TOML with `0o600` permissions on Unix.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        self.validate()?;
        let toml_text = toml::to_string_pretty(self)?;
        write_toml_atomic(&toml_text, path.as_ref())
    }

    /// Loads a TOML config file from `path` and validates every security invariant.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

/// `[advanced]` performance, drift-compensation, rate-limit, and contention tuning knobs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedConfig {
    pub frame_count: u16,
    pub target_latency_ms: u32,
    pub ring_capacity_frames: usize,
    pub drift_compensation: DriftMode,
    pub max_drift_ppm: u32,
    pub max_clock_skew_sec: u64,
    pub hkdf_rate_limit_per_sec: u32,
    pub sink_switch_rate_limit_per_sec: u32,
    pub contention_policy: ContentionPolicy,
    pub max_concurrent_senders: u8,
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            frame_count: RECOMMENDED_AUDIO_FRAMES,
            target_latency_ms: 25,
            ring_capacity_frames: 4096,
            drift_compensation: DriftMode::Auto,
            max_drift_ppm: 500,
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SEC,
            hkdf_rate_limit_per_sec: DEFAULT_HKDF_RATE_LIMIT_PER_SEC,
            sink_switch_rate_limit_per_sec: 2,
            contention_policy: ContentionPolicy::Mix,
            max_concurrent_senders: 4,
        }
    }
}

impl AdvancedConfig {
    /// Validates all `[advanced]` bounds against MTU, DSP, and DoS-protection limits.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !matches!(self.frame_count, 128 | 256 | 288) {
            return Err(ConfigError::InvalidFrameCount(self.frame_count));
        }
        // Verify stereo S16LE payload fits within AB01 MTU
        if usize::from(self.frame_count) * 2 * 2 > MAX_PAYLOAD_BYTES {
            return Err(ConfigError::InvalidFrameCount(self.frame_count));
        }
        if !(10..=100).contains(&self.target_latency_ms) {
            return Err(ConfigError::InvalidTargetLatencyMs(self.target_latency_ms));
        }
        if !self.ring_capacity_frames.is_power_of_two()
            || !(1024..=32768).contains(&self.ring_capacity_frames)
        {
            return Err(ConfigError::InvalidRingCapacityFrames(
                self.ring_capacity_frames,
            ));
        }
        if !(50..=1000).contains(&self.max_drift_ppm) {
            return Err(ConfigError::InvalidMaxDriftPpm(self.max_drift_ppm));
        }
        if !(5..=120).contains(&self.max_clock_skew_sec) {
            return Err(ConfigError::InvalidClockSkewSec(self.max_clock_skew_sec));
        }
        if !(1..=64).contains(&self.hkdf_rate_limit_per_sec) {
            return Err(ConfigError::InvalidHkdfRateLimit(
                self.hkdf_rate_limit_per_sec,
            ));
        }
        if !(1..=10).contains(&self.sink_switch_rate_limit_per_sec) {
            return Err(ConfigError::InvalidSinkSwitchRateLimit(
                self.sink_switch_rate_limit_per_sec,
            ));
        }
        if !(1..=8).contains(&self.max_concurrent_senders) {
            return Err(ConfigError::InvalidMaxConcurrentSenders(
                self.max_concurrent_senders,
            ));
        }
        Ok(())
    }
}

/// Local node identity and exposed receiver sink policy (`[node]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_ip: Option<Ipv4Addr>,
    #[serde(default = "default_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub expose_sinks: Vec<String>,
    #[serde(default = "default_profile")]
    pub default_profile: TransportProfile,
}

impl NodeConfig {
    /// Validates node display name, listen socket IP/port, and `expose_sinks` allowlist.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_display_name(&self.name)?;
        if self.listen_port == 0 {
            return Err(ConfigError::InvalidPort(self.listen_port));
        }
        if let Some(ip) = self.listen_ip {
            if ip.is_unspecified() {
                return Err(ConfigError::Transport(
                    TransportError::WildcardBindRefused {
                        profile: self.default_profile,
                    },
                ));
            }
            if self.default_profile.requires_tailscale_ip() && !is_tailscale_cgnat(ip) {
                return Err(ConfigError::Transport(TransportError::NonTailscaleBindIp {
                    profile: self.default_profile,
                    ip,
                }));
            }
        }
        for sink in &self.expose_sinks {
            if sink == "*" {
                continue;
            }
            if validate_pipewire_ident(sink).is_err()
                && validate_pipewire_description(sink).is_err()
            {
                return Err(ConfigError::InvalidExposedSink(sink.clone()));
            }
        }
        Ok(())
    }
}

/// Remote peer definition inside `[[peers]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub id: String,
    pub name: String,
    pub profile: TransportProfile,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    #[serde(default)]
    pub key_mode: KeyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_domain: Option<String>,
    #[serde(default = "default_stream_name")]
    pub stream_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_sink_slot: Option<u8>,
}

impl PeerEntry {
    /// Validates peer ID, display name, host/IP policy, keying requirements, and stream name.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_peer_id(&self.id)?;
        validate_display_name(&self.name)?;
        if self.port == 0 {
            return Err(ConfigError::InvalidPort(self.port));
        }
        validate_stream_name(&self.stream_name)?;

        let has_key = self
            .key_file
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty());
        if self.profile.uses_ab01() && !has_key {
            return Err(ConfigError::Transport(
                TransportError::MissingKeyForAeadProfile(self.profile),
            ));
        }

        if let Some(ref domain) = self.pool_domain {
            validate_pool_domain(domain)?;
        } else if self.key_mode == KeyMode::SharedPool {
            return Err(ConfigError::MissingPoolDomain {
                peer_id: self.id.clone(),
            });
        }

        if let Ok(ipv4) = self.host.parse::<Ipv4Addr>() {
            if ipv4.is_unspecified() {
                return Err(ConfigError::Transport(TransportError::InvalidPeerIp(ipv4)));
            }
            if self.profile.requires_tailscale_ip() && !is_tailscale_cgnat(ipv4) {
                return Err(ConfigError::Transport(TransportError::NonTailscalePeerIp {
                    profile: self.profile,
                    ip: ipv4,
                }));
            }
        } else {
            if !validate_hostname(&self.host) {
                return Err(ConfigError::InvalidPeerHost {
                    profile: self.profile,
                    host: self.host.clone(),
                });
            }
            if self.profile.requires_tailscale_ip()
                && !self.host.to_ascii_lowercase().ends_with(".ts.net")
            {
                return Err(ConfigError::InvalidPeerHost {
                    profile: self.profile,
                    host: self.host.clone(),
                });
            }
        }

        Ok(())
    }
}

/// Multi-device / multi-sink pool configuration (`pool.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfig {
    pub node: NodeConfig,
    #[serde(default)]
    pub advanced: AdvancedConfig,
    #[serde(default)]
    pub peers: Vec<PeerEntry>,
}

impl PoolConfig {
    /// Validates `[node]`, `[advanced]`, all `[[peers]]`, and unique peer IDs.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.node.validate()?;
        self.advanced.validate()?;
        let mut seen_ids = HashSet::with_capacity(self.peers.len());
        for peer in &self.peers {
            peer.validate()?;
            if !seen_ids.insert(peer.id.as_str()) {
                return Err(ConfigError::DuplicatePeerId(peer.id.clone()));
            }
        }
        Ok(())
    }

    /// Validates and atomically writes this pool config as TOML with `0o600` permissions on Unix.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        self.validate()?;
        let toml_text = toml::to_string_pretty(self)?;
        write_toml_atomic(&toml_text, path.as_ref())
    }

    /// Loads a TOML pool config file from `path` and validates every security invariant.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_lan_bidirectional_config_roundtrips() {
        let cfg = BridgeConfig {
            role: BridgeRole::Bidirectional,
            profile: TransportProfile::DirectLan,
            wire_format: None,
            bind_ip: Some(Ipv4Addr::new(192, 168, 1, 50)),
            bind_port: 6980,
            peer_ip: Some(Ipv4Addr::new(192, 168, 1, 60)),
            peer_port: 6980,
            allow_wildcard_bind: false,
            key_file: Some(PathBuf::from("/tmp/audiobridge-test.key")),
            stream_name: "AudioBridge".to_string(),
            target_sink: None,
            sample_rate: 48_000,
            channels: 2,
            latency_ms: 20,
            max_clock_skew_sec: 30,
        };
        cfg.validate().unwrap();
        let encoded = toml::to_string_pretty(&cfg).unwrap();
        let decoded: BridgeConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(cfg, decoded);
    }

    #[test]
    fn pool_config_roundtrip_and_validation() {
        let pool = PoolConfig {
            node: NodeConfig {
                name: "Fedora Studio".to_string(),
                listen_ip: Some(Ipv4Addr::new(100, 64, 0, 10)),
                listen_port: 6980,
                expose_sinks: vec![
                    "*".to_string(),
                    "alsa_output.pci-0000_00_1f.3.analog-stereo".to_string(),
                    "Desk Speakers".to_string(),
                ],
                default_profile: TransportProfile::TailscaleE2e,
            },
            advanced: AdvancedConfig::default(),
            peers: vec![
                PeerEntry {
                    id: "macbook-pro".to_string(),
                    name: "MacBook Pro".to_string(),
                    profile: TransportProfile::TailscaleE2e,
                    host: "macbook.tail1234.ts.net".to_string(),
                    port: 6980,
                    key_file: Some(PathBuf::from("/tmp/macbook.key")),
                    key_mode: KeyMode::Pairwise,
                    pool_domain: None,
                    stream_name: "AudioBridge".to_string(),
                    static_sink_slot: Some(1),
                },
                PeerEntry {
                    id: "lan-amp".to_string(),
                    name: "Living Room Amp".to_string(),
                    profile: TransportProfile::DirectLan,
                    host: "192.168.1.42".to_string(),
                    port: 6980,
                    key_file: Some(PathBuf::from("/tmp/pool.key")),
                    key_mode: KeyMode::SharedPool,
                    pool_domain: Some("home-studio".to_string()),
                    stream_name: "AudioBridge".to_string(),
                    static_sink_slot: None,
                },
            ],
        };
        pool.validate().unwrap();
        let encoded = toml::to_string_pretty(&pool).unwrap();
        let decoded: PoolConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(pool, decoded);

        // LAN peer without key_file must fail
        let mut no_key = pool.clone();
        no_key.peers[1].key_file = None;
        assert!(matches!(
            no_key.validate(),
            Err(ConfigError::Transport(
                TransportError::MissingKeyForAeadProfile(TransportProfile::DirectLan)
            ))
        ));

        // Tailscale peer with LAN IP must fail
        let mut bad_ts_ip = pool.clone();
        bad_ts_ip.peers[0].host = "192.168.1.99".to_string();
        assert!(matches!(
            bad_ts_ip.validate(),
            Err(ConfigError::Transport(
                TransportError::NonTailscalePeerIp { .. }
            ))
        ));

        // Tailscale peer with non-.ts.net hostname must fail
        let mut bad_ts_host = pool.clone();
        bad_ts_host.peers[0].host = "evil.example.com".to_string();
        assert!(matches!(
            bad_ts_host.validate(),
            Err(ConfigError::InvalidPeerHost { .. })
        ));

        // Duplicate peer ID must fail
        let mut dup = pool.clone();
        dup.peers[1].id = "macbook-pro".to_string();
        assert!(matches!(
            dup.validate(),
            Err(ConfigError::DuplicatePeerId(_))
        ));

        // Invalid expose_sinks injection must fail
        let mut bad_sink = pool.clone();
        bad_sink.node.expose_sinks.push("bad\" } sink".to_string());
        assert!(matches!(
            bad_sink.validate(),
            Err(ConfigError::InvalidExposedSink(_))
        ));

        // Advanced bounds
        let mut bad_adv = AdvancedConfig {
            frame_count: 200,
            ..AdvancedConfig::default()
        };
        assert!(matches!(
            bad_adv.validate(),
            Err(ConfigError::InvalidFrameCount(200))
        ));
        bad_adv.frame_count = 256;
        bad_adv.ring_capacity_frames = 3000; // not power of two
        assert!(matches!(
            bad_adv.validate(),
            Err(ConfigError::InvalidRingCapacityFrames(3000))
        ));
    }
}
