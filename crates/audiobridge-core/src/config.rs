//! TOML configuration model, strict security invariant validation, and atomic `0600` persistence.

use crate::crypto::DEFAULT_MAX_CLOCK_SKEW_SEC;
use crate::pipewire::{validate_pipewire_ident, validate_stream_name, PipeWireError};
use crate::protocol::{
    is_allowed_channels, is_allowed_sample_rate, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE,
    DEFAULT_UDP_PORT,
};
use crate::transport::{validate_transport_policy, TransportError, TransportProfile, WireFormat};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Role played by an AudioBridge instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BridgeRole {
    Sender,
    Receiver,
    Bidirectional,
}

/// Errors produced while validating, loading, or saving [`BridgeConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(transparent)]
    PipeWire(#[from] PipeWireError),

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

    #[error("invalid max_clock_skew_sec {0} (allowed: 1..=300)")]
    InvalidClockSkewSec(u64),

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

/// TOML-serializable AudioBridge configuration supporting sender, receiver, or bidirectional roles.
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

    /// Loads a TOML config file from `path` and validates every security invariant.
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
}
