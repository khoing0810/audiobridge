//! Hardened PipeWire configuration generators with strict identifier allowlists
//! to prevent PipeWire SPA-JSON / module injection.

use crate::protocol::{is_allowed_channels, is_allowed_sample_rate};
use crate::transport::is_tailscale_cgnat;
use crate::vban::validate_vban_stream_name;
use std::net::Ipv4Addr;
use thiserror::Error;

/// Errors returned while validating or rendering PipeWire configurations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PipeWireError {
    #[error("invalid PipeWire identifier for {field}: {value:?} (allowed: ^[A-Za-z0-9._:-]{{1,128}}$ without '..')")]
    InvalidIdentifier { field: &'static str, value: String },

    #[error("invalid PipeWire description {0:?} (allowed: ASCII [A-Za-z0-9 ._()/-]{{1,128}} without '..')")]
    InvalidDescription(String),

    #[error("invalid stream name {0:?} (allowed: ^[A-Za-z0-9_-]{{1,16}}$)")]
    InvalidStreamName(String),

    #[error("refused bind IP {ip} for PipeWire VBAN receiver: {reason}")]
    InvalidBindIp { ip: Ipv4Addr, reason: &'static str },

    #[error("invalid UDP port: {0} (must be non-zero)")]
    InvalidPort(u16),

    #[error("unsupported sample rate: {0} Hz")]
    UnsupportedSampleRate(u32),

    #[error("unsupported channel count: {0}")]
    UnsupportedChannels(u8),
}

/// Validates a PipeWire identifier against `^[A-Za-z0-9._:-]{1,128}$` and rejects `".."`.
pub fn validate_pipewire_ident(s: &str) -> Result<(), PipeWireError> {
    if s.is_empty() || s.len() > 128 || s.contains("..") {
        return Err(PipeWireError::InvalidIdentifier {
            field: "identifier",
            value: s.to_string(),
        });
    }
    let valid = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if !valid {
        return Err(PipeWireError::InvalidIdentifier {
            field: "identifier",
            value: s.to_string(),
        });
    }
    Ok(())
}

/// Validates a human-readable PipeWire node description (e.g. `"AudioBridge Remote Speakers"`).
/// Strictly rejects quotes, braces, newlines, semicolons, backslashes, control chars, and `".."`.
pub fn validate_pipewire_description(s: &str) -> Result<(), PipeWireError> {
    if s.is_empty() || s.len() > 128 || s.contains("..") {
        return Err(PipeWireError::InvalidDescription(s.to_string()));
    }
    let valid = s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'(' | b')' | b'/')
    });
    if !valid {
        return Err(PipeWireError::InvalidDescription(s.to_string()));
    }
    Ok(())
}

/// Validates an AudioBridge/VBAN stream name against `^[A-Za-z0-9_-]{1,16}$`.
pub fn validate_stream_name(s: &str) -> Result<(), PipeWireError> {
    validate_vban_stream_name(s).map_err(|_| PipeWireError::InvalidStreamName(s.to_string()))
}

/// Allowed bind modes for `libpipewire-module-vban-recv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VbanRecvBindMode {
    /// Local loopback only (`127.0.0.1`), fed by `audiobridge recv` after `AB01` AEAD decryption.
    Loopback,
    /// Tailscale CGNAT interface (`100.64.0.0/10`) for `tailscale-vban` mode.
    Tailscale,
}

/// Parameters for rendering a hardened PipeWire `libpipewire-module-vban-recv` config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VbanRecvConfig {
    pub bind_mode: VbanRecvBindMode,
    pub bind_ip: Ipv4Addr,
    pub port: u16,
    pub stream_name: String,
    pub node_name: String,
    pub node_description: Option<String>,
    pub target_sink: Option<String>,
    pub sample_rate: u32,
    pub channels: u8,
}

/// Renders a hardened PipeWire `libpipewire-module-vban-recv` drop-in configuration.
///
/// Refuses LAN and wildcard (`0.0.0.0`) bind IPs; only `127.0.0.1` (`Loopback`) or
/// `100.64.0.0/10` (`Tailscale`) are accepted.
pub fn render_vban_recv_conf(cfg: &VbanRecvConfig) -> Result<String, PipeWireError> {
    match cfg.bind_mode {
        VbanRecvBindMode::Loopback => {
            if cfg.bind_ip != Ipv4Addr::LOCALHOST {
                return Err(PipeWireError::InvalidBindIp {
                    ip: cfg.bind_ip,
                    reason: "loopback mode requires exact 127.0.0.1",
                });
            }
        }
        VbanRecvBindMode::Tailscale => {
            if cfg.bind_ip.is_unspecified() || !is_tailscale_cgnat(cfg.bind_ip) {
                return Err(PipeWireError::InvalidBindIp {
                    ip: cfg.bind_ip,
                    reason: "tailscale mode requires a 100.64.0.0/10 CGNAT IP",
                });
            }
        }
    }

    if cfg.port == 0 {
        return Err(PipeWireError::InvalidPort(cfg.port));
    }
    if !is_allowed_sample_rate(cfg.sample_rate) {
        return Err(PipeWireError::UnsupportedSampleRate(cfg.sample_rate));
    }
    if !is_allowed_channels(cfg.channels) {
        return Err(PipeWireError::UnsupportedChannels(cfg.channels));
    }

    validate_stream_name(&cfg.stream_name)?;
    validate_pipewire_ident(&cfg.node_name).map_err(|_| PipeWireError::InvalidIdentifier {
        field: "node_name",
        value: cfg.node_name.clone(),
    })?;

    let description = match &cfg.node_description {
        Some(desc) => {
            validate_pipewire_description(desc)?;
            desc.as_str()
        }
        None => "AudioBridge VBAN Receiver",
    };

    let target_line = match &cfg.target_sink {
        Some(sink) => {
            validate_pipewire_ident(sink).map_err(|_| PipeWireError::InvalidIdentifier {
                field: "target_sink",
                value: sink.clone(),
            })?;
            format!("                    target.object = \"{sink}\"\n")
        }
        None => String::new(),
    };

    let positions = if cfg.channels == 1 {
        "[ MONO ]"
    } else {
        "[ FL FR ]"
    };

    Ok(format!(
        "# Generated by AudioBridge — do not expose VBAN on untrusted interfaces\n\
context.modules = [\n\
    {{   name = libpipewire-module-vban-recv\n\
        args = {{\n\
            local.ifname = \"\"\n\
            source.ip = \"{bind_ip}\"\n\
            source.port = {port}\n\
            sess.min-ptime = 2\n\
            sess.max-ptime = 20\n\
            stream.rules = [\n\
                {{   matches = [\n\
                        {{   vban.ip = \"~.*\"\n\
                            sess.name = \"{stream_name}\"\n\
                        }}\n\
                    ]\n\
                    actions = {{\n\
                        create-stream = {{\n\
                            node.name = \"{node_name}\"\n\
                            node.description = \"{description}\"\n\
                            audio.rate = {sample_rate}\n\
                            audio.channels = {channels}\n\
                            audio.position = {positions}\n\
{target_line}                        }}\n\
                    }}\n\
                }}\n\
            ]\n\
        }}\n\
    }}\n\
]\n",
        bind_ip = cfg.bind_ip,
        port = cfg.port,
        stream_name = cfg.stream_name,
        node_name = cfg.node_name,
        description = description,
        sample_rate = cfg.sample_rate,
        channels = cfg.channels,
        positions = positions,
        target_line = target_line,
    ))
}

/// Parameters for rendering a user-space PipeWire virtual sink (`support.null-audio-sink`)
/// used to capture Linux desktop audio for `Linux -> macOS` streaming.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualSinkConfig {
    pub node_name: String,
    pub node_description: String,
    pub sample_rate: u32,
    pub channels: u8,
}

impl Default for VirtualSinkConfig {
    fn default() -> Self {
        Self {
            node_name: "audiobridge-remote-speakers".to_string(),
            node_description: "AudioBridge Remote Speakers".to_string(),
            sample_rate: 48_000,
            channels: 2,
        }
    }
}

/// Renders a hardened PipeWire `support.null-audio-sink` drop-in configuration.
pub fn render_virtual_sink_conf(cfg: &VirtualSinkConfig) -> Result<String, PipeWireError> {
    if !is_allowed_sample_rate(cfg.sample_rate) {
        return Err(PipeWireError::UnsupportedSampleRate(cfg.sample_rate));
    }
    if !is_allowed_channels(cfg.channels) {
        return Err(PipeWireError::UnsupportedChannels(cfg.channels));
    }
    validate_pipewire_ident(&cfg.node_name).map_err(|_| PipeWireError::InvalidIdentifier {
        field: "node_name",
        value: cfg.node_name.clone(),
    })?;
    validate_pipewire_description(&cfg.node_description)?;

    let positions = if cfg.channels == 1 {
        "[ MONO ]"
    } else {
        "[ FL FR ]"
    };

    Ok(format!(
        "# Generated by AudioBridge — user-space virtual sink for Linux -> macOS/Linux capture\n\
context.objects = [\n\
    {{   factory = adapter\n\
        args = {{\n\
            factory.name            = support.null-audio-sink\n\
            media.class             = \"Audio/Sink\"\n\
            node.name               = \"{node_name}\"\n\
            node.description        = \"{description}\"\n\
            audio.rate              = {sample_rate}\n\
            audio.channels          = {channels}\n\
            audio.position          = {positions}\n\
            monitor.channel-volumes = true\n\
            monitor.passthrough     = true\n\
        }}\n\
    }}\n\
]\n",
        node_name = cfg.node_name,
        description = cfg.node_description,
        sample_rate = cfg.sample_rate,
        channels = cfg.channels,
        positions = positions,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_loopback_vban_and_virtual_sink() {
        let vban = render_vban_recv_conf(&VbanRecvConfig {
            bind_mode: VbanRecvBindMode::Loopback,
            bind_ip: Ipv4Addr::LOCALHOST,
            port: 6980,
            stream_name: "AudioBridge".to_string(),
            node_name: "audiobridge-vban-recv".to_string(),
            node_description: None,
            target_sink: Some("alsa_output.pci-0000_00_1f.3.analog-stereo".to_string()),
            sample_rate: 48_000,
            channels: 2,
        })
        .unwrap();
        assert!(vban.contains("source.ip = \"127.0.0.1\""));
        assert!(vban.contains("libpipewire-module-vban-recv"));

        let sink = render_virtual_sink_conf(&VirtualSinkConfig::default()).unwrap();
        assert!(sink.contains("support.null-audio-sink"));
        assert!(sink.contains("AudioBridge Remote Speakers"));
    }
}
