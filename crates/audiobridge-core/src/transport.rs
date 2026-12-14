//! Transport security profiles and IP binding/allowlist validation.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;
use thiserror::Error;

/// Supported AudioBridge transport security profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProfile {
    /// Direct LAN unicast — mandatory `AB01` ChaCha20-Poly1305 AEAD.
    #[serde(rename = "lan")]
    DirectLan,
    /// Tailscale (`100.64.0.0/10`) with defense-in-depth `AB01` AEAD.
    #[serde(rename = "tailscale-e2e")]
    TailscaleE2e,
    /// Tailscale (`100.64.0.0/10`) using native 28-byte `VBAN` over WireGuard.
    #[serde(rename = "tailscale-vban")]
    TailscaleVban,
}

impl TransportProfile {
    /// Canonical string identifier matching CLI and config files.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectLan => "lan",
            Self::TailscaleE2e => "tailscale-e2e",
            Self::TailscaleVban => "tailscale-vban",
        }
    }

    /// Returns `true` if this profile mandates `AB01` AEAD encryption.
    pub const fn uses_ab01(self) -> bool {
        matches!(self, Self::DirectLan | Self::TailscaleE2e)
    }

    /// Returns `true` if this profile uses `VBAN` wire packets.
    pub const fn uses_vban(self) -> bool {
        matches!(self, Self::TailscaleVban)
    }

    /// Returns `true` if this profile requires Tailscale CGNAT (`100.64.0.0/10`) IPs.
    pub const fn requires_tailscale_ip(self) -> bool {
        matches!(self, Self::TailscaleE2e | Self::TailscaleVban)
    }

    /// Default wire format mandated by this profile.
    pub const fn default_wire_format(self) -> WireFormat {
        match self {
            Self::DirectLan | Self::TailscaleE2e => WireFormat::Ab01,
            Self::TailscaleVban => WireFormat::Vban,
        }
    }
}

impl fmt::Display for TransportProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TransportProfile {
    type Err = TransportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "lan" => Ok(Self::DirectLan),
            "tailscale-e2e" => Ok(Self::TailscaleE2e),
            "tailscale-vban" => Ok(Self::TailscaleVban),
            other => Err(TransportError::UnknownProfile(other.to_string())),
        }
    }
}

/// Wire framing format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WireFormat {
    Ab01,
    Vban,
}

/// Errors produced when validating transport security policies.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransportError {
    #[error("unknown transport profile {0:?} (expected: lan, tailscale-e2e, tailscale-vban)")]
    UnknownProfile(String),

    #[error("plaintext VBAN is refused on the `lan` profile; AB01 AEAD is mandatory")]
    PlaintextRefusedOnLan,

    #[error("wire format {wire_format:?} is incompatible with transport profile `{profile}`")]
    WireFormatMismatch {
        profile: TransportProfile,
        wire_format: WireFormat,
    },

    #[error("pre-shared key is required for AEAD transport profile `{0}`")]
    MissingKeyForAeadProfile(TransportProfile),

    #[error("wildcard bind address 0.0.0.0 is refused for transport profile `{profile}`")]
    WildcardBindRefused { profile: TransportProfile },

    #[error(
        "bind IP {ip} is not in Tailscale CGNAT range 100.64.0.0/10 (required by `{profile}`)"
    )]
    NonTailscaleBindIp {
        profile: TransportProfile,
        ip: Ipv4Addr,
    },

    #[error(
        "peer IP {ip} is not in Tailscale CGNAT range 100.64.0.0/10 (required by `{profile}`)"
    )]
    NonTailscalePeerIp {
        profile: TransportProfile,
        ip: Ipv4Addr,
    },

    #[error("invalid peer IP address: {0}")]
    InvalidPeerIp(Ipv4Addr),
}

/// Returns `true` if `ip` is within RFC 6598 Tailscale CGNAT `100.64.0.0/10` (`100.64.0.0` ..= `100.127.255.255`).
pub const fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 0x40
}

/// Validates all transport-level security invariants for a profile, wire format, bind/peer IPs, and key presence.
pub fn validate_transport_policy(
    profile: TransportProfile,
    wire_format: Option<WireFormat>,
    bind_ip: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
    allow_wildcard_bind: bool,
    has_key: bool,
) -> Result<(), TransportError> {
    match profile {
        TransportProfile::DirectLan => {
            if wire_format == Some(WireFormat::Vban) {
                return Err(TransportError::PlaintextRefusedOnLan);
            }
            if !has_key {
                return Err(TransportError::MissingKeyForAeadProfile(profile));
            }
            if let Some(bind) = bind_ip {
                if bind.is_unspecified() && !allow_wildcard_bind {
                    return Err(TransportError::WildcardBindRefused { profile });
                }
            }
            if let Some(peer) = peer_ip {
                if peer.is_unspecified() {
                    return Err(TransportError::InvalidPeerIp(peer));
                }
            }
        }
        TransportProfile::TailscaleE2e => {
            if let Some(wf) = wire_format {
                if wf != WireFormat::Ab01 {
                    return Err(TransportError::WireFormatMismatch {
                        profile,
                        wire_format: wf,
                    });
                }
            }
            if !has_key {
                return Err(TransportError::MissingKeyForAeadProfile(profile));
            }
            if let Some(bind) = bind_ip {
                if bind.is_unspecified() {
                    return Err(TransportError::WildcardBindRefused { profile });
                }
                if !is_tailscale_cgnat(bind) {
                    return Err(TransportError::NonTailscaleBindIp { profile, ip: bind });
                }
            }
            if let Some(peer) = peer_ip {
                if !is_tailscale_cgnat(peer) {
                    return Err(TransportError::NonTailscalePeerIp { profile, ip: peer });
                }
            }
        }
        TransportProfile::TailscaleVban => {
            if let Some(wf) = wire_format {
                if wf != WireFormat::Vban {
                    return Err(TransportError::WireFormatMismatch {
                        profile,
                        wire_format: wf,
                    });
                }
            }
            if let Some(bind) = bind_ip {
                if bind.is_unspecified() {
                    return Err(TransportError::WildcardBindRefused { profile });
                }
                if !is_tailscale_cgnat(bind) {
                    return Err(TransportError::NonTailscaleBindIp { profile, ip: bind });
                }
            }
            if let Some(peer) = peer_ip {
                if !is_tailscale_cgnat(peer) {
                    return Err(TransportError::NonTailscalePeerIp { profile, ip: peer });
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgnat_boundaries() {
        assert!(!is_tailscale_cgnat(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(is_tailscale_cgnat(Ipv4Addr::new(100, 64, 0, 0)));
        assert!(is_tailscale_cgnat(Ipv4Addr::new(100, 100, 50, 1)));
        assert!(is_tailscale_cgnat(Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!is_tailscale_cgnat(Ipv4Addr::new(100, 128, 0, 0)));
        assert!(!is_tailscale_cgnat(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!is_tailscale_cgnat(Ipv4Addr::UNSPECIFIED));
    }
}
