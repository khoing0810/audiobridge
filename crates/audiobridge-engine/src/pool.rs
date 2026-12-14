//! Multi-device pool controller, Tailscale peer discovery, authenticated `LIST_SINKS` /
//! `PING` queries, and policy-enforced peer IP resolution.

use crate::error::EngineError;
use crate::sender::RouteTarget;
use crate::unix_now_sec;
use audiobridge_core::config::{PeerEntry, PoolConfig};
use audiobridge_core::crypto::{Ab01Receiver, Ab01Sender, Psk, ReceiverConfig};
use audiobridge_core::protocol::{
    decode_sink_list, PacketType, SinkDescriptor, DEFAULT_SAMPLE_RATE, MAX_PACKET_BYTES,
    MAX_PAYLOAD_BYTES,
};
use audiobridge_core::transport::{is_tailscale_cgnat, TransportError, TransportProfile};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

const TAILSCALE_CANDIDATE_BINS: &[&str] = &[
    "tailscale",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
];

/// Discovered Tailscale node returned by `tailscale status --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub hostname: String,
    pub dns_name: String,
    pub ip: Ipv4Addr,
    pub os: String,
    pub online: bool,
}

#[derive(Debug, Deserialize)]
struct TailscaleStatusDoc {
    #[serde(rename = "Peer", default)]
    peer: HashMap<String, TailscaleStatusPeer>,
}

#[derive(Debug, Deserialize)]
struct TailscaleStatusPeer {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "Online", default)]
    online: bool,
    #[serde(rename = "Location", default)]
    location: Option<serde_json::Value>,
    #[serde(rename = "Tags", default)]
    tags: Option<Vec<String>>,
}

fn is_vpn_exit_only_peer(entry: &TailscaleStatusPeer, dns_name: &str) -> bool {
    if dns_name.to_ascii_lowercase().ends_with(".mullvad.ts.net") {
        return true;
    }
    if entry.tags.as_ref().is_some_and(|tags| {
        tags.iter()
            .any(|t| t.eq_ignore_ascii_case("tag:mullvad-exit-node"))
    }) {
        return true;
    }
    entry.os.trim().is_empty() && entry.location.is_some()
}

/// Pure parser for `tailscale status --json` output (unit-testable on all platforms).
pub fn parse_tailscale_status_json(json: &str) -> Result<Vec<TailscalePeer>, EngineError> {
    let doc: TailscaleStatusDoc = serde_json::from_str(json)?;
    let mut peers = Vec::with_capacity(doc.peer.len());

    for entry in doc.peer.into_values() {
        let dns_name = entry.dns_name.trim().trim_end_matches('.').to_string();
        if is_vpn_exit_only_peer(&entry, &dns_name) {
            continue;
        }

        let ipv4 = entry
            .tailscale_ips
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .find(|&ip| is_tailscale_cgnat(ip))
            .or_else(|| {
                entry
                    .tailscale_ips
                    .iter()
                    .find_map(|s| s.parse::<Ipv4Addr>().ok())
            });

        let Some(ip) = ipv4 else {
            continue;
        };

        let raw_host = entry.host_name.trim();
        let hostname = if raw_host.is_empty() || raw_host.eq_ignore_ascii_case("localhost") {
            let short = dns_name.split('.').next().unwrap_or("");
            if short.is_empty() {
                raw_host.to_string()
            } else {
                short.to_string()
            }
        } else {
            raw_host.to_string()
        };

        peers.push(TailscalePeer {
            hostname,
            dns_name,
            ip,
            os: entry.os.trim().to_string(),
            online: entry.online,
        });
    }

    peers.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| {
                a.hostname
                    .to_ascii_lowercase()
                    .cmp(&b.hostname.to_ascii_lowercase())
            })
            .then_with(|| a.ip.cmp(&b.ip))
    });

    Ok(peers)
}

/// Discovers peers on the local tailnet by running `tailscale status --json`
/// (with automatic fallback to macOS `Tailscale.app`, `/usr/local/bin/tailscale`, and Homebrew).
///
/// Sets `TERM=dumb` so macOS's unified `Tailscale.app` binary enters CLI mode even when
/// launched from a GUI `.app` bundle or LaunchAgent where `TERM` is unset.
pub fn discover_tailscale_peers() -> Result<Vec<TailscalePeer>, EngineError> {
    let mut last_err: Option<EngineError> = None;

    for &bin in TAILSCALE_CANDIDATE_BINS {
        let output = match Command::new(bin)
            .args(["status", "--json"])
            .env("TERM", "dumb")
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                last_err = Some(EngineError::Io(err));
                continue;
            }
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            last_err = Some(EngineError::CommandFailed {
                command: format!("{bin} status --json"),
                details: stderr,
            });
            continue;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let json_slice = match stdout.find('{') {
            Some(idx) => &stdout[idx..],
            None => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else {
                    stdout.trim().to_string()
                };
                last_err = Some(EngineError::CommandFailed {
                    command: format!("{bin} status --json"),
                    details: if detail.is_empty() {
                        "tailscale returned empty output".to_string()
                    } else {
                        detail
                    },
                });
                continue;
            }
        };

        return parse_tailscale_status_json(json_slice);
    }

    Err(last_err.unwrap_or_else(|| {
        EngineError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "tailscale CLI not found in PATH or standard macOS install locations",
        ))
    }))
}

/// Resolves a peer host string (literal IPv4 or `.ts.net`/hostname) to an IPv4 address.
///
/// Enforces RFC 6598 Tailscale CGNAT (`100.64.0.0/10`) whenever `profile.requires_tailscale_ip()`.
pub fn resolve_peer_ipv4_for_profile(
    host: &str,
    profile: TransportProfile,
) -> Result<Ipv4Addr, EngineError> {
    let ip = resolve_peer_ipv4(host)?;
    if profile.requires_tailscale_ip() && !is_tailscale_cgnat(ip) {
        return Err(EngineError::Transport(TransportError::NonTailscalePeerIp {
            profile,
            ip,
        }));
    }
    Ok(ip)
}

/// Parses a literal IPv4 address OR resolves a hostname via `ToSocketAddrs`.
pub fn resolve_peer_ipv4(host: &str) -> Result<Ipv4Addr, EngineError> {
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        if ip.is_unspecified() {
            return Err(EngineError::Transport(TransportError::InvalidPeerIp(ip)));
        }
        return Ok(ip);
    }

    let addrs =
        (trimmed, 0u16)
            .to_socket_addrs()
            .map_err(|e| EngineError::HostResolutionFailed {
                host: trimmed.to_string(),
                reason: e.to_string(),
            })?;

    for addr in addrs {
        if let IpAddr::V4(ip) = addr.ip() {
            if !ip.is_unspecified() {
                return Ok(ip);
            }
        }
    }

    Err(EngineError::HostResolutionFailed {
        host: trimmed.to_string(),
        reason: "no IPv4 address returned".to_string(),
    })
}

fn load_peer_psk(peer: &PeerEntry) -> Result<Psk, EngineError> {
    let key_path = peer.key_file.as_ref().ok_or(EngineError::MissingKey)?;
    Ok(Psk::read_file_strict(key_path)?)
}

/// Queries a peer's exposed output sinks.
///
/// - For `AB01` peers (`lan`, `tailscale-e2e`): sends an authenticated `ListSinksReq`,
///   waits up to `timeout_ms` for an authenticated `SinkListResp` from the peer's IP,
///   decrypts, and returns the verified [`SinkDescriptor`] list.
/// - For `tailscale-vban` peers: returns a static single-entry descriptor derived from
///   `peer.stream_name`.
pub fn query_peer_sinks(
    peer: &PeerEntry,
    bind_ip: Option<Ipv4Addr>,
    timeout_ms: u64,
) -> Result<Vec<SinkDescriptor>, EngineError> {
    if peer.profile == TransportProfile::TailscaleVban {
        return Ok(vec![SinkDescriptor {
            slot: peer.static_sink_slot.unwrap_or(1).max(1),
            name: peer.stream_name.clone(),
            rate: DEFAULT_SAMPLE_RATE,
            default: true,
        }]);
    }

    let peer_ip = resolve_peer_ipv4_for_profile(&peer.host, peer.profile)?;
    let psk = load_peer_psk(peer)?;
    let mut tx = Ab01Sender::new_with_domain(&psk, peer.pool_domain.as_deref())?;
    let mut rx = Ab01Receiver::try_new(
        psk,
        ReceiverConfig {
            allowed_peer_ip: Some(IpAddr::V4(peer_ip)),
            pool_domain: peer.pool_domain.clone(),
            ..ReceiverConfig::default()
        },
    )?;

    let socket = UdpSocket::bind(SocketAddrV4::new(
        bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        0,
    ))?;
    socket.set_read_timeout(Some(Duration::from_millis(25)))?;

    let mut req_buf = Vec::with_capacity(64);
    tx.seal_list_sinks_req(unix_now_sec(), &mut req_buf)?;
    socket.send_to(&req_buf, SocketAddrV4::new(peer_ip, peer.port))?;

    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms.max(1));
    let mut recv_buf = [0u8; MAX_PACKET_BYTES + 64];
    let mut payload_buf = Vec::with_capacity(MAX_PAYLOAD_BYTES);

    while Instant::now() < deadline {
        let (len, src) = match socket.recv_from(&mut recv_buf) {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => return Err(EngineError::Io(err)),
        };

        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Ok(hdr) = rx.open_packet(
            &recv_buf[..len],
            Some(src.ip()),
            unix_now_sec(),
            now_ms,
            &mut payload_buf,
        ) {
            if hdr.packet_type == PacketType::SinkListResp {
                return Ok(decode_sink_list(&payload_buf)?);
            }
        }
    }

    Err(EngineError::Timeout(format!(
        "timed out waiting for SinkListResp from {} ({}:{}) after {} ms",
        peer.id, peer_ip, peer.port, timeout_ms
    )))
}

/// Sends an authenticated `PingReq` to an `AB01` peer and returns the round-trip time in microseconds.
pub fn ping_peer(
    peer: &PeerEntry,
    bind_ip: Option<Ipv4Addr>,
    timeout_ms: u64,
) -> Result<u64, EngineError> {
    if !peer.profile.uses_ab01() {
        return Err(EngineError::ProtocolMismatch(format!(
            "authenticated PING is only supported on AB01 profiles (peer {:?} uses {})",
            peer.id, peer.profile
        )));
    }

    let peer_ip = resolve_peer_ipv4_for_profile(&peer.host, peer.profile)?;
    let psk = load_peer_psk(peer)?;
    let mut tx = Ab01Sender::new_with_domain(&psk, peer.pool_domain.as_deref())?;
    let mut rx = Ab01Receiver::try_new(
        psk,
        ReceiverConfig {
            allowed_peer_ip: Some(IpAddr::V4(peer_ip)),
            pool_domain: peer.pool_domain.clone(),
            ..ReceiverConfig::default()
        },
    )?;

    let socket = UdpSocket::bind(SocketAddrV4::new(
        bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        0,
    ))?;
    socket.set_read_timeout(Some(Duration::from_millis(25)))?;

    let mut req_buf = Vec::with_capacity(64);
    tx.seal_ping_req(unix_now_sec(), &mut req_buf)?;
    let start = Instant::now();
    socket.send_to(&req_buf, SocketAddrV4::new(peer_ip, peer.port))?;

    let deadline = start + Duration::from_millis(timeout_ms.max(1));
    let mut recv_buf = [0u8; MAX_PACKET_BYTES + 64];
    let mut payload_buf = Vec::with_capacity(64);

    while Instant::now() < deadline {
        let (len, src) = match socket.recv_from(&mut recv_buf) {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => return Err(EngineError::Io(err)),
        };

        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Ok(hdr) = rx.open_packet(
            &recv_buf[..len],
            Some(src.ip()),
            unix_now_sec(),
            now_ms,
            &mut payload_buf,
        ) {
            if hdr.packet_type == PacketType::PongResp {
                let rtt_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                return Ok(rtt_us);
            }
        }
    }

    Err(EngineError::Timeout(format!(
        "timed out waiting for PongResp from {} ({}:{}) after {} ms",
        peer.id, peer_ip, peer.port, timeout_ms
    )))
}

/// Stateful multi-device pool controller managing peer directory, cached sink lists,
/// and active `(peer_id, sink_slot)` routing.
#[derive(Debug)]
pub struct PoolController {
    config: PoolConfig,
    cached_sinks: HashMap<String, Vec<SinkDescriptor>>,
    active_route: Option<(String, u8)>,
}

impl PoolController {
    /// Validates `config` and constructs a new [`PoolController`].
    pub fn new(config: PoolConfig) -> Result<Self, EngineError> {
        config.validate()?;
        Ok(Self {
            config,
            cached_sinks: HashMap::new(),
            active_route: None,
        })
    }

    /// Returns a reference to the validated [`PoolConfig`].
    pub const fn config(&self) -> &PoolConfig {
        &self.config
    }

    /// Lists all configured peers in the pool.
    pub fn list_peers(&self) -> &[PeerEntry] {
        &self.config.peers
    }

    /// Returns the last-discovered sinks for `peer_id`, if cached.
    pub fn cached_sinks(&self, peer_id: &str) -> Option<&[SinkDescriptor]> {
        self.cached_sinks.get(peer_id).map(Vec::as_slice)
    }

    /// Returns the currently selected `(peer_id, sink_slot)` route, if any.
    pub fn active_route(&self) -> Option<(&str, u8)> {
        self.active_route
            .as_ref()
            .map(|(id, slot)| (id.as_str(), *slot))
    }

    fn find_peer(&self, peer_id: &str) -> Result<&PeerEntry, EngineError> {
        self.config
            .peers
            .iter()
            .find(|p| p.id == peer_id)
            .ok_or_else(|| EngineError::PeerNotFound(peer_id.to_string()))
    }

    /// Queries `peer_id` for its exposed sinks and updates the local cache.
    pub fn refresh_peer_sinks(
        &mut self,
        peer_id: &str,
        timeout_ms: u64,
    ) -> Result<Vec<SinkDescriptor>, EngineError> {
        let peer = self.find_peer(peer_id)?.clone();
        let bind_ip = self
            .config
            .node
            .listen_ip
            .filter(|&ip| !peer.profile.requires_tailscale_ip() || is_tailscale_cgnat(ip));
        let sinks = query_peer_sinks(&peer, bind_ip, timeout_ms)?;
        self.cached_sinks.insert(peer_id.to_string(), sinks.clone());
        Ok(sinks)
    }

    /// Pings `peer_id` and returns the authenticated round-trip time in microseconds.
    pub fn ping_peer(&self, peer_id: &str, timeout_ms: u64) -> Result<u64, EngineError> {
        let peer = self.find_peer(peer_id)?;
        let bind_ip = self
            .config
            .node
            .listen_ip
            .filter(|&ip| !peer.profile.requires_tailscale_ip() || is_tailscale_cgnat(ip));
        ping_peer(peer, bind_ip, timeout_ms)
    }

    /// Resolves `peer_id`, loads its PSK if required, validates policy, records the active
    /// route `(peer_id, sink_slot)`, and returns a ready-to-use [`RouteTarget`].
    pub fn build_route_target(
        &mut self,
        peer_id: &str,
        sink_slot: u8,
    ) -> Result<RouteTarget, EngineError> {
        let peer = self.find_peer(peer_id)?.clone();
        let peer_ip = resolve_peer_ipv4_for_profile(&peer.host, peer.profile)?;
        let wire_format = peer.profile.default_wire_format();
        let psk = if peer.profile.uses_ab01() {
            Some(load_peer_psk(&peer)?)
        } else {
            None
        };
        let bind_ip = self
            .config
            .node
            .listen_ip
            .filter(|&ip| !peer.profile.requires_tailscale_ip() || is_tailscale_cgnat(ip));

        let target = RouteTarget {
            profile: peer.profile,
            wire_format,
            peer_ip,
            port: peer.port,
            bind_ip,
            psk,
            pool_domain: peer.pool_domain,
            stream_name: peer.stream_name,
            sink_slot,
        };
        target.validate()?;
        self.active_route = Some((peer_id.to_string(), sink_slot));
        Ok(target)
    }
}
